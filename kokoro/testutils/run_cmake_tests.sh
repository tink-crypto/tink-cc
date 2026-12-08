#!/bin/bash
# Copyright 2022 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
################################################################################

# This script builds with CMake and runs tests within a given directory.

# Unique hex string of length 20
echo "================================================================================"
echo "Tink Script ID: 6756e9faca893662ac4a (to quickly find the script from logs)"
echo "================================================================================"

set -eEo pipefail

usage() {
  cat <<EOF
Usage: $0 [-h] [-o <output directory>] <project directory> \
  [<additional CMake param> <additional CMake param> ...]"
  -o: Output directory. If not specified, a temporary directory will be used.
  -h: Show this help message.
EOF
  exit 1
}

CMAKE_PROJECT_DIR=
ADDITIONAL_CMAKE_PARAMETERS=
CMAKE_OUTPUT_DIR=

#######################################
# Process command line arguments.
#
# Globals:
#   CMAKE_OUTPUT_DIR
#   CMAKE_PROJECT_DIR
#   ADDITIONAL_CMAKE_PARAMETERS
#
#######################################
process_args() {
  while getopts "ho:" opt; do
    case "${opt}" in
      o) CMAKE_OUTPUT_DIR="$(cd "${OPTARG}" && pwd)" ;;
      *) usage ;;
    esac
  done
  shift $((OPTIND - 1))

  CMAKE_OUTPUT_DIR="${CMAKE_OUTPUT_DIR:-$(mktemp -dt cmake-build.XXXXXX)}"
  readonly CMAKE_OUTPUT_DIR

  CMAKE_PROJECT_DIR="$1"
  readonly CMAKE_PROJECT_DIR
  if [[ -z "${CMAKE_PROJECT_DIR}" ]]; then
    usage
  fi
  shift 1

  ADDITIONAL_CMAKE_PARAMETERS=("$@")
  readonly ADDITIONAL_CMAKE_PARAMETERS
}

#######################################
# Audits exported symbols of built Tink libraries (libtink*.so, libtink*.a,
# libtink*.dylib).
#
# Uses `nm -D -C -g` for .so (reading .dynsym, which excludes hidden-visibility
# symbols and works on stripped libraries), `nm -m -g` piped through `c++filt` on
# macOS (to preserve Mach-O weak vs strong symbol distinction while demangling),
# and `nm -C -g` for other .a archives to verify that every defined global
# symbol is in `tink::` / `tink_parameters::`, has a `tink::` /
# `tink_parameters::` argument or template argument, contains `bssl_tink`, is a
# Tink protobuf table/descriptor symbol, or matches the corresponding
# weak/strong allowlist. Also verifies that each library contains at least one
# `crypto::tink::` symbol.
#
# Globals:
#   None
# Arguments:
#   None
# Returns:
#   Non-zero if any library contains unexpected symbols, lacks `crypto::tink::`
#   symbols, or `nm` fails.
#######################################
audit_library_symbols() {
  # Full-symbol POSIX EREs (matched against the entire demangled symbol name, so
  # do not use `^` or `$` anchors) for allowlisted strong symbols, initially
  # sourced from BoringSSL's util/audit_symbols.go (skipSymbols).
  local -ra strong_symbol_allowlist=(
    # Tink symbols.
    '(.*[^[:alnum:]_])?(tink|tink_parameters)::.*'
    '.*bssl_tink.*'

    # Tink protobuf table or descriptor symbols. They depend on the filenames of
    # the .proto files and thus cannot be changed other than by changing include
    # paths.
    '(TableStruct|descriptor_table)_(proto|tink)_2f.*_2eproto(::.*)?'
  )

  # Full-symbol POSIX EREs (matched against the entire demangled symbol name, so
  # do not use `^` or `$` anchors) for allowlisted weak symbols, initially
  # sourced from BoringSSL's util/audit_symbols.go (skipWeakSymbols).
  local -ra weak_symbol_allowlist=(
    "${strong_symbol_allowlist[@]}"

    # Expected weak symbols of Tink dependencies.
    '(.*[^,(] (\([*&]+)?)?(absl|google::protobuf|testing)::.*'

    # c++filt (LLVM/GNU) fails to demangle some absl::container_internal
    # transfer templates with `auto` or `decltype(auto)` return types (`Da` or
    # `Dc`), leaving them mangled.
    '_ZN4absl.*D[ac].*'

    # Expected weak symbols of the C++ runtime.
    '(.*[^,(] (\([*&]+)?)?(__gnu_cxx|std)::.*'
    '(abs|ceil|memchr|strchr)(\[abi:[^]]*\])?\(.*'
    'DW\.ref\.__gxx_personality_.*'
    '__clang_call_terminate'
    'operator (new|delete)\((unsigned long|void\*), void\*\)'
  )

  local strong_re weak_re
  strong_re=$(IFS='|'; echo "(${strong_symbol_allowlist[*]})")
  weak_re=$(IFS='|'; echo "(${weak_symbol_allowlist[*]})")

  find . -name 'libtink*.a' -o -name 'libtink*.dylib' -o -name 'libtink*.so' | {
    local tmp_syms
    tmp_syms="$(mktemp)"
    trap 'rm -f "${tmp_syms}"' EXIT
    local status=
    local lib
    while IFS= read -r lib; do
      if [[ -z "${status}" ]]; then
        status=0
      fi
      echo "Checking ${lib}..." >&2

      # Keep only defined symbols (which have a hex address). On macOS, BSD `nm`
      # prints weak Mach-O definitions as T/D/S, while `nm -m` ignores `-C`, so
      # normalize `nm -m -g` (stripping Mach-O's leading `_`) and demangle with
      # `c++filt -n` (macOS `c++filt` strips a leading `_` by default).
      if [[ "${lib}" == *.so ]]; then
        nm -D -C -g "${lib}"
      elif [[ "$(uname -s)" == "Darwin" ]]; then
        local -r lead='(\[[^]]*\] )*'
        local -r trail='(\(automatically hidden\) |automatically hidden )?(\[[^]]*\] )*'
        local -a darwin_sed_filters=()
        if [[ "${lib}" == *.dylib ]]; then
          darwin_sed_filters+=(
            -e '/^([0-9a-fA-F]+ \([^)]*\)| +\(indirect\)) (\(alignment 2\^[0-9]+\) )?'"${lead}"'(weak )?private external /d'
          )
        fi
        darwin_sed_filters+=(
          -e '/^$/d'
          -e '/^[^ ].*:$/d'
          -e '/^ +\((undefined|prebound undefined)\) /d'
          -e '/^[0-9a-fA-F]+ \([^)]*\) '"${lead}"'non-external /d'
          -e 's/^([0-9a-fA-F]+) \(common\) (\(alignment 2\^[0-9]+\) )?'"${lead}"'(private )?external '"${trail}"'_?/\1 C /p' -e 't'
          -e 's/^([0-9a-fA-F]+) \([^)]*\) '"${lead}"'weak (private )?external '"${trail}"'_?/\1 W /p' -e 't'
          -e 's/^([0-9a-fA-F]+) \([^)]*\) '"${lead}"'(private )?external '"${trail}"'_?/\1 T /p' -e 't'
          -e 's/^ +\(indirect\) '"${lead}"'weak (private )?external '"${trail}"'_?([^ ]+)( \(for .*\))?$/0000000000000000 W \5/p' -e 't'
          -e 's/^ +\(indirect\) '"${lead}"'(private )?external '"${trail}"'_?([^ ]+)( \(for .*\))?$/0000000000000000 T \5/p' -e 't'
          -e 's/^/UNRECOGNIZED_NM_LINE ! /p'
        )
        nm -m -g "${lib}" | sed -nE "${darwin_sed_filters[@]}" | c++filt -n
      else
        nm -C -g "${lib}"
      fi | { grep -E '^([0-9a-fA-F]+ [A-Za-z]|UNRECOGNIZED_NM_LINE !) ' || [[ $? -eq 1 ]]; } > "${tmp_syms}"

      if ! grep -qE '^[0-9a-fA-F]+ [A-Za-z] (.*[^[:alnum:]_])?crypto::tink::' "${tmp_syms}"; then
        echo "ERROR: No crypto::tink:: symbols found in ${lib}." >&2
        status=1
      fi

      if ! {
        { grep -vE "^[0-9a-fA-F]+ [WVuC] ${weak_re}\$" "${tmp_syms}" || [[ $? -eq 1 ]]; } |
        { grep -vE "^[0-9a-fA-F]+ [A-Za-z] ${strong_re}\$" || [[ $? -eq 1 ]]; } |
        {
          local unexpected=0
          local unused_addr type sym strength
          while read -r unused_addr type sym; do
            if [[ "${unused_addr}" == "UNRECOGNIZED_NM_LINE" ]]; then
              echo "ERROR: Unrecognized nm output in ${lib}: ${sym}" >&2
              unexpected=1
              continue
            fi
            if [[ "${type}" == [WVuC] ]]; then
              strength="weak"
            else
              strength="strong"
            fi
            echo "ERROR: Unexpected ${strength} symbol in ${lib}: ${sym}" >&2
            unexpected=1
          done
          exit "${unexpected}"
        }
      }; then
        status=1
      fi
    done
    if [[ -z "${status}" ]]; then
      echo "WARNING: No libraries found." >&2
      status=0
    fi
    exit "${status}"
  }
}

main() {
  process_args "$@"
  local -r cmake_parameters=(
    -DTINK_BUILD_TESTS=ON
    -DCMAKE_CXX_STANDARD=17
    -DCMAKE_CXX_STANDARD_REQUIRED=ON
    "${ADDITIONAL_CMAKE_PARAMETERS[@]}"
  )
  # We need an absolute path to the CMake project directory.
  local -r tink_cmake_project_dir="$(cd "${CMAKE_PROJECT_DIR}" && pwd)"
  cd "${CMAKE_OUTPUT_DIR}"
  cmake --version
  set -x
  cmake -S "${tink_cmake_project_dir}" -B "${CMAKE_OUTPUT_DIR}" \
    "${cmake_parameters[@]}"
  cmake --build . --parallel "$(nproc)"
  set +x
  audit_library_symbols
  set -x
  CTEST_OUTPUT_ON_FAILURE=1 ctest --parallel "$(nproc)"
  set +x
}

main "$@"
