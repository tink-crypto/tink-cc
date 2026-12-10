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
# weak/strong allowlist. Matching BoringSSL's util/audit_symbols.go (which
# treats all symbols in .so/.dylib shared libraries as weak), shared libraries
# are checked against the weak allowlist regardless of binding, since LTO (such
# as GCC -flto) may promote resolved COMDAT/weak definitions to strong global
# symbols in shared libraries without causing cross-DSO link conflicts. Also
# verifies that each library contains at least one `crypto::tink::` symbol.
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
  # do not use `^` or `$` anchors) for allowlisted symbols (both weak and
  # strong), initially sourced from BoringSSL's util/audit_symbols.go
  # (skipSymbols).
  local -ra all_symbol_allowlist=(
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

  local all_re weak_re
  all_re=$(IFS='|'; echo "(${all_symbol_allowlist[*]})")
  weak_re=$(IFS='|'; echo "(${weak_symbol_allowlist[*]})")

  find . -name 'libtink*.a' -o -name 'libtink*.dylib' -o -name 'libtink*.so' | {
    local tmp_syms tmp_syms_raw
    tmp_syms="$(mktemp)"
    tmp_syms_raw="$(mktemp)"
    trap 'rm -f "${tmp_syms}" "${tmp_syms_raw}"' EXIT
    local status=
    local lib
    while IFS= read -r lib; do
      if [[ -z "${status}" ]]; then
        status=0
      fi
      echo "Checking ${lib}..." >&2

      local address='[-0-9a-fA-F]+'  # Hex or all dashes (for LTO).
      local defined_flags='[^U]'
      local weak_flags='[WwVvuCc]'
      local all_flags='[A-Za-z]'

      # Converts `nm` output from Darwin `-m` output to GNU nm-ish syntax.
      #
      # Note that this does not support demangled names, as it assumes names
      # contain no whitespace.
      #
      # https://github.com/PureDarwin/PureDarwin/blob/main/tools/cctools/misc/nm.c
      # `print_mach_symbols` generates the Darwin format, for reference.
      local darwin_to_gnu
      darwin_to_gnu() {
        local is_dylib
        is_dylib="$1"

        local sed_args=()

        # Initially, the line is always of the form:
        #
        #   <address|spaces> <flags> <raw symbol name><parentheticals>
        #
        # where <parentheticals> are one or more ' (' ... ')', and where
        # whitespace may be repeated.

        # Normalize whitespace.
        sed_args+=(-e 's/[[:space:]]+/ /g')

        # Drop lines without value. This strips undefined symbols (`N_UNDF`).
        # Those are unlikely to cause clashes.
        sed_args+=(-e "/^${address} /!d")

        # Remove suffix parentheticals (e.g. for `N_INDR` symbols).
        # This ensures the symbol name itself is the last word.
        sed_args+=(-e 's/( \([^(]*\))+$//')

        # Now the line is always of the form:
        #
        #   <address> <flags> <raw symbol name>

        if $is_dylib; then
          # When processing `.dylib` files, skip `private` symbols (`N_PEXT`)
          # usually created by `-fvisibility=hidden`.
          sed_args+=(-e '/ private /d')
        fi

        # Replace all the flags by a simple `T` for a strong symbol, by
        # `W` for a weak one (`N_WEAK_DEF`) and `C` for a common one (`N_UNDF`
        # with an address). This script does not care about any further
        # properties, as private symbols are handled above and non-external
        # symbols are already stripped by `-g`.
        sed_args+=(-e '/ \(common\) / b common')
        sed_args+=(-e '/ weak / b weak')
        sed_args+=(  -e 's/ .* / T /')
        sed_args+=(  -e 'b done')
        sed_args+=(-e ':common')
        sed_args+=(  -e 's/ .* / C /')
        sed_args+=(  -e 'b done')
        sed_args+=(-e ':weak')
        sed_args+=(  -e 's/ .* / W /')
        sed_args+=(-e ':done')

        # Now the line is always of the form:
        #
        #   <address> <T|C|W> <raw symbol name>

        # Remove leading underscores from symbol names to match Linux.
        sed_args+=(-e 's/ _/ /g')

        # Finally invoke `sed`.
        sed -E "${sed_args[@]}"
      }

      # Common `nm` usage for ELF and Mach-O: use `-g` to show only symbols with
      # external linkage, and `-C` to demangle C++ symbols.
      case "$(uname -s):${lib##*.}" in
        Darwin:a)
          # As macOS's `nm` does not export weak symbol status, we must use `-m`
          # and then convert the output.
          nm -m -g -U "${lib}" | tee "${tmp_syms_raw}" | darwin_to_gnu false | c++filt -n
          ;;
        Darwin:dylib)
          # As macOS's `nm` does not export weak symbol status, we must use `-m`
          # and then convert the output.
          nm -m -g -U "${lib}" | tee "${tmp_syms_raw}" | darwin_to_gnu true | c++filt -n
          # In shared libraries, all symbols should be considered weak, as they
          # cannot cause symbol resolution conflicts.
          weak_flags="${all_flags}"
          ;;
        *:a)
          # ELF static libraries.
          nm -C -g "${lib}" | tee "${tmp_syms_raw}" |
            { grep -E "^${address} ${defined_flags} " || [ "$?" -eq 1 ]; }
          ;;
        *:so)
          # ELF shared libraries: use `-D` to read the `.dynsym` symbol table.
          nm -C -g -D "${lib}" | tee "${tmp_syms_raw}" |
            { grep -E "^${address} ${defined_flags} " || [ "$?" -eq 1 ]; }
          # In shared libraries, all symbols should be considered weak, as they
          # cannot cause symbol resolution conflicts.
          weak_flags="${all_flags}"
          ;;
        *)
          # This shouldn't happen due to the above `find` expression.
          echo "ERROR: No way to handle ${lib} on $(uname -s)." >&2
          exit 1
          ;;
      esac > "${tmp_syms}"

      if ! grep -qE "^${address} . (.*[^[:alnum:]_])?crypto::tink::" "${tmp_syms}"; then
        echo "ERROR: No crypto::tink:: symbols found in ${lib}." >&2
        # This likely implies the `nm` output couldn't be parsed at all.
        echo "Raw nm output:" >&2
        cat "${tmp_syms_raw}" >&2
        echo "Processed nm output:" >&2
        cat "${tmp_syms}" >&2
        status=1
      fi

      if ! {
        { grep -vE "^${address} ${weak_flags} ${weak_re}\$" "${tmp_syms}" || [[ $? -eq 1 ]]; } |
        { grep -vE "^${address} ${all_flags} ${all_re}\$" || [[ $? -eq 1 ]]; } |
        {
          local unexpected=0
          local unused_addr type sym strength
          while read -r unused_addr type sym; do
            if [[ "${type}" =~ ${weak_flags} ]]; then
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
