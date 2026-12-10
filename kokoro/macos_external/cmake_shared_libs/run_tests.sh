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

# Generated with openssl rand -hex 10
echo "==========================================================================="
echo "Tink Script ID: 19d6a7ea6aab67aa26fc (to quickly find the script from logs)"
echo "==========================================================================="

set -euo pipefail

# Disable Homebrew auto-updates and cleanup to speed up builds and avoid
# pulling rolling HEAD package changes on Kokoro VMs.
export HOMEBREW_NO_AUTO_UPDATE=1
export HOMEBREW_NO_INSTALL_CLEANUP=1
# Enable retry-all-errors for curl in Homebrew so that connection resets
# and timeouts to ghcr.io are retried alongside HTTP errors.
export HOMEBREW_CURLRC="${HOME}/.homebrew_curlrc"
echo "retry-all-errors" > "${HOMEBREW_CURLRC}"

DEPS_PREFIX="$(mktemp -dt tink-cmake-deps.XXXXXX)"
DEPS_PREFIX="$(cd "${DEPS_PREFIX}" && pwd -P)"
readonly DEPS_PREFIX
EXAMPLES_TMP_DIR="$(mktemp -dt tink-examples.XXXXXX)"
EXAMPLES_TMP_DIR="$(cd "${EXAMPLES_TMP_DIR}" && pwd -P)"
readonly EXAMPLES_TMP_DIR

TINK_SRC_DIR=""
cleanup() {
  rm -rf "${DEPS_PREFIX}" "${EXAMPLES_TMP_DIR}"
  if [[ -n "${TINK_SRC_DIR}" ]]; then
    # Kokoro rsyncs all created/modified files under KOKORO_ARTIFACTS_DIR back
    # off the VM when the job ends; delete build and cache directories on exit so
    # multi-GB build outputs are not transferred back.
    rm -rf "${TINK_SRC_DIR}/ccache" \
      "${TINK_SRC_DIR}/out" \
      "${TINK_SRC_DIR}/out_install" \
      "${TINK_SRC_DIR}/out_examples"
  fi
}
trap cleanup EXIT

if [[ -n "${KOKORO_ROOT:-}" ]]; then
  TINK_BASE_DIR="$(echo "${KOKORO_ARTIFACTS_DIR}"/git*)"
  cd "${TINK_BASE_DIR}/tink_cc"
  TINK_SRC_DIR="$(pwd)"
  readonly TINK_SRC_DIR
fi

# Install cmake if not available
if ! command -v cmake &> /dev/null; then
  brew install cmake
fi

# Install ccache if not available
if ! command -v ccache &> /dev/null; then
  brew install ccache
fi

# Install pkg-config and autotools if not available
if ! command -v pkg-config &> /dev/null; then
  brew install pkg-config
fi
if ! command -v autoreconf &> /dev/null; then
  brew install autoconf
fi
if ! command -v automake &> /dev/null; then
  brew install automake
fi
if ! brew list autoconf-archive &> /dev/null; then
  brew install autoconf-archive
fi

export CCACHE_DIR="$(pwd)/ccache"
mkdir -p "${CCACHE_DIR}"

EXTRA_CMAKE_ARGS=(
  -DCMAKE_CXX_COMPILER_LAUNCHER=ccache
  -DCMAKE_C_COMPILER_LAUNCHER=ccache
  -DCMAKE_ASM_COMPILER_LAUNCHER=ccache
  -DBUILD_SHARED_LIBS=ON
  -DCMAKE_INTERPROCEDURAL_OPTIMIZATION=ON
)

rm -rf out out_install out_examples
mkdir -p out out_install out_examples

./kokoro/testutils/install_cmake_deps.sh "${DEPS_PREFIX}"

TINK_EXTRA_CMAKE_ARGS=(
  "${EXTRA_CMAKE_ARGS[@]}"
  -DCMAKE_INSTALL_PREFIX="$(pwd)/out_install"
  -DCMAKE_PREFIX_PATH="${DEPS_PREFIX}"
  -DCMAKE_INSTALL_RPATH="${DEPS_PREFIX}/lib"
  -DTINK_USE_INSTALLED_ABSEIL=ON
  -DTINK_USE_INSTALLED_GOOGLETEST=ON
  -DTINK_USE_INSTALLED_PROTOBUF=ON
)
./kokoro/testutils/run_cmake_tests.sh -o out . "${TINK_EXTRA_CMAKE_ARGS[@]}"

./kokoro/testutils/run_cmake_install_tests.sh out out_install "${DEPS_PREFIX}"

# Compile examples out-of-tree to ensure it has no access to Tink's sources.
cp -R examples "${EXAMPLES_TMP_DIR}/examples"
EXAMPLES_EXTRA_CMAKE_ARGS=(
  "${EXTRA_CMAKE_ARGS[@]}"
  -DCMAKE_PREFIX_PATH="$(pwd)/out_install;${DEPS_PREFIX}"
  -DTINK_USE_INSTALLED_TINK=ON
)
./kokoro/testutils/run_cmake_tests.sh -o out_examples "${EXAMPLES_TMP_DIR}/examples" "${EXAMPLES_EXTRA_CMAKE_ARGS[@]}"

EXAMPLES_PKG_CONFIG_PATH="$(pwd)/out_install/lib64/pkgconfig:$(pwd)/out_install/lib/pkgconfig:${DEPS_PREFIX}/lib64/pkgconfig:${DEPS_PREFIX}/lib/pkgconfig${PKG_CONFIG_PATH:+:${PKG_CONFIG_PATH}}"
EXAMPLES_DYLD_LIBRARY_PATH="$(pwd)/out_install/lib64:$(pwd)/out_install/lib:${DEPS_PREFIX}/lib64:${DEPS_PREFIX}/lib${DYLD_LIBRARY_PATH:+:${DYLD_LIBRARY_PATH}}"
mkdir -p "${EXAMPLES_TMP_DIR}/test_tmp"

# Build and test the "bare Makefile" example.
PKG_CONFIG_PATH="${EXAMPLES_PKG_CONFIG_PATH}" \
  make -C "${EXAMPLES_TMP_DIR}/examples/mac" -j"$(sysctl -n hw.ncpu)"
TEST_TMPDIR="${EXAMPLES_TMP_DIR}/test_tmp" DYLD_LIBRARY_PATH="${EXAMPLES_DYLD_LIBRARY_PATH}" \
  "${EXAMPLES_TMP_DIR}/examples/mac/mac_cli_test.sh" \
  "${EXAMPLES_TMP_DIR}/examples/mac/mac_cli" \
  "${EXAMPLES_TMP_DIR}/examples/mac/mac_test_keyset.json"
make -C "${EXAMPLES_TMP_DIR}/examples/mac" -j"$(sysctl -n hw.ncpu)" clean

# Build and test the Autotools example.
(
  cd "${EXAMPLES_TMP_DIR}/examples/aead"
  autoreconf -fi
  PKG_CONFIG_PATH="${EXAMPLES_PKG_CONFIG_PATH}" \
    ./configure
  make -j"$(sysctl -n hw.ncpu)"
  TEST_TMPDIR="${EXAMPLES_TMP_DIR}/test_tmp" DYLD_LIBRARY_PATH="${EXAMPLES_DYLD_LIBRARY_PATH}" \
    ./aead_cli_test.sh ./aead_cli ./aead_test_keyset.json
  make clean
)
