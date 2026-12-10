#!/bin/bash
# Copyright 2026 Google LLC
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

# Builds tink-cc and its examples with CMake on macOS and uploads the ccache
# archive to GCS.

# Generated with openssl rand -hex 10
echo "==========================================================================="
echo "Tink Script ID: 5656926d644e620f27f6 (to quickly find the script from logs)"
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

IS_KOKORO="true"
if [[ -z "${KOKORO_ARTIFACTS_DIR:-}" ]]; then
  IS_KOKORO="false"
fi
readonly IS_KOKORO

if [[ "${IS_KOKORO}" == "true" ]]; then
  TINK_BASE_DIR="$(echo "${KOKORO_ARTIFACTS_DIR}"/git*)"
  cd "${TINK_BASE_DIR}/tink_cc"
  TINK_SRC_DIR="$(pwd)"
  readonly TINK_SRC_DIR
  cleanup() {
    rm -rf "${TINK_SRC_DIR}/ccache" \
      "${TINK_SRC_DIR}/ccache.tgz" \
      "${TINK_SRC_DIR}/out" \
      "${TINK_SRC_DIR}/out_examples"
  }
  # Kokoro rsyncs all created/modified files under KOKORO_ARTIFACTS_DIR back
  # off the VM when the job ends; delete build and cache outputs on exit (after
  # GCS upload completes) so multi-GB build outputs are not transferred back.
  trap cleanup EXIT
fi

# Install cmake if not available.
if ! command -v cmake &> /dev/null; then
  brew install cmake
fi

# Install ccache if not available.
if ! command -v ccache &> /dev/null; then
  brew install ccache
fi

SRC_DIR="$(pwd)"
readonly SRC_DIR
NCPU="$(sysctl -n hw.ncpu)"
readonly NCPU

export CCACHE_DIR="${SRC_DIR}/ccache"
# Normalize source/build paths and ignore CWD so the cache is reusable across
# github (/tmpfs/src/github/tink_cc) and GoB (/tmpfs/src/git/tink_cc) runs.
export CCACHE_BASEDIR="${SRC_DIR}"
export CCACHE_NOHASHDIR=1
export CCACHE_COMPILERCHECK=content

CMAKE_OPTS=(
  -DCMAKE_CXX_COMPILER_LAUNCHER=ccache
  -DCMAKE_C_COMPILER_LAUNCHER=ccache
  -DCMAKE_ASM_COMPILER_LAUNCHER=ccache
  -DCMAKE_CXX_STANDARD=17
  -DCMAKE_CXX_STANDARD_REQUIRED=ON
)
readonly CMAKE_OPTS

rm -rf ccache ccache.tgz out out_examples
mkdir -p ccache out out_examples

set -x
cmake -S "${SRC_DIR}" -B "${SRC_DIR}/out" -DTINK_BUILD_TESTS=ON "${CMAKE_OPTS[@]}"
cmake --build "${SRC_DIR}/out" --parallel "${NCPU}"
cmake -S "${SRC_DIR}/examples" -B "${SRC_DIR}/out_examples" -DTINK_BUILD_TESTS=OFF "${CMAKE_OPTS[@]}"
cmake --build "${SRC_DIR}/out_examples" --parallel "${NCPU}"
ccache --show-stats
COPYFILE_DISABLE=1 tar -C . -czf ccache.tgz ccache
set +x

if [[ "${IS_KOKORO}" == "true" ]]; then
  MACOS_MAJOR_VERSION="$(sw_vers -productVersion | cut -d. -f1)"
  MACOS_ARCH="$(uname -m)"
  readonly MACOS_CACHE_KEY="macos-${MACOS_MAJOR_VERSION}-${MACOS_ARCH}"
  readonly REMOTE_CACHE_URL="gs://${TINK_REMOTE_CACHE_GCS_BUCKET}/cmake/${MACOS_CACHE_KEY}"

  gcloud auth activate-service-account \
    --key-file="${TINK_REMOTE_CACHE_SERVICE_KEY}"
  gcloud config set project tink-test-infrastructure
  gcloud storage cp ccache.tgz "${REMOTE_CACHE_URL}/ccache/ccache.tgz"
fi
