// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
////////////////////////////////////////////////////////////////////////////////

#include <string>

#include "benchmark/benchmark.h"
#include "absl/log/absl_check.h"
#include "absl/status/statusor.h"
#include "absl/strings/string_view.h"
#include "absl/types/span.h"
#include "openssl/evp.h"
#include "tink/internal/md_util.h"

namespace crypto {
namespace tink {
namespace internal {
namespace {

void HashBenchmark(benchmark::State& state, const EVP_MD& md,
                   bool with_suffix) {
  std::string data(state.range(0), 'x');
  const std::string suffix(1, '\0');
  for (auto s : state) {
    benchmark::DoNotOptimize(data);
    // Both branches use the Span overload, so the only difference is the
    // number of pieces.
    absl::StatusOr<std::string> digest =
        with_suffix
            ? ComputeHash({data, suffix}, md)
            : ComputeHash(absl::Span<const absl::string_view>({data}), md);
    ABSL_CHECK_OK(digest);
    benchmark::DoNotOptimize(*digest);
  }
  state.SetBytesProcessed(state.iterations() * state.range(0));
}

void BM_HashSha256NoSuffix(benchmark::State& state) {
  HashBenchmark(state, *EVP_sha256(), /*with_suffix=*/false);
}

void BM_HashSha256WithSuffix(benchmark::State& state) {
  HashBenchmark(state, *EVP_sha256(), /*with_suffix=*/true);
}

void BM_HashSha512NoSuffix(benchmark::State& state) {
  HashBenchmark(state, *EVP_sha512(), /*with_suffix=*/false);
}

void BM_HashSha512WithSuffix(benchmark::State& state) {
  HashBenchmark(state, *EVP_sha512(), /*with_suffix=*/true);
}

BENCHMARK(BM_HashSha256NoSuffix)
    ->Arg(0)
    ->Arg(32)
    ->Arg(256)
    ->Arg(1024)
    ->Arg(16384);
BENCHMARK(BM_HashSha256WithSuffix)
    ->Arg(0)
    ->Arg(32)
    ->Arg(256)
    ->Arg(1024)
    ->Arg(16384);
BENCHMARK(BM_HashSha512NoSuffix)
    ->Arg(0)
    ->Arg(32)
    ->Arg(256)
    ->Arg(1024)
    ->Arg(16384);
BENCHMARK(BM_HashSha512WithSuffix)
    ->Arg(0)
    ->Arg(32)
    ->Arg(256)
    ->Arg(1024)
    ->Arg(16384);

}  // namespace
}  // namespace internal
}  // namespace tink
}  // namespace crypto
