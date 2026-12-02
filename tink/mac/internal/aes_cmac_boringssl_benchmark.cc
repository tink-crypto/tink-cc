// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
///////////////////////////////////////////////////////////////////////////////

#include <cstdint>
#include <memory>
#include <optional>
#include <string>

#include "benchmark/benchmark.h"
#include "absl/log/absl_check.h"
#include "absl/status/status.h"
#include "absl/status/statusor.h"
#include "tink/internal/fips_utils.h"
#include "tink/mac.h"
#include "tink/mac/aes_cmac_key.h"
#include "tink/mac/aes_cmac_parameters.h"
#include "tink/mac/internal/aes_cmac_boringssl.h"
#include "tink/partial_key_access.h"
#include "tink/restricted_data.h"

namespace crypto {
namespace tink {
namespace internal {
namespace {

constexpr uint32_t kTagSize = 16;

void AesCmacComputeBenchmark(benchmark::State& state, int key_size,
                             AesCmacParameters::Variant variant) {
  if (IsFipsModeEnabled()) {
    state.SetLabel("Not supported in FIPS-only mode");
    return;
  }
  absl::StatusOr<AesCmacParameters> parameters =
      AesCmacParameters::Create(key_size, kTagSize, variant);
  ABSL_CHECK_OK(parameters.status());
  std::optional<int> id_requirement =
      variant == AesCmacParameters::Variant::kNoPrefix
          ? std::nullopt
          : std::make_optional(1877);
  absl::StatusOr<AesCmacKey> key =
      AesCmacKey::Create(*parameters, RestrictedData(key_size), id_requirement,
                         GetPartialKeyAccess());
  ABSL_CHECK_OK(key.status());
  absl::StatusOr<std::unique_ptr<Mac>> cmac = NewAesCmacBoringSsl(*key);
  ABSL_CHECK_OK(cmac.status());

  std::string data(state.range(0), 'x');
  benchmark::DoNotOptimize(data);
  for (auto s : state) {
    absl::StatusOr<std::string> tag = (*cmac)->ComputeMac(data);
    benchmark::DoNotOptimize(tag);
    ABSL_CHECK_OK(tag.status());
  }
  state.SetBytesProcessed(state.iterations() * state.range(0));
}

void BM_AesCmac128NoPrefixCompute(benchmark::State& state) {
  AesCmacComputeBenchmark(state, /*key_size=*/16,
                          AesCmacParameters::Variant::kNoPrefix);
}

void BM_AesCmac128LegacyCompute(benchmark::State& state) {
  AesCmacComputeBenchmark(state, /*key_size=*/16,
                          AesCmacParameters::Variant::kLegacy);
}

void BM_AesCmac256NoPrefixCompute(benchmark::State& state) {
  AesCmacComputeBenchmark(state, /*key_size=*/32,
                          AesCmacParameters::Variant::kNoPrefix);
}

void BM_AesCmac256LegacyCompute(benchmark::State& state) {
  AesCmacComputeBenchmark(state, /*key_size=*/32,
                          AesCmacParameters::Variant::kLegacy);
}

constexpr int64_t kMaxDataSize = 1 << 23;  // 8 MiB

BENCHMARK(BM_AesCmac128NoPrefixCompute)
    ->RangeMultiplier(128)
    ->Range(32, kMaxDataSize);
BENCHMARK(BM_AesCmac128LegacyCompute)
    ->RangeMultiplier(128)
    ->Range(32, kMaxDataSize);
BENCHMARK(BM_AesCmac256NoPrefixCompute)
    ->RangeMultiplier(128)
    ->Range(32, kMaxDataSize);
BENCHMARK(BM_AesCmac256LegacyCompute)
    ->RangeMultiplier(128)
    ->Range(32, kMaxDataSize);

void AesCmacVerifyBenchmark(benchmark::State& state, int key_size,
                            AesCmacParameters::Variant variant) {
  if (IsFipsModeEnabled()) {
    state.SetLabel("Not supported in FIPS-only mode");
    return;
  }
  absl::StatusOr<AesCmacParameters> parameters =
      AesCmacParameters::Create(key_size, kTagSize, variant);
  ABSL_CHECK_OK(parameters.status());
  std::optional<int> id_requirement =
      variant == AesCmacParameters::Variant::kNoPrefix
          ? std::nullopt
          : std::make_optional(1877);
  absl::StatusOr<AesCmacKey> key =
      AesCmacKey::Create(*parameters, RestrictedData(key_size), id_requirement,
                         GetPartialKeyAccess());
  ABSL_CHECK_OK(key.status());
  absl::StatusOr<std::unique_ptr<Mac>> cmac = NewAesCmacBoringSsl(*key);
  ABSL_CHECK_OK(cmac.status());

  std::string data(state.range(0), 'x');
  absl::StatusOr<std::string> tag = (*cmac)->ComputeMac(data);
  ABSL_CHECK_OK(tag.status());
  absl::Status status;
  for (auto s : state) {
    benchmark::DoNotOptimize(status = (*cmac)->VerifyMac(*tag, data));
    ABSL_CHECK_OK(status);
  }
  state.SetBytesProcessed(state.iterations() * state.range(0));
}

void BM_AesCmac128NoPrefixVerify(benchmark::State& state) {
  AesCmacVerifyBenchmark(state, /*key_size=*/16,
                         AesCmacParameters::Variant::kNoPrefix);
}

void BM_AesCmac128LegacyVerify(benchmark::State& state) {
  AesCmacVerifyBenchmark(state, /*key_size=*/16,
                         AesCmacParameters::Variant::kLegacy);
}

void BM_AesCmac256NoPrefixVerify(benchmark::State& state) {
  AesCmacVerifyBenchmark(state, /*key_size=*/32,
                         AesCmacParameters::Variant::kNoPrefix);
}

void BM_AesCmac256LegacyVerify(benchmark::State& state) {
  AesCmacVerifyBenchmark(state, /*key_size=*/32,
                         AesCmacParameters::Variant::kLegacy);
}

BENCHMARK(BM_AesCmac128NoPrefixVerify)
    ->RangeMultiplier(128)
    ->Range(32, kMaxDataSize);
BENCHMARK(BM_AesCmac128LegacyVerify)
    ->RangeMultiplier(128)
    ->Range(32, kMaxDataSize);
BENCHMARK(BM_AesCmac256NoPrefixVerify)
    ->RangeMultiplier(128)
    ->Range(32, kMaxDataSize);
BENCHMARK(BM_AesCmac256LegacyVerify)
    ->RangeMultiplier(128)
    ->Range(32, kMaxDataSize);

}  // namespace
}  // namespace internal
}  // namespace tink
}  // namespace crypto
