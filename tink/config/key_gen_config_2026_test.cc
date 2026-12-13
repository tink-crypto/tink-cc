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
////////////////////////////////////////////////////////////////////////////////

#include "tink/config/key_gen_config_2026.h"

#include <memory>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/status/status_matchers.h"
#include "absl/status/statusor.h"
#include "tink/aead/aes_gcm_parameters.h"
#include "tink/daead/aes_siv_parameters.h"
#include "tink/keyset_handle.h"
#include "tink/mac/hmac_parameters.h"
#include "tink/prf/hmac_prf_parameters.h"
#include "tink/signature/predefined_signature_parameters.h"

namespace crypto {
namespace tink {
namespace {

using ::absl_testing::IsOk;

// We only check some key types to verify general registration.

TEST(KeyGenConfig2026Test, GenerateNewHmacKey) {
  absl::StatusOr<HmacParameters> hmac_parameters = HmacParameters::Create(
      /*key_size_in_bytes=*/32, /*cryptographic_tag_size_in_bytes=*/32,
      HmacParameters::HashType::kSha256, HmacParameters::Variant::kTink);
  ASSERT_THAT(hmac_parameters, IsOk());
  EXPECT_THAT(KeysetHandle::GenerateNewFromParameters(*hmac_parameters,
                                                      KeyGenConfig2026()),
              IsOk());
}

TEST(KeyGenConfig2026Test, GenerateNewAesGcmKey) {
  absl::StatusOr<AesGcmParameters> aes_gcm_parameters =
      AesGcmParameters::Builder()
          .SetKeySizeInBytes(16)
          .SetIvSizeInBytes(12)
          .SetTagSizeInBytes(16)
          .SetVariant(AesGcmParameters::Variant::kTink)
          .Build();
  ASSERT_THAT(aes_gcm_parameters, IsOk());
  EXPECT_THAT(KeysetHandle::GenerateNewFromParameters(*aes_gcm_parameters,
                                                      KeyGenConfig2026()),
              IsOk());
}

TEST(KeyGenConfig2026Test, GenerateNewAesSivKey) {
  absl::StatusOr<AesSivParameters> aes_siv_parameters =
      AesSivParameters::Create(/*key_size_in_bytes=*/64,
                               AesSivParameters::Variant::kTink);
  ASSERT_THAT(aes_siv_parameters, IsOk());
  EXPECT_THAT(KeysetHandle::GenerateNewFromParameters(*aes_siv_parameters,
                                                      KeyGenConfig2026()),
              IsOk());
}

TEST(KeyGenConfig2026Test, GenerateNewHmacPrfKey) {
  absl::StatusOr<HmacPrfParameters> hmac_prf_parameters =
      HmacPrfParameters::Create(/*key_size_in_bytes=*/32,
                                HmacPrfParameters::HashType::kSha256);
  ASSERT_THAT(hmac_prf_parameters, IsOk());
  EXPECT_THAT(KeysetHandle::GenerateNewFromParameters(*hmac_prf_parameters,
                                                      KeyGenConfig2026()),
              IsOk());
}

TEST(KeyGenConfig2026Test, GenerateNewEd25519KeyAndGetPublicKeysetHandle) {
  absl::StatusOr<std::unique_ptr<KeysetHandle>> ed25519_handle =
      KeysetHandle::GenerateNewFromParameters(tink_parameters::Ed25519(),
                                              KeyGenConfig2026());
  ASSERT_THAT(ed25519_handle, IsOk());
  EXPECT_THAT((*ed25519_handle)->GetPublicKeysetHandle(KeyGenConfig2026()),
              IsOk());
}

}  // namespace
}  // namespace tink
}  // namespace crypto
