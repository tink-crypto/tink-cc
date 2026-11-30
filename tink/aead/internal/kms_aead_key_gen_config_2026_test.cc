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

#include "tink/aead/internal/kms_aead_key_gen_config_2026.h"

#include <functional>
#include <memory>
#include <optional>
#include <string>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/log/absl_check.h"
#include "absl/status/status_matchers.h"
#include "absl/status/statusor.h"
#include "tink/aead/aes_gcm_parameters.h"
#include "tink/aead/kms_aead_key_manager.h"
#include "tink/aead/kms_envelope_aead_key_manager.h"
#include "tink/aead/legacy_kms_aead_key.h"
#include "tink/aead/legacy_kms_aead_parameters.h"
#include "tink/aead/legacy_kms_envelope_aead_key.h"
#include "tink/aead/legacy_kms_envelope_aead_parameters.h"
#include "tink/internal/key_gen_configuration_impl.h"
#include "tink/internal/key_type_info_store.h"
#include "tink/key.h"
#include "tink/key_gen_configuration.h"

namespace crypto {
namespace tink {
namespace internal {
namespace {

using ::absl_testing::IsOk;
using ::absl_testing::IsOkAndHolds;
using ::testing::Eq;
using ::testing::Pointee;
using ::testing::TestParamInfo;
using ::testing::TestWithParam;
using ::testing::Values;

std::shared_ptr<const Key> CreateLegacyKmsAeadTestKey(
    LegacyKmsAeadParameters::Variant variant,
    std::optional<int> id_requirement) {
  absl::StatusOr<LegacyKmsAeadParameters> params =
      LegacyKmsAeadParameters::Create("some_key_uri", variant);
  ABSL_CHECK_OK(params);
  absl::StatusOr<LegacyKmsAeadKey> key =
      LegacyKmsAeadKey::Create(*params, id_requirement);
  ABSL_CHECK_OK(key);
  return std::make_shared<LegacyKmsAeadKey>(*key);
}

std::shared_ptr<const Key> CreateLegacyKmsEnvelopeAeadTestKey(
    LegacyKmsEnvelopeAeadParameters::Variant variant,
    std::optional<int> id_requirement) {
  absl::StatusOr<AesGcmParameters> dek_params =
      AesGcmParameters::Builder()
          .SetKeySizeInBytes(16)
          .SetIvSizeInBytes(12)
          .SetTagSizeInBytes(16)
          .SetVariant(AesGcmParameters::Variant::kNoPrefix)
          .Build();
  ABSL_CHECK_OK(dek_params);
  absl::StatusOr<LegacyKmsEnvelopeAeadParameters> params =
      LegacyKmsEnvelopeAeadParameters::Create(
          "some_key_uri", variant,
          LegacyKmsEnvelopeAeadParameters::DekParsingStrategy::kAssumeAesGcm,
          *dek_params);
  ABSL_CHECK_OK(params);
  absl::StatusOr<LegacyKmsEnvelopeAeadKey> key =
      LegacyKmsEnvelopeAeadKey::Create(*params, id_requirement);
  ABSL_CHECK_OK(key);
  return std::make_shared<LegacyKmsEnvelopeAeadKey>(*key);
}

TEST(KmsAeadKeyGenV0Test, KeyManagers) {
  KeyGenConfiguration key_gen_config;
  ASSERT_THAT(AddKmsAeadKeyGen2026(key_gen_config), IsOk());
  absl::StatusOr<const KeyTypeInfoStore*> key_gen_store =
      KeyGenConfigurationImpl::GetKeyTypeInfoStore(key_gen_config);
  ASSERT_THAT(key_gen_store, IsOk());

  EXPECT_THAT((*key_gen_store)->Get(KmsAeadKeyManager().get_key_type()),
              IsOk());
  EXPECT_THAT((*key_gen_store)->Get(KmsEnvelopeAeadKeyManager().get_key_type()),
              IsOk());
}

struct NamedKmsAeadKey {
  std::string test_name;
  std::shared_ptr<const Key> expected_key;
};

using KmsAeadKeyGen2026CreateKeyTest = TestWithParam<NamedKmsAeadKey>;

INSTANTIATE_TEST_SUITE_P(
    KmsAeadKeyGen2026CreateKeyTestSuite, KmsAeadKeyGen2026CreateKeyTest,
    Values(NamedKmsAeadKey{"LegacyKmsAeadTink",
                           CreateLegacyKmsAeadTestKey(
                               LegacyKmsAeadParameters::Variant::kTink, 123)},
           NamedKmsAeadKey{
               "LegacyKmsAeadNoPrefix",
               CreateLegacyKmsAeadTestKey(
                   LegacyKmsAeadParameters::Variant::kNoPrefix, std::nullopt)},
           NamedKmsAeadKey{
               "LegacyKmsEnvelopeAeadTink",
               CreateLegacyKmsEnvelopeAeadTestKey(
                   LegacyKmsEnvelopeAeadParameters::Variant::kTink, 456)},
           NamedKmsAeadKey{
               "LegacyKmsEnvelopeAeadNoPrefix",
               CreateLegacyKmsEnvelopeAeadTestKey(
                   LegacyKmsEnvelopeAeadParameters::Variant::kNoPrefix,
                   std::nullopt)}),
    [](const TestParamInfo<NamedKmsAeadKey>& info) {
      return info.param.test_name;
    });

TEST_P(KmsAeadKeyGen2026CreateKeyTest, CreateKey) {
  KeyGenConfiguration key_gen_config;
  ASSERT_THAT(AddKmsAeadKeyGen2026(key_gen_config), IsOk());

  const Key& expected_key = *GetParam().expected_key;
  EXPECT_THAT(KeyGenConfigurationImpl::CreateKey(
                  expected_key.GetParameters(), expected_key.GetIdRequirement(),
                  key_gen_config),
              IsOkAndHolds(Pointee(Eq(std::cref(expected_key)))));
}

}  // namespace
}  // namespace internal
}  // namespace tink
}  // namespace crypto
