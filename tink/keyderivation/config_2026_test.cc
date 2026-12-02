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

#include "tink/keyderivation/config_2026.h"

#include <memory>
#include <optional>
#include <string>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/status/status_matchers.h"
#include "absl/status/statusor.h"
#include "tink/aead.h"
#include "tink/aead/aead_key_templates.h"
#include "tink/aead/aes_gcm_parameters.h"
#include "tink/aead/config_2026.h"
#include "tink/key_status.h"
#include "tink/keyderivation/key_gen_config_2026.h"
#include "tink/keyderivation/keyset_deriver.h"
#include "tink/keyderivation/prf_based_key_derivation_key.h"
#include "tink/keyderivation/prf_based_key_derivation_parameters.h"
#include "tink/keyset_handle.h"
#include "tink/partial_key_access.h"
#include "tink/prf/hkdf_prf_key.h"
#include "tink/prf/hkdf_prf_parameters.h"
#include "tink/prf/prf_key_templates.h"
#include "tink/registry.h"
#include "tink/restricted_data.h"
#include "proto/prf_based_deriver.pb.h"
#include "proto/tink.pb.h"

namespace crypto {
namespace tink {
namespace {

using ::absl_testing::IsOk;
using ::absl_testing::IsOkAndHolds;
using ::google::crypto::tink::KeyTemplate;
using ::google::crypto::tink::OutputPrefixType;
using ::google::crypto::tink::PrfBasedDeriverKeyFormat;

class Config2026Test : public testing::Test {
 protected:
  void SetUp() override { Registry::Reset(); }
  void TearDown() override { Registry::Reset(); }
};

TEST_F(Config2026Test, GenerateNewFromParametersAndDeriveKeyset) {
  absl::StatusOr<HkdfPrfParameters> prf_params = HkdfPrfParameters::Create(
      /*key_size_in_bytes=*/32, HkdfPrfParameters::HashType::kSha256,
      /*salt=*/std::nullopt);
  ASSERT_THAT(prf_params, IsOk());

  absl::StatusOr<AesGcmParameters> derived_params =
      AesGcmParameters::Builder()
          .SetKeySizeInBytes(32)
          .SetIvSizeInBytes(12)
          .SetTagSizeInBytes(16)
          .SetVariant(AesGcmParameters::Variant::kTink)
          .Build();
  ASSERT_THAT(derived_params, IsOk());

  absl::StatusOr<PrfBasedKeyDerivationParameters> params =
      PrfBasedKeyDerivationParameters::Builder()
          .SetPrfParameters(*prf_params)
          .SetDerivedKeyParameters(*derived_params)
          .Build();
  ASSERT_THAT(params, IsOk());

  absl::StatusOr<std::unique_ptr<KeysetHandle>> handle =
      KeysetHandle::GenerateNewFromParameters(*params,
                                              KeyGenConfigKeyDerivation2026());
  ASSERT_THAT(handle, IsOk());

  absl::StatusOr<std::unique_ptr<KeysetDeriver>> deriver =
      (*handle)->GetPrimitive<KeysetDeriver>(ConfigKeyDerivation2026());
  ASSERT_THAT(deriver, IsOk());

  absl::StatusOr<std::unique_ptr<KeysetHandle>> derived_handle1 =
      (*deriver)->DeriveKeyset("salt");
  ASSERT_THAT(derived_handle1, IsOk());
  absl::StatusOr<std::unique_ptr<KeysetHandle>> derived_handle2 =
      (*deriver)->DeriveKeyset("salt");
  ASSERT_THAT(derived_handle2, IsOk());

  absl::StatusOr<std::unique_ptr<Aead>> aead1 =
      (*derived_handle1)->GetPrimitive<Aead>(ConfigAead2026());
  ASSERT_THAT(aead1, IsOk());
  absl::StatusOr<std::unique_ptr<Aead>> aead2 =
      (*derived_handle2)->GetPrimitive<Aead>(ConfigAead2026());
  ASSERT_THAT(aead2, IsOk());

  absl::StatusOr<std::string> ciphertext =
      (*aead1)->Encrypt("plaintext", "associated_data");
  ASSERT_THAT(ciphertext, IsOk());
  EXPECT_THAT((*aead2)->Decrypt(*ciphertext, "associated_data"),
              IsOkAndHolds("plaintext"));
}

TEST_F(Config2026Test, DeriveKeysetFromBuiltKey) {
  absl::StatusOr<HkdfPrfParameters> prf_params = HkdfPrfParameters::Create(
      /*key_size_in_bytes=*/32, HkdfPrfParameters::HashType::kSha256,
      /*salt=*/std::nullopt);
  ASSERT_THAT(prf_params, IsOk());

  absl::StatusOr<AesGcmParameters> derived_params =
      AesGcmParameters::Builder()
          .SetKeySizeInBytes(32)
          .SetIvSizeInBytes(12)
          .SetTagSizeInBytes(16)
          .SetVariant(AesGcmParameters::Variant::kTink)
          .Build();
  ASSERT_THAT(derived_params, IsOk());

  absl::StatusOr<PrfBasedKeyDerivationParameters> params =
      PrfBasedKeyDerivationParameters::Builder()
          .SetPrfParameters(*prf_params)
          .SetDerivedKeyParameters(*derived_params)
          .Build();
  ASSERT_THAT(params, IsOk());

  absl::StatusOr<HkdfPrfKey> prf_key =
      HkdfPrfKey::Create(*prf_params, RestrictedData(/*num_random_bytes=*/32),
                         GetPartialKeyAccess());
  ASSERT_THAT(prf_key, IsOk());

  absl::StatusOr<PrfBasedKeyDerivationKey> key =
      PrfBasedKeyDerivationKey::Create(*params, *prf_key,
                                       /*id_requirement=*/123,
                                       GetPartialKeyAccess());
  ASSERT_THAT(key, IsOk());

  absl::StatusOr<KeysetHandle> handle =
      KeysetHandleBuilder()
          .AddEntry(KeysetHandleBuilder::Entry::CreateFromCopyableKey(
              *key, KeyStatus::kEnabled, /*is_primary=*/true))
          .Build(KeyGenConfigKeyDerivation2026());
  ASSERT_THAT(handle, IsOk());

  absl::StatusOr<std::unique_ptr<KeysetDeriver>> deriver =
      handle->GetPrimitive<KeysetDeriver>(ConfigKeyDerivation2026());
  ASSERT_THAT(deriver, IsOk());

  absl::StatusOr<std::unique_ptr<KeysetHandle>> derived_handle1 =
      (*deriver)->DeriveKeyset("salt");
  ASSERT_THAT(derived_handle1, IsOk());
  absl::StatusOr<std::unique_ptr<KeysetHandle>> derived_handle2 =
      (*deriver)->DeriveKeyset("salt");
  ASSERT_THAT(derived_handle2, IsOk());

  absl::StatusOr<std::unique_ptr<Aead>> aead1 =
      (*derived_handle1)->GetPrimitive<Aead>(ConfigAead2026());
  ASSERT_THAT(aead1, IsOk());
  absl::StatusOr<std::unique_ptr<Aead>> aead2 =
      (*derived_handle2)->GetPrimitive<Aead>(ConfigAead2026());
  ASSERT_THAT(aead2, IsOk());

  absl::StatusOr<std::string> ciphertext =
      (*aead1)->Encrypt("plaintext", "associated_data");
  ASSERT_THAT(ciphertext, IsOk());
  EXPECT_THAT((*aead2)->Decrypt(*ciphertext, "associated_data"),
              IsOkAndHolds("plaintext"));
}

TEST_F(Config2026Test, GenerateNewAndDeriveKeyset) {
  PrfBasedDeriverKeyFormat key_format;
  *key_format.mutable_prf_key_template() = PrfKeyTemplates::HkdfSha256();
  *key_format.mutable_params()->mutable_derived_key_template() =
      AeadKeyTemplates::Aes256Gcm();
  KeyTemplate key_template;
  key_template.set_type_url(
      "type.googleapis.com/google.crypto.tink.PrfBasedDeriverKey");
  key_template.set_value(key_format.SerializeAsString());
  key_template.set_output_prefix_type(OutputPrefixType::TINK);

  absl::StatusOr<std::unique_ptr<KeysetHandle>> handle =
      KeysetHandle::GenerateNew(key_template, KeyGenConfigKeyDerivation2026());
  ASSERT_THAT(handle, IsOk());

  absl::StatusOr<std::unique_ptr<KeysetDeriver>> deriver =
      (*handle)->GetPrimitive<KeysetDeriver>(ConfigKeyDerivation2026());
  ASSERT_THAT(deriver, IsOk());

  absl::StatusOr<std::unique_ptr<KeysetHandle>> derived_handle =
      (*deriver)->DeriveKeyset("salt");
  ASSERT_THAT(derived_handle, IsOk());

  absl::StatusOr<std::unique_ptr<Aead>> aead =
      (*derived_handle)->GetPrimitive<Aead>(ConfigAead2026());
  ASSERT_THAT(aead, IsOk());

  absl::StatusOr<std::string> ciphertext =
      (*aead)->Encrypt("plaintext", "associated_data");
  ASSERT_THAT(ciphertext, IsOk());
  EXPECT_THAT((*aead)->Decrypt(*ciphertext, "associated_data"),
              IsOkAndHolds("plaintext"));
}

}  // namespace
}  // namespace tink
}  // namespace crypto
