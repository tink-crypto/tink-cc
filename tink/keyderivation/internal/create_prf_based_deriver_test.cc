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

#include "tink/keyderivation/internal/create_prf_based_deriver.h"

#include <functional>
#include <memory>
#include <optional>
#include <string>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/status/status.h"
#include "absl/status/status_matchers.h"
#include "absl/status/statusor.h"
#include "absl/strings/string_view.h"
#include "tink/aead/aes_eax_parameters.h"
#include "tink/aead/aes_gcm_key.h"
#include "tink/aead/aes_gcm_parameters.h"
#include "tink/aead/xchacha20_poly1305_parameters.h"
#include "tink/insecure_secret_key_access.h"
#include "tink/internal/fips_utils.h"
#include "tink/internal/testing/scoped_fips_restriction.h"
#include "tink/key_status.h"
#include "tink/keyderivation/internal/prf_based_key_derivation_test_vectors.h"
#include "tink/keyderivation/keyset_deriver.h"
#include "tink/keyderivation/prf_based_key_derivation_key.h"
#include "tink/keyderivation/prf_based_key_derivation_parameters.h"
#include "tink/keyset_handle.h"
#include "tink/parameters.h"
#include "tink/partial_key_access.h"
#include "tink/prf/hkdf_prf_key.h"
#include "tink/prf/hkdf_prf_parameters.h"
#include "tink/prf/internal/hkdf_prf_test_vectors.h"
#include "tink/restricted_data.h"
#include "tink/rtti.h"

namespace crypto {
namespace tink {
namespace internal {
namespace {

using ::absl_testing::IsOk;
using ::absl_testing::StatusIs;
using ::testing::Eq;
using ::testing::IsTrue;
using ::testing::Ne;
using ::testing::NotNull;
using ::testing::Optional;
using ::testing::SizeIs;
using ::testing::TestParamInfo;
using ::testing::TestWithParam;
using ::testing::ValuesIn;

absl::StatusOr<PrfBasedKeyDerivationKey> MakeDerivationKey(
    const HkdfPrfKey& prf_key, const Parameters& derived_params,
    std::optional<int> id_requirement) {
  absl::StatusOr<PrfBasedKeyDerivationParameters> params =
      PrfBasedKeyDerivationParameters::Builder()
          .SetPrfParameters(prf_key.GetParameters())
          .SetDerivedKeyParameters(derived_params)
          .Build();
  if (!params.ok()) {
    return params.status();
  }
  return PrfBasedKeyDerivationKey::Create(*params, prf_key, id_requirement,
                                          GetPartialKeyAccess());
}

TEST(CreatePrfBasedDeriverTest, DeriveTinkKeyPreservesMetadata) {
  if (IsFipsModeEnabled()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode";
  }
  constexpr int kIdRequirement = 0x02030400;
  absl::StatusOr<XChaCha20Poly1305Parameters> derived_params =
      XChaCha20Poly1305Parameters::Create(
          XChaCha20Poly1305Parameters::Variant::kTink);
  ASSERT_THAT(derived_params, IsOk());
  absl::StatusOr<PrfBasedKeyDerivationKey> key = MakeDerivationKey(
      GetHkdfPrfTestVector(/*key_size_in_bytes=*/80,
                           HkdfPrfParameters::HashType::kSha256)
          .key,
      *derived_params, kIdRequirement);
  ASSERT_THAT(key, IsOk());

  absl::StatusOr<std::unique_ptr<KeysetDeriver>> deriver =
      CreatePrfBasedDeriver(*key);
  ASSERT_THAT(deriver, IsOk());

  absl::StatusOr<std::unique_ptr<KeysetHandle>> handle =
      (*deriver)->DeriveKeyset("salt");
  ASSERT_THAT(handle, IsOk());
  ASSERT_THAT(**handle, SizeIs(1));

  KeysetHandle::Entry primary = (*handle)->GetPrimary();
  EXPECT_THAT(primary.GetStatus(), Eq(KeyStatus::kEnabled));
  EXPECT_THAT(primary.IsPrimary(), IsTrue());
  EXPECT_THAT(primary.GetId(), Eq(kIdRequirement));
  EXPECT_THAT(primary.GetKey()->GetIdRequirement(), Optional(kIdRequirement));
  EXPECT_THAT(primary.GetKey()->GetParameters(),
              Eq(std::cref(*derived_params)));
}

TEST(CreatePrfBasedDeriverTest, DeriveKeysetIsDeterministicForSameSalt) {
  if (IsFipsModeEnabled()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode";
  }
  absl::StatusOr<std::unique_ptr<KeysetDeriver>> deriver =
      CreatePrfBasedDeriver(GetPrfBasedKeyDerivationHkdfTestVector().key);
  ASSERT_THAT(deriver, IsOk());

  absl::StatusOr<std::unique_ptr<KeysetHandle>> first =
      (*deriver)->DeriveKeyset("salt");
  ASSERT_THAT(first, IsOk());
  absl::StatusOr<std::unique_ptr<KeysetHandle>> second =
      (*deriver)->DeriveKeyset("salt");
  ASSERT_THAT(second, IsOk());
  EXPECT_THAT(*(*second)->GetPrimary().GetKey(),
              Eq(std::cref(*(*first)->GetPrimary().GetKey())));
}

TEST(CreatePrfBasedDeriverTest, DeriveKeysetDiffersForDifferentSalts) {
  if (IsFipsModeEnabled()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode";
  }
  absl::StatusOr<std::unique_ptr<KeysetDeriver>> deriver =
      CreatePrfBasedDeriver(GetPrfBasedKeyDerivationHkdfTestVector().key);
  ASSERT_THAT(deriver, IsOk());

  absl::StatusOr<std::unique_ptr<KeysetHandle>> first =
      (*deriver)->DeriveKeyset("salt");
  ASSERT_THAT(first, IsOk());
  absl::StatusOr<std::unique_ptr<KeysetHandle>> second =
      (*deriver)->DeriveKeyset("other_salt");
  ASSERT_THAT(second, IsOk());
  EXPECT_THAT(*(*second)->GetPrimary().GetKey(),
              Ne(std::cref(*(*first)->GetPrimary().GetKey())));
}

TEST(CreatePrfBasedDeriverTest, DeriveKeysetAcceptsEmptySalt) {
  if (IsFipsModeEnabled()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode";
  }
  absl::StatusOr<std::unique_ptr<KeysetDeriver>> deriver =
      CreatePrfBasedDeriver(GetPrfBasedKeyDerivationHkdfTestVector().key);
  ASSERT_THAT(deriver, IsOk());

  absl::StatusOr<std::unique_ptr<KeysetHandle>> non_empty =
      (*deriver)->DeriveKeyset("salt");
  ASSERT_THAT(non_empty, IsOk());
  absl::StatusOr<std::unique_ptr<KeysetHandle>> empty =
      (*deriver)->DeriveKeyset("");
  ASSERT_THAT(empty, IsOk());
  EXPECT_THAT(*(*empty)->GetPrimary().GetKey(),
              Ne(std::cref(*(*non_empty)->GetPrimary().GetKey())));
}

TEST(CreatePrfBasedDeriverTest, DeriveNoPrefixKeyHasNoIdRequirement) {
  if (IsFipsModeEnabled()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode";
  }
  absl::StatusOr<XChaCha20Poly1305Parameters> derived_params =
      XChaCha20Poly1305Parameters::Create(
          XChaCha20Poly1305Parameters::Variant::kNoPrefix);
  ASSERT_THAT(derived_params, IsOk());
  absl::StatusOr<PrfBasedKeyDerivationKey> key = MakeDerivationKey(
      GetHkdfPrfTestVector(/*key_size_in_bytes=*/80,
                           HkdfPrfParameters::HashType::kSha256)
          .key,
      *derived_params, /*id_requirement=*/std::nullopt);
  ASSERT_THAT(key, IsOk());

  absl::StatusOr<std::unique_ptr<KeysetDeriver>> deriver =
      CreatePrfBasedDeriver(*key);
  ASSERT_THAT(deriver, IsOk());

  absl::StatusOr<std::unique_ptr<KeysetHandle>> handle =
      (*deriver)->DeriveKeyset("salt");
  ASSERT_THAT(handle, IsOk());
  ASSERT_THAT(**handle, SizeIs(1));
  EXPECT_THAT((*handle)->GetPrimary().GetKey()->GetIdRequirement(),
              Eq(std::nullopt));
  EXPECT_THAT((*handle)->GetPrimary().GetKey()->GetParameters(),
              Eq(std::cref(*derived_params)));
}

struct KnownAnswerTestCase {
  std::string name;
  int prf_key_size_in_bytes;
  HkdfPrfParameters::HashType hash_type;
  AesGcmParameters::Variant variant;
  std::optional<int> id_requirement;
};

using CreatePrfBasedDeriverKnownAnswerTest = TestWithParam<KnownAnswerTestCase>;

TEST_P(CreatePrfBasedDeriverKnownAnswerTest, MatchesHkdfTestVectorOutput) {
  if (IsFipsModeEnabled()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode";
  }
  const KnownAnswerTestCase& test_case = GetParam();
  const HkdfPrfTestVector& prf_vector = GetHkdfPrfTestVector(
      test_case.prf_key_size_in_bytes, test_case.hash_type);
  absl::StatusOr<AesGcmParameters> derived_params =
      AesGcmParameters::Builder()
          .SetKeySizeInBytes(32)
          .SetIvSizeInBytes(12)
          .SetTagSizeInBytes(16)
          .SetVariant(test_case.variant)
          .Build();
  ASSERT_THAT(derived_params, IsOk());
  absl::StatusOr<PrfBasedKeyDerivationKey> key = MakeDerivationKey(
      prf_vector.key, *derived_params, test_case.id_requirement);
  ASSERT_THAT(key, IsOk());

  absl::StatusOr<std::unique_ptr<KeysetDeriver>> deriver =
      CreatePrfBasedDeriver(*key);
  ASSERT_THAT(deriver, IsOk());

  absl::StatusOr<std::unique_ptr<KeysetHandle>> handle =
      (*deriver)->DeriveKeyset(prf_vector.input);
  ASSERT_THAT(handle, IsOk());
  const AesGcmKey* derived_key =
      DynamicCast<const AesGcmKey*>((*handle)->GetPrimary().GetKey().get());
  ASSERT_THAT(derived_key, NotNull());
  EXPECT_THAT(derived_key->GetIdRequirement(), Eq(test_case.id_requirement));
  EXPECT_THAT(derived_key->GetKeyBytes(GetPartialKeyAccess())
                  .GetSecret(InsecureSecretKeyAccess::Get()),
              Eq(absl::string_view(prf_vector.output).substr(0, 32)));
}

INSTANTIATE_TEST_SUITE_P(
    CreatePrfBasedDeriverKnownAnswerTests, CreatePrfBasedDeriverKnownAnswerTest,
    ValuesIn<KnownAnswerTestCase>({
        {"HkdfSha256Rfc5869A2Tink", 80, HkdfPrfParameters::HashType::kSha256,
         AesGcmParameters::Variant::kTink, 0x01020304},
        {"HkdfSha512WycheproofNoPrefix", 32,
         HkdfPrfParameters::HashType::kSha512,
         AesGcmParameters::Variant::kNoPrefix, std::nullopt},
    }),
    [](const TestParamInfo<KnownAnswerTestCase>& info) {
      return info.param.name;
    });

TEST(CreatePrfBasedDeriverTest, UnsupportedPrfKeyFails) {
  if (IsFipsModeEnabled()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode";
  }
  EXPECT_THAT(
      CreatePrfBasedDeriver(GetPrfBasedKeyDerivationAesCmacTestVector().key),
      StatusIs(absl::StatusCode::kNotFound));
}

struct InvalidHkdfTestCase {
  std::string name;
  int prf_key_size_in_bytes;
  HkdfPrfParameters::HashType hash_type;
};

using CreatePrfBasedDeriverInvalidHkdfTest = TestWithParam<InvalidHkdfTestCase>;

TEST_P(CreatePrfBasedDeriverInvalidHkdfTest, FailsWithInvalidArgument) {
  if (IsFipsModeEnabled()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode";
  }
  const InvalidHkdfTestCase& test_case = GetParam();
  absl::StatusOr<XChaCha20Poly1305Parameters> derived_params =
      XChaCha20Poly1305Parameters::Create(
          XChaCha20Poly1305Parameters::Variant::kNoPrefix);
  ASSERT_THAT(derived_params, IsOk());
  absl::StatusOr<HkdfPrfParameters> prf_params = HkdfPrfParameters::Create(
      test_case.prf_key_size_in_bytes, test_case.hash_type,
      /*salt=*/std::nullopt);
  ASSERT_THAT(prf_params, IsOk());
  absl::StatusOr<HkdfPrfKey> prf_key = HkdfPrfKey::Create(
      *prf_params, RestrictedData(test_case.prf_key_size_in_bytes),
      GetPartialKeyAccess());
  ASSERT_THAT(prf_key, IsOk());
  absl::StatusOr<PrfBasedKeyDerivationKey> key = MakeDerivationKey(
      *prf_key, *derived_params, /*id_requirement=*/std::nullopt);
  ASSERT_THAT(key, IsOk());

  EXPECT_THAT(CreatePrfBasedDeriver(*key),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

INSTANTIATE_TEST_SUITE_P(
    CreatePrfBasedDeriverInvalidHkdfTests, CreatePrfBasedDeriverInvalidHkdfTest,
    ValuesIn<InvalidHkdfTestCase>({
        {"ShortSha256_31Bytes", 31, HkdfPrfParameters::HashType::kSha256},
        {"Sha1", 32, HkdfPrfParameters::HashType::kSha1},
        {"Sha224", 32, HkdfPrfParameters::HashType::kSha224},
        {"Sha384", 32, HkdfPrfParameters::HashType::kSha384},
    }),
    [](const TestParamInfo<InvalidHkdfTestCase>& info) {
      return info.param.name;
    });

TEST(CreatePrfBasedDeriverTest, UnsupportedDerivedKeyParametersFails) {
  if (IsFipsModeEnabled()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode";
  }
  absl::StatusOr<AesEaxParameters> derived_params =
      AesEaxParameters::Builder()
          .SetKeySizeInBytes(16)
          .SetIvSizeInBytes(12)
          .SetTagSizeInBytes(12)
          .SetVariant(AesEaxParameters::Variant::kNoPrefix)
          .Build();
  ASSERT_THAT(derived_params, IsOk());
  absl::StatusOr<PrfBasedKeyDerivationKey> key = MakeDerivationKey(
      GetHkdfPrfTestVector(/*key_size_in_bytes=*/80,
                           HkdfPrfParameters::HashType::kSha256)
          .key,
      *derived_params, /*id_requirement=*/std::nullopt);
  ASSERT_THAT(key, IsOk());

  EXPECT_THAT(CreatePrfBasedDeriver(*key),
              StatusIs(absl::StatusCode::kUnimplemented));
}

TEST(CreatePrfBasedDeriverTest, FailsInFipsMode) {
  ScopedFipsRestriction fips_restriction;
  EXPECT_THAT(
      CreatePrfBasedDeriver(GetPrfBasedKeyDerivationHkdfTestVector().key),
      StatusIs(absl::StatusCode::kInternal));
  EXPECT_THAT(
      CreatePrfBasedDeriver(GetPrfBasedKeyDerivationAesCmacTestVector().key),
      StatusIs(absl::StatusCode::kInternal));
}

}  // namespace
}  // namespace internal
}  // namespace tink
}  // namespace crypto
