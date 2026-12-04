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

#include "tink/hybrid/internal/ecies_key_creator.h"

#include <memory>
#include <optional>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/status/status.h"
#include "absl/status/status_matchers.h"
#include "absl/status/statusor.h"
#include "tink/hybrid/ecies_parameters.h"
#include "tink/hybrid/ecies_private_key.h"
#include "tink/insecure_secret_key_access.h"
#include "tink/internal/fips_utils.h"
#include "tink/internal/key_gen_configuration_impl.h"
#include "tink/internal/testing/scoped_fips_restriction.h"
#include "tink/key.h"
#include "tink/key_gen_configuration.h"
#include "tink/partial_key_access.h"

namespace crypto {
namespace tink {
namespace internal {
namespace {

using ::absl_testing::IsOk;
using ::absl_testing::IsOkAndHolds;
using ::absl_testing::StatusIs;
using ::testing::NotNull;

TEST(EciesKeyCreatorTest, CreateEciesKeyWorksNistP256) {
  if (IsFipsModeEnabled()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode";
  }
  absl::StatusOr<EciesParameters> parameters =
      EciesParameters::Builder()
          .SetCurveType(EciesParameters::CurveType::kNistP256)
          .SetHashType(EciesParameters::HashType::kSha256)
          .SetNistCurvePointFormat(EciesParameters::PointFormat::kUncompressed)
          .SetDemId(EciesParameters::DemId::kAes128GcmRaw)
          .SetVariant(EciesParameters::Variant::kTink)
          .Build();
  ASSERT_THAT(parameters, IsOk());

  absl::StatusOr<std::unique_ptr<EciesPrivateKey>> key =
      CreateEciesKey(*parameters, /*id_requirement=*/123);
  ASSERT_THAT(key, IsOkAndHolds(NotNull()));
  EXPECT_EQ((*key)->GetParameters(), *parameters);
  EXPECT_EQ((*key)->GetIdRequirement(), 123);
}

TEST(EciesKeyCreatorTest, CreateEciesKeyWorksX25519) {
  if (IsFipsModeEnabled()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode";
  }
  absl::StatusOr<EciesParameters> parameters =
      EciesParameters::Builder()
          .SetCurveType(EciesParameters::CurveType::kX25519)
          .SetHashType(EciesParameters::HashType::kSha256)
          .SetDemId(EciesParameters::DemId::kAes128GcmRaw)
          .SetVariant(EciesParameters::Variant::kNoPrefix)
          .Build();
  ASSERT_THAT(parameters, IsOk());

  absl::StatusOr<std::unique_ptr<EciesPrivateKey>> key =
      CreateEciesKey(*parameters, /*id_requirement=*/std::nullopt);
  ASSERT_THAT(key, IsOkAndHolds(NotNull()));
  EXPECT_EQ((*key)->GetParameters(), *parameters);
  EXPECT_FALSE((*key)->GetIdRequirement().has_value());
}

TEST(EciesKeyCreatorTest, CreateEciesKeyWorksNistP384) {
  if (IsFipsModeEnabled()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode";
  }
  absl::StatusOr<EciesParameters> parameters =
      EciesParameters::Builder()
          .SetCurveType(EciesParameters::CurveType::kNistP384)
          .SetHashType(EciesParameters::HashType::kSha384)
          .SetNistCurvePointFormat(EciesParameters::PointFormat::kUncompressed)
          .SetDemId(EciesParameters::DemId::kAes256SivRaw)
          .SetVariant(EciesParameters::Variant::kCrunchy)
          .Build();
  ASSERT_THAT(parameters, IsOk());

  absl::StatusOr<std::unique_ptr<EciesPrivateKey>> key =
      CreateEciesKey(*parameters, /*id_requirement=*/123);
  ASSERT_THAT(key, IsOkAndHolds(NotNull()));
  EXPECT_EQ((*key)->GetParameters(), *parameters);
  EXPECT_EQ((*key)->GetIdRequirement(), 123);
}

TEST(EciesKeyCreatorTest, CreateEciesKeyWorksNistP521) {
  if (IsFipsModeEnabled()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode";
  }
  absl::StatusOr<EciesParameters> parameters =
      EciesParameters::Builder()
          .SetCurveType(EciesParameters::CurveType::kNistP521)
          .SetHashType(EciesParameters::HashType::kSha512)
          .SetNistCurvePointFormat(EciesParameters::PointFormat::kUncompressed)
          .SetDemId(EciesParameters::DemId::kAes256GcmRaw)
          .SetVariant(EciesParameters::Variant::kTink)
          .Build();
  ASSERT_THAT(parameters, IsOk());

  absl::StatusOr<std::unique_ptr<EciesPrivateKey>> key =
      CreateEciesKey(*parameters, /*id_requirement=*/123);
  ASSERT_THAT(key, IsOkAndHolds(NotNull()));
  EXPECT_EQ((*key)->GetParameters(), *parameters);
  EXPECT_EQ((*key)->GetIdRequirement(), 123);
}

TEST(EciesKeyCreatorTest, CreateEciesKeyFailsWithMissingIdRequirement) {
  if (IsFipsModeEnabled()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode";
  }
  absl::StatusOr<EciesParameters> parameters =
      EciesParameters::Builder()
          .SetCurveType(EciesParameters::CurveType::kNistP256)
          .SetHashType(EciesParameters::HashType::kSha256)
          .SetNistCurvePointFormat(EciesParameters::PointFormat::kUncompressed)
          .SetDemId(EciesParameters::DemId::kAes128GcmRaw)
          .SetVariant(EciesParameters::Variant::kTink)
          .Build();
  ASSERT_THAT(parameters, IsOk());

  absl::StatusOr<std::unique_ptr<EciesPrivateKey>> key =
      CreateEciesKey(*parameters, /*id_requirement=*/std::nullopt);
  EXPECT_THAT(key.status(), StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST(EciesKeyCreatorTest, CreateEciesKeyFailsWithUnexpectedIdRequirement) {
  if (IsFipsModeEnabled()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode";
  }
  absl::StatusOr<EciesParameters> parameters =
      EciesParameters::Builder()
          .SetCurveType(EciesParameters::CurveType::kX25519)
          .SetHashType(EciesParameters::HashType::kSha256)
          .SetDemId(EciesParameters::DemId::kAes128GcmRaw)
          .SetVariant(EciesParameters::Variant::kNoPrefix)
          .Build();
  ASSERT_THAT(parameters, IsOk());

  absl::StatusOr<std::unique_ptr<EciesPrivateKey>> key =
      CreateEciesKey(*parameters, /*id_requirement=*/123);
  EXPECT_THAT(key.status(), StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST(EciesKeyCreatorTest, CreateEciesKeyGeneratesDistinctKeys) {
  if (IsFipsModeEnabled()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode";
  }
  absl::StatusOr<EciesParameters> parameters =
      EciesParameters::Builder()
          .SetCurveType(EciesParameters::CurveType::kNistP256)
          .SetHashType(EciesParameters::HashType::kSha256)
          .SetNistCurvePointFormat(EciesParameters::PointFormat::kUncompressed)
          .SetDemId(EciesParameters::DemId::kAes128GcmRaw)
          .SetVariant(EciesParameters::Variant::kTink)
          .Build();
  ASSERT_THAT(parameters, IsOk());

  absl::StatusOr<std::unique_ptr<EciesPrivateKey>> key1 =
      CreateEciesKey(*parameters, /*id_requirement=*/123);
  ASSERT_THAT(key1, IsOkAndHolds(NotNull()));

  absl::StatusOr<std::unique_ptr<EciesPrivateKey>> key2 =
      CreateEciesKey(*parameters, /*id_requirement=*/123);
  ASSERT_THAT(key2, IsOkAndHolds(NotNull()));

  EXPECT_NE((*key1)
                ->GetNistPrivateKeyBytes(GetPartialKeyAccess())
                ->GetSecret(InsecureSecretKeyAccess::Get()),
            (*key2)
                ->GetNistPrivateKeyBytes(GetPartialKeyAccess())
                ->GetSecret(InsecureSecretKeyAccess::Get()));
}

TEST(EciesKeyCreatorTest, CreateEciesKeyGeneratesDistinctKeysX25519) {
  if (IsFipsModeEnabled()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode";
  }
  absl::StatusOr<EciesParameters> parameters =
      EciesParameters::Builder()
          .SetCurveType(EciesParameters::CurveType::kX25519)
          .SetHashType(EciesParameters::HashType::kSha256)
          .SetDemId(EciesParameters::DemId::kAes128GcmRaw)
          .SetVariant(EciesParameters::Variant::kNoPrefix)
          .Build();
  ASSERT_THAT(parameters, IsOk());

  absl::StatusOr<std::unique_ptr<EciesPrivateKey>> key1 =
      CreateEciesKey(*parameters, /*id_requirement=*/std::nullopt);
  ASSERT_THAT(key1, IsOkAndHolds(NotNull()));

  absl::StatusOr<std::unique_ptr<EciesPrivateKey>> key2 =
      CreateEciesKey(*parameters, /*id_requirement=*/std::nullopt);
  ASSERT_THAT(key2, IsOkAndHolds(NotNull()));

  EXPECT_NE((*key1)
                ->GetX25519PrivateKeyBytes(GetPartialKeyAccess())
                ->GetSecret(InsecureSecretKeyAccess::Get()),
            (*key2)
                ->GetX25519PrivateKeyBytes(GetPartialKeyAccess())
                ->GetSecret(InsecureSecretKeyAccess::Get()));
}

TEST(EciesKeyCreatorTest, CreateKeyWithKeyGenConfigurationWorks) {
  if (IsFipsModeEnabled()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode";
  }
  absl::StatusOr<EciesParameters> parameters =
      EciesParameters::Builder()
          .SetCurveType(EciesParameters::CurveType::kNistP256)
          .SetHashType(EciesParameters::HashType::kSha256)
          .SetNistCurvePointFormat(EciesParameters::PointFormat::kUncompressed)
          .SetDemId(EciesParameters::DemId::kAes128GcmRaw)
          .SetVariant(EciesParameters::Variant::kTink)
          .Build();
  ASSERT_THAT(parameters, IsOk());

  KeyGenConfiguration key_creator_config;
  ASSERT_THAT(KeyGenConfigurationImpl::AddKeyCreator<EciesParameters>(
                  CreateEciesKey, key_creator_config),
              IsOk());

  absl::StatusOr<std::unique_ptr<Key>> key = KeyGenConfigurationImpl::CreateKey(
      *parameters, /*id_requirement=*/123, key_creator_config);
  ASSERT_THAT(key, IsOkAndHolds(NotNull()));
  EXPECT_EQ((*key)->GetParameters(), *parameters);
  EXPECT_EQ((*key)->GetIdRequirement(), 123);
}

TEST(EciesKeyCreatorTest, CreateEciesKeyFailsInFipsOnlyMode) {
  ScopedFipsRestriction fips_restriction;
  absl::StatusOr<EciesParameters> parameters =
      EciesParameters::Builder()
          .SetCurveType(EciesParameters::CurveType::kNistP256)
          .SetHashType(EciesParameters::HashType::kSha256)
          .SetNistCurvePointFormat(EciesParameters::PointFormat::kUncompressed)
          .SetDemId(EciesParameters::DemId::kAes128GcmRaw)
          .SetVariant(EciesParameters::Variant::kTink)
          .Build();
  ASSERT_THAT(parameters, IsOk());

  EXPECT_THAT(CreateEciesKey(*parameters, /*id_requirement=*/123),
              StatusIs(absl::StatusCode::kInternal));
}

}  // namespace
}  // namespace internal
}  // namespace tink
}  // namespace crypto
