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

#include "tink/jwt/internal/jwt_ecdsa_key_creator.h"

#include <memory>
#include <optional>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/status/status.h"
#include "absl/status/status_matchers.h"
#include "absl/status/statusor.h"
#include "tink/internal/fips_utils.h"
#include "tink/internal/testing/scoped_fips_restriction.h"
#include "tink/jwt/jwt_ecdsa_parameters.h"
#include "tink/jwt/jwt_ecdsa_private_key.h"
#include "tink/partial_key_access.h"

namespace crypto {
namespace tink {
namespace internal {
namespace {

using ::absl_testing::IsOk;
using ::absl_testing::IsOkAndHolds;
using ::absl_testing::StatusIs;
using ::testing::Eq;
using ::testing::IsFalse;
using ::testing::Ne;
using ::testing::NotNull;

TEST(JwtEcdsaKeyCreatorTest, CreateJwtEcdsaPrivateKeyWorksBase64EncodedKeyId) {
  if (IsFipsModeEnabled() && !IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode without BoringCrypto.";
  }
  absl::StatusOr<JwtEcdsaParameters> parameters = JwtEcdsaParameters::Create(
      JwtEcdsaParameters::KidStrategy::kBase64EncodedKeyId,
      JwtEcdsaParameters::Algorithm::kEs256);
  ASSERT_THAT(parameters, IsOk());

  absl::StatusOr<std::unique_ptr<JwtEcdsaPrivateKey>> key =
      CreateJwtEcdsaPrivateKey(*parameters, /*id_requirement=*/123);
  ASSERT_THAT(key, IsOkAndHolds(NotNull()));
  EXPECT_THAT((*key)->GetParameters(), Eq(*parameters));
  EXPECT_THAT((*key)->GetIdRequirement(), Eq(123));
  EXPECT_THAT((*key)->GetPublicKey().GetKid(), Eq("AAAAew"));
}

TEST(JwtEcdsaKeyCreatorTest, CreateJwtEcdsaPrivateKeyWorksIgnored) {
  if (IsFipsModeEnabled() && !IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode without BoringCrypto.";
  }
  absl::StatusOr<JwtEcdsaParameters> parameters =
      JwtEcdsaParameters::Create(JwtEcdsaParameters::KidStrategy::kIgnored,
                                 JwtEcdsaParameters::Algorithm::kEs384);
  ASSERT_THAT(parameters, IsOk());

  absl::StatusOr<std::unique_ptr<JwtEcdsaPrivateKey>> key =
      CreateJwtEcdsaPrivateKey(*parameters);
  ASSERT_THAT(key, IsOkAndHolds(NotNull()));
  EXPECT_THAT((*key)->GetParameters(), Eq(*parameters));
  EXPECT_THAT((*key)->GetIdRequirement().has_value(), IsFalse());
  EXPECT_THAT((*key)->GetPublicKey().GetKid().has_value(), IsFalse());
}

TEST(JwtEcdsaKeyCreatorTest, CreateJwtEcdsaPrivateKeyWorksCustomKid) {
  if (IsFipsModeEnabled() && !IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode without BoringCrypto.";
  }
  absl::StatusOr<JwtEcdsaParameters> parameters =
      JwtEcdsaParameters::Create(JwtEcdsaParameters::KidStrategy::kCustom,
                                 JwtEcdsaParameters::Algorithm::kEs512);
  ASSERT_THAT(parameters, IsOk());

  absl::StatusOr<std::unique_ptr<JwtEcdsaPrivateKey>> key =
      CreateJwtEcdsaPrivateKey(*parameters, /*id_requirement=*/std::nullopt,
                               /*custom_kid=*/"my_custom_kid");
  ASSERT_THAT(key, IsOkAndHolds(NotNull()));
  EXPECT_THAT((*key)->GetParameters(), Eq(*parameters));
  EXPECT_THAT((*key)->GetPublicKey().GetKid(), Eq("my_custom_kid"));
}

TEST(JwtEcdsaKeyCreatorTest, MissingIdRequirementForBase64KeyIdFails) {
  if (IsFipsModeEnabled() && !IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode without BoringCrypto.";
  }
  absl::StatusOr<JwtEcdsaParameters> parameters = JwtEcdsaParameters::Create(
      JwtEcdsaParameters::KidStrategy::kBase64EncodedKeyId,
      JwtEcdsaParameters::Algorithm::kEs256);
  ASSERT_THAT(parameters, IsOk());

  EXPECT_THAT(CreateJwtEcdsaPrivateKey(*parameters,
                                       /*id_requirement=*/std::nullopt),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST(JwtEcdsaKeyCreatorTest, MissingCustomKidForCustomKidStrategyFails) {
  if (IsFipsModeEnabled() && !IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode without BoringCrypto.";
  }
  absl::StatusOr<JwtEcdsaParameters> parameters =
      JwtEcdsaParameters::Create(JwtEcdsaParameters::KidStrategy::kCustom,
                                 JwtEcdsaParameters::Algorithm::kEs256);
  ASSERT_THAT(parameters, IsOk());

  EXPECT_THAT(CreateJwtEcdsaPrivateKey(*parameters,
                                       /*id_requirement=*/std::nullopt,
                                       /*custom_kid=*/std::nullopt),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST(JwtEcdsaKeyCreatorTest, UnexpectedIdRequirementForIgnoredFails) {
  if (IsFipsModeEnabled() && !IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode without BoringCrypto.";
  }
  absl::StatusOr<JwtEcdsaParameters> parameters =
      JwtEcdsaParameters::Create(JwtEcdsaParameters::KidStrategy::kIgnored,
                                 JwtEcdsaParameters::Algorithm::kEs256);
  ASSERT_THAT(parameters, IsOk());

  EXPECT_THAT(CreateJwtEcdsaPrivateKey(*parameters, /*id_requirement=*/123),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST(JwtEcdsaKeyCreatorTest, UnexpectedIdRequirementForCustomKidFails) {
  if (IsFipsModeEnabled() && !IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode without BoringCrypto.";
  }
  absl::StatusOr<JwtEcdsaParameters> parameters =
      JwtEcdsaParameters::Create(JwtEcdsaParameters::KidStrategy::kCustom,
                                 JwtEcdsaParameters::Algorithm::kEs256);
  ASSERT_THAT(parameters, IsOk());

  EXPECT_THAT(CreateJwtEcdsaPrivateKey(*parameters, /*id_requirement=*/123,
                                       /*custom_kid=*/"my_custom_kid"),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST(JwtEcdsaKeyCreatorTest, UnexpectedCustomKidForBase64KeyIdFails) {
  if (IsFipsModeEnabled() && !IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode without BoringCrypto.";
  }
  absl::StatusOr<JwtEcdsaParameters> parameters = JwtEcdsaParameters::Create(
      JwtEcdsaParameters::KidStrategy::kBase64EncodedKeyId,
      JwtEcdsaParameters::Algorithm::kEs256);
  ASSERT_THAT(parameters, IsOk());

  EXPECT_THAT(CreateJwtEcdsaPrivateKey(*parameters, /*id_requirement=*/123,
                                       /*custom_kid=*/"my_custom_kid"),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST(JwtEcdsaKeyCreatorTest, UnexpectedCustomKidForIgnoredFails) {
  if (IsFipsModeEnabled() && !IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode without BoringCrypto.";
  }
  absl::StatusOr<JwtEcdsaParameters> parameters =
      JwtEcdsaParameters::Create(JwtEcdsaParameters::KidStrategy::kIgnored,
                                 JwtEcdsaParameters::Algorithm::kEs256);
  ASSERT_THAT(parameters, IsOk());

  EXPECT_THAT(CreateJwtEcdsaPrivateKey(*parameters,
                                       /*id_requirement=*/std::nullopt,
                                       /*custom_kid=*/"my_custom_kid"),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST(JwtEcdsaKeyCreatorTest, SuccessiveKeysAreDistinct) {
  if (IsFipsModeEnabled() && !IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode without BoringCrypto.";
  }
  absl::StatusOr<JwtEcdsaParameters> parameters = JwtEcdsaParameters::Create(
      JwtEcdsaParameters::KidStrategy::kBase64EncodedKeyId,
      JwtEcdsaParameters::Algorithm::kEs256);
  ASSERT_THAT(parameters, IsOk());

  absl::StatusOr<std::unique_ptr<JwtEcdsaPrivateKey>> key1 =
      CreateJwtEcdsaPrivateKey(*parameters, /*id_requirement=*/123);
  ASSERT_THAT(key1, IsOkAndHolds(NotNull()));

  absl::StatusOr<std::unique_ptr<JwtEcdsaPrivateKey>> key2 =
      CreateJwtEcdsaPrivateKey(*parameters, /*id_requirement=*/123);
  ASSERT_THAT(key2, IsOkAndHolds(NotNull()));

  EXPECT_THAT(
      (*key1)->GetPublicKey().GetPublicPoint(GetPartialKeyAccess()),
      Ne((*key2)->GetPublicKey().GetPublicPoint(GetPartialKeyAccess())));
}

TEST(JwtEcdsaKeyCreatorTest,
     CreateJwtEcdsaPrivateKeySucceedsInFipsModeWithBoringCrypto) {
  if (!IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Requires BoringCrypto.";
  }
  ScopedFipsRestriction fips_restriction;
  absl::StatusOr<JwtEcdsaParameters> parameters =
      JwtEcdsaParameters::Create(JwtEcdsaParameters::KidStrategy::kIgnored,
                                 JwtEcdsaParameters::Algorithm::kEs256);
  ASSERT_THAT(parameters, IsOk());

  EXPECT_THAT(CreateJwtEcdsaPrivateKey(*parameters), IsOkAndHolds(NotNull()));
}

TEST(JwtEcdsaKeyCreatorTest,
     CreateJwtEcdsaPrivateKeyFailsInFipsModeWithoutBoringCrypto) {
  if (IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Only applies when BoringCrypto is not enabled.";
  }
  ScopedFipsRestriction fips_restriction;
  absl::StatusOr<JwtEcdsaParameters> parameters =
      JwtEcdsaParameters::Create(JwtEcdsaParameters::KidStrategy::kIgnored,
                                 JwtEcdsaParameters::Algorithm::kEs256);
  ASSERT_THAT(parameters, IsOk());

  EXPECT_THAT(CreateJwtEcdsaPrivateKey(*parameters).status(),
              StatusIs(absl::StatusCode::kInternal));
}

}  // namespace
}  // namespace internal
}  // namespace tink
}  // namespace crypto
