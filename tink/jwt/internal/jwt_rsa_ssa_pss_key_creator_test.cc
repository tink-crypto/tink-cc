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

#include "tink/jwt/internal/jwt_rsa_ssa_pss_key_creator.h"

#include <memory>
#include <optional>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/status/status.h"
#include "absl/status/status_matchers.h"
#include "absl/status/statusor.h"
#include "tink/internal/fips_utils.h"
#include "tink/internal/testing/scoped_fips_restriction.h"
#include "tink/jwt/jwt_rsa_ssa_pss_parameters.h"
#include "tink/jwt/jwt_rsa_ssa_pss_private_key.h"

namespace crypto {
namespace tink {
namespace internal {
namespace {

using ::absl_testing::IsOk;
using ::absl_testing::IsOkAndHolds;
using ::absl_testing::StatusIs;
using ::testing::Eq;
using ::testing::IsFalse;
using ::testing::NotNull;

TEST(JwtRsaSsaPssKeyCreatorTest,
     CreatePrivateJwtRsaSsaPssKeyWorksBase64EncodedKeyId) {
  if (IsFipsModeEnabled() && !IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode without BoringCrypto.";
  }
  absl::StatusOr<JwtRsaSsaPssParameters> parameters =
      JwtRsaSsaPssParameters::Builder()
          .SetAlgorithm(JwtRsaSsaPssParameters::Algorithm::kPs256)
          .SetKidStrategy(
              JwtRsaSsaPssParameters::KidStrategy::kBase64EncodedKeyId)
          .SetModulusSizeInBits(2048)
          .Build();
  ASSERT_THAT(parameters, IsOk());

  absl::StatusOr<std::unique_ptr<JwtRsaSsaPssPrivateKey>> key =
      CreatePrivateJwtRsaSsaPssKey(*parameters, /*id_requirement=*/123);
  ASSERT_THAT(key, IsOkAndHolds(NotNull()));
  EXPECT_THAT((*key)->GetParameters(), Eq(*parameters));
  EXPECT_THAT((*key)->GetIdRequirement(), Eq(123));
}

TEST(JwtRsaSsaPssKeyCreatorTest, CreatePrivateJwtRsaSsaPssKeyWorksIgnored) {
  if (IsFipsModeEnabled() && !IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode without BoringCrypto.";
  }
  absl::StatusOr<JwtRsaSsaPssParameters> parameters =
      JwtRsaSsaPssParameters::Builder()
          .SetAlgorithm(JwtRsaSsaPssParameters::Algorithm::kPs384)
          .SetKidStrategy(JwtRsaSsaPssParameters::KidStrategy::kIgnored)
          .SetModulusSizeInBits(2048)
          .Build();
  ASSERT_THAT(parameters, IsOk());

  absl::StatusOr<std::unique_ptr<JwtRsaSsaPssPrivateKey>> key =
      CreatePrivateJwtRsaSsaPssKey(*parameters);
  ASSERT_THAT(key, IsOkAndHolds(NotNull()));
  EXPECT_THAT((*key)->GetParameters(), Eq(*parameters));
  EXPECT_THAT((*key)->GetIdRequirement().has_value(), IsFalse());
}

TEST(JwtRsaSsaPssKeyCreatorTest, CreatePrivateJwtRsaSsaPssKeyWorksCustomKid) {
  if (IsFipsModeEnabled() && !IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode without BoringCrypto.";
  }
  absl::StatusOr<JwtRsaSsaPssParameters> parameters =
      JwtRsaSsaPssParameters::Builder()
          .SetAlgorithm(JwtRsaSsaPssParameters::Algorithm::kPs512)
          .SetKidStrategy(JwtRsaSsaPssParameters::KidStrategy::kCustom)
          .SetModulusSizeInBits(2048)
          .Build();
  ASSERT_THAT(parameters, IsOk());

  absl::StatusOr<std::unique_ptr<JwtRsaSsaPssPrivateKey>> key =
      CreatePrivateJwtRsaSsaPssKey(*parameters, /*id_requirement=*/std::nullopt,
                                   /*custom_kid=*/"my_custom_kid");
  ASSERT_THAT(key, IsOkAndHolds(NotNull()));
  EXPECT_THAT((*key)->GetParameters(), Eq(*parameters));
  EXPECT_THAT((*key)->GetPublicKey().GetKid(), Eq("my_custom_kid"));
}

TEST(JwtRsaSsaPssKeyCreatorTest, MissingIdRequirementForBase64KeyIdFails) {
  if (IsFipsModeEnabled() && !IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode without BoringCrypto.";
  }
  absl::StatusOr<JwtRsaSsaPssParameters> parameters =
      JwtRsaSsaPssParameters::Builder()
          .SetAlgorithm(JwtRsaSsaPssParameters::Algorithm::kPs256)
          .SetKidStrategy(
              JwtRsaSsaPssParameters::KidStrategy::kBase64EncodedKeyId)
          .SetModulusSizeInBits(2048)
          .Build();
  ASSERT_THAT(parameters, IsOk());

  EXPECT_THAT(CreatePrivateJwtRsaSsaPssKey(*parameters,
                                           /*id_requirement=*/std::nullopt),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST(JwtRsaSsaPssKeyCreatorTest, MissingCustomKidForCustomKidStrategyFails) {
  if (IsFipsModeEnabled() && !IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode without BoringCrypto.";
  }
  absl::StatusOr<JwtRsaSsaPssParameters> parameters =
      JwtRsaSsaPssParameters::Builder()
          .SetAlgorithm(JwtRsaSsaPssParameters::Algorithm::kPs256)
          .SetKidStrategy(JwtRsaSsaPssParameters::KidStrategy::kCustom)
          .SetModulusSizeInBits(2048)
          .Build();
  ASSERT_THAT(parameters, IsOk());

  EXPECT_THAT(CreatePrivateJwtRsaSsaPssKey(*parameters,
                                           /*id_requirement=*/std::nullopt,
                                           /*custom_kid=*/std::nullopt),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST(JwtRsaSsaPssKeyCreatorTest, SuccessiveKeysAreDistinct) {
  if (IsFipsModeEnabled() && !IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode without BoringCrypto.";
  }
  absl::StatusOr<JwtRsaSsaPssParameters> parameters =
      JwtRsaSsaPssParameters::Builder()
          .SetAlgorithm(JwtRsaSsaPssParameters::Algorithm::kPs256)
          .SetKidStrategy(
              JwtRsaSsaPssParameters::KidStrategy::kBase64EncodedKeyId)
          .SetModulusSizeInBits(2048)
          .Build();
  ASSERT_THAT(parameters, IsOk());

  absl::StatusOr<std::unique_ptr<JwtRsaSsaPssPrivateKey>> key1 =
      CreatePrivateJwtRsaSsaPssKey(*parameters, /*id_requirement=*/123);
  ASSERT_THAT(key1, IsOkAndHolds(NotNull()));

  absl::StatusOr<std::unique_ptr<JwtRsaSsaPssPrivateKey>> key2 =
      CreatePrivateJwtRsaSsaPssKey(*parameters, /*id_requirement=*/123);
  ASSERT_THAT(key2, IsOkAndHolds(NotNull()));

  EXPECT_NE(**key1, **key2);
}

TEST(JwtRsaSsaPssKeyCreatorTest, UnexpectedIdRequirementForIgnoredFails) {
  if (IsFipsModeEnabled() && !IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode without BoringCrypto.";
  }
  absl::StatusOr<JwtRsaSsaPssParameters> parameters =
      JwtRsaSsaPssParameters::Builder()
          .SetAlgorithm(JwtRsaSsaPssParameters::Algorithm::kPs256)
          .SetKidStrategy(JwtRsaSsaPssParameters::KidStrategy::kIgnored)
          .SetModulusSizeInBits(2048)
          .Build();
  ASSERT_THAT(parameters, IsOk());

  EXPECT_THAT(CreatePrivateJwtRsaSsaPssKey(*parameters, /*id_requirement=*/123),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST(JwtRsaSsaPssKeyCreatorTest, UnexpectedCustomKidForBase64KeyIdFails) {
  if (IsFipsModeEnabled() && !IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode without BoringCrypto.";
  }
  absl::StatusOr<JwtRsaSsaPssParameters> parameters =
      JwtRsaSsaPssParameters::Builder()
          .SetAlgorithm(JwtRsaSsaPssParameters::Algorithm::kPs256)
          .SetKidStrategy(
              JwtRsaSsaPssParameters::KidStrategy::kBase64EncodedKeyId)
          .SetModulusSizeInBits(2048)
          .Build();
  ASSERT_THAT(parameters, IsOk());

  EXPECT_THAT(CreatePrivateJwtRsaSsaPssKey(*parameters,
                                           /*id_requirement=*/123,
                                           /*custom_kid=*/"my_custom_kid"),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST(JwtRsaSsaPssKeyCreatorTest, UnexpectedIdRequirementForCustomKidFails) {
  if (IsFipsModeEnabled() && !IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode without BoringCrypto.";
  }
  absl::StatusOr<JwtRsaSsaPssParameters> parameters =
      JwtRsaSsaPssParameters::Builder()
          .SetAlgorithm(JwtRsaSsaPssParameters::Algorithm::kPs256)
          .SetKidStrategy(JwtRsaSsaPssParameters::KidStrategy::kCustom)
          .SetModulusSizeInBits(2048)
          .Build();
  ASSERT_THAT(parameters, IsOk());

  EXPECT_THAT(CreatePrivateJwtRsaSsaPssKey(*parameters,
                                           /*id_requirement=*/123,
                                           /*custom_kid=*/"my_custom_kid"),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST(JwtRsaSsaPssKeyCreatorTest, UnexpectedCustomKidForIgnoredFails) {
  if (IsFipsModeEnabled() && !IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode without BoringCrypto.";
  }
  absl::StatusOr<JwtRsaSsaPssParameters> parameters =
      JwtRsaSsaPssParameters::Builder()
          .SetAlgorithm(JwtRsaSsaPssParameters::Algorithm::kPs256)
          .SetKidStrategy(JwtRsaSsaPssParameters::KidStrategy::kIgnored)
          .SetModulusSizeInBits(2048)
          .Build();
  ASSERT_THAT(parameters, IsOk());

  EXPECT_THAT(CreatePrivateJwtRsaSsaPssKey(*parameters,
                                           /*id_requirement=*/std::nullopt,
                                           /*custom_kid=*/"my_custom_kid"),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST(JwtRsaSsaPssKeyCreatorTest,
     CreatePrivateJwtRsaSsaPssKeySucceedsInFipsModeWithBoringCrypto) {
  if (!IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Requires BoringCrypto.";
  }
  ScopedFipsRestriction fips_restriction;
  absl::StatusOr<JwtRsaSsaPssParameters> parameters =
      JwtRsaSsaPssParameters::Builder()
          .SetAlgorithm(JwtRsaSsaPssParameters::Algorithm::kPs256)
          .SetKidStrategy(JwtRsaSsaPssParameters::KidStrategy::kIgnored)
          .SetModulusSizeInBits(2048)
          .Build();
  ASSERT_THAT(parameters, IsOk());

  EXPECT_THAT(CreatePrivateJwtRsaSsaPssKey(*parameters),
              IsOkAndHolds(NotNull()));
}

TEST(JwtRsaSsaPssKeyCreatorTest,
     CreatePrivateJwtRsaSsaPssKeyFailsInFipsModeWithoutBoringCrypto) {
  if (IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Only applies when BoringCrypto is not enabled.";
  }
  ScopedFipsRestriction fips_restriction;
  absl::StatusOr<JwtRsaSsaPssParameters> parameters =
      JwtRsaSsaPssParameters::Builder()
          .SetAlgorithm(JwtRsaSsaPssParameters::Algorithm::kPs256)
          .SetKidStrategy(JwtRsaSsaPssParameters::KidStrategy::kIgnored)
          .SetModulusSizeInBits(2048)
          .Build();
  ASSERT_THAT(parameters, IsOk());

  EXPECT_THAT(CreatePrivateJwtRsaSsaPssKey(*parameters).status(),
              StatusIs(absl::StatusCode::kInternal));
}

}  // namespace
}  // namespace internal
}  // namespace tink
}  // namespace crypto
