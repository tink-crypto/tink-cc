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

#include "tink/jwt/internal/jwt_mac_key_creator.h"

#include <memory>
#include <optional>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/status/status.h"
#include "absl/status/status_matchers.h"
#include "absl/status/statusor.h"
#include "tink/internal/fips_utils.h"
#include "tink/internal/testing/scoped_fips_restriction.h"
#include "tink/jwt/jwt_hmac_key.h"
#include "tink/jwt/jwt_hmac_parameters.h"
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

TEST(JwtMacKeyCreatorTest, CreateJwtMacKeyWorksBase64EncodedKeyIdStratgy) {
  if (IsFipsModeEnabled() && !IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode without BoringCrypto.";
  }
  absl::StatusOr<JwtHmacParameters> parameters = JwtHmacParameters::Create(
      /*key_size_in_bytes=*/32,
      JwtHmacParameters::KidStrategy::kBase64EncodedKeyId,
      JwtHmacParameters::Algorithm::kHs256);
  ASSERT_THAT(parameters, IsOk());

  absl::StatusOr<std::unique_ptr<JwtHmacKey>> key =
      CreateJwtMacKey(*parameters, /*id_requirement=*/123);
  ASSERT_THAT(key, IsOkAndHolds(NotNull()));
  EXPECT_THAT((*key)->GetParameters(), Eq(*parameters));
  EXPECT_THAT((*key)->GetIdRequirement(), Eq(123));
}

TEST(JwtMacKeyCreatorTest, CreateJwtMacKeyWorksIgnoredStrategy) {
  if (IsFipsModeEnabled() && !IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode without BoringCrypto.";
  }
  absl::StatusOr<JwtHmacParameters> parameters = JwtHmacParameters::Create(
      /*key_size_in_bytes=*/48, JwtHmacParameters::KidStrategy::kIgnored,
      JwtHmacParameters::Algorithm::kHs384);
  ASSERT_THAT(parameters, IsOk());

  absl::StatusOr<std::unique_ptr<JwtHmacKey>> key =
      CreateJwtMacKey(*parameters);
  ASSERT_THAT(key, IsOkAndHolds(NotNull()));
  EXPECT_THAT((*key)->GetParameters(), Eq(*parameters));
  EXPECT_THAT((*key)->GetIdRequirement().has_value(), IsFalse());
}

TEST(JwtMacKeyCreatorTest, CreateJwtMacKeyWorksCustomKid) {
  if (IsFipsModeEnabled() && !IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode without BoringCrypto.";
  }
  absl::StatusOr<JwtHmacParameters> parameters = JwtHmacParameters::Create(
      /*key_size_in_bytes=*/64, JwtHmacParameters::KidStrategy::kCustom,
      JwtHmacParameters::Algorithm::kHs512);
  ASSERT_THAT(parameters, IsOk());

  absl::StatusOr<std::unique_ptr<JwtHmacKey>> key =
      CreateJwtMacKey(*parameters, /*id_requirement=*/std::nullopt,
                      /*custom_kid=*/"my_custom_kid");
  ASSERT_THAT(key, IsOkAndHolds(NotNull()));
  EXPECT_THAT((*key)->GetParameters(), Eq(*parameters));
  EXPECT_THAT((*key)->GetKid(), Eq("my_custom_kid"));
}

TEST(JwtMacKeyCreatorTest, MissingIdRequirementForBase64KeyIdFails) {
  if (IsFipsModeEnabled() && !IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode without BoringCrypto.";
  }
  absl::StatusOr<JwtHmacParameters> parameters = JwtHmacParameters::Create(
      /*key_size_in_bytes=*/32,
      JwtHmacParameters::KidStrategy::kBase64EncodedKeyId,
      JwtHmacParameters::Algorithm::kHs256);
  ASSERT_THAT(parameters, IsOk());

  EXPECT_THAT(CreateJwtMacKey(*parameters, /*id_requirement=*/std::nullopt),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST(JwtMacKeyCreatorTest, MissingCustomKidForCustomKidStrategyFails) {
  if (IsFipsModeEnabled() && !IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode without BoringCrypto.";
  }
  absl::StatusOr<JwtHmacParameters> parameters = JwtHmacParameters::Create(
      /*key_size_in_bytes=*/32, JwtHmacParameters::KidStrategy::kCustom,
      JwtHmacParameters::Algorithm::kHs256);
  ASSERT_THAT(parameters, IsOk());

  EXPECT_THAT(CreateJwtMacKey(*parameters, /*id_requirement=*/std::nullopt,
                              /*custom_kid=*/std::nullopt),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST(JwtMacKeyCreatorTest, IdRequirementProvidedForIgnoredStrategyFails) {
  if (IsFipsModeEnabled() && !IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode without BoringCrypto.";
  }
  absl::StatusOr<JwtHmacParameters> parameters = JwtHmacParameters::Create(
      /*key_size_in_bytes=*/32, JwtHmacParameters::KidStrategy::kIgnored,
      JwtHmacParameters::Algorithm::kHs256);
  ASSERT_THAT(parameters, IsOk());

  EXPECT_THAT(CreateJwtMacKey(*parameters, /*id_requirement=*/123),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST(JwtMacKeyCreatorTest, CustomKidProvidedForBase64KeyIdStrategyFails) {
  if (IsFipsModeEnabled() && !IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode without BoringCrypto.";
  }
  absl::StatusOr<JwtHmacParameters> parameters = JwtHmacParameters::Create(
      /*key_size_in_bytes=*/32,
      JwtHmacParameters::KidStrategy::kBase64EncodedKeyId,
      JwtHmacParameters::Algorithm::kHs256);
  ASSERT_THAT(parameters, IsOk());

  EXPECT_THAT(CreateJwtMacKey(*parameters, /*id_requirement=*/123,
                              /*custom_kid=*/"custom_kid"),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST(JwtMacKeyCreatorTest, CustomKidProvidedForIgnoredStrategyFails) {
  if (IsFipsModeEnabled() && !IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode without BoringCrypto.";
  }
  absl::StatusOr<JwtHmacParameters> parameters = JwtHmacParameters::Create(
      /*key_size_in_bytes=*/32, JwtHmacParameters::KidStrategy::kIgnored,
      JwtHmacParameters::Algorithm::kHs256);
  ASSERT_THAT(parameters, IsOk());

  EXPECT_THAT(CreateJwtMacKey(*parameters, /*id_requirement=*/std::nullopt,
                              /*custom_kid=*/"custom_kid"),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST(JwtMacKeyCreatorTest, SuccessiveKeysAreDistinct) {
  if (IsFipsModeEnabled() && !IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode without BoringCrypto.";
  }
  absl::StatusOr<JwtHmacParameters> parameters = JwtHmacParameters::Create(
      /*key_size_in_bytes=*/32,
      JwtHmacParameters::KidStrategy::kBase64EncodedKeyId,
      JwtHmacParameters::Algorithm::kHs256);
  ASSERT_THAT(parameters, IsOk());

  absl::StatusOr<std::unique_ptr<JwtHmacKey>> key1 =
      CreateJwtMacKey(*parameters, /*id_requirement=*/123);
  ASSERT_THAT(key1, IsOkAndHolds(NotNull()));

  absl::StatusOr<std::unique_ptr<JwtHmacKey>> key2 =
      CreateJwtMacKey(*parameters, /*id_requirement=*/123);
  ASSERT_THAT(key2, IsOkAndHolds(NotNull()));

  EXPECT_THAT((*key1)->GetKeyBytes(GetPartialKeyAccess()),
              Ne((*key2)->GetKeyBytes(GetPartialKeyAccess())));
}

TEST(JwtMacKeyCreatorTest, CreateJwtMacKeySucceedsInFipsModeWithBoringCrypto) {
  if (!IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Requires BoringCrypto.";
  }
  ScopedFipsRestriction fips_restriction;
  absl::StatusOr<JwtHmacParameters> parameters = JwtHmacParameters::Create(
      /*key_size_in_bytes=*/32, JwtHmacParameters::KidStrategy::kIgnored,
      JwtHmacParameters::Algorithm::kHs256);
  ASSERT_THAT(parameters, IsOk());

  EXPECT_THAT(CreateJwtMacKey(*parameters), IsOkAndHolds(NotNull()));
}

TEST(JwtMacKeyCreatorTest, CreateJwtMacKeyFailsInFipsModeWithoutBoringCrypto) {
  if (IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Only applies when BoringCrypto is not enabled.";
  }
  ScopedFipsRestriction fips_restriction;
  absl::StatusOr<JwtHmacParameters> parameters = JwtHmacParameters::Create(
      /*key_size_in_bytes=*/32, JwtHmacParameters::KidStrategy::kIgnored,
      JwtHmacParameters::Algorithm::kHs256);
  ASSERT_THAT(parameters, IsOk());

  EXPECT_THAT(CreateJwtMacKey(*parameters).status(),
              StatusIs(absl::StatusCode::kInternal));
}

}  // namespace
}  // namespace internal
}  // namespace tink
}  // namespace crypto
