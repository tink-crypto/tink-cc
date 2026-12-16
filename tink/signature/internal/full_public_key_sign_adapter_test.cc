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

#include "tink/signature/internal/full_public_key_sign_adapter.h"

#include <memory>
#include <optional>
#include <string>
#include <utility>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/status/status.h"
#include "absl/status/status_macros.h"
#include "absl/status/status_matchers.h"
#include "absl/status/statusor.h"
#include "absl/strings/str_cat.h"
#include "absl/strings/string_view.h"
#include "tink/internal/fips_utils.h"
#include "tink/partial_key_access.h"
#include "tink/public_key_sign.h"
#include "tink/public_key_verify.h"
#include "tink/rtti.h"
#include "tink/signature/ecdsa_parameters.h"
#include "tink/signature/ecdsa_private_key.h"
#include "tink/signature/ecdsa_public_key.h"
#include "tink/signature/ed25519_parameters.h"
#include "tink/signature/ed25519_private_key.h"
#include "tink/signature/ed25519_public_key.h"
#include "tink/signature/failing_signature.h"
#include "tink/signature/internal/ecdsa_sign_boringssl.h"
#include "tink/signature/internal/ecdsa_verify_boringssl.h"
#include "tink/signature/internal/ed25519_sign_boringssl.h"
#include "tink/signature/internal/testing/ecdsa_test_vectors.h"
#include "tink/signature/internal/testing/ed25519_test_vectors.h"
#include "tink/signature/internal/testing/signature_test_vector.h"
#include "tink/subtle/ed25519_verify_boringssl.h"
#include "tink/util/test_util.h"

namespace crypto {
namespace tink {
namespace internal {
namespace {

using ::absl_testing::IsOk;
using ::absl_testing::IsOkAndHolds;
using ::absl_testing::StatusIs;
using ::crypto::tink::test::DummyPublicKeySign;
using ::crypto::tink::test::DummyPublicKeyVerify;
using ::testing::Eq;
using ::testing::HasSubstr;
using ::testing::Not;
using ::testing::NotNull;
using ::testing::StartsWith;
using ::testing::TestWithParam;
using ::testing::ValuesIn;

absl::StatusOr<std::unique_ptr<PublicKeySign>> CreateRawEd25519Signer(
    const Ed25519PrivateKey& key) {
  ABSL_ASSIGN_OR_RETURN(
      Ed25519Parameters params,
      Ed25519Parameters::Create(Ed25519Parameters::Variant::kNoPrefix));
  ABSL_ASSIGN_OR_RETURN(
      Ed25519PublicKey public_key,
      Ed25519PublicKey::Create(
          params, key.GetPublicKey().GetPublicKeyBytes(GetPartialKeyAccess()),
          /*id_requirement=*/std::nullopt, GetPartialKeyAccess()));
  ABSL_ASSIGN_OR_RETURN(
      Ed25519PrivateKey raw_key,
      Ed25519PrivateKey::Create(public_key,
                                key.GetPrivateKeyBytes(GetPartialKeyAccess()),
                                GetPartialKeyAccess()));
  return NewEd25519SignBoringSsl(raw_key);
}

absl::StatusOr<std::unique_ptr<PublicKeySign>> CreateRawEcdsaSigner(
    const EcdsaPrivateKey& key) {
  ABSL_ASSIGN_OR_RETURN(
      EcdsaParameters params,
      EcdsaParameters::Builder()
          .SetCurveType(key.GetParameters().GetCurveType())
          .SetHashType(key.GetParameters().GetHashType())
          .SetSignatureEncoding(key.GetParameters().GetSignatureEncoding())
          .SetVariant(EcdsaParameters::Variant::kNoPrefix)
          .Build());
  ABSL_ASSIGN_OR_RETURN(
      EcdsaPublicKey public_key,
      EcdsaPublicKey::Create(
          params, key.GetPublicKey().GetPublicPoint(GetPartialKeyAccess()),
          /*id_requirement=*/std::nullopt, GetPartialKeyAccess()));
  ABSL_ASSIGN_OR_RETURN(
      EcdsaPrivateKey raw_key,
      EcdsaPrivateKey::Create(public_key,
                              key.GetPrivateKey(GetPartialKeyAccess()),
                              GetPartialKeyAccess()));
  return NewEcdsaSignBoringSsl(raw_key);
}

TEST(FullPublicKeySignAdapterTest, SignWithPrefix) {
  const std::string prefix = "\x01\x02\x03\x04\x05";
  DummyPublicKeySign raw_signer("sign0");
  FullPublicKeySignAdapter full_signer(&raw_signer, prefix);

  absl::StatusOr<std::string> signature = full_signer.Sign("data");
  ASSERT_THAT(signature, IsOk());
  EXPECT_THAT(*signature, StartsWith(prefix));

  absl::StatusOr<std::string> expected_raw = raw_signer.Sign("data");
  ASSERT_THAT(expected_raw, IsOk());
  EXPECT_THAT(*signature, Eq(absl::StrCat(prefix, *expected_raw)));

  EXPECT_THAT(DummyPublicKeyVerify("sign0", prefix).Verify(*signature, "data"),
              IsOk());
  EXPECT_THAT(DummyPublicKeyVerify("sign0").Verify(
                  signature->substr(prefix.size()), "data"),
              IsOk());
}

TEST(FullPublicKeySignAdapterTest, SignWithPrefixAndSuffix) {
  const std::string prefix("\x00\x02\x03\x04\x05", 5);
  const std::string suffix("\x00", 1);
  DummyPublicKeySign raw_signer("sign0");
  FullPublicKeySignAdapter full_signer(&raw_signer, prefix, suffix);

  absl::StatusOr<std::string> signature = full_signer.Sign("data");
  ASSERT_THAT(signature, IsOk());
  ASSERT_THAT(*signature, StartsWith(prefix));

  absl::StatusOr<std::string> expected_raw =
      raw_signer.Sign(absl::StrCat("data", suffix));
  ASSERT_THAT(expected_raw, IsOk());
  EXPECT_THAT(*signature, Eq(absl::StrCat(prefix, *expected_raw)));

  EXPECT_THAT(
      DummyPublicKeyVerify("sign0", prefix, suffix).Verify(*signature, "data"),
      IsOk());
  EXPECT_THAT(DummyPublicKeyVerify("sign0").Verify(
                  signature->substr(prefix.size()), "data"),
              StatusIs(absl::StatusCode::kInvalidArgument));
  EXPECT_THAT(
      DummyPublicKeyVerify("sign0").Verify(signature->substr(prefix.size()),
                                           absl::StrCat("data", suffix)),
      IsOk());
}

TEST(FullPublicKeySignAdapterTest, SignWithEmptyPrefix) {
  DummyPublicKeySign raw_signer("sign0");
  FullPublicKeySignAdapter full_signer(&raw_signer, "");

  absl::StatusOr<std::string> signature = full_signer.Sign("data");
  ASSERT_THAT(signature, IsOk());

  absl::StatusOr<std::string> expected_raw = raw_signer.Sign("data");
  ASSERT_THAT(expected_raw, IsOk());
  EXPECT_THAT(*signature, Eq(*expected_raw));

  EXPECT_THAT(DummyPublicKeyVerify("sign0").Verify(*signature, "data"), IsOk());
}

TEST(FullPublicKeySignAdapterTest, OwnsPrefixAndSuffix) {
  DummyPublicKeySign raw_signer("sign0");
  std::unique_ptr<PublicKeySign> full_signer;
  {
    std::string prefix("\x00\x02\x03\x04\x05", 5);
    std::string suffix("\x00", 1);
    full_signer =
        std::make_unique<FullPublicKeySignAdapter>(&raw_signer, prefix, suffix);
    prefix.assign(5, 'x');
    suffix.assign(1, 'y');
  }

  absl::StatusOr<std::string> signature = full_signer->Sign("data");
  ASSERT_THAT(signature, IsOk());
  ASSERT_THAT(*signature, StartsWith(std::string("\x00\x02\x03\x04\x05", 5)));
  EXPECT_THAT(DummyPublicKeyVerify("sign0").Verify(signature->substr(5),
                                                   std::string("data\x00", 5)),
              IsOk());
  EXPECT_THAT(
      DummyPublicKeyVerify("sign0").Verify(signature->substr(5), "data"),
      StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST(FullPublicKeySignAdapterTest, PropagatesSignErrors) {
  const std::string prefix("\x00\x02\x03\x04\x05", 5);
  const std::string suffix("\x00", 1);
  std::unique_ptr<PublicKeySign> failing_signer =
      CreateAlwaysFailingPublicKeySign("failing");
  FullPublicKeySignAdapter full_signer(failing_signer.get(), prefix, suffix);

  EXPECT_THAT(full_signer.Sign("data"),
              StatusIs(absl::StatusCode::kInternal, HasSubstr("failing")));
}

using FullPublicKeySignAdapterEd25519Test = TestWithParam<SignatureTestVector>;

TEST_P(FullPublicKeySignAdapterEd25519Test, SignEd25519TestVectors) {
  if (IsFipsModeEnabled()) {
    GTEST_SKIP() << "Test not run in FIPS-only mode";
  }
  const SignatureTestVector& test_vector = GetParam();
  const Ed25519PrivateKey* typed_key = DynamicCast<const Ed25519PrivateKey*>(
      test_vector.signature_private_key.get());
  ASSERT_THAT(typed_key, NotNull());

  absl::StatusOr<std::unique_ptr<PublicKeySign>> raw_signer =
      CreateRawEd25519Signer(*typed_key);
  ASSERT_THAT(raw_signer, IsOk());

  std::string message_suffix = typed_key->GetParameters().GetVariant() ==
                                       Ed25519Parameters::Variant::kLegacy
                                   ? std::string("\x00", 1)
                                   : "";
  FullPublicKeySignAdapter full_signer(
      raw_signer->get(), std::string(typed_key->GetOutputPrefix()),
      std::move(message_suffix));

  EXPECT_THAT(full_signer.Sign(test_vector.message),
              IsOkAndHolds(Eq(test_vector.signature)));

  if (typed_key->GetParameters().GetVariant() ==
      Ed25519Parameters::Variant::kLegacy) {
    absl::StatusOr<std::unique_ptr<PublicKeyVerify>> raw_verifier =
        subtle::Ed25519VerifyBoringSsl::New(
            typed_key->GetPublicKey().GetPublicKeyBytes(GetPartialKeyAccess()));
    ASSERT_THAT(raw_verifier, IsOk());
    absl::string_view raw_sig =
        absl::string_view(test_vector.signature)
            .substr(typed_key->GetOutputPrefix().size());
    EXPECT_THAT((*raw_verifier)->Verify(raw_sig, test_vector.message),
                Not(IsOk()));
  }
}

INSTANTIATE_TEST_SUITE_P(FullPublicKeySignAdapterEd25519Tests,
                         FullPublicKeySignAdapterEd25519Test,
                         ValuesIn(CreateEd25519TestVectors()));

using FullPublicKeySignAdapterEcdsaTest = TestWithParam<SignatureTestVector>;

TEST_P(FullPublicKeySignAdapterEcdsaTest, SignAndVerifyEcdsaTestVectors) {
  if (IsFipsModeEnabled() && !IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Test is skipped if kOnlyUseFips is set, but BoringCrypto "
                    "is not available.";
  }
  const SignatureTestVector& test_vector = GetParam();
  const EcdsaPrivateKey* typed_key = DynamicCast<const EcdsaPrivateKey*>(
      test_vector.signature_private_key.get());
  ASSERT_THAT(typed_key, NotNull());

  absl::StatusOr<std::unique_ptr<PublicKeySign>> raw_signer =
      CreateRawEcdsaSigner(*typed_key);
  ASSERT_THAT(raw_signer, IsOk());

  std::string message_suffix = typed_key->GetParameters().GetVariant() ==
                                       EcdsaParameters::Variant::kLegacy
                                   ? std::string("\x00", 1)
                                   : "";
  FullPublicKeySignAdapter full_signer(
      raw_signer->get(), std::string(typed_key->GetOutputPrefix()),
      std::move(message_suffix));

  absl::StatusOr<std::string> signature = full_signer.Sign(test_vector.message);
  ASSERT_THAT(signature, IsOk());
  EXPECT_THAT(*signature, StartsWith(typed_key->GetOutputPrefix()));

  absl::StatusOr<std::unique_ptr<PublicKeyVerify>> full_verifier =
      NewEcdsaVerifyBoringSsl(typed_key->GetPublicKey());
  ASSERT_THAT(full_verifier, IsOk());
  EXPECT_THAT((*full_verifier)->Verify(*signature, test_vector.message),
              IsOk());
  EXPECT_THAT((*full_verifier)
                  ->Verify(*signature, absl::StrCat(test_vector.message, "x")),
              Not(IsOk()));
}

INSTANTIATE_TEST_SUITE_P(FullPublicKeySignAdapterEcdsaTests,
                         FullPublicKeySignAdapterEcdsaTest,
                         ValuesIn(CreateEcdsaTestVectors()));

}  // namespace
}  // namespace internal
}  // namespace tink
}  // namespace crypto
