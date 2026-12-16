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

#include "tink/signature/internal/full_public_key_verify_adapter.h"

#include <cstddef>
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
#include "tink/public_key_verify.h"
#include "tink/rtti.h"
#include "tink/signature/ecdsa_parameters.h"
#include "tink/signature/ecdsa_private_key.h"
#include "tink/signature/ecdsa_public_key.h"
#include "tink/signature/ed25519_parameters.h"
#include "tink/signature/ed25519_private_key.h"
#include "tink/signature/ed25519_public_key.h"
#include "tink/signature/failing_signature.h"
#include "tink/signature/internal/ecdsa_verify_boringssl.h"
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
using ::absl_testing::StatusIs;
using ::crypto::tink::test::DummyPublicKeySign;
using ::crypto::tink::test::DummyPublicKeyVerify;
using ::testing::HasSubstr;
using ::testing::NotNull;
using ::testing::TestWithParam;
using ::testing::ValuesIn;

absl::StatusOr<std::unique_ptr<PublicKeyVerify>> CreateRawEcdsaVerifier(
    const EcdsaPublicKey& public_key) {
  ABSL_ASSIGN_OR_RETURN(
      EcdsaParameters params,
      EcdsaParameters::Builder()
          .SetCurveType(public_key.GetParameters().GetCurveType())
          .SetHashType(public_key.GetParameters().GetHashType())
          .SetSignatureEncoding(
              public_key.GetParameters().GetSignatureEncoding())
          .SetVariant(EcdsaParameters::Variant::kNoPrefix)
          .Build());
  ABSL_ASSIGN_OR_RETURN(
      EcdsaPublicKey raw_key,
      EcdsaPublicKey::Create(
          params, public_key.GetPublicPoint(GetPartialKeyAccess()),
          /*id_requirement=*/std::nullopt, GetPartialKeyAccess()));
  return NewEcdsaVerifyBoringSsl(raw_key);
}

TEST(FullPublicKeyVerifyAdapterTest, VerifyWithPrefix) {
  const std::string prefix = "\x01\x02\x03\x04\x05";
  DummyPublicKeyVerify raw_verifier("verify0");
  FullPublicKeyVerifyAdapter full_verifier(&raw_verifier, prefix);

  absl::StatusOr<std::string> sig =
      DummyPublicKeySign("verify0", prefix).Sign("data");
  ASSERT_THAT(sig, IsOk());

  EXPECT_THAT(full_verifier.Verify(*sig, "data"), IsOk());
  EXPECT_THAT(full_verifier.Verify(*sig, "wrong data"),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST(FullPublicKeyVerifyAdapterTest, VerifyWithPrefixAndSuffix) {
  const std::string prefix("\x00\x02\x03\x04\x05", 5);
  const std::string suffix("\x00", 1);
  DummyPublicKeyVerify raw_verifier("verify0");
  FullPublicKeyVerifyAdapter full_verifier(&raw_verifier, prefix, suffix);

  absl::StatusOr<std::string> sig =
      DummyPublicKeySign("verify0", prefix, suffix).Sign("data");
  ASSERT_THAT(sig, IsOk());
  EXPECT_THAT(full_verifier.Verify(*sig, "data"), IsOk());

  absl::StatusOr<std::string> sig_without_suffix =
      DummyPublicKeySign("verify0", prefix).Sign("data");
  ASSERT_THAT(sig_without_suffix, IsOk());
  EXPECT_THAT(full_verifier.Verify(*sig_without_suffix, "data"),
              StatusIs(absl::StatusCode::kInvalidArgument));

  EXPECT_THAT(raw_verifier.Verify(sig->substr(prefix.size()), "data"),
              StatusIs(absl::StatusCode::kInvalidArgument));
  EXPECT_THAT(raw_verifier.Verify(sig->substr(prefix.size()),
                                  absl::StrCat("data", suffix)),
              IsOk());
}

TEST(FullPublicKeyVerifyAdapterTest, VerifyWithEmptyPrefix) {
  DummyPublicKeyVerify raw_verifier("verify0");
  FullPublicKeyVerifyAdapter full_verifier(&raw_verifier, "");

  absl::StatusOr<std::string> sig = DummyPublicKeySign("verify0").Sign("data");
  ASSERT_THAT(sig, IsOk());
  EXPECT_THAT(full_verifier.Verify(*sig, "data"), IsOk());
  EXPECT_THAT(full_verifier.Verify(*sig, "wrong data"),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST(FullPublicKeyVerifyAdapterTest, OwnsPrefixAndSuffix) {
  DummyPublicKeyVerify raw_verifier("verify0");
  std::unique_ptr<PublicKeyVerify> full_verifier;
  {
    std::string prefix("\x00\x02\x03\x04\x05", 5);
    std::string suffix("\x00", 1);
    full_verifier = std::make_unique<FullPublicKeyVerifyAdapter>(
        &raw_verifier, prefix, suffix);
    prefix.assign(5, 'x');
    suffix.assign(1, 'y');
  }

  absl::StatusOr<std::string> sig =
      DummyPublicKeySign("verify0", std::string("\x00\x02\x03\x04\x05", 5),
                         std::string("\x00", 1))
          .Sign("data");
  ASSERT_THAT(sig, IsOk());
  EXPECT_THAT(full_verifier->Verify(*sig, "data"), IsOk());
  EXPECT_THAT(full_verifier->Verify(*sig, "wrong"),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST(FullPublicKeyVerifyAdapterTest, VerifyFailsOnPrefixMismatch) {
  const std::string prefix = "\x01\x02\x03\x04\x05";
  DummyPublicKeyVerify raw_verifier("verify0");
  FullPublicKeyVerifyAdapter full_verifier(&raw_verifier, prefix);

  absl::StatusOr<std::string> raw_sig =
      DummyPublicKeySign("verify0").Sign("data");
  ASSERT_THAT(raw_sig, IsOk());

  EXPECT_THAT(full_verifier.Verify(*raw_sig, "data"),
              StatusIs(absl::StatusCode::kInvalidArgument,
                       HasSubstr("output prefix mismatch")));
  EXPECT_THAT(full_verifier.Verify("\x01\x02", "data"),
              StatusIs(absl::StatusCode::kInvalidArgument,
                       HasSubstr("output prefix mismatch")));
  std::string swapped_prefix = absl::StrCat(prefix, *raw_sig);
  swapped_prefix[0] ^= 0x01;
  EXPECT_THAT(full_verifier.Verify(swapped_prefix, "data"),
              StatusIs(absl::StatusCode::kInvalidArgument,
                       HasSubstr("output prefix mismatch")));
}

TEST(FullPublicKeyVerifyAdapterTest, PropagatesVerifyErrors) {
  const std::string prefix("\x00\x02\x03\x04\x05", 5);
  const std::string suffix("\x00", 1);
  std::unique_ptr<PublicKeyVerify> failing_verifier =
      CreateAlwaysFailingPublicKeyVerify("failing");
  FullPublicKeyVerifyAdapter full_verifier(failing_verifier.get(), prefix,
                                           suffix);

  EXPECT_THAT(full_verifier.Verify("wrong_prefix", "data"),
              StatusIs(absl::StatusCode::kInvalidArgument,
                       HasSubstr("output prefix mismatch")));
  EXPECT_THAT(full_verifier.Verify(absl::StrCat(prefix, "raw_sig"), "data"),
              StatusIs(absl::StatusCode::kInternal, HasSubstr("failing")));
}

using FullPublicKeyVerifyAdapterEd25519Test =
    TestWithParam<SignatureTestVector>;

TEST_P(FullPublicKeyVerifyAdapterEd25519Test, VerifyEd25519TestVectors) {
  if (IsFipsModeEnabled()) {
    GTEST_SKIP() << "Test not run in FIPS-only mode";
  }
  const SignatureTestVector& test_vector = GetParam();
  const Ed25519PrivateKey* typed_key = DynamicCast<const Ed25519PrivateKey*>(
      test_vector.signature_private_key.get());
  ASSERT_THAT(typed_key, NotNull());

  absl::StatusOr<std::unique_ptr<PublicKeyVerify>> raw_verifier =
      subtle::Ed25519VerifyBoringSsl::New(
          typed_key->GetPublicKey().GetPublicKeyBytes(GetPartialKeyAccess()));
  ASSERT_THAT(raw_verifier, IsOk());

  std::string message_suffix = typed_key->GetParameters().GetVariant() ==
                                       Ed25519Parameters::Variant::kLegacy
                                   ? std::string("\x00", 1)
                                   : "";
  FullPublicKeyVerifyAdapter full_verifier(
      raw_verifier->get(), std::string(typed_key->GetOutputPrefix()),
      std::move(message_suffix));

  EXPECT_THAT(full_verifier.Verify(test_vector.signature, test_vector.message),
              IsOk());
  EXPECT_THAT(full_verifier.Verify(test_vector.signature,
                                   absl::StrCat(test_vector.message, "x")),
              StatusIs(absl::StatusCode::kInternal));

  const size_t prefix_size = typed_key->GetOutputPrefix().size();
  for (size_t i = 0; i < test_vector.signature.size(); ++i) {
    std::string modified_signature = test_vector.signature;
    modified_signature[i] ^= 0x01;
    absl::StatusCode expected_code = i < prefix_size
                                         ? absl::StatusCode::kInvalidArgument
                                         : absl::StatusCode::kInternal;
    EXPECT_THAT(full_verifier.Verify(modified_signature, test_vector.message),
                StatusIs(expected_code));
  }
  for (size_t i = 0; i < test_vector.signature.size(); ++i) {
    EXPECT_THAT(full_verifier.Verify(
                    absl::string_view(test_vector.signature).substr(0, i),
                    test_vector.message),
                StatusIs(absl::StatusCode::kInvalidArgument));
  }

  if (typed_key->GetParameters().GetVariant() ==
      Ed25519Parameters::Variant::kLegacy) {
    absl::string_view raw_sig =
        absl::string_view(test_vector.signature).substr(prefix_size);
    EXPECT_THAT((*raw_verifier)->Verify(raw_sig, test_vector.message),
                StatusIs(absl::StatusCode::kInternal));
  }
}

INSTANTIATE_TEST_SUITE_P(FullPublicKeyVerifyAdapterEd25519Tests,
                         FullPublicKeyVerifyAdapterEd25519Test,
                         ValuesIn(CreateEd25519TestVectors()));

using FullPublicKeyVerifyAdapterEcdsaTest = TestWithParam<SignatureTestVector>;

TEST_P(FullPublicKeyVerifyAdapterEcdsaTest, VerifyEcdsaTestVectors) {
  if (IsFipsModeEnabled() && !IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Test is skipped if kOnlyUseFips is set, but BoringCrypto "
                    "is not available.";
  }
  const SignatureTestVector& test_vector = GetParam();
  const EcdsaPrivateKey* typed_key = DynamicCast<const EcdsaPrivateKey*>(
      test_vector.signature_private_key.get());
  ASSERT_THAT(typed_key, NotNull());

  absl::StatusOr<std::unique_ptr<PublicKeyVerify>> raw_verifier =
      CreateRawEcdsaVerifier(typed_key->GetPublicKey());
  ASSERT_THAT(raw_verifier, IsOk());

  std::string message_suffix = typed_key->GetParameters().GetVariant() ==
                                       EcdsaParameters::Variant::kLegacy
                                   ? std::string("\x00", 1)
                                   : "";
  FullPublicKeyVerifyAdapter full_verifier(
      raw_verifier->get(), std::string(typed_key->GetOutputPrefix()),
      std::move(message_suffix));

  EXPECT_THAT(full_verifier.Verify(test_vector.signature, test_vector.message),
              IsOk());
  EXPECT_THAT(full_verifier.Verify(test_vector.signature,
                                   absl::StrCat(test_vector.message, "x")),
              StatusIs(absl::StatusCode::kInvalidArgument));

  for (size_t i = 0; i < test_vector.signature.size(); ++i) {
    std::string modified_signature = test_vector.signature;
    modified_signature[i] ^= 0x01;
    EXPECT_THAT(full_verifier.Verify(modified_signature, test_vector.message),
                StatusIs(absl::StatusCode::kInvalidArgument));
  }
  for (size_t i = 0; i < test_vector.signature.size(); ++i) {
    EXPECT_THAT(full_verifier.Verify(
                    absl::string_view(test_vector.signature).substr(0, i),
                    test_vector.message),
                StatusIs(absl::StatusCode::kInvalidArgument));
  }
}

INSTANTIATE_TEST_SUITE_P(FullPublicKeyVerifyAdapterEcdsaTests,
                         FullPublicKeyVerifyAdapterEcdsaTest,
                         ValuesIn(CreateEcdsaTestVectors()));

}  // namespace
}  // namespace internal
}  // namespace tink
}  // namespace crypto
