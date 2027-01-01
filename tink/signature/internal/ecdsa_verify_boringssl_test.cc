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

#include "tink/signature/internal/ecdsa_verify_boringssl.h"

#include <atomic>
#include <cstddef>
#include <memory>
#include <string>
#include <thread>  // NOLINT(build/c++11)
#include <utility>
#include <vector>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/status/status.h"
#include "absl/status/status_matchers.h"
#include "absl/status/statusor.h"
#include "absl/strings/str_cat.h"
#include "absl/strings/string_view.h"
#include "openssl/err.h"
#include "tink/internal/fips_utils.h"
#include "tink/partial_key_access.h"
#include "tink/public_key_verify.h"
#include "tink/rtti.h"
#include "tink/signature/ecdsa_parameters.h"
#include "tink/signature/ecdsa_private_key.h"
#include "tink/signature/ecdsa_public_key.h"
#include "tink/signature/internal/testing/ecdsa_test_vectors.h"
#include "tink/signature/internal/testing/signature_test_vector.h"
#include "tink/util/test_util.h"

namespace crypto {
namespace tink {
namespace internal {
namespace {

using ::absl_testing::IsOk;
using ::absl_testing::StatusIs;
using ::testing::Not;
using ::testing::NotNull;

using EcdsaVerifyBoringSslTestVectorTest =
    testing::TestWithParam<SignatureTestVector>;

TEST_P(EcdsaVerifyBoringSslTestVectorTest, VerifyTestVectors) {
  const SignatureTestVector& param = GetParam();
  const EcdsaPrivateKey* typed_key =
      DynamicCast<const EcdsaPrivateKey*>(param.signature_private_key.get());
  ASSERT_THAT(typed_key, testing::NotNull());
  if (IsFipsModeEnabled() && !IsFipsEnabledInSsl()) {
    ASSERT_THAT(NewEcdsaVerifyBoringSsl(typed_key->GetPublicKey()),
                Not(IsOk()));
    return;
  }

  absl::StatusOr<std::unique_ptr<PublicKeyVerify>> verifier =
      NewEcdsaVerifyBoringSsl(typed_key->GetPublicKey());
  ASSERT_THAT(verifier, IsOk());
  EXPECT_THAT((*verifier)->Verify(param.signature, param.message), IsOk());
}

TEST_P(EcdsaVerifyBoringSslTestVectorTest, VerifyFailsWithModifiedSignature) {
  if (IsFipsModeEnabled() && !IsFipsEnabledInSsl()) {
    GTEST_SKIP()
        << "Test should not be run in FIPS mode when BoringCrypto is not "
           "available.";
  }

  const SignatureTestVector& param = GetParam();
  const EcdsaPrivateKey* typed_key =
      DynamicCast<const EcdsaPrivateKey*>(param.signature_private_key.get());
  ASSERT_THAT(typed_key, testing::NotNull());

  absl::StatusOr<std::unique_ptr<PublicKeyVerify>> verifier =
      NewEcdsaVerifyBoringSsl(typed_key->GetPublicKey());
  ASSERT_THAT(verifier, IsOk());

  std::string modified_signature = param.signature;
  for (size_t i = 0; i < modified_signature.size(); ++i) {
    modified_signature[i] ^= 0x01;
    EXPECT_THAT((*verifier)->Verify(modified_signature, param.message),
                Not(IsOk()));
    modified_signature[i] ^= 0x01;
  }
  if (!typed_key->GetOutputPrefix().empty()) {
    EXPECT_THAT((*verifier)->Verify(
                    absl::string_view(param.signature)
                        .substr(typed_key->GetOutputPrefix().size()),
                    param.message),
                Not(IsOk()));
  }
}

TEST_P(EcdsaVerifyBoringSslTestVectorTest, VerifyFailsWithModifiedMessage) {
  if (IsFipsModeEnabled() && !IsFipsEnabledInSsl()) {
    GTEST_SKIP()
        << "Test should not be run in FIPS mode when BoringCrypto is not "
           "available.";
  }

  const SignatureTestVector& param = GetParam();
  const EcdsaPrivateKey* typed_key =
      DynamicCast<const EcdsaPrivateKey*>(param.signature_private_key.get());
  ASSERT_THAT(typed_key, testing::NotNull());

  absl::StatusOr<std::unique_ptr<PublicKeyVerify>> verifier =
      NewEcdsaVerifyBoringSsl(typed_key->GetPublicKey());
  ASSERT_THAT(verifier, IsOk());

  EXPECT_THAT((*verifier)->Verify(param.signature,
                                  absl::StrCat(param.message, "modified")),
              Not(IsOk()));
}

TEST_P(EcdsaVerifyBoringSslTestVectorTest, VerifyFailsWithTruncatedSignature) {
  if (IsFipsModeEnabled() && !IsFipsEnabledInSsl()) {
    GTEST_SKIP()
        << "Test should not be run in FIPS mode when BoringCrypto is not "
           "available.";
  }

  const SignatureTestVector& param = GetParam();
  const EcdsaPrivateKey* typed_key =
      DynamicCast<const EcdsaPrivateKey*>(param.signature_private_key.get());
  ASSERT_THAT(typed_key, testing::NotNull());

  absl::StatusOr<std::unique_ptr<PublicKeyVerify>> verifier =
      NewEcdsaVerifyBoringSsl(typed_key->GetPublicKey());
  ASSERT_THAT(verifier, IsOk());

  EXPECT_THAT((*verifier)->Verify(absl::string_view(), param.message),
              Not(IsOk()));
  for (size_t len = 0; len < param.signature.size(); ++len) {
    EXPECT_THAT(
        (*verifier)->Verify(absl::string_view(param.signature).substr(0, len),
                            param.message),
        Not(IsOk()));
  }
}

TEST_P(EcdsaVerifyBoringSslTestVectorTest,
       VerifySucceedsAfterPublicKeyDestroyed) {
  if (IsFipsModeEnabled() && !IsFipsEnabledInSsl()) {
    GTEST_SKIP()
        << "Test should not be run in FIPS mode when BoringCrypto is not "
           "available.";
  }

  const SignatureTestVector& param = GetParam();
  const EcdsaPrivateKey* typed_key =
      DynamicCast<const EcdsaPrivateKey*>(param.signature_private_key.get());
  ASSERT_THAT(typed_key, testing::NotNull());

  auto public_key = std::make_unique<EcdsaPublicKey>(typed_key->GetPublicKey());
  absl::StatusOr<std::unique_ptr<PublicKeyVerify>> verifier =
      NewEcdsaVerifyBoringSsl(*public_key);
  ASSERT_THAT(verifier, IsOk());
  public_key.reset();

  EXPECT_THAT((*verifier)->Verify(param.signature, param.message), IsOk());
}

INSTANTIATE_TEST_SUITE_P(EcdsaVerifyBoringSslTestVectorTests,
                         EcdsaVerifyBoringSslTestVectorTest,
                         testing::ValuesIn(CreateEcdsaTestVectors()));

TEST(EcdsaVerifyBoringSslTest, VerifyLegacyAppendsNullByteToNonEmptyMessage) {
  if (IsFipsModeEnabled() && !IsFipsEnabledInSsl()) {
    GTEST_SKIP()
        << "Test should not be run in FIPS mode when BoringCrypto is not "
           "available.";
  }

  const SignatureTestVector& test_vector = GetEcdsaTestVector(
      EcdsaParameters::CurveType::kNistP256, EcdsaParameters::HashType::kSha256,
      EcdsaParameters::SignatureEncoding::kIeeeP1363,
      EcdsaParameters::Variant::kLegacy);
  const EcdsaPrivateKey* typed_key = DynamicCast<const EcdsaPrivateKey*>(
      test_vector.signature_private_key.get());
  ASSERT_THAT(typed_key, testing::NotNull());

  absl::StatusOr<std::unique_ptr<PublicKeyVerify>> verifier =
      NewEcdsaVerifyBoringSsl(typed_key->GetPublicKey());
  ASSERT_THAT(verifier, IsOk());

  constexpr absl::string_view kMessage = "legacy message";
  // Signed over "legacy message\0" with the kLegacy P-256 test vector key and
  // output prefix 0099887766.
  const std::string valid_sig = test::HexDecodeOrDie(
      "0099887766c33350331da488cf8f46e3c70d621b33ed60958344edfcb42e20b4"
      "9e3f16f5833bfd2abd6071567aabf1d435bb970d312e3c33a58354ccd2ab3aec"
      "c2ed45863a");
  // Signed over "\0legacy message" (prepended null byte instead of appended).
  const std::string prepended_null_sig = test::HexDecodeOrDie(
      "009988776643d5b0985a19607e203dbd3c44f5b7997630257f94c15e0cd69706"
      "7f059e74db4d13bb740874818f4d596ca662f407d0acbcb99b15d7451d74c77d"
      "2bdc61a283");
  // Signed over "legacy message" without any trailing null byte.
  const std::string no_null_sig = test::HexDecodeOrDie(
      "0099887766d4bff1ac94a983f795fb757b09acbc84693dcc8e8767d890c3efa0"
      "580c155f197477dc470ff35a433adb3c112f65093ee744b4666547ba0dacab8d"
      "3d46fcc8b3");

  EXPECT_THAT((*verifier)->Verify(valid_sig, kMessage), IsOk());
  EXPECT_THAT((*verifier)->Verify(prepended_null_sig, kMessage),
              StatusIs(absl::StatusCode::kInvalidArgument));
  EXPECT_THAT((*verifier)->Verify(no_null_sig, kMessage),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST(EcdsaVerifyBoringSslTest, VerifyPrefixedDerAndSha384) {
  if (IsFipsModeEnabled() && !IsFipsEnabledInSsl()) {
    GTEST_SKIP()
        << "Test should not be run in FIPS mode when BoringCrypto is not "
           "available.";
  }

  const SignatureTestVector& p384_vector = GetEcdsaTestVector(
      EcdsaParameters::CurveType::kNistP384, EcdsaParameters::HashType::kSha384,
      EcdsaParameters::SignatureEncoding::kIeeeP1363,
      EcdsaParameters::Variant::kNoPrefix);
  const EcdsaPrivateKey* base_key = DynamicCast<const EcdsaPrivateKey*>(
      p384_vector.signature_private_key.get());
  ASSERT_THAT(base_key, testing::NotNull());

  absl::StatusOr<EcdsaParameters> params =
      EcdsaParameters::Builder()
          .SetCurveType(EcdsaParameters::CurveType::kNistP384)
          .SetHashType(EcdsaParameters::HashType::kSha384)
          .SetSignatureEncoding(EcdsaParameters::SignatureEncoding::kDer)
          .SetVariant(EcdsaParameters::Variant::kTink)
          .Build();
  ASSERT_THAT(params, IsOk());

  absl::StatusOr<EcdsaPublicKey> public_key = EcdsaPublicKey::Create(
      *params, base_key->GetPublicKey().GetPublicPoint(GetPartialKeyAccess()),
      /*id_requirement=*/0x11223344, GetPartialKeyAccess());
  ASSERT_THAT(public_key, IsOk());

  absl::StatusOr<std::unique_ptr<PublicKeyVerify>> verifier =
      NewEcdsaVerifyBoringSsl(*public_key);
  ASSERT_THAT(verifier, IsOk());

  constexpr absl::string_view kMessage = "prefixed der message";
  // DER-encoded P-384/SHA-384 signature with Tink output prefix 0111223344.
  const std::string valid_sig = test::HexDecodeOrDie(
      "011122334430640230488fb46d663e97d37624f3ff8005fc4efbf91c6d822846"
      "1d9041c0e59071b2d16d7c2e9ea7b665f22ff529a5643e366402302221c2fe94"
      "9fa7d14330f4ff1139661126468bae8f61700a0214cbccddba8674b55ac34e22"
      "6c3e7b758ec52ef0449a8f");

  EXPECT_THAT((*verifier)->Verify(valid_sig, kMessage), IsOk());
  // Missing output prefix.
  EXPECT_THAT(
      (*verifier)->Verify(absl::string_view(valid_sig).substr(5), kMessage),
      StatusIs(absl::StatusCode::kInvalidArgument));
  // Empty DER payload after valid output prefix.
  EXPECT_THAT(
      (*verifier)->Verify(absl::string_view(valid_sig).substr(0, 5), kMessage),
      StatusIs(absl::StatusCode::kInvalidArgument));
  // Wrong output prefix byte.
  std::string bad_prefix_sig = valid_sig;
  bad_prefix_sig[0] ^= 0x01;
  EXPECT_THAT((*verifier)->Verify(bad_prefix_sig, kMessage),
              StatusIs(absl::StatusCode::kInvalidArgument));
  // Wrong message.
  EXPECT_THAT((*verifier)->Verify(valid_sig, "wrong message"),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST(EcdsaVerifyBoringSslTest, DestroyWithoutVerify) {
  if (IsFipsModeEnabled() && !IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Test assumes BoringCrypto when FIPS is enabled.";
  }
  const SignatureTestVector& test_vector = GetEcdsaTestVector(
      EcdsaParameters::CurveType::kNistP256, EcdsaParameters::HashType::kSha256,
      EcdsaParameters::SignatureEncoding::kDer,
      EcdsaParameters::Variant::kNoPrefix);
  const auto* private_key = DynamicCast<const EcdsaPrivateKey*>(
      test_vector.signature_private_key.get());
  ASSERT_THAT(private_key, NotNull());

  EXPECT_THAT(NewEcdsaVerifyBoringSsl(private_key->GetPublicKey()), IsOk());
}

TEST(EcdsaVerifyBoringSslTest, RepeatedVerify) {
  if (IsFipsModeEnabled() && !IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Test assumes BoringCrypto when FIPS is enabled.";
  }
  const SignatureTestVector& test_vector = GetEcdsaTestVector(
      EcdsaParameters::CurveType::kNistP256, EcdsaParameters::HashType::kSha256,
      EcdsaParameters::SignatureEncoding::kDer,
      EcdsaParameters::Variant::kNoPrefix);
  const auto* private_key = DynamicCast<const EcdsaPrivateKey*>(
      test_vector.signature_private_key.get());
  ASSERT_THAT(private_key, NotNull());
  absl::StatusOr<std::unique_ptr<PublicKeyVerify>> verifier =
      NewEcdsaVerifyBoringSsl(private_key->GetPublicKey());
  ASSERT_THAT(verifier, IsOk());

  EXPECT_THAT((*verifier)->Verify("invalid", test_vector.message),
              StatusIs(absl::StatusCode::kInvalidArgument));
  EXPECT_THAT((*verifier)->Verify(test_vector.signature, test_vector.message),
              IsOk());
  EXPECT_THAT((*verifier)->Verify(test_vector.signature, test_vector.message),
              IsOk());
}

TEST(EcdsaVerifyBoringSslTest, ConcurrentVerify) {
  if (IsFipsModeEnabled() && !IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Test assumes BoringCrypto when FIPS is enabled.";
  }
  const SignatureTestVector& test_vector = GetEcdsaTestVector(
      EcdsaParameters::CurveType::kNistP256, EcdsaParameters::HashType::kSha256,
      EcdsaParameters::SignatureEncoding::kDer,
      EcdsaParameters::Variant::kNoPrefix);
  const auto* private_key = DynamicCast<const EcdsaPrivateKey*>(
      test_vector.signature_private_key.get());
  ASSERT_THAT(private_key, NotNull());
  // Create fresh verifiers so each iteration races on first-time EC_KEY setup.
  std::vector<std::unique_ptr<PublicKeyVerify>> verifiers(16);
  for (size_t i = 0; i < verifiers.size(); ++i) {
    absl::StatusOr<std::unique_ptr<PublicKeyVerify>> created =
        NewEcdsaVerifyBoringSsl(private_key->GetPublicKey());
    ASSERT_THAT(created, IsOk()) << i;
    verifiers[i] = *std::move(created);
  }

  std::atomic<size_t> ready{0};
  auto verify_all = [&] {
    for (size_t i = 0; i < verifiers.size(); ++i) {
      // Wait for both threads at each step to force concurrent initialization.
      ready.fetch_add(1, std::memory_order_acq_rel);
      while (ready.load(std::memory_order_acquire) < (i + 1) * 2) {
        std::this_thread::yield();
      }
      EXPECT_THAT(
          verifiers[i]->Verify(test_vector.signature, test_vector.message),
          IsOk())
          << i;
    }
  };
  std::thread t1(verify_all);
  std::thread t2(verify_all);
  t1.join();
  t2.join();
}

TEST(EcdsaVerifyBoringSslTest, VerifyDrainsSslErrorQueueAndHandlesNullInputs) {
  if (IsFipsModeEnabled() && !IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Test assumes BoringCrypto when FIPS is enabled.";
  }
  const SignatureTestVector& test_vector = GetEcdsaTestVector(
      EcdsaParameters::CurveType::kNistP256, EcdsaParameters::HashType::kSha256,
      EcdsaParameters::SignatureEncoding::kDer,
      EcdsaParameters::Variant::kNoPrefix);
  const auto* private_key = DynamicCast<const EcdsaPrivateKey*>(
      test_vector.signature_private_key.get());
  ASSERT_THAT(private_key, NotNull());
  absl::StatusOr<std::unique_ptr<PublicKeyVerify>> verifier =
      NewEcdsaVerifyBoringSsl(private_key->GetPublicKey());
  ASSERT_THAT(verifier, IsOk());

  ERR_clear_error();
  EXPECT_THAT(
      (*verifier)->Verify("not-a-valid-der-signature", test_vector.message),
      StatusIs(absl::StatusCode::kInvalidArgument));
  EXPECT_EQ(ERR_peek_error(), 0u);

  ERR_clear_error();
  EXPECT_THAT((*verifier)->Verify(absl::string_view(), absl::string_view()),
              StatusIs(absl::StatusCode::kInvalidArgument));
  EXPECT_EQ(ERR_peek_error(), 0u);
}

}  // namespace
}  // namespace internal
}  // namespace tink
}  // namespace crypto
