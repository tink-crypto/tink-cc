// Copyright 2017 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
////////////////////////////////////////////////////////////////////////////////

#include "tink/signature/internal/ecdsa_raw_sign_boringssl.h"

#include <cstdint>
#include <memory>
#include <string>
#include <utility>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/status/status.h"
#include "absl/status/status_macros.h"
#include "absl/status/status_matchers.h"
#include "absl/strings/string_view.h"
#include "openssl/ec.h"
#include "openssl/err.h"
#include "openssl/evp.h"
#include "openssl/nid.h"
#include "tink/internal/ec_util.h"
#include "tink/internal/fips_utils.h"
#include "tink/internal/md_util.h"
#include "tink/internal/ssl_unique_ptr.h"
#include "tink/internal/testing/ec_test_vectors.h"
#include "tink/rtti.h"
#include "tink/signature/ecdsa_parameters.h"
#include "tink/signature/ecdsa_private_key.h"
#include "tink/signature/internal/testing/ecdsa_test_vectors.h"
#include "tink/signature/internal/testing/signature_test_vector.h"
#include "tink/subtle/common_enums.h"
#include "tink/subtle/ecdsa_verify_boringssl.h"

namespace crypto {
namespace tink {
namespace internal {
namespace {

using ::absl_testing::IsOk;
using ::absl_testing::IsOkAndHolds;
using ::absl_testing::StatusIs;
using ::testing::Eq;
using ::testing::Not;
using ::testing::SizeIs;

absl::StatusOr<std::string> ComputeDigest(subtle::HashType hash_type,
                                          absl::string_view data) {
  ABSL_ASSIGN_OR_RETURN(const EVP_MD *hash,
                        internal::EvpHashFromHashType(hash_type));

  unsigned int digest_size;
  uint8_t digest[EVP_MAX_MD_SIZE];
  if (1 != EVP_Digest(data.data(), data.size(), digest, &digest_size, hash,
                      nullptr)) {
    return absl::Status(absl::StatusCode::kInternal,
                        "Could not compute digest.");
  }

  return std::string(reinterpret_cast<const char*>(digest), digest_size);
}

absl::StatusOr<std::unique_ptr<subtle::EcdsaVerifyBoringSsl>> CreateVerifier(
    subtle::EllipticCurveType curve, subtle::HashType hash,
    subtle::EcdsaSignatureEncoding encoding) {
  ABSL_ASSIGN_OR_RETURN(EcdsaParameters::CurveType curve_type,
                        internal::ToEcdsaCurveType(curve));
  ABSL_ASSIGN_OR_RETURN(EcdsaParameters::HashType hash_type,
                        internal::ToEcdsaHashType(hash));
  ABSL_ASSIGN_OR_RETURN(EcdsaParameters::SignatureEncoding signature_encoding,
                        internal::ToSignatureEncoding(encoding));

  const SignatureTestVector& test_vector = internal::GetEcdsaTestVector(
      curve_type, hash_type, signature_encoding,
      EcdsaParameters::Variant::kNoPrefix);
  const auto* private_key = DynamicCast<const EcdsaPrivateKey*>(
      test_vector.signature_private_key.get());
  if (private_key == nullptr) {
    return absl::InternalError("Failed to cast to EcdsaPrivateKey");
  }
  return subtle::EcdsaVerifyBoringSsl::New(private_key->GetPublicKey());
}

TEST(EcdsaRawSignBoringSslTest, VerifySignature) {
  if (internal::IsFipsModeEnabled() && !internal::IsFipsEnabledInSsl()) {
    GTEST_SKIP()
        << "Test is skipped if kOnlyUseFips but BoringCrypto is unavailable.";
  }
  subtle::EcdsaSignatureEncoding encodings[2] = {
      subtle::EcdsaSignatureEncoding::DER,
      subtle::EcdsaSignatureEncoding::IEEE_P1363};
  for (subtle::EcdsaSignatureEncoding encoding : encodings) {
    const internal::EcKey& ec_key =
        internal::GetEcKey(subtle::EllipticCurveType::NIST_P256);

    absl::StatusOr<std::unique_ptr<EcdsaRawSignBoringSsl>> signer =
        EcdsaRawSignBoringSsl::New(ec_key, encoding);
    ASSERT_THAT(signer, IsOk());

    absl::StatusOr<std::unique_ptr<subtle::EcdsaVerifyBoringSsl>> verifier =
        CreateVerifier(subtle::EllipticCurveType::NIST_P256,
                       subtle::HashType::SHA256, encoding);
    ASSERT_THAT(verifier, IsOk());

    std::string message = "some data to be signed";
    absl::StatusOr<std::string> message_digest =
        ComputeDigest(subtle::HashType::SHA256, message);
    ASSERT_THAT(message_digest, IsOk());
    absl::StatusOr<std::string> signature =
        (*signer)->SignDigest(*message_digest);
    ASSERT_THAT(signature, IsOkAndHolds(Not(Eq(message))));
    EXPECT_THAT((*verifier)->Verify(*signature, message), IsOk());
  }
}

TEST(EcdsaRawSignBoringSslTest, VerifySignatureWithEmptyMessage) {
  if (internal::IsFipsModeEnabled() && !internal::IsFipsEnabledInSsl()) {
    GTEST_SKIP()
        << "Test is skipped if kOnlyUseFips but BoringCrypto is unavailable.";
  }
  subtle::EcdsaSignatureEncoding encodings[2] = {
      subtle::EcdsaSignatureEncoding::DER,
      subtle::EcdsaSignatureEncoding::IEEE_P1363};
  for (subtle::EcdsaSignatureEncoding encoding : encodings) {
    const internal::EcKey& ec_key =
        internal::GetEcKey(subtle::EllipticCurveType::NIST_P256);

    absl::StatusOr<std::unique_ptr<EcdsaRawSignBoringSsl>> signer =
        EcdsaRawSignBoringSsl::New(ec_key, encoding);
    ASSERT_THAT(signer, IsOk());

    absl::StatusOr<std::unique_ptr<subtle::EcdsaVerifyBoringSsl>> verifier =
        CreateVerifier(subtle::EllipticCurveType::NIST_P256,
                       subtle::HashType::SHA256, encoding);
    ASSERT_THAT(verifier, IsOk());

    // Message is a null string_view.
    const absl::string_view empty_message;
    absl::StatusOr<std::string> empty_message_digest =
        ComputeDigest(subtle::HashType::SHA256, empty_message);
    ASSERT_THAT(empty_message_digest, IsOk());
    absl::StatusOr<std::string> empty_msg_signature =
        (*signer)->SignDigest(*empty_message_digest);
    ASSERT_THAT(empty_msg_signature, IsOkAndHolds(Not(Eq(empty_message))));
    EXPECT_THAT((*verifier)->Verify(*empty_msg_signature, empty_message),
                IsOk());
  }
}

TEST(EcdsaRawSignBoringSslTest, VerifyFailsWithInvalidMessageOrSignature) {
  if (internal::IsFipsModeEnabled() && !internal::IsFipsEnabledInSsl()) {
    GTEST_SKIP()
        << "Test is skipped if kOnlyUseFips but BoringCrypto is unavailable.";
  }
  subtle::EcdsaSignatureEncoding encodings[2] = {
      subtle::EcdsaSignatureEncoding::DER,
      subtle::EcdsaSignatureEncoding::IEEE_P1363};
  for (subtle::EcdsaSignatureEncoding encoding : encodings) {
    const internal::EcKey& ec_key =
        internal::GetEcKey(subtle::EllipticCurveType::NIST_P256);

    absl::StatusOr<std::unique_ptr<EcdsaRawSignBoringSsl>> signer =
        EcdsaRawSignBoringSsl::New(ec_key, encoding);
    ASSERT_THAT(signer, IsOk());

    absl::StatusOr<std::unique_ptr<subtle::EcdsaVerifyBoringSsl>> verifier =
        CreateVerifier(subtle::EllipticCurveType::NIST_P256,
                       subtle::HashType::SHA256, encoding);
    ASSERT_THAT(verifier, IsOk());

    std::string message = "some data to be signed";
    absl::StatusOr<std::string> message_digest =
        ComputeDigest(subtle::HashType::SHA256, message);
    ASSERT_THAT(message_digest, IsOk());
    absl::StatusOr<std::string> signature =
        (*signer)->SignDigest(*message_digest);
    ASSERT_THAT(signature, IsOkAndHolds(Not(Eq(message))));
    EXPECT_THAT((*verifier)->Verify(*signature, message), IsOk());

    EXPECT_THAT((*verifier)->Verify("some bad signature", message),
                Not(IsOk()));
    EXPECT_THAT((*verifier)->Verify(*signature, "some bad message"),
                Not(IsOk()));
  }
}

TEST(EcdsaRawSignBoringSslTest, VerifyFailsWhenEncodingDoesNotMatch) {
  if (internal::IsFipsModeEnabled() && !internal::IsFipsEnabledInSsl()) {
    GTEST_SKIP()
        << "Test is skipped if kOnlyUseFips but BoringCrypto is unavailable.";
  }
  subtle::EcdsaSignatureEncoding encodings[2] = {
      subtle::EcdsaSignatureEncoding::DER,
      subtle::EcdsaSignatureEncoding::IEEE_P1363};
  for (subtle::EcdsaSignatureEncoding encoding : encodings) {
    const internal::EcKey& ec_key =
        internal::GetEcKey(subtle::EllipticCurveType::NIST_P256);

    absl::StatusOr<std::unique_ptr<EcdsaRawSignBoringSsl>> signer =
        EcdsaRawSignBoringSsl::New(ec_key, encoding);
    ASSERT_THAT(signer, IsOk());

    absl::StatusOr<std::unique_ptr<subtle::EcdsaVerifyBoringSsl>> verifier =
        CreateVerifier(subtle::EllipticCurveType::NIST_P256,
                       subtle::HashType::SHA256,
                       encoding == subtle::EcdsaSignatureEncoding::DER
                           ? subtle::EcdsaSignatureEncoding::IEEE_P1363
                           : subtle::EcdsaSignatureEncoding::DER);
    ASSERT_THAT(verifier, IsOk());

    std::string message = "some data to be signed";
    absl::StatusOr<std::string> message_digest =
        ComputeDigest(subtle::HashType::SHA256, message);
    ASSERT_THAT(message_digest, IsOk());
    absl::StatusOr<std::string> signature =
        (*signer)->SignDigest(*message_digest);
    ASSERT_THAT(signature, IsOkAndHolds(Not(Eq(message))));
    EXPECT_THAT((*verifier)->Verify(*signature, message), Not(IsOk()));
  }
}

TEST(EcdsaRawSignBoringSslTest,
     SignatureSizesAreCorrectWhenUsingIeeeP136Encoding) {
  if (internal::IsFipsModeEnabled() && !internal::IsFipsEnabledInSsl()) {
    GTEST_SKIP()
        << "Test is skipped if kOnlyUseFips but BoringCrypto is unavailable.";
  }
  struct TestCase {
    subtle::EllipticCurveType curve;
    subtle::HashType hash_type;
  } test_cases[] = {
      {subtle::EllipticCurveType::NIST_P256, subtle::HashType::SHA256},
      {subtle::EllipticCurveType::NIST_P384, subtle::HashType::SHA384},
      {subtle::EllipticCurveType::NIST_P521, subtle::HashType::SHA512},
  };
  for (const auto& test_case : test_cases) {
    const internal::EcKey& ec_key = internal::GetEcKey(test_case.curve);

    absl::StatusOr<std::unique_ptr<EcdsaRawSignBoringSsl>> signer =
        EcdsaRawSignBoringSsl::New(ec_key,
                                   subtle::EcdsaSignatureEncoding::IEEE_P1363);
    ASSERT_THAT(signer, IsOk());

    absl::StatusOr<std::unique_ptr<subtle::EcdsaVerifyBoringSsl>> verifier =
        CreateVerifier(test_case.curve, test_case.hash_type,
                       subtle::EcdsaSignatureEncoding::IEEE_P1363);
    ASSERT_THAT(verifier, IsOk());

    std::string message = "some data to be signed";
    absl::StatusOr<std::string> message_digest =
        ComputeDigest(test_case.hash_type, message);
    ASSERT_THAT(message_digest, IsOk());
    absl::StatusOr<std::string> signature =
        (*signer)->SignDigest(*message_digest);
    ASSERT_THAT(signature, IsOkAndHolds(Not(Eq(message))));
    EXPECT_THAT((*verifier)->Verify(*signature, message), IsOk());

    // Check signature size.
    absl::StatusOr<int32_t> field_size_in_bytes =
        internal::EcFieldSizeInBytes(test_case.curve);
    ASSERT_THAT(field_size_in_bytes, IsOk());
    EXPECT_THAT(*signature, SizeIs(2 * (*field_size_in_bytes)));
  }
}

TEST(EcdsaRawSignBoringSslTest, CreateFailsWithNullKey) {
  if (internal::IsFipsModeEnabled() && !internal::IsFipsEnabledInSsl()) {
    GTEST_SKIP()
        << "Test is skipped if kOnlyUseFips but BoringCrypto is unavailable.";
  }
  EXPECT_THAT(
      EcdsaRawSignBoringSsl::New(nullptr, subtle::EcdsaSignatureEncoding::DER),
      Not(IsOk()));
}

TEST(EcdsaRawSignBoringSslTest, CreateFailsWithBadPublicKey) {
  if (internal::IsFipsModeEnabled() && !internal::IsFipsEnabledInSsl()) {
    GTEST_SKIP()
        << "Test is skipped if kOnlyUseFips but BoringCrypto is unavailable.";
  }
  internal::EcKey ec_key =
      internal::GetEcKey(subtle::EllipticCurveType::NIST_P256);
  ec_key.pub_x += "corrupted public key x coordinate";
  EXPECT_THAT(
      EcdsaRawSignBoringSsl::New(ec_key, subtle::EcdsaSignatureEncoding::DER),
      Not(IsOk()));
}

TEST(EcdsaRawSignBoringSslTest, NewWithEcKeySuccess) {
  if (internal::IsFipsModeEnabled() && !internal::IsFipsEnabledInSsl()) {
    GTEST_SKIP()
        << "Test is skipped if kOnlyUseFips but BoringCrypto is unavailable.";
  }
  const internal::EcKey& ec_key =
      internal::GetEcKey(subtle::EllipticCurveType::NIST_P256);
  EXPECT_THAT(
      EcdsaRawSignBoringSsl::New(ec_key, subtle::EcdsaSignatureEncoding::DER),
      IsOk());
}

// FIPS-only mode test
TEST(EcdsaRawSignBoringSslTest, FipsFailWithoutBoringCrypto) {
  if (!internal::IsFipsModeEnabled() || internal::IsFipsEnabledInSsl()) {
    GTEST_SKIP()
        << "Test assumes kOnlyUseFips but BoringCrypto is unavailable.";
  }

  const internal::EcKey& p256_key =
      internal::GetEcKey(subtle::EllipticCurveType::NIST_P256);
  EXPECT_THAT(
      EcdsaRawSignBoringSsl::New(p256_key, subtle::EcdsaSignatureEncoding::DER)
          .status(),
      StatusIs(absl::StatusCode::kInternal));

  const internal::EcKey& p384_key =
      internal::GetEcKey(subtle::EllipticCurveType::NIST_P384);
  EXPECT_THAT(
      EcdsaRawSignBoringSsl::New(p384_key, subtle::EcdsaSignatureEncoding::DER)
          .status(),
      StatusIs(absl::StatusCode::kInternal));

  const internal::EcKey& p521_key =
      internal::GetEcKey(subtle::EllipticCurveType::NIST_P521);
  EXPECT_THAT(
      EcdsaRawSignBoringSsl::New(p521_key, subtle::EcdsaSignatureEncoding::DER)
          .status(),
      StatusIs(absl::StatusCode::kInternal));
}

TEST(EcdsaRawSignBoringSslTest,
     SignDigestFailsCleanlyOnUninitializedOrKeylessEcKey) {
  if (internal::IsFipsModeEnabled() && !internal::IsFipsEnabledInSsl()) {
    GTEST_SKIP()
        << "Test is skipped if kOnlyUseFips but BoringCrypto is unavailable.";
  }
  const std::string digest(32, '\x42');

  // EC_KEY without a group (ECDSA_size returns 0).
  internal::SslUniquePtr<EC_KEY> empty_key(EC_KEY_new());
  ASSERT_NE(empty_key, nullptr);
  absl::StatusOr<std::unique_ptr<EcdsaRawSignBoringSsl>> empty_signer =
      EcdsaRawSignBoringSsl::New(std::move(empty_key),
                                 subtle::EcdsaSignatureEncoding::DER);
  ASSERT_THAT(empty_signer, IsOk());
  ERR_clear_error();
  EXPECT_THAT((*empty_signer)->SignDigest(digest).status(),
              StatusIs(absl::StatusCode::kInternal));
  EXPECT_EQ(ERR_peek_error(), 0u);

  // EC_KEY with a group but no private scalar.
  internal::SslUniquePtr<EC_KEY> keyless(
      EC_KEY_new_by_curve_name(NID_X9_62_prime256v1));
  ASSERT_NE(keyless, nullptr);
  absl::StatusOr<std::unique_ptr<EcdsaRawSignBoringSsl>> keyless_signer =
      EcdsaRawSignBoringSsl::New(std::move(keyless),
                                 subtle::EcdsaSignatureEncoding::DER);
  ASSERT_THAT(keyless_signer, IsOk());
  ERR_clear_error();
  EXPECT_THAT((*keyless_signer)->SignDigest(digest).status(),
              StatusIs(absl::StatusCode::kInternal));
  EXPECT_EQ(ERR_peek_error(), 0u);
}

}  // namespace
}  // namespace internal
}  // namespace tink
}  // namespace crypto
