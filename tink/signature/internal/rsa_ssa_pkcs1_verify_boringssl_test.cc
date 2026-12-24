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

#include "tink/signature/internal/rsa_ssa_pkcs1_verify_boringssl.h"

#include <atomic>
#include <cstddef>
#include <iostream>
#include <memory>
#include <string>
#include <thread>  // NOLINT(build/c++11)
#include <utility>
#include <vector>

#include "google/protobuf/struct.pb.h"
#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/base/no_destructor.h"
#include "absl/log/absl_check.h"
#include "absl/status/status.h"
#include "absl/status/status_matchers.h"
#include "absl/status/statusor.h"
#include "absl/strings/str_cat.h"
#include "absl/strings/string_view.h"
#include "openssl/err.h"
#include "tink/internal/err_util.h"
#include "tink/internal/fips_utils.h"
#include "tink/internal/rsa_util.h"
#include "tink/internal/testing/wycheproof_util.h"
#include "tink/partial_key_access.h"
#include "tink/public_key_verify.h"
#include "tink/rtti.h"
#include "tink/signature/internal/testing/rsa_ssa_pkcs1_test_vectors.h"
#include "tink/signature/internal/testing/signature_test_vector.h"
#include "tink/signature/rsa_ssa_pkcs1_private_key.h"
#include "tink/signature/rsa_ssa_pkcs1_public_key.h"
#include "tink/subtle/common_enums.h"
#include "tink/util/test_util.h"

namespace crypto {
namespace tink {
namespace internal {
namespace {

using ::absl_testing::IsOk;
using ::absl_testing::StatusIs;
using ::crypto::tink::internal::wycheproof_testing::GetBytesFromHexValue;
using ::crypto::tink::internal::wycheproof_testing::GetHashTypeFromValue;
using ::crypto::tink::internal::wycheproof_testing::GetIntegerFromHexValue;
using ::crypto::tink::internal::wycheproof_testing::ReadTestVectorsV1;
using ::testing::HasSubstr;
using ::testing::Not;
using ::testing::NotNull;

RsaPublicKey ToRsaPublicKey(const RsaSsaPkcs1PublicKey& key) {
  RsaPublicKey public_key;
  public_key.n = std::string(key.GetModulus(GetPartialKeyAccess()).GetValue());
  public_key.e =
      std::string(key.GetParameters().GetPublicExponent().GetValue());
  return public_key;
}

// Test vector from
// https://csrc.nist.gov/Projects/Cryptographic-Algorithm-Validation-Program/Digital-Signatures
struct NistTestVector {
  std::string n;
  std::string e;
  std::string message;
  std::string signature;
  subtle::HashType sig_hash;
};

const NistTestVector& GetNistTestVector() {
  static const absl::NoDestructor<NistTestVector> nist_test_vector([] {
    return NistTestVector{
        test::HexDecodeOrDie(
            "c47abacc2a84d56f3614d92fd62ed36ddde459664b9301dcd1d61781cfcc026bcb"
            "2399bee7e75681a80b7bf500e2d08ceae1c42ec0b707927f2b2fe92ae852087d25"
            "f1d260cc74905ee5f9b254ed05494a9fe06732c3680992dd6f0dc634568d11542a"
            "705f83ae96d2a49763d5fbb24398edf3702bc94bc168190166492b8671de874bb9"
            "cecb058c6c8344aa8c93754d6effcd44a41ed7de0a9dcd9144437f212b18881d04"
            "2d331a4618a9e630ef9bb66305e4fdf8f0391b3b2313fe549f0189ff968b92f33c"
            "266a4bc2cffc897d1937eeb9e406f5d0eaa7a14782e76af3fce98f54ed237b4a04"
            "a4159a5f6250a296a902880204e61d891c4da29f2d65f34cbb"),
        test::HexDecodeOrDie("49d2a1"),
        test::HexDecodeOrDie(
            "95123c8d1b236540b86976a11cea31f8bd4e6c54c235147d20ce722b03a6ad756f"
            "bd918c27df8ea9ce3104444c0bbe877305bc02e35535a02a58dcda306e632ad30b"
            "3dc3ce0ba97fdf46ec192965dd9cd7f4a71b02b8cba3d442646eeec4af590824ca"
            "98d74fbca934d0b6867aa1991f3040b707e806de6e66b5934f05509bea"),
        test::HexDecodeOrDie(
            "51265d96f11ab338762891cb29bf3f1d2b3305107063f5f3245af376dfcc7027d3"
            "9365de70a31db05e9e10eb6148cb7f6425f0c93c4fb0e2291adbd22c77656afc19"
            "6858a11e1c670d9eeb592613e69eb4f3aa501730743ac4464486c7ae68fd509e89"
            "6f63884e9424f69c1c5397959f1e52a368667a598a1fc90125273d9341295d2f8e"
            "1cc4969bf228c860e07a3546be2eeda1cde48ee94d062801fe666e4a7ae8cb9cd7"
            "9262c017b081af874ff00453ca43e34efdb43fffb0bb42a4e2d32a5e5cc9e8546a"
            "221fe930250e5f5333e0efe58ffebf19369a3b8ae5a67f6a048bc9ef915bda2516"
            "0729b508667ada84a0c27e7e26cf2abca413e5e4693f4a9405"),
        subtle::HashType::SHA256};
  }());
  return *nist_test_vector;
}

TEST(RsaSsaPkcs1VerifyBoringSslTest, BasicVerify) {
  if (IsFipsModeEnabled()) {
    GTEST_SKIP() << "Test not run in FIPS-only mode";
  }

  const NistTestVector& nist_test_vector = GetNistTestVector();
  RsaPublicKey pub_key{nist_test_vector.n, nist_test_vector.e};
  RsaSsaPkcs1Params params{nist_test_vector.sig_hash};

  absl::StatusOr<std::unique_ptr<PublicKeyVerify>> verifier =
      NewRsaSsaPkcs1VerifyBoringSsl(pub_key, params);
  ASSERT_THAT(verifier, IsOk());
  EXPECT_THAT(
      (*verifier)->Verify(nist_test_vector.signature, nist_test_vector.message),
      IsOk())
      << GetSslErrors();
}

TEST(RsaSsaPkcs1VerifyBoringSslTest, Modification) {
  if (IsFipsModeEnabled()) {
    GTEST_SKIP() << "Test not run in FIPS-only mode";
  }

  const NistTestVector& nist_test_vector = GetNistTestVector();
  RsaPublicKey pub_key{nist_test_vector.n, nist_test_vector.e};
  RsaSsaPkcs1Params params{nist_test_vector.sig_hash};

  absl::StatusOr<std::unique_ptr<PublicKeyVerify>> verifier =
      NewRsaSsaPkcs1VerifyBoringSsl(pub_key, params);
  ASSERT_THAT(verifier, IsOk());
  // Modify the message.
  for (std::size_t i = 0; i < nist_test_vector.message.length() * 8; i++) {
    std::string modified_message = nist_test_vector.message;
    modified_message[i / 8] ^= 1 << (i % 8);
    EXPECT_THAT(
        (*verifier)->Verify(nist_test_vector.signature, modified_message),
        Not(IsOk()))
        << "bit=" << i << " " << GetSslErrors();
  }
  // Modify the signature.
  for (std::size_t i = 0; i < nist_test_vector.signature.length() * 8; i++) {
    std::string modified_signature = nist_test_vector.signature;
    modified_signature[i / 8] ^= 1 << (i % 8);
    EXPECT_THAT(
        (*verifier)->Verify(modified_signature, nist_test_vector.message),
        Not(IsOk()))
        << "bit=" << i << " " << GetSslErrors();
  }
  // Truncate the signature.
  for (std::size_t i = 0; i < nist_test_vector.signature.length(); i++) {
    std::string truncated_signature(nist_test_vector.signature, 0, i);
    EXPECT_THAT(
        (*verifier)->Verify(truncated_signature, nist_test_vector.message),
        Not(IsOk()))
        << "len=" << i << " " << GetSslErrors();
  }
}

absl::StatusOr<std::unique_ptr<PublicKeyVerify>> GetVerifier(
    const google::protobuf::Value& test_group) {
  const auto& test_group_fields = test_group.struct_value().fields();

  RsaPublicKey key;
  const auto& public_key_fields =
      test_group_fields.at("publicKey").struct_value().fields();
  key.n = GetIntegerFromHexValue(public_key_fields.at("modulus"));
  key.e = GetIntegerFromHexValue(public_key_fields.at("publicExponent"));

  subtle::HashType md = GetHashTypeFromValue(test_group_fields.at("sha"));
  RsaSsaPkcs1Params params;
  params.hash_type = md;

  absl::StatusOr<std::unique_ptr<PublicKeyVerify>> result =
      NewRsaSsaPkcs1VerifyBoringSsl(key, params);
  if (!result.ok()) {
    std::cout << "Failed: " << result.status() << "\n";
  }
  return result;
}

// Tests signature verification using the test vectors in the specified file.
bool TestSignatures(absl::string_view filename) {
  absl::StatusOr<google::protobuf::Struct> parsed_input =
      ReadTestVectorsV1(std::string(filename));
  ABSL_CHECK_OK(parsed_input.status());
  const google::protobuf::Value& test_groups =
      parsed_input->fields().at("testGroups");
  int passed_tests = 0;
  int failed_tests = 0;
  for (const google::protobuf::Value& test_group :
       test_groups.list_value().values()) {
    absl::StatusOr<std::unique_ptr<PublicKeyVerify>> verifier =
        GetVerifier(test_group);
    ABSL_CHECK_OK(verifier.status());
    for (const google::protobuf::Value& test :
         test_group.struct_value().fields().at("tests").list_value().values()) {
      const auto& test_fields = test.struct_value().fields();
      std::string expected = test_fields.at("result").string_value();
      std::string msg = GetBytesFromHexValue(test_fields.at("msg"));
      std::string sig = GetBytesFromHexValue(test_fields.at("sig"));
      std::string id = absl::StrCat(test_fields.at("tcId").number_value(), " ",
                                    test_fields.at("comment").string_value());
      absl::Status status = (*verifier)->Verify(sig, msg);
      if (expected == "valid") {
        if (status.ok()) {
          ++passed_tests;
        } else {
          ++failed_tests;
          ADD_FAILURE() << "Valid signature not verified:" << id
                        << " status:" << status;
        }
      } else if (expected == "invalid") {
        if (!status.ok()) {
          ++passed_tests;
        } else {
          ++failed_tests;
          ADD_FAILURE() << "Invalid signature verified:" << id;
        }
      } else if (expected == "acceptable") {
        // The validity of the signature is undefined. Hence the test passes
        // but we log the result since we might still want to know if the
        // library is strict or forgiving.
        ++passed_tests;
        std::cout << "Acceptable signature:" << id << ":" << status << "\n";
      } else {
        ++failed_tests;
        ADD_FAILURE() << "Invalid field result:" << expected;
      }
    }
  }
  int num_tests = static_cast<int>(
      parsed_input->fields().at("numberOfTests").number_value());
  ABSL_CHECK_EQ(num_tests, passed_tests + failed_tests);
  std::cout << "total number of tests: " << num_tests << "\n";
  std::cout << "number of tests passed:" << passed_tests << "\n";
  std::cout << "number of tests failed:" << failed_tests << "\n";
  return failed_tests == 0;
}

TEST(RsaSsaPkcs1VerifyBoringSslTest, WycheproofRsaPkcs12048SHA256) {
  if (IsFipsModeEnabled()) {
    GTEST_SKIP() << "Test not run in FIPS-only mode";
  }
  ASSERT_TRUE(TestSignatures("rsa_signature_2048_sha256_test.json"));
}

TEST(RsaSsaPkcs1VerifyBoringSslTest, WycheproofRsaPkcs13072SHA256) {
  if (IsFipsModeEnabled() && !IsFipsEnabledInSsl()) {
    GTEST_SKIP()
        << "Test is skipped if kOnlyUseFips but BoringCrypto is unavailable.";
  }
  ASSERT_TRUE(TestSignatures("rsa_signature_3072_sha256_test.json"));
}

TEST(RsaSsaPkcs1VerifyBoringSslTest, WycheproofRsaPkcs13072SHA512) {
  if (IsFipsModeEnabled() && !IsFipsEnabledInSsl()) {
    GTEST_SKIP()
        << "Test is skipped if kOnlyUseFips but BoringCrypto is unavailable.";
  }
  ASSERT_TRUE(TestSignatures("rsa_signature_3072_sha512_test.json"));
}

TEST(RsaSsaPkcs1VerifyBoringSslTest, WycheproofRsaPkcs14096SHA512) {
  if (IsFipsModeEnabled()) {
    GTEST_SKIP() << "Test not run in FIPS-only mode";
  }
  ASSERT_TRUE(TestSignatures("rsa_signature_4096_sha512_test.json"));
}

TEST(RsaSsaPkcs1VerifyBoringSslTest, TestFipsFailWithoutBoringCrypto) {
  if (!IsFipsModeEnabled() || IsFipsEnabledInSsl()) {
    GTEST_SKIP()
        << "Test assumes kOnlyUseFips but BoringCrypto is unavailable.";
  }

  const NistTestVector& nist_test_vector = GetNistTestVector();
  RsaPublicKey pub_key{nist_test_vector.n, nist_test_vector.e};
  RsaSsaPkcs1Params params{/*hash_type=*/subtle::HashType::SHA256};
  EXPECT_THAT(NewRsaSsaPkcs1VerifyBoringSsl(pub_key, params),
              StatusIs(absl::StatusCode::kInternal));
}

TEST(RsaSsaPkcs1VerifyBoringSslTest, TestAllowedFipsModuli) {
  if (!IsFipsModeEnabled() || !IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Test assumes kOnlyUseFips and BoringCrypto.";
  }

  const SignatureTestVector& test_vector = Create3072BitsTestVector();
  const RsaSsaPkcs1PrivateKey* typed_key =
      DynamicCast<const RsaSsaPkcs1PrivateKey*>(
          test_vector.signature_private_key.get());
  ASSERT_THAT(typed_key, NotNull());
  RsaPublicKey public_key = ToRsaPublicKey(typed_key->GetPublicKey());

  RsaSsaPkcs1Params params{/*hash_type=*/subtle::HashType::SHA256};
  EXPECT_THAT(NewRsaSsaPkcs1VerifyBoringSsl(public_key, params), IsOk());
}

TEST(RsaSsaPkcs1VerifyBoringSslTest, NewErrors) {
  if (IsFipsModeEnabled()) {
    GTEST_SKIP() << "Test not run in FIPS-only mode";
  }

  const SignatureVerifyOnlyTestVector test_vector =
      CreateRsaSsaPkcs1VerifyOnlyTestVectors()[0];
  const RsaSsaPkcs1PublicKey* public_key =
      DynamicCast<const RsaSsaPkcs1PublicKey*>(
          test_vector.signature_public_key.get());
  ASSERT_THAT(public_key, NotNull());
  RsaPublicKey valid_pub_key{
      std::string(public_key->GetModulus(GetPartialKeyAccess()).GetValue()),
      std::string(public_key->GetParameters().GetPublicExponent().GetValue())};
  RsaSsaPkcs1Params valid_params{subtle::HashType::SHA256};

  // Small modulus (< 2048-bit).
  RsaPublicKey small_pub_key{std::string("\x23"), std::string("\x3")};
  EXPECT_THAT(
      NewRsaSsaPkcs1VerifyBoringSsl(small_pub_key, valid_params),
      StatusIs(absl::StatusCode::kInvalidArgument,
               HasSubstr("only modulus size >= 2048-bit is supported")));

  // Unsafe hash type (SHA1).
  RsaSsaPkcs1Params sha1_params{subtle::HashType::SHA1};
  EXPECT_THAT(NewRsaSsaPkcs1VerifyBoringSsl(valid_pub_key, sha1_params),
              StatusIs(absl::StatusCode::kInvalidArgument,
                       HasSubstr("SHA1 is not safe for digital signature")));

  // 256-byte moduli with fewer than 2048 significant bits.
  EXPECT_THAT(
      NewRsaSsaPkcs1VerifyBoringSsl(
          {absl::StrCat("\x7f", std::string(255, '\xff')), valid_pub_key.e},
          valid_params),
      StatusIs(absl::StatusCode::kInvalidArgument,
               HasSubstr("Modulus size is 2047")));
  EXPECT_THAT(
      NewRsaSsaPkcs1VerifyBoringSsl({std::string(256, '\0'), valid_pub_key.e},
                                    valid_params),
      StatusIs(absl::StatusCode::kInvalidArgument,
               HasSubstr("Modulus size is 0")));

  // Empty or all-zero public exponent is not treated as the default exponent.
  EXPECT_THAT(
      NewRsaSsaPkcs1VerifyBoringSsl({valid_pub_key.n, ""}, valid_params),
      StatusIs(absl::StatusCode::kInvalidArgument));
  EXPECT_THAT(
      NewRsaSsaPkcs1VerifyBoringSsl({valid_pub_key.n, std::string(3, '\0')},
                                    valid_params),
      StatusIs(absl::StatusCode::kInvalidArgument));

  // Modulus or public exponent exceeding 16-bit byte length.
  EXPECT_THAT(
      NewRsaSsaPkcs1VerifyBoringSsl(
          {std::string(65536, '\x01'), valid_pub_key.e}, valid_params),
      StatusIs(absl::StatusCode::kInvalidArgument));
  EXPECT_THAT(
      NewRsaSsaPkcs1VerifyBoringSsl(
          {valid_pub_key.n, std::string(65536, '\x01')}, valid_params),
      StatusIs(absl::StatusCode::kInvalidArgument));
}

using RsaSsaPkcs1VerifyBoringSslTestVectorTest =
    testing::TestWithParam<SignatureVerifyOnlyTestVector>;

TEST_P(RsaSsaPkcs1VerifyBoringSslTestVectorTest, VerifySignatureInTestVector) {
  const SignatureVerifyOnlyTestVector& param = GetParam();
  const RsaSsaPkcs1PublicKey* public_key =
      DynamicCast<const RsaSsaPkcs1PublicKey*>(
          param.signature_public_key.get());
  ASSERT_THAT(public_key, NotNull());
  if (IsFipsModeEnabled() &&
      public_key->GetParameters().GetModulusSizeInBits() != 2048 &&
      public_key->GetParameters().GetModulusSizeInBits() != 3072 &&
      public_key->GetParameters().GetModulusSizeInBits() != 4096) {
    // Users wants FIPS but modulus size doesn't support FIPS
    ASSERT_THAT(NewRsaSsaPkcs1VerifyBoringSsl(*public_key), Not(IsOk()));
    return;
  }
  if (IsFipsModeEnabled() && !IsFipsEnabledInSsl()) {
    // Users wants FIPS, but we don't have FIPS.
    ASSERT_THAT(NewRsaSsaPkcs1VerifyBoringSsl(*public_key), Not(IsOk()));
    return;
  }
  absl::StatusOr<std::unique_ptr<PublicKeyVerify>> verifier =
      NewRsaSsaPkcs1VerifyBoringSsl(*public_key);
  ASSERT_THAT(verifier, IsOk());
  EXPECT_THAT((*verifier)->Verify(param.signature, param.message), IsOk());
}

TEST_P(RsaSsaPkcs1VerifyBoringSslTestVectorTest,
       DifferentMessageDoesNotVerify) {
  const SignatureVerifyOnlyTestVector& param = GetParam();
  const RsaSsaPkcs1PublicKey* public_key =
      DynamicCast<const RsaSsaPkcs1PublicKey*>(
          param.signature_public_key.get());
  ASSERT_THAT(public_key, NotNull());
  if (IsFipsModeEnabled() &&
      public_key->GetParameters().GetModulusSizeInBits() != 2048 &&
      public_key->GetParameters().GetModulusSizeInBits() != 3072 &&
      public_key->GetParameters().GetModulusSizeInBits() != 4096) {
    // Users wants FIPS but modulus size doesn't support FIPS
    ASSERT_THAT(NewRsaSsaPkcs1VerifyBoringSsl(*public_key), Not(IsOk()));
    return;
  }
  if (IsFipsModeEnabled() && !IsFipsEnabledInSsl()) {
    // Users wants FIPS, but we don't have FIPS.
    ASSERT_THAT(NewRsaSsaPkcs1VerifyBoringSsl(*public_key), Not(IsOk()));
    return;
  }
  absl::StatusOr<std::unique_ptr<PublicKeyVerify>> verifier =
      NewRsaSsaPkcs1VerifyBoringSsl(*public_key);
  ASSERT_THAT(verifier, IsOk());
  EXPECT_THAT(
      (*verifier)->Verify(param.signature, absl::StrCat(param.message, "a")),
      Not(IsOk()));
  EXPECT_THAT(
      (*verifier)->Verify(param.signature, absl::string_view(nullptr, 0)),
      Not(IsOk()));
}

TEST_P(RsaSsaPkcs1VerifyBoringSslTestVectorTest,
       ModifiedSignatureDoesNotVerify) {
  const SignatureVerifyOnlyTestVector& param = GetParam();
  const RsaSsaPkcs1PublicKey* public_key =
      DynamicCast<const RsaSsaPkcs1PublicKey*>(
          param.signature_public_key.get());
  ASSERT_THAT(public_key, NotNull());
  if (IsFipsModeEnabled() &&
      public_key->GetParameters().GetModulusSizeInBits() != 2048 &&
      public_key->GetParameters().GetModulusSizeInBits() != 3072 &&
      public_key->GetParameters().GetModulusSizeInBits() != 4096) {
    ASSERT_THAT(NewRsaSsaPkcs1VerifyBoringSsl(*public_key), Not(IsOk()));
    return;
  }
  if (IsFipsModeEnabled() && !IsFipsEnabledInSsl()) {
    ASSERT_THAT(NewRsaSsaPkcs1VerifyBoringSsl(*public_key), Not(IsOk()));
    return;
  }
  absl::StatusOr<std::unique_ptr<PublicKeyVerify>> verifier =
      NewRsaSsaPkcs1VerifyBoringSsl(*public_key);
  ASSERT_THAT(verifier, IsOk());

  // The first byte belongs to the output prefix, if the key has one.
  std::string modified_first = param.signature;
  modified_first[0] ^= 1;
  EXPECT_THAT((*verifier)->Verify(modified_first, param.message),
              StatusIs(absl::StatusCode::kInvalidArgument));

  std::string modified_last = param.signature;
  modified_last.back() ^= 1;
  EXPECT_THAT((*verifier)->Verify(modified_last, param.message),
              StatusIs(absl::StatusCode::kInvalidArgument));

  // Shorter than any output prefix.
  EXPECT_THAT((*verifier)->Verify(param.signature.substr(0, 4), param.message),
              StatusIs(absl::StatusCode::kInvalidArgument));

  // Missing output prefix when the key requires one.
  if (!public_key->GetOutputPrefix().empty()) {
    EXPECT_THAT(
        (*verifier)->Verify(
            param.signature.substr(public_key->GetOutputPrefix().size()),
            param.message),
        StatusIs(absl::StatusCode::kInvalidArgument));
  }
}

INSTANTIATE_TEST_SUITE_P(
    RsaSsaPkcs1VerifyBoringSslTestVectorTest,
    RsaSsaPkcs1VerifyBoringSslTestVectorTest,
    testing::ValuesIn(CreateRsaSsaPkcs1VerifyOnlyTestVectors()));

TEST(RsaSsaPkcs1VerifyBoringSslTest, DestroyWithoutVerify) {
  if (IsFipsModeEnabled() && !IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Test assumes BoringCrypto when FIPS is enabled.";
  }
  const SignatureVerifyOnlyTestVector test_vector =
      CreateRsaSsaPkcs1VerifyOnlyTestVectors()[0];
  const auto* public_key = DynamicCast<const RsaSsaPkcs1PublicKey*>(
      test_vector.signature_public_key.get());
  ASSERT_THAT(public_key, NotNull());

  EXPECT_THAT(NewRsaSsaPkcs1VerifyBoringSsl(*public_key), IsOk());
}

TEST(RsaSsaPkcs1VerifyBoringSslTest, RepeatedVerify) {
  if (IsFipsModeEnabled() && !IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Test assumes BoringCrypto when FIPS is enabled.";
  }
  const SignatureVerifyOnlyTestVector test_vector =
      CreateRsaSsaPkcs1VerifyOnlyTestVectors()[0];
  const auto* public_key = DynamicCast<const RsaSsaPkcs1PublicKey*>(
      test_vector.signature_public_key.get());
  ASSERT_THAT(public_key, NotNull());
  absl::StatusOr<std::unique_ptr<PublicKeyVerify>> verifier =
      NewRsaSsaPkcs1VerifyBoringSsl(*public_key);
  ASSERT_THAT(verifier, IsOk());

  EXPECT_THAT((*verifier)->Verify("short", test_vector.message),
              StatusIs(absl::StatusCode::kInvalidArgument));
  EXPECT_THAT((*verifier)->Verify(test_vector.signature, test_vector.message),
              IsOk());
  EXPECT_THAT((*verifier)->Verify(test_vector.signature, test_vector.message),
              IsOk());
}

TEST(RsaSsaPkcs1VerifyBoringSslTest, LeadingZeroModulusAndExponent) {
  if (IsFipsModeEnabled() && !IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Test assumes BoringCrypto when FIPS is enabled.";
  }
  const SignatureVerifyOnlyTestVector test_vector =
      CreateRsaSsaPkcs1VerifyOnlyTestVectors()[0];
  const auto* public_key = DynamicCast<const RsaSsaPkcs1PublicKey*>(
      test_vector.signature_public_key.get());
  ASSERT_THAT(public_key, NotNull());
  RsaPublicKey padded_key{
      absl::StrCat(absl::string_view("\0", 1),
                   public_key->GetModulus(GetPartialKeyAccess()).GetValue()),
      absl::StrCat(
          absl::string_view("\0", 1),
          public_key->GetParameters().GetPublicExponent().GetValue())};
  absl::StatusOr<std::unique_ptr<PublicKeyVerify>> verifier =
      NewRsaSsaPkcs1VerifyBoringSsl(padded_key, {subtle::HashType::SHA256});
  ASSERT_THAT(verifier, IsOk());

  EXPECT_THAT((*verifier)->Verify(test_vector.signature, test_vector.message),
              IsOk());
  EXPECT_THAT(
      (*verifier)->Verify(
          absl::StrCat(absl::string_view("\0", 1), test_vector.signature),
          test_vector.message),
      StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST(RsaSsaPkcs1VerifyBoringSslTest, ConcurrentVerify) {
  if (IsFipsModeEnabled() && !IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Test assumes BoringCrypto when FIPS is enabled.";
  }
  const SignatureVerifyOnlyTestVector test_vector =
      CreateRsaSsaPkcs1VerifyOnlyTestVectors()[0];
  const auto* public_key = DynamicCast<const RsaSsaPkcs1PublicKey*>(
      test_vector.signature_public_key.get());
  ASSERT_THAT(public_key, NotNull());
  // Create fresh verifiers so each iteration races on first-time RSA setup.
  std::vector<std::unique_ptr<PublicKeyVerify>> verifiers(16);
  for (size_t i = 0; i < verifiers.size(); ++i) {
    absl::StatusOr<std::unique_ptr<PublicKeyVerify>> created =
        NewRsaSsaPkcs1VerifyBoringSsl(*public_key);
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

TEST(RsaSsaPkcs1VerifyBoringSslTest, NonDefaultPublicExponent) {
  if (IsFipsModeEnabled() && !IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Test assumes BoringCrypto when FIPS is enabled.";
  }
  const NistTestVector& nist_test_vector = GetNistTestVector();
  ASSERT_NE(nist_test_vector.e, GetRsaDefaultPublicExponent().GetValue());

  // Leading-zero-padded non-default public exponent.
  absl::StatusOr<std::unique_ptr<PublicKeyVerify>> padded_verifier =
      NewRsaSsaPkcs1VerifyBoringSsl(
          RsaPublicKey{
              absl::StrCat(absl::string_view("\0", 1), nist_test_vector.n),
              absl::StrCat(absl::string_view("\0", 1), nist_test_vector.e)},
          {nist_test_vector.sig_hash});
  ASSERT_THAT(padded_verifier, IsOk());
  EXPECT_THAT((*padded_verifier)
                  ->Verify(nist_test_vector.signature,
                           nist_test_vector.message),
              IsOk());

  // Default public exponent does not verify a non-default exponent signature.
  absl::StatusOr<std::unique_ptr<PublicKeyVerify>> default_e_verifier =
      NewRsaSsaPkcs1VerifyBoringSsl(
          RsaPublicKey{nist_test_vector.n,
                       std::string(GetRsaDefaultPublicExponent().GetValue())},
          {nist_test_vector.sig_hash});
  ASSERT_THAT(default_e_verifier, IsOk());
  EXPECT_THAT((*default_e_verifier)
                  ->Verify(nist_test_vector.signature,
                           nist_test_vector.message),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST(RsaSsaPkcs1VerifyBoringSslTest,
     VerifyDrainsSslErrorQueueAndHandlesNullOrWrongLengthSignature) {
  if (IsFipsModeEnabled() && !IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Test assumes BoringCrypto when FIPS is enabled.";
  }
  const SignatureVerifyOnlyTestVector test_vector =
      CreateRsaSsaPkcs1VerifyOnlyTestVectors()[0];
  const auto* public_key = DynamicCast<const RsaSsaPkcs1PublicKey*>(
      test_vector.signature_public_key.get());
  ASSERT_THAT(public_key, NotNull());
  absl::StatusOr<std::unique_ptr<PublicKeyVerify>> verifier =
      NewRsaSsaPkcs1VerifyBoringSsl(*public_key);
  ASSERT_THAT(verifier, IsOk());

  // Corrupted signature of valid modulus length.
  std::string bad_sig = test_vector.signature;
  bad_sig.back() ^= 0x01;
  ERR_clear_error();
  EXPECT_THAT((*verifier)->Verify(bad_sig, test_vector.message),
              StatusIs(absl::StatusCode::kInvalidArgument));
  EXPECT_EQ(ERR_peek_error(), 0u);

  // Null, empty, short, and oversized signatures.
  std::string oversized_sig = absl::StrCat(test_vector.signature, "x");
  for (absl::string_view wrong_sig :
       {absl::string_view(), absl::string_view(""),
        absl::string_view(test_vector.signature).substr(0, 10),
        absl::string_view(oversized_sig)}) {
    ERR_clear_error();
    EXPECT_THAT((*verifier)->Verify(wrong_sig, absl::string_view()),
                StatusIs(absl::StatusCode::kInvalidArgument));
    EXPECT_EQ(ERR_peek_error(), 0u);
  }
}

}  // namespace
}  // namespace internal
}  // namespace tink
}  // namespace crypto
