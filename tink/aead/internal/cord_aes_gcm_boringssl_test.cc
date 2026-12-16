// Copyright 2020 Google LLC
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

#include "tink/aead/internal/cord_aes_gcm_boringssl.h"

#include <cstddef>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/status/status.h"
#include "absl/status/status_macros.h"
#include "absl/status/status_matchers.h"
#include "absl/status/statusor.h"
#include "absl/strings/cord.h"
#include "absl/strings/cord_test_helpers.h"
#include "absl/strings/str_split.h"
#include "absl/strings/string_view.h"
#include "tink/aead.h"
#include "tink/aead/aes_gcm_key.h"
#include "tink/aead/aes_gcm_parameters.h"
#include "tink/aead/cord_aead.h"
#include "tink/aead/internal/testing/aead_test_vector.h"
#include "tink/aead/internal/testing/aes_gcm_test_vectors.h"
#include "tink/aead/internal/wycheproof_aead.h"
#include "tink/insecure_secret_key_access.h"
#include "tink/internal/fips_utils.h"
#include "tink/internal/testing/scoped_fips_restriction.h"
#include "tink/partial_key_access.h"
#include "tink/restricted_data.h"
#include "tink/rtti.h"
#include "tink/secret_data.h"
#include "tink/subtle/aes_gcm_boringssl.h"
#include "tink/util/secret_data.h"
#include "tink/util/test_util.h"

namespace crypto {
namespace tink {
namespace internal {
namespace {

constexpr absl::string_view key_128 = "000102030405060708090a0b0c0d0e0f";
constexpr absl::string_view kMessage = "Some data to encrypt.";
constexpr absl::string_view kLongMessage =
    "This is some long message which will be fragmented.";
constexpr absl::string_view kAssociatedData = "Some associated data.";

using ::absl_testing::IsOk;
using ::absl_testing::IsOkAndHolds;
using ::absl_testing::StatusIs;
using ::testing::Eq;
using ::testing::Not;
using ::testing::SizeIs;
using ::testing::Test;
using ::testing::TestWithParam;
using ::testing::ValuesIn;

absl::StatusOr<AesGcmKey> CreateAesGcmKey(absl::string_view key_bytes) {
  ABSL_ASSIGN_OR_RETURN(AesGcmParameters parameters,
                        AesGcmParameters::Builder()
                            .SetKeySizeInBytes(key_bytes.size())
                            .SetIvSizeInBytes(12)
                            .SetTagSizeInBytes(16)
                            .SetVariant(AesGcmParameters::Variant::kNoPrefix)
                            .Build());
  return AesGcmKey::Create(
      parameters, RestrictedData(key_bytes, InsecureSecretKeyAccess::Get()),
      /*id_requirement=*/std::nullopt, GetPartialKeyAccess());
}

class CordAesGcmBoringSslTest : public Test {
 protected:
  void SetUp() override {
    if (IsFipsModeEnabled() && !IsFipsEnabledInSsl()) {
      GTEST_SKIP() << "Not supported in FIPS-only mode without BoringCrypto.";
    }
    std::string raw_key = test::HexDecodeOrDie(key_128);
    key_ = SecretData(raw_key);
    absl::StatusOr<AesGcmKey> aes_gcm_key = CreateAesGcmKey(raw_key);
    ASSERT_THAT(aes_gcm_key, IsOk());
    absl::StatusOr<std::unique_ptr<CordAead>> res =
        NewCordAesGcmBoringSsl(*aes_gcm_key);
    ASSERT_THAT(res, IsOk());
    cipher_ = std::move(*res);
  }

  SecretData key_;
  std::unique_ptr<CordAead> cipher_;
};

TEST_F(CordAesGcmBoringSslTest, EncryptDecryptCord) {
  absl::Cord message_cord = absl::Cord(kMessage);
  absl::Cord associated_data_cord = absl::Cord(kAssociatedData);
  absl::StatusOr<absl::Cord> ct =
      cipher_->Encrypt(message_cord, associated_data_cord);
  ASSERT_THAT(ct, IsOk());
  EXPECT_THAT(*ct, SizeIs(message_cord.size() + 12 + 16));
  absl::StatusOr<absl::Cord> pt = cipher_->Decrypt(*ct, associated_data_cord);
  ASSERT_THAT(pt, IsOk());
  EXPECT_EQ(*pt, message_cord.Flatten());
}

TEST_F(CordAesGcmBoringSslTest, ChunkyCordEncrypt) {
  absl::Cord message_cord =
      absl::MakeFragmentedCord(absl::StrSplit(kLongMessage, absl::ByLength(3)));
  absl::Cord associated_data_cord = absl::Cord(kAssociatedData);
  absl::StatusOr<absl::Cord> ct =
      cipher_->Encrypt(message_cord, associated_data_cord);
  ASSERT_THAT(ct, IsOk());
  EXPECT_THAT(*ct, SizeIs(message_cord.size() + 12 + 16));
  absl::StatusOr<absl::Cord> pt = cipher_->Decrypt(*ct, associated_data_cord);
  ASSERT_THAT(pt, IsOk());
  EXPECT_THAT(*pt, Eq(kLongMessage));
}

TEST_F(CordAesGcmBoringSslTest, ChunkyCordDecrypt) {
  absl::Cord message_cord = absl::Cord(kLongMessage);
  absl::Cord associated_data_cord = absl::Cord(kAssociatedData);
  absl::StatusOr<absl::Cord> ct =
      cipher_->Encrypt(message_cord, associated_data_cord);
  ASSERT_THAT(ct, IsOk());
  absl::Cord fragmented_ct = absl::MakeFragmentedCord(
      absl::StrSplit(ct->Flatten(), absl::ByLength(3)));
  absl::StatusOr<absl::Cord> pt =
      cipher_->Decrypt(fragmented_ct, associated_data_cord);
  ASSERT_THAT(pt, IsOk());
  EXPECT_THAT(*pt, Eq(kLongMessage));
}

TEST_F(CordAesGcmBoringSslTest, CanDecryptWithStringAead) {
  absl::Cord message_cord = absl::Cord(kMessage);
  absl::Cord associated_data_cord = absl::Cord(kAssociatedData);
  absl::StatusOr<absl::Cord> ct =
      cipher_->Encrypt(message_cord, associated_data_cord);
  ASSERT_THAT(ct, IsOk());
  EXPECT_EQ(ct->size(), message_cord.size() + 12 + 16);
  absl::StatusOr<absl::Cord> pt = cipher_->Decrypt(*ct, associated_data_cord);
  ASSERT_THAT(pt, IsOk());
  EXPECT_EQ(*pt, message_cord.Flatten());

  // Decrypt as string and check if it gives same result.
  absl::StatusOr<std::unique_ptr<Aead>> string_aead =
      subtle::AesGcmBoringSsl::New(key_);
  ASSERT_THAT(string_aead, IsOk());
  absl::StatusOr<std::string> plaintext =
      (*string_aead)
          ->Decrypt(ct.value().Flatten(), associated_data_cord.Flatten());
  ASSERT_THAT(plaintext, IsOk());
  EXPECT_EQ(*plaintext, kMessage);
}

TEST_F(CordAesGcmBoringSslTest, ModifiedCord) {
  absl::Cord message = absl::Cord(kMessage);
  absl::Cord ad = absl::Cord(kAssociatedData);
  absl::StatusOr<absl::Cord> ct = cipher_->Encrypt(message, ad);
  ASSERT_THAT(ct, IsOk());
  absl::StatusOr<absl::Cord> plaintext = cipher_->Decrypt(*ct, ad);
  ASSERT_THAT(plaintext, IsOk());
  EXPECT_EQ(*plaintext, message);

  // Modify the ciphertext.
  for (size_t i = 0; i < ct->size() * 8; i++) {
    std::string modified_ct = std::string(ct->Flatten());
    modified_ct[i / 8] ^= 1 << (i % 8);
    absl::Cord modified_ct_cord;
    modified_ct_cord = absl::Cord(modified_ct);
    EXPECT_THAT(cipher_->Decrypt(modified_ct_cord, ad), Not(IsOk())) << i;
  }
  // Modify the associated data.
  for (size_t i = 0; i < ad.size() * 8; i++) {
    std::string modified_ad = std::string(ad.Flatten());
    modified_ad[i / 8] ^= 1 << (i % 8);
    absl::Cord modified_associated_data_cord;
    modified_associated_data_cord = absl::Cord(modified_ad);
    absl::StatusOr<absl::Cord> decrypted =
        cipher_->Decrypt(*ct, modified_associated_data_cord);
    EXPECT_THAT(decrypted, Not(IsOk())) << i << " pt: " << *decrypted;
  }
  // Truncate the ciphertext.
  for (size_t i = 0; i < ct->size(); i++) {
    std::string truncated_ct(std::string(ct->Flatten()), 0, i);
    absl::Cord truncated_ct_cord;
    truncated_ct_cord = absl::Cord(truncated_ct);
    EXPECT_THAT(cipher_->Decrypt(truncated_ct_cord, ad), Not(IsOk())) << i;
  }
}

TEST(CordAesGcmBoringSslWycheproofTest, TestVectors) {
  if (IsFipsModeEnabled() && !IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode without BoringCrypto.";
  }
  std::vector<WycheproofTestVector> all_test_vectors =
      ReadWycheproofTestVectors("aes_gcm_test.json");

  int errors = 0;
  int skipped = 0;
  for (const WycheproofTestVector& tc : all_test_vectors) {
    int iv_size = tc.nonce.size();
    int tag_size = tc.tag.size();
    int key_size = tc.key.size();
    // CordAesGcmBoringSsl only supports 12-byte IVs and 16-byte
    // authentication tag. Also 24-byte keys are not supported.
    if (iv_size != 12 || tag_size != 16 || key_size == 24) {
      // Not supported
      skipped++;
      continue;
    }
    absl::StatusOr<AesGcmKey> key = CreateAesGcmKey(tc.key);
    ASSERT_THAT(key, IsOk());
    absl::StatusOr<std::unique_ptr<CordAead>> cipher =
        NewCordAesGcmBoringSsl(*key);
    ASSERT_THAT(cipher, IsOk());
    // Convert the ciphertext to cord.
    absl::Cord ct_cord = absl::Cord(tc.nonce + tc.ct + tc.tag);
    absl::Cord associated_data_cord = absl::Cord(tc.aad);
    absl::StatusOr<absl::Cord> result =
        (*cipher)->Decrypt(ct_cord, associated_data_cord);
    if (result.ok()) {
      std::string decrypted = std::string(result->Flatten());
      if (tc.expected == "invalid") {
        ADD_FAILURE() << "Decrypted invalid ciphertext:" << tc.id;
        errors++;
      } else if (tc.msg != decrypted) {
        ADD_FAILURE() << "Incorrect decryption:" << tc.id;
        errors++;
      }
    } else {
      if (tc.expected == "valid" || tc.expected == "acceptable") {
        ADD_FAILURE() << "Could not decrypt test with tcId:" << tc.id
                      << " iv_size:" << iv_size << " tag_size:" << tag_size
                      << " key_size:" << key_size
                      << " error:" << result.status();
        errors++;
      }
    }
  }
  EXPECT_EQ(skipped, 183);
  EXPECT_EQ(errors, 0);
}

class CordAesGcmBoringSslTestVectorTest : public TestWithParam<AeadTestVector> {
 protected:
  void SetUp() override {
    if (IsFipsModeEnabled() && !IsFipsEnabledInSsl()) {
      GTEST_SKIP() << "Not supported in FIPS-only mode without BoringCrypto.";
    }
  }
};

TEST_P(CordAesGcmBoringSslTestVectorTest, Decrypt) {
  const AeadTestVector& test_vector = GetParam();
  const AesGcmKey* key =
      DynamicCast<const AesGcmKey*>(test_vector.aead_key.get());
  ASSERT_NE(key, nullptr);
  absl::StatusOr<std::unique_ptr<CordAead>> cipher =
      NewCordAesGcmBoringSsl(*key);
  ASSERT_THAT(cipher, IsOk());
  EXPECT_THAT((*cipher)->Decrypt(absl::Cord(test_vector.ciphertext),
                                 absl::Cord(test_vector.associated_data)),
              IsOkAndHolds(test_vector.plaintext));
}

TEST_P(CordAesGcmBoringSslTestVectorTest, EncryptDecrypt) {
  const AeadTestVector& test_vector = GetParam();
  const AesGcmKey* key =
      DynamicCast<const AesGcmKey*>(test_vector.aead_key.get());
  ASSERT_NE(key, nullptr);
  absl::StatusOr<std::unique_ptr<CordAead>> cipher =
      NewCordAesGcmBoringSsl(*key);
  ASSERT_THAT(cipher, IsOk());
  absl::StatusOr<absl::Cord> ciphertext =
      (*cipher)->Encrypt(absl::Cord(test_vector.plaintext),
                         absl::Cord(test_vector.associated_data));
  ASSERT_THAT(ciphertext, IsOk());
  EXPECT_TRUE(ciphertext->StartsWith(key->GetOutputPrefix()));
  EXPECT_THAT(
      (*cipher)->Decrypt(*ciphertext, absl::Cord(test_vector.associated_data)),
      IsOkAndHolds(test_vector.plaintext));
}

INSTANTIATE_TEST_SUITE_P(CordAesGcmBoringSslTestVectorTests,
                         CordAesGcmBoringSslTestVectorTest,
                         ValuesIn(CreateAesGcmTestVectors()));

TEST(CordAesGcmBoringSslKeyTest, InvalidIvSizeFails) {
  if (IsFipsModeEnabled() && !IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode without BoringCrypto.";
  }
  absl::StatusOr<AesGcmParameters> parameters =
      AesGcmParameters::Builder()
          .SetKeySizeInBytes(16)
          .SetIvSizeInBytes(16)
          .SetTagSizeInBytes(16)
          .SetVariant(AesGcmParameters::Variant::kNoPrefix)
          .Build();
  ASSERT_THAT(parameters, IsOk());
  absl::StatusOr<AesGcmKey> key =
      AesGcmKey::Create(*parameters,
                        RestrictedData(test::HexDecodeOrDie(key_128),
                                       InsecureSecretKeyAccess::Get()),
                        /*id_requirement=*/std::nullopt, GetPartialKeyAccess());
  ASSERT_THAT(key, IsOk());
  EXPECT_THAT(NewCordAesGcmBoringSsl(*key).status(),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST(CordAesGcmBoringSslKeyTest, InvalidTagSizeFails) {
  if (IsFipsModeEnabled() && !IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode without BoringCrypto.";
  }
  absl::StatusOr<AesGcmParameters> parameters =
      AesGcmParameters::Builder()
          .SetKeySizeInBytes(16)
          .SetIvSizeInBytes(12)
          .SetTagSizeInBytes(12)
          .SetVariant(AesGcmParameters::Variant::kNoPrefix)
          .Build();
  ASSERT_THAT(parameters, IsOk());
  absl::StatusOr<AesGcmKey> key =
      AesGcmKey::Create(*parameters,
                        RestrictedData(test::HexDecodeOrDie(key_128),
                                       InsecureSecretKeyAccess::Get()),
                        /*id_requirement=*/std::nullopt, GetPartialKeyAccess());
  ASSERT_THAT(key, IsOk());
  EXPECT_THAT(NewCordAesGcmBoringSsl(*key).status(),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST(CordAesGcmBoringSslKeyTest, InvalidKeySizeFails) {
  if (IsFipsModeEnabled() && !IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode without BoringCrypto.";
  }
  absl::StatusOr<AesGcmParameters> parameters =
      AesGcmParameters::Builder()
          .SetKeySizeInBytes(24)
          .SetIvSizeInBytes(12)
          .SetTagSizeInBytes(16)
          .SetVariant(AesGcmParameters::Variant::kNoPrefix)
          .Build();
  ASSERT_THAT(parameters, IsOk());
  absl::StatusOr<AesGcmKey> key = AesGcmKey::Create(
      *parameters,
      RestrictedData(std::string(24, 'a'), InsecureSecretKeyAccess::Get()),
      /*id_requirement=*/std::nullopt, GetPartialKeyAccess());
  ASSERT_THAT(key, IsOk());
  EXPECT_THAT(NewCordAesGcmBoringSsl(*key).status(),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST(CordAesGcmBoringSslKeyTest, DecryptWithBadPrefixFails) {
  if (IsFipsModeEnabled() && !IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode without BoringCrypto.";
  }
  const AeadTestVector& test_vector =
      GetAesGcmTestVector(16, AesGcmParameters::Variant::kTink);
  const AesGcmKey* key =
      DynamicCast<const AesGcmKey*>(test_vector.aead_key.get());
  ASSERT_NE(key, nullptr);
  absl::StatusOr<std::unique_ptr<CordAead>> cipher =
      NewCordAesGcmBoringSsl(*key);
  ASSERT_THAT(cipher, IsOk());

  std::string bad_ciphertext = test_vector.ciphertext;
  bad_ciphertext[0] ^= 0x01;  // Corrupt prefix

  EXPECT_THAT((*cipher)
                  ->Decrypt(absl::Cord(bad_ciphertext),
                            absl::Cord(test_vector.associated_data))
                  .status(),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST(CordAesGcmBoringSslKeyTest, DecryptWithShortPrefixedCiphertextFails) {
  if (IsFipsModeEnabled() && !IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode without BoringCrypto.";
  }
  const AeadTestVector& test_vector =
      GetAesGcmTestVector(16, AesGcmParameters::Variant::kTink);
  const AesGcmKey* key =
      DynamicCast<const AesGcmKey*>(test_vector.aead_key.get());
  ASSERT_NE(key, nullptr);
  absl::StatusOr<std::unique_ptr<CordAead>> cipher =
      NewCordAesGcmBoringSsl(*key);
  ASSERT_THAT(cipher, IsOk());

  const size_t min_size = key->GetOutputPrefix().size() +
                          key->GetParameters().IvSizeInBytes() +
                          key->GetParameters().TagSizeInBytes();
  std::string short_ciphertext(min_size - 1, 'a');
  EXPECT_THAT((*cipher)
                  ->Decrypt(absl::Cord(short_ciphertext),
                            absl::Cord(test_vector.associated_data))
                  .status(),
              Not(IsOk()));
}

TEST(CordAesGcmBoringSslFipsTest, SucceedsInFipsModeWithBoringCrypto) {
  if (!IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Requires BoringCrypto";
  }
  ScopedFipsRestriction fips_restriction;
  for (int key_size : {16, 32}) {
    SCOPED_TRACE(key_size);
    const AeadTestVector& vector =
        GetAesGcmTestVector(key_size, AesGcmParameters::Variant::kTink);
    const AesGcmKey* key = DynamicCast<const AesGcmKey*>(vector.aead_key.get());
    ASSERT_NE(key, nullptr);
    EXPECT_THAT(NewCordAesGcmBoringSsl(*key), IsOk());
  }
}

TEST(CordAesGcmBoringSslFipsTest, FailsInFipsModeWithoutBoringCrypto) {
  if (IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Only applies when BoringCrypto is not enabled";
  }
  ScopedFipsRestriction fips_restriction;
  for (int key_size : {16, 32}) {
    SCOPED_TRACE(key_size);
    const AeadTestVector& vector =
        GetAesGcmTestVector(key_size, AesGcmParameters::Variant::kTink);
    const AesGcmKey* key = DynamicCast<const AesGcmKey*>(vector.aead_key.get());
    ASSERT_NE(key, nullptr);
    EXPECT_THAT(NewCordAesGcmBoringSsl(*key),
                StatusIs(absl::StatusCode::kInternal));
  }
}

}  // namespace
}  // namespace internal
}  // namespace tink
}  // namespace crypto
