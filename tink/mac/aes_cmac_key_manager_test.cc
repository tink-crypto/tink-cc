// Copyright 2019 Google LLC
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
#include "tink/mac/aes_cmac_key_manager.h"

#include <cstddef>
#include <cstdint>
#include <limits>
#include <memory>
#include <optional>
#include <string>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/status/status_matchers.h"
#include "absl/status/statusor.h"
#include "tink/chunked_mac.h"
#include "tink/insecure_secret_key_access.h"
#include "tink/mac.h"
#include "tink/mac/aes_cmac_key.h"
#include "tink/mac/aes_cmac_parameters.h"
#include "tink/mac/internal/aes_cmac_boringssl.h"
#include "tink/partial_key_access.h"
#include "tink/restricted_data.h"
#include "proto/aes_cmac.pb.h"
#include "proto/tink.pb.h"

namespace crypto {
namespace tink {

namespace {

using ::absl_testing::IsOk;
using AesCmacKeyProto = ::google::crypto::tink::AesCmacKey;
using ::google::crypto::tink::AesCmacKeyFormat;
using ::google::crypto::tink::AesCmacParams;
using ::testing::Eq;
using ::testing::Not;
using ::testing::SizeIs;
using ::testing::TestParamInfo;
using ::testing::TestWithParam;
using ::testing::Values;

TEST(AesCmacKeyManagerTest, Basics) {
  EXPECT_THAT(AesCmacKeyManager().get_version(), Eq(0));
  EXPECT_THAT(AesCmacKeyManager().get_key_type(),
              Eq("type.googleapis.com/google.crypto.tink.AesCmacKey"));
  EXPECT_THAT(AesCmacKeyManager().key_material_type(),
              Eq(google::crypto::tink::KeyData::SYMMETRIC));
}

TEST(AesCmacKeyManagerTest, ValidateEmptyKey) {
  EXPECT_THAT(AesCmacKeyManager().ValidateKey(AesCmacKeyProto()), Not(IsOk()));
}

AesCmacParams ValidParams() {
  AesCmacParams params;
  params.set_tag_size(16);
  return params;
}

AesCmacKeyFormat ValidKeyFormat() {
  AesCmacKeyFormat format;
  *format.mutable_params() = ValidParams();
  format.set_key_size(32);
  return format;
}

TEST(AesCmacKeyManagerTest, ValidateEmptyKeyFormat) {
  EXPECT_THAT(AesCmacKeyManager().ValidateKeyFormat(AesCmacKeyFormat()),
              Not(IsOk()));
}

TEST(AesCmacKeyManagerTest, ValidateSimpleKeyFormat) {
  EXPECT_THAT(AesCmacKeyManager().ValidateKeyFormat(ValidKeyFormat()), IsOk());
}

TEST(AesCmacKeyManagerTest, ValidateKeyFormatKeySizes) {
  AesCmacKeyFormat format = ValidKeyFormat();

  format.set_key_size(0);
  EXPECT_THAT(AesCmacKeyManager().ValidateKeyFormat(format), Not(IsOk()));

  format.set_key_size(1);
  EXPECT_THAT(AesCmacKeyManager().ValidateKeyFormat(format), Not(IsOk()));

  format.set_key_size(15);
  EXPECT_THAT(AesCmacKeyManager().ValidateKeyFormat(format), Not(IsOk()));

  format.set_key_size(16);
  EXPECT_THAT(AesCmacKeyManager().ValidateKeyFormat(format), Not(IsOk()));

  format.set_key_size(17);
  EXPECT_THAT(AesCmacKeyManager().ValidateKeyFormat(format), Not(IsOk()));

  format.set_key_size(31);
  EXPECT_THAT(AesCmacKeyManager().ValidateKeyFormat(format), Not(IsOk()));

  format.set_key_size(32);
  EXPECT_THAT(AesCmacKeyManager().ValidateKeyFormat(format), IsOk());

  format.set_key_size(33);
  EXPECT_THAT(AesCmacKeyManager().ValidateKeyFormat(format), Not(IsOk()));
}

TEST(AesCmacKeyManagerTest, ValidateKeyFormatTagSizes) {
  AesCmacKeyFormat format = ValidKeyFormat();

  format.mutable_params()->set_tag_size(0);
  EXPECT_THAT(AesCmacKeyManager().ValidateKeyFormat(format), Not(IsOk()));

  format.mutable_params()->set_tag_size(9);
  EXPECT_THAT(AesCmacKeyManager().ValidateKeyFormat(format), Not(IsOk()));

  format.mutable_params()->set_tag_size(10);
  EXPECT_THAT(AesCmacKeyManager().ValidateKeyFormat(format), IsOk());

  format.mutable_params()->set_tag_size(11);
  EXPECT_THAT(AesCmacKeyManager().ValidateKeyFormat(format), IsOk());

  format.mutable_params()->set_tag_size(12);
  EXPECT_THAT(AesCmacKeyManager().ValidateKeyFormat(format), IsOk());

  format.mutable_params()->set_tag_size(15);
  EXPECT_THAT(AesCmacKeyManager().ValidateKeyFormat(format), IsOk());

  format.mutable_params()->set_tag_size(16);
  EXPECT_THAT(AesCmacKeyManager().ValidateKeyFormat(format), IsOk());

  format.mutable_params()->set_tag_size(17);
  EXPECT_THAT(AesCmacKeyManager().ValidateKeyFormat(format), Not(IsOk()));

  format.mutable_params()->set_tag_size(32);
  EXPECT_THAT(AesCmacKeyManager().ValidateKeyFormat(format), Not(IsOk()));
}

TEST(AesCmacKeyManagerTest, CreateKey) {
  AesCmacKeyFormat format = ValidKeyFormat();
  ASSERT_THAT(AesCmacKeyManager().CreateKey(format), IsOk());
  AesCmacKeyProto key = AesCmacKeyManager().CreateKey(format).value();
  EXPECT_THAT(key.version(), Eq(0));
  EXPECT_THAT(key.key_value(), SizeIs(format.key_size()));
  EXPECT_THAT(key.params().tag_size(), Eq(format.params().tag_size()));
}

TEST(AesCmacKeyManagerTest, ValidateKey) {
  AesCmacKeyFormat format = ValidKeyFormat();
  AesCmacKeyProto key = AesCmacKeyManager().CreateKey(format).value();
  EXPECT_THAT(AesCmacKeyManager().ValidateKey(key), IsOk());
}

TEST(AesCmacKeyManagerTest, ValidateKeyInvalidVersion) {
  AesCmacKeyFormat format = ValidKeyFormat();
  AesCmacKeyProto key = AesCmacKeyManager().CreateKey(format).value();
  key.set_version(1);
  EXPECT_THAT(AesCmacKeyManager().ValidateKey(key), Not(IsOk()));
}

TEST(AesCmacKeyManagerTest, ValidateKeyShortKey) {
  AesCmacKeyFormat format = ValidKeyFormat();
  AesCmacKeyProto key = AesCmacKeyManager().CreateKey(format).value();
  key.set_key_value("0123456789abcdef");
  EXPECT_THAT(AesCmacKeyManager().ValidateKey(key), Not(IsOk()));
}

TEST(AesCmacKeyManagerTest, ValidateKeyLongTagSize) {
  AesCmacKeyFormat format = ValidKeyFormat();
  AesCmacKeyProto key = AesCmacKeyManager().CreateKey(format).value();
  key.mutable_params()->set_tag_size(17);
  EXPECT_THAT(AesCmacKeyManager().ValidateKey(key), Not(IsOk()));
}


TEST(AesCmacKeyManagerTest, ValidateKeyTooShortTagSize) {
  AesCmacKeyFormat format = ValidKeyFormat();
  AesCmacKeyProto key = AesCmacKeyManager().CreateKey(format).value();
  key.mutable_params()->set_tag_size(9);
  EXPECT_THAT(AesCmacKeyManager().ValidateKey(key), Not(IsOk()));
}

TEST(AesCmacKeyManagerTest, GetMacPrimitive) {
  AesCmacKeyFormat format = ValidKeyFormat();
  AesCmacKeyProto key = AesCmacKeyManager().CreateKey(format).value();
  auto manager_mac_or = AesCmacKeyManager().GetPrimitive<Mac>(key);
  ASSERT_THAT(manager_mac_or, IsOk());
  auto mac_value_or = manager_mac_or.value()->ComputeMac("some plaintext");
  ASSERT_THAT(mac_value_or, IsOk());

  absl::StatusOr<AesCmacParameters> params =
      AesCmacParameters::Create(key.key_value().size(), key.params().tag_size(),
                                AesCmacParameters::Variant::kNoPrefix);
  ASSERT_THAT(params, IsOk());
  absl::StatusOr<AesCmacKey> aes_cmac_key = AesCmacKey::Create(
      *params, RestrictedData(key.key_value(), InsecureSecretKeyAccess::Get()),
      /*id_requirement=*/std::nullopt, GetPartialKeyAccess());
  ASSERT_THAT(aes_cmac_key, IsOk());
  absl::StatusOr<std::unique_ptr<Mac>> direct_mac =
      internal::NewAesCmacBoringSsl(*aes_cmac_key);
  ASSERT_THAT(direct_mac, IsOk());
  EXPECT_THAT((*direct_mac)->VerifyMac(mac_value_or.value(), "some plaintext"),
              IsOk());
}

TEST(AesCmacKeyManagerTest, GetChunkedMacPrimitive) {
  AesCmacKeyFormat format = ValidKeyFormat();
  AesCmacKeyProto key = AesCmacKeyManager().CreateKey(format).value();

  absl::StatusOr<std::unique_ptr<ChunkedMac>> chunked_mac =
      AesCmacKeyManager().GetPrimitive<ChunkedMac>(key);
  ASSERT_THAT(chunked_mac, IsOk());

  absl::StatusOr<std::unique_ptr<ChunkedMacComputation>> computation =
      (*chunked_mac)->CreateComputation();
  ASSERT_THAT(computation, IsOk());
  ASSERT_THAT((*computation)->Update("abc"), IsOk());
  ASSERT_THAT((*computation)->Update("xyz"), IsOk());
  absl::StatusOr<std::string> tag = (*computation)->ComputeMac();
  ASSERT_THAT(tag, IsOk());

  absl::StatusOr<std::unique_ptr<ChunkedMacVerification>> verification =
      (*chunked_mac)->CreateVerification(*tag);
  ASSERT_THAT(verification, IsOk());
  ASSERT_THAT((*verification)->Update("abc"), IsOk());
  ASSERT_THAT((*verification)->Update("xyz"), IsOk());
  EXPECT_THAT((*verification)->VerifyMac(), IsOk());
}

TEST(AesCmacKeyManagerTest, MixPrimitives) {
  AesCmacKeyFormat format = ValidKeyFormat();
  AesCmacKeyProto key = AesCmacKeyManager().CreateKey(format).value();

  absl::StatusOr<std::unique_ptr<Mac>> mac =
      AesCmacKeyManager().GetPrimitive<Mac>(key);
  ASSERT_THAT(mac, IsOk());

  absl::StatusOr<std::unique_ptr<ChunkedMac>> chunked_mac =
      AesCmacKeyManager().GetPrimitive<ChunkedMac>(key);
  ASSERT_THAT(chunked_mac, IsOk());

  // Compute tag with Mac.
  absl::StatusOr<std::string> tag = (*mac)->ComputeMac("abcxyz");
  ASSERT_THAT(tag, IsOk());

  // Compute chunked tag with ChunkedMac.
  absl::StatusOr<std::unique_ptr<ChunkedMacComputation>> computation =
      (*chunked_mac)->CreateComputation();
  ASSERT_THAT(computation, IsOk());
  ASSERT_THAT((*computation)->Update("abc"), IsOk());
  ASSERT_THAT((*computation)->Update("xyz"), IsOk());
  absl::StatusOr<std::string> chunked_tag = (*computation)->ComputeMac();
  ASSERT_THAT(chunked_tag, IsOk());
  ASSERT_THAT(*chunked_tag, Eq(*tag));  // Both primitives generated same tag.

  // Verify chunked tag with Mac.
  ASSERT_THAT((*mac)->VerifyMac(*chunked_tag, "abcxyz"), IsOk());

  // Verify tag with ChunkedMac.
  absl::StatusOr<std::unique_ptr<ChunkedMacVerification>> verification =
      (*chunked_mac)->CreateVerification(*tag);
  ASSERT_THAT(verification, IsOk());
  ASSERT_THAT((*verification)->Update("abc"), IsOk());
  ASSERT_THAT((*verification)->Update("xyz"), IsOk());
  EXPECT_THAT((*verification)->VerifyMac(), IsOk());
}

using AesCmacKeyManagerValidTagSizeTest = TestWithParam<uint32_t>;

INSTANTIATE_TEST_SUITE_P(AesCmacKeyManagerValidTagSizeTestSuite,
                         AesCmacKeyManagerValidTagSizeTest,
                         Values(10, 11, 12, 13, 14, 15, 16),
                         [](const TestParamInfo<uint32_t>& info) {
                           return "TagSize" + std::to_string(info.param);
                         });

TEST_P(AesCmacKeyManagerValidTagSizeTest, GetMacPrimitive) {
  const uint32_t tag_size = GetParam();
  AesCmacKeyFormat format = ValidKeyFormat();
  format.mutable_params()->set_tag_size(tag_size);
  absl::StatusOr<AesCmacKeyProto> key = AesCmacKeyManager().CreateKey(format);
  ASSERT_THAT(key, IsOk());

  absl::StatusOr<std::unique_ptr<Mac>> mac =
      AesCmacKeyManager().GetPrimitive<Mac>(*key);
  ASSERT_THAT(mac, IsOk());
  absl::StatusOr<std::string> tag = (*mac)->ComputeMac("some plaintext");
  ASSERT_THAT(tag, IsOk());
  EXPECT_THAT(*tag, SizeIs(tag_size));
  EXPECT_THAT((*mac)->VerifyMac(*tag, "some plaintext"), IsOk());

  absl::StatusOr<std::unique_ptr<ChunkedMac>> chunked_mac =
      AesCmacKeyManager().GetPrimitive<ChunkedMac>(*key);
  ASSERT_THAT(chunked_mac, IsOk());
  absl::StatusOr<std::unique_ptr<ChunkedMacComputation>> computation =
      (*chunked_mac)->CreateComputation();
  ASSERT_THAT(computation, IsOk());
  ASSERT_THAT((*computation)->Update("some plaintext"), IsOk());
  absl::StatusOr<std::string> chunked_tag = (*computation)->ComputeMac();
  ASSERT_THAT(chunked_tag, IsOk());
  EXPECT_THAT(*tag, Eq(*chunked_tag));
}

TEST(AesCmacKeyManagerTest, GetMacPrimitiveInvalidTagSize) {
  AesCmacKeyFormat format = ValidKeyFormat();
  absl::StatusOr<AesCmacKeyProto> valid_key =
      AesCmacKeyManager().CreateKey(format);
  ASSERT_THAT(valid_key, IsOk());

  for (uint32_t invalid_tag_size :
       {0u, 9u, 17u, 32u, 0x80000000u, std::numeric_limits<uint32_t>::max()}) {
    AesCmacKeyProto key = *valid_key;
    key.mutable_params()->set_tag_size(invalid_tag_size);
    EXPECT_THAT(AesCmacKeyManager().GetPrimitive<Mac>(key), Not(IsOk()))
        << "tag_size=" << invalid_tag_size;
  }
}

TEST(AesCmacKeyManagerTest, GetMacPrimitiveInvalidKeySize) {
  for (size_t invalid_key_size : {0, 15, 17, 31, 33}) {
    AesCmacKeyProto key;
    key.set_version(0);
    key.set_key_value(std::string(invalid_key_size, 'a'));
    *key.mutable_params() = ValidParams();
    EXPECT_THAT(AesCmacKeyManager().GetPrimitive<Mac>(key), Not(IsOk()))
        << "key_size=" << invalid_key_size;
  }
}

}  // namespace
}  // namespace tink
}  // namespace crypto
