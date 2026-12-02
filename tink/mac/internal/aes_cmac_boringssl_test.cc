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

#include "tink/mac/internal/aes_cmac_boringssl.h"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <utility>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/status/status.h"
#include "absl/status/status_matchers.h"
#include "absl/status/statusor.h"
#include "absl/strings/string_view.h"
#include "tink/insecure_secret_key_access.h"
#include "tink/internal/fips_utils.h"
#include "tink/mac.h"
#include "tink/mac/aes_cmac_key.h"
#include "tink/mac/aes_cmac_parameters.h"
#include "tink/mac/internal/aes_cmac_test_vectors.h"
#include "tink/partial_key_access.h"
#include "tink/restricted_data.h"
#include "tink/util/test_util.h"

namespace crypto {
namespace tink {
namespace internal {
namespace {

using ::absl_testing::IsOk;
using ::absl_testing::IsOkAndHolds;
using ::absl_testing::StatusIs;
using ::testing::Eq;
using ::testing::Not;
using ::testing::TestParamInfo;
using ::testing::TestWithParam;
using ::testing::ValuesIn;

using AesCmacBoringSslTestVectorsTest = TestWithParam<TinkAesCmacTestVector>;

TEST_P(AesCmacBoringSslTestVectorsTest, ComputeAndVerifyMac) {
  if (IsFipsModeEnabled()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode";
  }
  const TinkAesCmacTestVector& param = GetParam();
  absl::StatusOr<std::unique_ptr<Mac>> mac = NewAesCmacBoringSsl(param.key);
  ASSERT_THAT(mac, IsOk());

  EXPECT_THAT((*mac)->ComputeMac(param.message), IsOkAndHolds(Eq(param.tag)));
  EXPECT_THAT((*mac)->VerifyMac(param.tag, param.message), IsOk());
}

TEST_P(AesCmacBoringSslTestVectorsTest, VerifyModifiedOrTruncatedMacFails) {
  if (IsFipsModeEnabled()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode";
  }
  const TinkAesCmacTestVector& param = GetParam();
  absl::StatusOr<std::unique_ptr<Mac>> mac = NewAesCmacBoringSsl(param.key);
  ASSERT_THAT(mac, IsOk());

  for (size_t i = 0; i < param.tag.size(); ++i) {
    std::string modified_tag = param.tag;
    modified_tag[i] ^= 0x01;
    EXPECT_THAT((*mac)->VerifyMac(modified_tag, param.message),
                StatusIs(absl::StatusCode::kInvalidArgument));
  }
  for (size_t i = 0; i < param.tag.size(); ++i) {
    EXPECT_THAT((*mac)->VerifyMac(absl::string_view(param.tag).substr(0, i),
                                  param.message),
                StatusIs(absl::StatusCode::kInvalidArgument));
  }
  std::string extended_tag = param.tag + "x";
  EXPECT_THAT((*mac)->VerifyMac(extended_tag, param.message),
              StatusIs(absl::StatusCode::kInvalidArgument));

  std::string modified_message = param.message + "x";
  EXPECT_THAT((*mac)->VerifyMac(param.tag, modified_message),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

INSTANTIATE_TEST_SUITE_P(AesCmacBoringSslTestVectorsTest,
                         AesCmacBoringSslTestVectorsTest,
                         ValuesIn(AesCmacTestVectors()),
                         [](const TestParamInfo<TinkAesCmacTestVector>& info) {
                           return info.param.test_name;
                         });

TEST(AesCmacBoringSslTest, EmptyData) {
  if (IsFipsModeEnabled()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode";
  }
  absl::StatusOr<AesCmacParameters> params = AesCmacParameters::Create(
      /*key_size_in_bytes=*/16, /*cryptographic_tag_size_in_bytes=*/16,
      AesCmacParameters::Variant::kTink);
  ASSERT_THAT(params, IsOk());
  absl::StatusOr<AesCmacKey> key =
      AesCmacKey::Create(*params, RestrictedData(16),
                         /*id_requirement=*/0x01020304, GetPartialKeyAccess());
  ASSERT_THAT(key, IsOk());

  absl::StatusOr<std::unique_ptr<Mac>> mac = NewAesCmacBoringSsl(*key);
  ASSERT_THAT(mac, IsOk());

  absl::StatusOr<std::string> tag = (*mac)->ComputeMac("");
  ASSERT_THAT(tag, IsOk());
  EXPECT_THAT((*mac)->VerifyMac(*tag, ""), IsOk());
  EXPECT_THAT((*mac)->VerifyMac(*tag, absl::string_view(nullptr, 0)), IsOk());

  absl::StatusOr<std::string> null_tag =
      (*mac)->ComputeMac(absl::string_view(nullptr, 0));
  ASSERT_THAT(null_tag, IsOkAndHolds(Eq(*tag)));
}

TEST(AesCmacBoringSslTest, FailInFipsMode) {
  if (!IsFipsModeEnabled()) {
    GTEST_SKIP() << "Only test in FIPS-only mode";
  }
  const TinkAesCmacTestVector& param = AesCmacTestVectors()[0];
  EXPECT_THAT(NewAesCmacBoringSsl(param.key), Not(IsOk()));
}

constexpr uint32_t kTagSize = 16;
constexpr uint32_t kSmallTagSize = 10;

constexpr absl::string_view kKey256Hex =
    "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

constexpr absl::string_view kMessage = "Some data to test.";

absl::StatusOr<std::unique_ptr<Mac>> CreateRawMac(absl::string_view key_hex,
                                                  uint32_t tag_size) {
  std::string key_bytes = test::HexDecodeOrDie(key_hex);
  absl::StatusOr<AesCmacParameters> params = AesCmacParameters::Create(
      key_bytes.size(), tag_size, AesCmacParameters::Variant::kNoPrefix);
  if (!params.ok()) {
    return params.status();
  }
  absl::StatusOr<AesCmacKey> key = AesCmacKey::Create(
      *params, RestrictedData(key_bytes, InsecureSecretKeyAccess::Get()),
      /*id_requirement=*/std::nullopt, GetPartialKeyAccess());
  if (!key.ok()) {
    return key.status();
  }
  return NewAesCmacBoringSsl(*key);
}

TEST(AesCmacBoringSslTest, BasicSmallTag) {
  if (IsFipsModeEnabled()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode";
  }

  absl::StatusOr<std::unique_ptr<Mac>> cmac =
      CreateRawMac(kKey256Hex, kSmallTagSize);
  ASSERT_THAT(cmac, IsOk());
  {  // Test with some example data.
    std::string data = "Some data to test.";
    absl::StatusOr<std::string> tag = (*cmac)->ComputeMac(data);
    ASSERT_THAT(tag, IsOk());
    EXPECT_EQ(kSmallTagSize, tag->size());
    EXPECT_THAT((*cmac)->VerifyMac(*tag, data), IsOk())
        << "tag:" << test::HexEncode(*tag);
  }
  {  // Test with empty example data.
    absl::string_view data;
    absl::StatusOr<std::string> tag = (*cmac)->ComputeMac(data);
    ASSERT_THAT(tag, IsOk());
    EXPECT_EQ(kSmallTagSize, tag->size());
    EXPECT_THAT((*cmac)->VerifyMac(*tag, data), IsOk())
        << "tag:" << test::HexEncode(*tag);
  }
}

TEST(AesCmacBoringSslTest, ModificationSmallTag) {
  if (IsFipsModeEnabled()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode";
  }

  absl::StatusOr<std::unique_ptr<Mac>> cmac =
      CreateRawMac(kKey256Hex, kSmallTagSize);
  ASSERT_THAT(cmac, IsOk());
  absl::StatusOr<std::string> tag = (*cmac)->ComputeMac(kMessage);
  ASSERT_THAT(tag, IsOk());
  EXPECT_THAT((*cmac)->VerifyMac(*tag, kMessage), IsOk());
  size_t num_bits = tag->size() * 8;
  for (size_t i = 0; i < num_bits; i++) {
    std::string modified_tag = *tag;
    modified_tag[i / 8] ^= 1 << (i % 8);
    EXPECT_THAT((*cmac)->VerifyMac(modified_tag, kMessage), Not(IsOk()))
        << "tag:" << test::HexEncode(*tag)
        << " modified:" << test::HexEncode(modified_tag);
  }
}

TEST(AesCmacBoringSslTest, TruncationOrAdditionSmallTag) {
  if (IsFipsModeEnabled()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode";
  }

  absl::StatusOr<std::unique_ptr<Mac>> cmac =
      CreateRawMac(kKey256Hex, kSmallTagSize);
  ASSERT_THAT(cmac, IsOk());
  absl::StatusOr<std::string> tag = (*cmac)->ComputeMac(kMessage);
  ASSERT_THAT(tag, IsOk());
  EXPECT_THAT((*cmac)->VerifyMac(*tag, kMessage), IsOk());
  for (size_t i = 0; i < kSmallTagSize; i++) {
    std::string modified_tag(*tag, 0, i);
    EXPECT_THAT((*cmac)->VerifyMac(modified_tag, kMessage), Not(IsOk()))
        << "tag:" << test::HexEncode(*tag)
        << " modified:" << test::HexEncode(modified_tag);
  }
  for (size_t i = kSmallTagSize + 1; i < kTagSize; i++) {
    std::string modified_tag(*tag + std::string(i - kSmallTagSize, 'x'));
    EXPECT_THAT((*cmac)->VerifyMac(modified_tag, kMessage), Not(IsOk()))
        << "tag:" << test::HexEncode(*tag)
        << " modified:" << test::HexEncode(modified_tag);
  }
}

class AesCmacBoringSslRfcTestVectorTest
    : public ::testing::TestWithParam<std::pair<int, std::string>> {
 public:
  // Utility to simplify testing with test vectors. Parameters are in
  // hexadecimal.
  void ExpectCmacVerifyHex(absl::string_view key_hex, absl::string_view tag_hex,
                           absl::string_view data_hex) {
    std::string tag = test::HexDecodeOrDie(tag_hex);
    std::string data = test::HexDecodeOrDie(data_hex);
    absl::StatusOr<std::unique_ptr<Mac>> cmac = CreateRawMac(key_hex, kTagSize);
    ASSERT_THAT(cmac, IsOk());
    EXPECT_THAT((*cmac)->VerifyMac(tag, data), IsOk());
  }
};

TEST_P(AesCmacBoringSslRfcTestVectorTest, RfcTestVectors) {
  if (IsFipsModeEnabled()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode";
  }

  // Test vectors from RFC 4493.
  std::string key("2b7e151628aed2a6abf7158809cf4f3c");
  std::string data(
      "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46"
      "a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710");
  ExpectCmacVerifyHex(key, GetParam().second,
                      data.substr(0, 2 * GetParam().first));
}

INSTANTIATE_TEST_SUITE_P(
    RfcTest, AesCmacBoringSslRfcTestVectorTest,
    testing::Values(std::make_pair(0, "bb1d6929e95937287fa37d129b756746"),
                    std::make_pair(16, "070a16b46b4d4144f79bdd9dd04a287c"),
                    std::make_pair(40, "dfa66747de9ae63030ca32611497c827"),
                    std::make_pair(64, "51f0bebf7e3b9d92fc49741779363cfe")));

}  // namespace
}  // namespace internal
}  // namespace tink
}  // namespace crypto
