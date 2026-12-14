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

#include "tink/mac/internal/full_mac_adapter.h"

#include <cstddef>
#include <memory>
#include <string>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/status/status.h"
#include "absl/status/status_matchers.h"
#include "absl/status/statusor.h"
#include "absl/strings/str_cat.h"
#include "absl/strings/string_view.h"
#include "tink/insecure_secret_key_access.h"
#include "tink/internal/fips_utils.h"
#include "tink/mac.h"
#include "tink/mac/failing_mac.h"
#include "tink/mac/hmac_key.h"
#include "tink/mac/hmac_parameters.h"
#include "tink/mac/internal/hmac_test_vectors.h"
#include "tink/partial_key_access.h"
#include "tink/restricted_data.h"
#include "tink/subtle/common_enums.h"
#include "tink/subtle/hmac_boringssl.h"
#include "tink/util/test_util.h"

namespace crypto {
namespace tink {
namespace internal {
namespace {

using ::absl_testing::IsOk;
using ::absl_testing::IsOkAndHolds;
using ::absl_testing::StatusIs;
using ::crypto::tink::test::DummyMac;
using ::testing::Eq;
using ::testing::HasSubstr;
using ::testing::StartsWith;
using ::testing::TestParamInfo;
using ::testing::TestWithParam;
using ::testing::ValuesIn;

absl::StatusOr<subtle::HashType> ToSubtleHashType(
    HmacParameters::HashType hash_type) {
  switch (hash_type) {
    case HmacParameters::HashType::kSha1:
      return subtle::HashType::SHA1;
    case HmacParameters::HashType::kSha224:
      return subtle::HashType::SHA224;
    case HmacParameters::HashType::kSha256:
      return subtle::HashType::SHA256;
    case HmacParameters::HashType::kSha384:
      return subtle::HashType::SHA384;
    case HmacParameters::HashType::kSha512:
      return subtle::HashType::SHA512;
    default:
      return absl::InvalidArgumentError("Unsupported hash type");
  }
}

std::string MessageSuffix(HmacParameters::Variant variant) {
  return variant == HmacParameters::Variant::kLegacy ? std::string("\0", 1)
                                                     : "";
}

absl::StatusOr<std::unique_ptr<Mac>> CreateRawHmac(const HmacKey& key) {
  absl::StatusOr<subtle::HashType> hash_type =
      ToSubtleHashType(key.GetParameters().GetHashType());
  if (!hash_type.ok()) {
    return hash_type.status();
  }
  return subtle::HmacBoringSsl::New(
      *hash_type, key.GetParameters().CryptographicTagSizeInBytes(),
      key.GetKeyBytes(GetPartialKeyAccess())
          .Get(InsecureSecretKeyAccess::Get()));
}

std::string HmacTestVectorName(const TestParamInfo<HmacTestVector>& info) {
  const HmacParameters& params = info.param.key.GetParameters();
  absl::string_view hash_name = "UnknownHash";
  switch (params.GetHashType()) {
    case HmacParameters::HashType::kSha1:
      hash_name = "Sha1";
      break;
    case HmacParameters::HashType::kSha224:
      hash_name = "Sha224";
      break;
    case HmacParameters::HashType::kSha256:
      hash_name = "Sha256";
      break;
    case HmacParameters::HashType::kSha384:
      hash_name = "Sha384";
      break;
    case HmacParameters::HashType::kSha512:
      hash_name = "Sha512";
      break;
    default:
      break;
  }
  absl::string_view variant_name = "UnknownVariant";
  switch (params.GetVariant()) {
    case HmacParameters::Variant::kTink:
      variant_name = "Tink";
      break;
    case HmacParameters::Variant::kCrunchy:
      variant_name = "Crunchy";
      break;
    case HmacParameters::Variant::kLegacy:
      variant_name = "Legacy";
      break;
    case HmacParameters::Variant::kNoPrefix:
      variant_name = "NoPrefix";
      break;
    default:
      break;
  }
  return absl::StrCat("Key", params.KeySizeInBytes(), "_", hash_name, "_Tag",
                      params.CryptographicTagSizeInBytes(), "_", variant_name);
}

TEST(FullMacAdapterTest, ComputeAndVerifyWithPrefix) {
  const std::string prefix = "\x01\x02\x03\x04\x05";
  DummyMac raw_mac("mac0");
  FullMacAdapter full_mac(&raw_mac, prefix);

  absl::StatusOr<std::string> tag = full_mac.ComputeMac("data");
  ASSERT_THAT(tag, IsOk());
  EXPECT_THAT(*tag, StartsWith(prefix));

  absl::StatusOr<std::string> expected_raw = raw_mac.ComputeMac("data");
  ASSERT_THAT(expected_raw, IsOk());
  EXPECT_THAT(*tag, Eq(absl::StrCat(prefix, *expected_raw)));

  EXPECT_THAT(full_mac.VerifyMac(*tag, "data"), IsOk());
}

TEST(FullMacAdapterTest, ComputeAndVerifyWithPrefixAndSuffix) {
  const std::string prefix("\x00\x02\x03\x04\x05", 5);
  const std::string suffix("\x00", 1);
  DummyMac raw_mac("mac0");
  FullMacAdapter full_mac(&raw_mac, prefix, suffix);

  absl::StatusOr<std::string> tag = full_mac.ComputeMac("data");
  ASSERT_THAT(tag, IsOk());
  ASSERT_THAT(*tag, StartsWith(prefix));

  absl::StatusOr<std::string> expected_raw =
      raw_mac.ComputeMac(absl::StrCat("data", suffix));
  ASSERT_THAT(expected_raw, IsOk());
  EXPECT_THAT(*tag, Eq(absl::StrCat(prefix, *expected_raw)));

  EXPECT_THAT(full_mac.VerifyMac(*tag, "data"), IsOk());
  EXPECT_THAT(raw_mac.VerifyMac(tag->substr(prefix.size()), "data"),
              StatusIs(absl::StatusCode::kInvalidArgument));
  EXPECT_THAT(raw_mac.VerifyMac(tag->substr(prefix.size()),
                                absl::StrCat("data", suffix)),
              IsOk());
}

TEST(FullMacAdapterTest, ComputeAndVerifyWithEmptyPrefix) {
  DummyMac raw_mac("mac0");
  FullMacAdapter full_mac(&raw_mac, "");

  absl::StatusOr<std::string> tag = full_mac.ComputeMac("data");
  ASSERT_THAT(tag, IsOk());

  absl::StatusOr<std::string> expected_raw = raw_mac.ComputeMac("data");
  ASSERT_THAT(expected_raw, IsOk());
  EXPECT_THAT(*tag, Eq(*expected_raw));

  EXPECT_THAT(full_mac.VerifyMac(*tag, "data"), IsOk());
}

TEST(FullMacAdapterTest, OwnsPrefixAndSuffix) {
  DummyMac raw_mac("mac0");
  std::unique_ptr<Mac> full_mac;
  {
    std::string prefix("\x00\x02\x03\x04\x05", 5);
    std::string suffix("\x00", 1);
    full_mac = std::make_unique<FullMacAdapter>(&raw_mac, prefix, suffix);
    prefix.assign(5, 'x');
    suffix.assign(1, 'y');
  }

  absl::StatusOr<std::string> tag = full_mac->ComputeMac("data");
  ASSERT_THAT(tag, IsOk());
  ASSERT_THAT(*tag, StartsWith(std::string("\x00\x02\x03\x04\x05", 5)));
  EXPECT_THAT(raw_mac.VerifyMac(tag->substr(5), std::string("data\x00", 5)),
              IsOk());
  EXPECT_THAT(raw_mac.VerifyMac(tag->substr(5), "data"),
              StatusIs(absl::StatusCode::kInvalidArgument));
  EXPECT_THAT(full_mac->VerifyMac(*tag, "data"), IsOk());
}

TEST(FullMacAdapterTest, VerifyFailsOnPrefixMismatch) {
  const std::string prefix = "\x01\x02\x03\x04\x05";
  DummyMac raw_mac("mac0");
  FullMacAdapter full_mac(&raw_mac, prefix);

  absl::StatusOr<std::string> raw_tag = raw_mac.ComputeMac("data");
  ASSERT_THAT(raw_tag, IsOk());

  EXPECT_THAT(full_mac.VerifyMac(*raw_tag, "data"),
              StatusIs(absl::StatusCode::kInvalidArgument,
                       HasSubstr("output prefix mismatch")));
  EXPECT_THAT(full_mac.VerifyMac("\x01\x02", "data"),
              StatusIs(absl::StatusCode::kInvalidArgument,
                       HasSubstr("output prefix mismatch")));
}

TEST(FullMacAdapterTest, PropagatesMacErrors) {
  const std::string prefix("\x00\x02\x03\x04\x05", 5);
  const std::string suffix("\x00", 1);
  std::unique_ptr<Mac> failing_mac = CreateAlwaysFailingMac("failing");
  FullMacAdapter full_mac(failing_mac.get(), prefix, suffix);

  EXPECT_THAT(full_mac.VerifyMac("wrong_prefix", "data"),
              StatusIs(absl::StatusCode::kInvalidArgument,
                       HasSubstr("output prefix mismatch")));
  EXPECT_THAT(full_mac.ComputeMac("data"),
              StatusIs(absl::StatusCode::kInternal, HasSubstr("failing")));
  EXPECT_THAT(full_mac.VerifyMac(absl::StrCat(prefix, "raw_tag"), "data"),
              StatusIs(absl::StatusCode::kInternal, HasSubstr("failing")));
}

using FullMacAdapterHmacTest = TestWithParam<HmacTestVector>;

TEST_P(FullMacAdapterHmacTest, ComputeAndVerifyMac) {
  if (IsFipsModeEnabled() && !IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Test is skipped if kOnlyUseFips is set, but BoringCrypto "
                    "is not available.";
  }
  const HmacTestVector& test_vector = GetParam();
  absl::StatusOr<std::unique_ptr<Mac>> raw_mac = CreateRawHmac(test_vector.key);
  ASSERT_THAT(raw_mac, IsOk());

  FullMacAdapter full_mac(
      raw_mac->get(), std::string(test_vector.key.GetOutputPrefix()),
      MessageSuffix(test_vector.key.GetParameters().GetVariant()));

  EXPECT_THAT(full_mac.ComputeMac(test_vector.message),
              IsOkAndHolds(Eq(test_vector.tag)));
  EXPECT_THAT(full_mac.VerifyMac(test_vector.tag, test_vector.message),
              IsOk());

  if (test_vector.key.GetParameters().GetVariant() ==
      HmacParameters::Variant::kLegacy) {
    absl::string_view raw_tag = absl::string_view(test_vector.tag)
                                    .substr(test_vector.key.GetOutputPrefix()
                                                .size());
    EXPECT_THAT((*raw_mac)->VerifyMac(raw_tag, test_vector.message),
                StatusIs(absl::StatusCode::kInvalidArgument));
  }
}

TEST_P(FullMacAdapterHmacTest, VerifyModifiedOrTruncatedMacFails) {
  if (IsFipsModeEnabled() && !IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Test is skipped if kOnlyUseFips is set, but BoringCrypto "
                    "is not available.";
  }
  const HmacTestVector& test_vector = GetParam();
  absl::StatusOr<std::unique_ptr<Mac>> raw_mac = CreateRawHmac(test_vector.key);
  ASSERT_THAT(raw_mac, IsOk());

  FullMacAdapter full_mac(
      raw_mac->get(), std::string(test_vector.key.GetOutputPrefix()),
      MessageSuffix(test_vector.key.GetParameters().GetVariant()));

  for (size_t i = 0; i < test_vector.tag.size(); ++i) {
    std::string modified_tag = test_vector.tag;
    modified_tag[i] ^= 0x01;
    EXPECT_THAT(full_mac.VerifyMac(modified_tag, test_vector.message),
                StatusIs(absl::StatusCode::kInvalidArgument));
  }
  for (size_t i = 0; i < test_vector.tag.size(); ++i) {
    EXPECT_THAT(
        full_mac.VerifyMac(absl::string_view(test_vector.tag).substr(0, i),
                           test_vector.message),
        StatusIs(absl::StatusCode::kInvalidArgument));
  }
  std::string extended_tag = test_vector.tag + "x";
  EXPECT_THAT(full_mac.VerifyMac(extended_tag, test_vector.message),
              StatusIs(absl::StatusCode::kInvalidArgument));

  std::string modified_message = test_vector.message + "x";
  EXPECT_THAT(full_mac.VerifyMac(test_vector.tag, modified_message),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

INSTANTIATE_TEST_SUITE_P(FullMacAdapterHmacTests, FullMacAdapterHmacTest,
                         ValuesIn(CreateHmacTestVectors()), HmacTestVectorName);

}  // namespace
}  // namespace internal
}  // namespace tink
}  // namespace crypto
