// Copyright 2017 Google LLC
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

#include "tink/mac/mac_wrapper.h"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/container/flat_hash_map.h"
#include "absl/log/absl_check.h"
#include "absl/status/status.h"
#include "absl/status/status_matchers.h"
#include "absl/status/statusor.h"
#include "absl/strings/str_cat.h"
#include "absl/strings/string_view.h"
#include "tink/crypto_format.h"
#include "tink/insecure_secret_key_access.h"
#include "tink/internal/fips_utils.h"
#include "tink/internal/monitoring.h"
#include "tink/internal/monitoring_client_mocks.h"
#include "tink/internal/primitive_set.h"
#include "tink/internal/registry_impl.h"
#include "tink/mac.h"
#include "tink/mac/failing_mac.h"
#include "tink/mac/hmac_key.h"
#include "tink/mac/hmac_parameters.h"
#include "tink/mac/internal/hmac_test_vectors.h"
#include "tink/mac/subtle/create_hmac_mac.h"
#include "tink/partial_key_access.h"
#include "tink/registry.h"
#include "tink/restricted_data.h"
#include "tink/subtle/common_enums.h"
#include "tink/subtle/hmac_boringssl.h"
#include "tink/util/test_util.h"
#include "proto/tink.pb.h"

namespace crypto {
namespace tink {
namespace {

using ::absl_testing::IsOk;
using ::absl_testing::IsOkAndHolds;
using ::absl_testing::StatusIs;
using ::crypto::tink::internal::PrimitiveSet;
using ::crypto::tink::test::DummyMac;
using ::google::crypto::tink::KeysetInfo;
using ::google::crypto::tink::KeyStatusType;
using ::google::crypto::tink::OutputPrefixType;
using ::testing::_;
using ::testing::ByMove;
using ::testing::Combine;
using ::testing::Eq;
using ::testing::HasSubstr;
using ::testing::IsNull;
using ::testing::NiceMock;
using ::testing::Not;
using ::testing::NotNull;
using ::testing::Return;
using ::testing::StartsWith;
using ::testing::TestParamInfo;
using ::testing::TestWithParam;
using ::testing::Values;
using ::testing::ValuesIn;

enum class PrimitiveMode {
  kLegacy,
  kFull,
  kOnlyFull,
};

absl::string_view PrimitiveModeName(PrimitiveMode mode) {
  switch (mode) {
    case PrimitiveMode::kLegacy:
      return "LegacyPrimitives";
    case PrimitiveMode::kFull:
      return "FullPrimitives";
    case PrimitiveMode::kOnlyFull:
      return "OnlyFullPrimitives";
  }
  return "Unknown";
}

std::string HmacTestVectorName(
    const TestParamInfo<std::tuple<PrimitiveMode, internal::HmacTestVector>>&
        info) {
  const auto& [mode, tv] = info.param;
  const HmacParameters& params = tv.key.GetParameters();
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
  return absl::StrCat(PrimitiveModeName(mode), "_Key", params.KeySizeInBytes(),
                      "_", hash_name, "_Tag",
                      params.CryptographicTagSizeInBytes(), "_", variant_name);
}

absl::StatusOr<OutputPrefixType> ToOutputPrefixType(
    HmacParameters::Variant variant) {
  switch (variant) {
    case HmacParameters::Variant::kTink:
      return OutputPrefixType::TINK;
    case HmacParameters::Variant::kCrunchy:
      return OutputPrefixType::CRUNCHY;
    case HmacParameters::Variant::kLegacy:
      return OutputPrefixType::LEGACY;
    case HmacParameters::Variant::kNoPrefix:
      return OutputPrefixType::RAW;
    default:
      return absl::InvalidArgumentError("Unsupported HMAC variant");
  }
}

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
      return absl::InvalidArgumentError("Unsupported HMAC hash type");
  }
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

KeysetInfo::KeyInfo PopulateKeyInfo(uint32_t key_id,
                                    OutputPrefixType out_prefix_type,
                                    KeyStatusType status) {
  KeysetInfo::KeyInfo key_info;
  key_info.set_output_prefix_type(out_prefix_type);
  key_info.set_key_id(key_id);
  key_info.set_status(status);
  return key_info;
}

// Creates a test keyset info object.
KeysetInfo CreateTestKeysetInfo() {
  KeysetInfo keyset_info;
  *keyset_info.add_key_info() =
      PopulateKeyInfo(/*key_id=*/1234543, OutputPrefixType::TINK,
                      /*status=*/KeyStatusType::ENABLED);
  *keyset_info.add_key_info() =
      PopulateKeyInfo(/*key_id=*/726329, OutputPrefixType::LEGACY,
                      /*status=*/KeyStatusType::ENABLED);
  *keyset_info.add_key_info() =
      PopulateKeyInfo(/*key_id=*/7213743, OutputPrefixType::TINK,
                      /*status=*/KeyStatusType::ENABLED);
  return keyset_info;
}

std::unique_ptr<Mac> MakeFullDummyMac(absl::string_view name,
                                      const KeysetInfo::KeyInfo& key_info) {
  absl::StatusOr<std::string> output_prefix =
      CryptoFormat::GetOutputPrefix(key_info);
  ABSL_CHECK_OK(output_prefix);
  absl::string_view message_suffix =
      key_info.output_prefix_type() == OutputPrefixType::LEGACY
          ? absl::string_view("\0", 1)
          : "";
  return std::make_unique<DummyMac>(name, *output_prefix, message_suffix);
}

class MacSetWrapperTest : public TestWithParam<bool> {
 public:
  bool UseFullPrimitives() const { return GetParam(); }

  void AddPrimitive(absl::string_view name, const KeysetInfo::KeyInfo& key_info,
                    PrimitiveSet<Mac>::Builder& builder) {
    if (UseFullPrimitives()) {
      builder.AddPrimitive(CreateAlwaysFailingMac("raw"),
                           MakeFullDummyMac(name, key_info), key_info);
    } else {
      builder.AddPrimitive(std::make_unique<DummyMac>(name), key_info);
    }
  }

  void AddPrimaryPrimitive(absl::string_view name,
                           const KeysetInfo::KeyInfo& key_info,
                           PrimitiveSet<Mac>::Builder& builder) {
    if (UseFullPrimitives()) {
      builder.AddPrimaryPrimitive(CreateAlwaysFailingMac("raw"),
                                  MakeFullDummyMac(name, key_info), key_info);
    } else {
      builder.AddPrimaryPrimitive(std::make_unique<DummyMac>(name), key_info);
    }
  }
};

INSTANTIATE_TEST_SUITE_P(MacSetWrapperTest, MacSetWrapperTest,
                         Values(false, true),
                         [](const TestParamInfo<bool>& info) {
                           return info.param ? "FullPrimitives"
                                             : "LegacyPrimitives";
                         });

TEST_P(MacSetWrapperTest, WrapNullptr) {
  absl::StatusOr<std::unique_ptr<Mac>> mac_result = MacWrapper().Wrap(nullptr);
  EXPECT_THAT(mac_result,
              StatusIs(absl::StatusCode::kInternal, HasSubstr("non-NULL")));
}

TEST_P(MacSetWrapperTest, WrapEmpty) {
  auto mac_set = std::make_unique<PrimitiveSet<Mac>>();
  absl::StatusOr<std::unique_ptr<Mac>> mac_result =
      MacWrapper().Wrap(std::move(mac_set));
  EXPECT_THAT(mac_result, StatusIs(absl::StatusCode::kInvalidArgument,
                                   HasSubstr("no primary")));
}

TEST_P(MacSetWrapperTest, Basic) {
  KeysetInfo keyset_info = CreateTestKeysetInfo();

  std::string mac_name_0 = "mac0";
  std::string mac_name_1 = "mac1";
  std::string mac_name_2 = "mac2";
  PrimitiveSet<Mac>::Builder mac_set_builder;
  AddPrimitive(mac_name_0, keyset_info.key_info(0), mac_set_builder);
  AddPrimitive(mac_name_1, keyset_info.key_info(1), mac_set_builder);
  AddPrimaryPrimitive(mac_name_2, keyset_info.key_info(2), mac_set_builder);
  absl::StatusOr<PrimitiveSet<Mac>> mac_set =
      std::move(mac_set_builder).Build();
  ASSERT_THAT(mac_set, IsOk());

  // Wrap mac_set and test the resulting Mac.
  absl::StatusOr<std::unique_ptr<Mac>> mac = MacWrapper().Wrap(
      std::make_unique<PrimitiveSet<Mac>>(*std::move(mac_set)));
  ASSERT_THAT(mac, IsOk());
  std::string data = "some_data_for_mac";

  absl::StatusOr<std::string> primary_prefix =
      CryptoFormat::GetOutputPrefix(keyset_info.key_info(2));
  ASSERT_THAT(primary_prefix, IsOk());

  absl::StatusOr<std::string> mac_value = (*mac)->ComputeMac(data);
  ASSERT_THAT(mac_value, IsOk());
  EXPECT_THAT(*mac_value, StartsWith(*primary_prefix));
  EXPECT_THAT(*mac_value, HasSubstr(mac_name_2));

  EXPECT_THAT((*mac)->VerifyMac(*mac_value, data), IsOk());

  EXPECT_THAT((*mac)->VerifyMac("some bad mac", data),
              StatusIs(absl::StatusCode::kInvalidArgument,
                       HasSubstr("verification failed")));
}

TEST_P(MacSetWrapperTest, VerifyNonPrimary) {
  KeysetInfo keyset_info = CreateTestKeysetInfo();
  constexpr absl::string_view kData = "some_data_for_mac";

  absl::StatusOr<std::string> tag_0 =
      MakeFullDummyMac("mac0", keyset_info.key_info(0))->ComputeMac(kData);
  ASSERT_THAT(tag_0, IsOk());
  absl::StatusOr<std::string> tag_1 =
      MakeFullDummyMac("mac1", keyset_info.key_info(1))->ComputeMac(kData);
  ASSERT_THAT(tag_1, IsOk());

  PrimitiveSet<Mac>::Builder mac_set_builder;
  AddPrimitive("mac0", keyset_info.key_info(0), mac_set_builder);
  AddPrimitive("mac1", keyset_info.key_info(1), mac_set_builder);
  AddPrimaryPrimitive("mac2", keyset_info.key_info(2), mac_set_builder);
  absl::StatusOr<PrimitiveSet<Mac>> mac_set =
      std::move(mac_set_builder).Build();
  ASSERT_THAT(mac_set, IsOk());

  absl::StatusOr<std::unique_ptr<Mac>> mac = MacWrapper().Wrap(
      std::make_unique<PrimitiveSet<Mac>>(*std::move(mac_set)));
  ASSERT_THAT(mac, IsOk());

  EXPECT_THAT((*mac)->VerifyMac(*tag_0, kData), IsOk());
  EXPECT_THAT((*mac)->VerifyMac(*tag_1, kData), IsOk());
}

TEST_P(MacSetWrapperTest, LegacyAuthentication) {
  // Prepare a set for the wrapper.
  KeysetInfo::KeyInfo key_info = PopulateKeyInfo(
      /*key_id=*/1234543, OutputPrefixType::LEGACY, KeyStatusType::ENABLED);
  std::string mac_name = "SomeLegacyMac";

  PrimitiveSet<Mac>::Builder mac_set_builder;
  AddPrimaryPrimitive(mac_name, key_info, mac_set_builder);
  absl::StatusOr<PrimitiveSet<Mac>> mac_set =
      std::move(mac_set_builder).Build();
  ASSERT_THAT(mac_set, IsOk());

  // Wrap mac_set and test the resulting Mac.
  absl::StatusOr<std::unique_ptr<Mac>> mac = MacWrapper().Wrap(
      std::make_unique<PrimitiveSet<Mac>>(*std::move(mac_set)));
  ASSERT_THAT(mac, IsOk());
  std::string data = "Some data to authenticate";

  // Compute and verify MAC via wrapper.
  absl::StatusOr<std::string> mac_value = (*mac)->ComputeMac(data);
  ASSERT_THAT(mac_value, IsOk());
  EXPECT_THAT(*mac_value, HasSubstr(mac_name));
  EXPECT_THAT((*mac)->VerifyMac(*mac_value, data), IsOk());

  // Try verifying on raw Mac-primitive using original data.
  DummyMac raw_mac(mac_name);
  std::string raw_mac_value =
      mac_value->substr(CryptoFormat::kNonRawPrefixSize);
  EXPECT_THAT(raw_mac.VerifyMac(raw_mac_value, data),
              StatusIs(absl::StatusCode::kInvalidArgument));

  // Verify on raw Mac-primitive using legacy-formatted data.
  std::string legacy_data = data;
  legacy_data.append(1, CryptoFormat::kLegacyStartByte);
  EXPECT_THAT(raw_mac.VerifyMac(raw_mac_value, legacy_data), IsOk());
}

TEST_P(MacSetWrapperTest, VerifyAllPrefixTypes) {
  KeysetInfo keyset_info;
  *keyset_info.add_key_info() =
      PopulateKeyInfo(/*key_id=*/1234543, OutputPrefixType::TINK,
                      /*status=*/KeyStatusType::ENABLED);
  *keyset_info.add_key_info() =
      PopulateKeyInfo(/*key_id=*/726329, OutputPrefixType::LEGACY,
                      /*status=*/KeyStatusType::ENABLED);
  *keyset_info.add_key_info() =
      PopulateKeyInfo(/*key_id=*/918273, OutputPrefixType::CRUNCHY,
                      /*status=*/KeyStatusType::ENABLED);
  *keyset_info.add_key_info() =
      PopulateKeyInfo(/*key_id=*/7213743, OutputPrefixType::RAW,
                      /*status=*/KeyStatusType::ENABLED);

  PrimitiveSet<Mac>::Builder mac_set_builder;
  AddPrimitive("mac0", keyset_info.key_info(0), mac_set_builder);
  AddPrimitive("mac1", keyset_info.key_info(1), mac_set_builder);
  AddPrimitive("mac2", keyset_info.key_info(2), mac_set_builder);
  AddPrimaryPrimitive("mac3", keyset_info.key_info(3), mac_set_builder);
  absl::StatusOr<PrimitiveSet<Mac>> mac_set =
      std::move(mac_set_builder).Build();
  ASSERT_THAT(mac_set, IsOk());

  absl::StatusOr<std::unique_ptr<Mac>> mac = MacWrapper().Wrap(
      std::make_unique<PrimitiveSet<Mac>>(*std::move(mac_set)));
  ASSERT_THAT(mac, IsOk());

  constexpr absl::string_view kData = "some_data_for_mac";
  for (int i = 0; i < 4; ++i) {
    SCOPED_TRACE(absl::StrCat("i = ", i));
    absl::StatusOr<std::string> tag =
        MakeFullDummyMac(absl::StrCat("mac", i), keyset_info.key_info(i))
            ->ComputeMac(kData);
    ASSERT_THAT(tag, IsOk());
    EXPECT_THAT((*mac)->VerifyMac(*tag, kData), IsOk());
    EXPECT_THAT((*mac)->VerifyMac(*tag, "wrong_data"),
                StatusIs(absl::StatusCode::kInvalidArgument));
  }
  EXPECT_THAT((*mac)->VerifyMac("some bad mac", kData),
              StatusIs(absl::StatusCode::kInvalidArgument,
                       HasSubstr("verification failed")));
}

// Produces a mac which starts in the same way as a legacy non-raw signature.
class TryBreakLegacyMac : public Mac {
 public:
  absl::StatusOr<std::string> ComputeMac(
      absl::string_view data) const override {
    return absl::StrCat(std::string("\x00", 1), "\xff\xff\xff\xff", data);
  }

  absl::Status VerifyMac(absl::string_view mac,
                         absl::string_view data) const override {
    absl::StatusOr<std::string> expected_mac = ComputeMac(data);
    if (!expected_mac.ok()) {
      return expected_mac.status();
    }
    if (mac != *expected_mac) {
      return absl::InvalidArgumentError("Wrong mac");
    }
    return absl::OkStatus();
  }
};

// Checks that a raw tag can be verified after a legacy tag is verified with
// the same output prefix. (To prevent regression of b/173013224).
TEST_P(MacSetWrapperTest, VerifyRawAfterLegacy) {
  PrimitiveSet<Mac>::Builder mac_set_builder;

  KeysetInfo::KeyInfo key_info_0 = PopulateKeyInfo(
      /*key_id=*/1234, OutputPrefixType::RAW, KeyStatusType::ENABLED);
  if (UseFullPrimitives()) {
    mac_set_builder.AddPrimitive(CreateAlwaysFailingMac("raw"),
                                 std::make_unique<TryBreakLegacyMac>(),
                                 key_info_0);
  } else {
    mac_set_builder.AddPrimitive(std::make_unique<TryBreakLegacyMac>(),
                                 key_info_0);
  }

  KeysetInfo::KeyInfo key_info_1 = PopulateKeyInfo(
      /*key_id=*/0xffffffff, OutputPrefixType::LEGACY, KeyStatusType::ENABLED);
  AddPrimaryPrimitive("", key_info_1, mac_set_builder);

  absl::StatusOr<PrimitiveSet<Mac>> mac_set =
      std::move(mac_set_builder).Build();
  ASSERT_THAT(mac_set, IsOk());

  // Wrap mac_set and test the resulting Mac.
  absl::StatusOr<std::unique_ptr<Mac>> wrapped_mac = MacWrapper().Wrap(
      std::make_unique<PrimitiveSet<Mac>>(*std::move(mac_set)));
  ASSERT_THAT(wrapped_mac, IsOk());

  std::string data = "some data";
  absl::StatusOr<std::string> mac_tag = TryBreakLegacyMac().ComputeMac(data);
  ASSERT_THAT(mac_tag, IsOk());
  EXPECT_THAT((*wrapped_mac)->VerifyMac(*mac_tag, data), IsOk());
}

TEST_P(MacSetWrapperTest, ComputeAndVerifyRawKeys) {
  KeysetInfo keyset_info;
  *keyset_info.add_key_info() = PopulateKeyInfo(
      /*key_id=*/1234543, OutputPrefixType::TINK, KeyStatusType::ENABLED);
  *keyset_info.add_key_info() = PopulateKeyInfo(
      /*key_id=*/726329, OutputPrefixType::RAW, KeyStatusType::ENABLED);
  *keyset_info.add_key_info() = PopulateKeyInfo(
      /*key_id=*/7213743, OutputPrefixType::RAW, KeyStatusType::ENABLED);

  PrimitiveSet<Mac>::Builder mac_set_builder;
  AddPrimitive("mac0", keyset_info.key_info(0), mac_set_builder);
  AddPrimitive("mac1", keyset_info.key_info(1), mac_set_builder);
  AddPrimaryPrimitive("mac2", keyset_info.key_info(2), mac_set_builder);
  absl::StatusOr<PrimitiveSet<Mac>> mac_set =
      std::move(mac_set_builder).Build();
  ASSERT_THAT(mac_set, IsOk());

  absl::StatusOr<std::unique_ptr<Mac>> mac = MacWrapper().Wrap(
      std::make_unique<PrimitiveSet<Mac>>(*std::move(mac_set)));
  ASSERT_THAT(mac, IsOk());

  absl::StatusOr<std::string> primary_tag =
      (*mac)->ComputeMac("data_primary");
  ASSERT_THAT(primary_tag, IsOk());
  EXPECT_THAT((*mac)->VerifyMac(*primary_tag, "data_primary"), IsOk());

  absl::StatusOr<std::string> non_primary_raw_tag =
      DummyMac("mac1").ComputeMac("data_raw");
  ASSERT_THAT(non_primary_raw_tag, IsOk());
  EXPECT_THAT((*mac)->VerifyMac(*non_primary_raw_tag, "data_raw"), IsOk());

  EXPECT_THAT((*mac)->VerifyMac("some bad mac", "data_raw"),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST_P(MacSetWrapperTest, MixedFullAndLegacyPrimitives) {
  KeysetInfo keyset_info = CreateTestKeysetInfo();

  PrimitiveSet<Mac>::Builder mac_set_builder;
  // Key 0: full primitive (raw primitive fails to ensure unused).
  mac_set_builder.AddPrimitive(
      CreateAlwaysFailingMac("raw"),
      MakeFullDummyMac("mac0", keyset_info.key_info(0)),
      keyset_info.key_info(0));
  // Key 1: legacy raw primitive only.
  mac_set_builder.AddPrimitive(std::make_unique<DummyMac>("mac1"),
                               keyset_info.key_info(1));
  // Key 2 (primary): full or legacy according to test parameter.
  AddPrimaryPrimitive("mac2", keyset_info.key_info(2), mac_set_builder);

  absl::StatusOr<PrimitiveSet<Mac>> mac_set =
      std::move(mac_set_builder).Build();
  ASSERT_THAT(mac_set, IsOk());

  absl::StatusOr<std::unique_ptr<Mac>> mac = MacWrapper().Wrap(
      std::make_unique<PrimitiveSet<Mac>>(*std::move(mac_set)));
  ASSERT_THAT(mac, IsOk());

  absl::StatusOr<std::string> tag_2 = (*mac)->ComputeMac("data2");
  ASSERT_THAT(tag_2, IsOk());
  EXPECT_THAT((*mac)->VerifyMac(*tag_2, "data2"), IsOk());

  absl::StatusOr<std::string> tag_0 =
      MakeFullDummyMac("mac0", keyset_info.key_info(0))->ComputeMac("data0");
  ASSERT_THAT(tag_0, IsOk());
  EXPECT_THAT((*mac)->VerifyMac(*tag_0, "data0"), IsOk());

  absl::StatusOr<std::string> tag_1 =
      MakeFullDummyMac("mac1", keyset_info.key_info(1))->ComputeMac("data1");
  ASSERT_THAT(tag_1, IsOk());
  EXPECT_THAT((*mac)->VerifyMac(*tag_1, "data1"), IsOk());
}

TEST_P(MacSetWrapperTest, WrapFailsWhenPrimaryHasNoPrimitiveOrFullPrimitive) {
  KeysetInfo::KeyInfo key_info = PopulateKeyInfo(
      /*key_id=*/1234543, OutputPrefixType::TINK, KeyStatusType::ENABLED);
  PrimitiveSet<Mac>::Builder mac_set_builder;
  AddPrimaryPrimitive("mac0", key_info, mac_set_builder);
  absl::StatusOr<PrimitiveSet<Mac>> built_set =
      std::move(mac_set_builder).Build();
  ASSERT_THAT(built_set, IsOk());
  auto mac_set = std::make_unique<PrimitiveSet<Mac>>(*std::move(built_set));
  mac_set->get_all()[0]->ReleasePrimitive();
  if (UseFullPrimitives()) {
    mac_set->get_all()[0]->ReleaseFullPrimitive();
  }

  EXPECT_THAT(MacWrapper().Wrap(std::move(mac_set)),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST_P(MacSetWrapperTest,
       WrapFailsWhenNonPrimaryHasNoPrimitiveOrFullPrimitive) {
  KeysetInfo keyset_info = CreateTestKeysetInfo();
  PrimitiveSet<Mac>::Builder mac_set_builder;
  AddPrimaryPrimitive("mac0", keyset_info.key_info(0), mac_set_builder);
  AddPrimitive("mac1", keyset_info.key_info(1), mac_set_builder);
  absl::StatusOr<PrimitiveSet<Mac>> built_set =
      std::move(mac_set_builder).Build();
  ASSERT_THAT(built_set, IsOk());
  auto mac_set = std::make_unique<PrimitiveSet<Mac>>(*std::move(built_set));
  mac_set->get_all_in_keyset_order()[1]->ReleasePrimitive();
  if (UseFullPrimitives()) {
    mac_set->get_all_in_keyset_order()[1]->ReleaseFullPrimitive();
  }

  EXPECT_THAT(MacWrapper().Wrap(std::move(mac_set)),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST(MacWrapperTest, WrapSucceedsWithOnlyFullPrimitives) {
  KeysetInfo keyset_info = CreateTestKeysetInfo();
  absl::StatusOr<PrimitiveSet<Mac>> built_set =
      PrimitiveSet<Mac>::Builder()
          .AddPrimitive(/*primitive=*/nullptr,
                        MakeFullDummyMac("mac0", keyset_info.key_info(0)),
                        keyset_info.key_info(0))
          .AddPrimaryPrimitive(
              /*primitive=*/nullptr,
              MakeFullDummyMac("mac1", keyset_info.key_info(1)),
              keyset_info.key_info(1))
          .Build();
  ASSERT_THAT(built_set, IsOk());

  absl::StatusOr<std::unique_ptr<Mac>> mac = MacWrapper().Wrap(
      std::make_unique<PrimitiveSet<Mac>>(*std::move(built_set)));
  ASSERT_THAT(mac, IsOk());

  absl::StatusOr<std::string> tag_1 = (*mac)->ComputeMac("data1");
  ASSERT_THAT(tag_1, IsOk());
  EXPECT_THAT((*mac)->VerifyMac(*tag_1, "data1"), IsOk());

  absl::StatusOr<std::string> tag_0 =
      MakeFullDummyMac("mac0", keyset_info.key_info(0))->ComputeMac("data0");
  ASSERT_THAT(tag_0, IsOk());
  EXPECT_THAT((*mac)->VerifyMac(*tag_0, "data0"), IsOk());
}

using MacSetWrapperHmacTest =
    TestWithParam<std::tuple<PrimitiveMode, internal::HmacTestVector>>;

TEST_P(MacSetWrapperHmacTest, ComputeAndVerifyMac) {
  if (internal::IsFipsModeEnabled() && !internal::IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Test is skipped if kOnlyUseFips is set, but BoringCrypto "
                    "is not available.";
  }
  const auto& [mode, tv] = GetParam();
  absl::StatusOr<OutputPrefixType> prefix_type =
      ToOutputPrefixType(tv.key.GetParameters().GetVariant());
  ASSERT_THAT(prefix_type, IsOk());
  KeysetInfo::KeyInfo key_info = PopulateKeyInfo(
      tv.key.GetIdRequirement().value_or(1000), *prefix_type,
      KeyStatusType::ENABLED);

  PrimitiveSet<Mac>::Builder mac_set_builder;
  switch (mode) {
    case PrimitiveMode::kLegacy: {
      absl::StatusOr<std::unique_ptr<Mac>> raw_mac = CreateRawHmac(tv.key);
      ASSERT_THAT(raw_mac, IsOk());
      mac_set_builder.AddPrimaryPrimitive(*std::move(raw_mac), key_info);
      break;
    }
    case PrimitiveMode::kFull: {
      absl::StatusOr<std::unique_ptr<Mac>> full_mac =
          subtle::CreateHmacMac(tv.key);
      ASSERT_THAT(full_mac, IsOk());
      mac_set_builder.AddPrimaryPrimitive(CreateAlwaysFailingMac("raw"),
                                          *std::move(full_mac), key_info);
      break;
    }
    case PrimitiveMode::kOnlyFull: {
      absl::StatusOr<std::unique_ptr<Mac>> full_mac =
          subtle::CreateHmacMac(tv.key);
      ASSERT_THAT(full_mac, IsOk());
      mac_set_builder.AddPrimaryPrimitive(
          /*primitive=*/nullptr, *std::move(full_mac), key_info);
      break;
    }
  }

  absl::StatusOr<PrimitiveSet<Mac>> mac_set =
      std::move(mac_set_builder).Build();
  ASSERT_THAT(mac_set, IsOk());
  absl::StatusOr<std::unique_ptr<Mac>> mac = MacWrapper().Wrap(
      std::make_unique<PrimitiveSet<Mac>>(*std::move(mac_set)));
  ASSERT_THAT(mac, IsOk());

  EXPECT_THAT((*mac)->ComputeMac(tv.message), IsOkAndHolds(Eq(tv.tag)));
  EXPECT_THAT((*mac)->VerifyMac(tv.tag, tv.message), IsOk());
  EXPECT_THAT((*mac)->VerifyMac(tv.tag, tv.message + "x"),
              StatusIs(absl::StatusCode::kInvalidArgument));
  for (size_t j = 0; j < tv.tag.size(); ++j) {
    SCOPED_TRACE(absl::StrCat("j = ", j));
    std::string modified_tag = tv.tag;
    modified_tag[j] ^= 0x01;
    EXPECT_THAT((*mac)->VerifyMac(modified_tag, tv.message),
                StatusIs(absl::StatusCode::kInvalidArgument));
  }
}

INSTANTIATE_TEST_SUITE_P(
    MacSetWrapperHmacTests, MacSetWrapperHmacTest,
    Combine(Values(PrimitiveMode::kLegacy, PrimitiveMode::kFull,
                   PrimitiveMode::kOnlyFull),
            ValuesIn(internal::CreateHmacTestVectors())),
    HmacTestVectorName);

TEST_P(MacSetWrapperTest, VerifyHmacTestVectors) {
  if (internal::IsFipsModeEnabled() && !internal::IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Test is skipped if kOnlyUseFips is set, but BoringCrypto "
                    "is not available.";
  }
  const std::vector<internal::HmacTestVector>& test_vectors =
      internal::CreateHmacTestVectors();
  PrimitiveSet<Mac>::Builder mac_set_builder;
  for (size_t i = 0; i < test_vectors.size(); ++i) {
    SCOPED_TRACE(absl::StrCat("i = ", i));
    const internal::HmacTestVector& tv = test_vectors[i];
    absl::StatusOr<OutputPrefixType> prefix_type =
        ToOutputPrefixType(tv.key.GetParameters().GetVariant());
    ASSERT_THAT(prefix_type, IsOk());
    KeysetInfo::KeyInfo key_info = PopulateKeyInfo(
        tv.key.GetIdRequirement().value_or(1000 + i), *prefix_type,
        KeyStatusType::ENABLED);
    absl::StatusOr<std::unique_ptr<Mac>> primitive =
        UseFullPrimitives() ? subtle::CreateHmacMac(tv.key)
                            : CreateRawHmac(tv.key);
    ASSERT_THAT(primitive, IsOk());
    if (UseFullPrimitives()) {
      if (i == 0) {
        mac_set_builder.AddPrimaryPrimitive(CreateAlwaysFailingMac("raw"),
                                            *std::move(primitive), key_info);
      } else {
        mac_set_builder.AddPrimitive(CreateAlwaysFailingMac("raw"),
                                     *std::move(primitive), key_info);
      }
    } else {
      if (i == 0) {
        mac_set_builder.AddPrimaryPrimitive(*std::move(primitive), key_info);
      } else {
        mac_set_builder.AddPrimitive(*std::move(primitive), key_info);
      }
    }
  }

  absl::StatusOr<PrimitiveSet<Mac>> mac_set =
      std::move(mac_set_builder).Build();
  ASSERT_THAT(mac_set, IsOk());
  absl::StatusOr<std::unique_ptr<Mac>> mac = MacWrapper().Wrap(
      std::make_unique<PrimitiveSet<Mac>>(*std::move(mac_set)));
  ASSERT_THAT(mac, IsOk());

  for (size_t i = 0; i < test_vectors.size(); ++i) {
    SCOPED_TRACE(absl::StrCat("i = ", i));
    const internal::HmacTestVector& tv = test_vectors[i];
    EXPECT_THAT((*mac)->VerifyMac(tv.tag, tv.message), IsOk());
    for (size_t j = 0; j < tv.tag.size(); ++j) {
      SCOPED_TRACE(absl::StrCat("j = ", j));
      std::string modified_tag = tv.tag;
      modified_tag[j] ^= 0x01;
      EXPECT_THAT((*mac)->VerifyMac(modified_tag, tv.message),
                  StatusIs(absl::StatusCode::kInvalidArgument));
    }
    for (size_t j = 0; j < tv.tag.size(); ++j) {
      SCOPED_TRACE(absl::StrCat("truncated_len = ", j));
      EXPECT_THAT(
          (*mac)->VerifyMac(absl::string_view(tv.tag).substr(0, j), tv.message),
          StatusIs(absl::StatusCode::kInvalidArgument));
    }
    EXPECT_THAT((*mac)->VerifyMac(tv.tag + "x", tv.message),
                StatusIs(absl::StatusCode::kInvalidArgument));
    EXPECT_THAT((*mac)->VerifyMac(tv.tag, tv.message + "x"),
                StatusIs(absl::StatusCode::kInvalidArgument));
  }
}

TEST(MacWrapperTest, VerifyMixedFullAndLegacyHmacTestVectors) {
  if (internal::IsFipsModeEnabled() && !internal::IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Test is skipped if kOnlyUseFips is set, but BoringCrypto "
                    "is not available.";
  }
  const std::vector<internal::HmacTestVector>& test_vectors =
      internal::CreateHmacTestVectors();
  PrimitiveSet<Mac>::Builder mac_set_builder;
  for (size_t i = 0; i < test_vectors.size(); ++i) {
    SCOPED_TRACE(absl::StrCat("i = ", i));
    const internal::HmacTestVector& tv = test_vectors[i];
    absl::StatusOr<OutputPrefixType> prefix_type =
        ToOutputPrefixType(tv.key.GetParameters().GetVariant());
    ASSERT_THAT(prefix_type, IsOk());
    KeysetInfo::KeyInfo key_info = PopulateKeyInfo(
        tv.key.GetIdRequirement().value_or(1000 + i), *prefix_type,
        KeyStatusType::ENABLED);
    // Use full primitives for SHA1/SHA256 and legacy raw primitives for
    // SHA384/SHA512 so every colliding prefix bucket mixes both representations.
    HmacParameters::HashType hash_type = tv.key.GetParameters().GetHashType();
    bool use_full = hash_type == HmacParameters::HashType::kSha1 ||
                    hash_type == HmacParameters::HashType::kSha256;
    absl::StatusOr<std::unique_ptr<Mac>> primitive =
        use_full ? subtle::CreateHmacMac(tv.key) : CreateRawHmac(tv.key);
    ASSERT_THAT(primitive, IsOk());
    if (use_full) {
      if (i == 0) {
        mac_set_builder.AddPrimaryPrimitive(CreateAlwaysFailingMac("raw"),
                                            *std::move(primitive), key_info);
      } else {
        mac_set_builder.AddPrimitive(CreateAlwaysFailingMac("raw"),
                                     *std::move(primitive), key_info);
      }
    } else {
      if (i == 0) {
        mac_set_builder.AddPrimaryPrimitive(*std::move(primitive), key_info);
      } else {
        mac_set_builder.AddPrimitive(*std::move(primitive), key_info);
      }
    }
  }

  absl::StatusOr<PrimitiveSet<Mac>> mac_set =
      std::move(mac_set_builder).Build();
  ASSERT_THAT(mac_set, IsOk());
  absl::StatusOr<std::unique_ptr<Mac>> mac = MacWrapper().Wrap(
      std::make_unique<PrimitiveSet<Mac>>(*std::move(mac_set)));
  ASSERT_THAT(mac, IsOk());

  for (size_t i = 0; i < test_vectors.size(); ++i) {
    SCOPED_TRACE(absl::StrCat("i = ", i));
    const internal::HmacTestVector& tv = test_vectors[i];
    EXPECT_THAT((*mac)->VerifyMac(tv.tag, tv.message), IsOk());
    EXPECT_THAT((*mac)->VerifyMac(tv.tag, tv.message + "x"),
                StatusIs(absl::StatusCode::kInvalidArgument));
  }
}

// Tests for the monitoring behavior.
class MacSetWrapperWithMonitoringTest : public MacSetWrapperTest {
 protected:
  // Perform some common initialization: reset the global registry, set expected
  // calls for the mock monitoring factory and the returned clients.
  void SetUp() override {
    Registry::Reset();

    // Setup mocks for catching Monitoring calls.
    auto monitoring_client_factory =
        std::make_unique<internal::MockMonitoringClientFactory>();
    auto compute_monitoring_client =
        std::make_unique<NiceMock<internal::MockMonitoringClient>>();
    compute_monitoring_client_ = compute_monitoring_client.get();
    auto verify_monitoring_client =
        std::make_unique<NiceMock<internal::MockMonitoringClient>>();
    verify_monitoring_client_ = verify_monitoring_client.get();

    // Monitoring tests expect that the client factory will create the
    // corresponding internal::MockMonitoringClients.
    EXPECT_CALL(*monitoring_client_factory, New(_))
        .WillOnce(Return(
            ByMove(absl::StatusOr<std::unique_ptr<internal::MonitoringClient>>(
                std::move(compute_monitoring_client)))))
        .WillOnce(Return(
            ByMove(absl::StatusOr<std::unique_ptr<internal::MonitoringClient>>(
                std::move(verify_monitoring_client)))));

    ASSERT_THAT(internal::RegistryImpl::GlobalInstance()
                    .RegisterMonitoringClientFactory(
                        std::move(monitoring_client_factory)),
                IsOk());
    ASSERT_THAT(
        internal::RegistryImpl::GlobalInstance().GetMonitoringClientFactory(),
        Not(IsNull()));
  }

  // Cleanup the registry to avoid mock leaks.
  ~MacSetWrapperWithMonitoringTest() override { Registry::Reset(); }

  internal::MockMonitoringClient* compute_monitoring_client_;
  internal::MockMonitoringClient* verify_monitoring_client_;
};

INSTANTIATE_TEST_SUITE_P(MacSetWrapperWithMonitoringTest,
                         MacSetWrapperWithMonitoringTest, Values(false, true),
                         [](const TestParamInfo<bool>& info) {
                           return info.param ? "FullPrimitives"
                                             : "LegacyPrimitives";
                         });

// Tests that successful ComputeMac operations are logged.
TEST_P(MacSetWrapperWithMonitoringTest,
       WrapKeysetWithMonitoringComputeSuccess) {
  // Create a primitive set and fill it with some entries
  KeysetInfo keyset_info = CreateTestKeysetInfo();
  const absl::flat_hash_map<std::string, std::string> annotations = {
      {"key1", "value1"}, {"key2", "value2"}, {"key3", "value3"}};
  PrimitiveSet<Mac>::Builder mac_set_builder;
  mac_set_builder.AddAnnotations(annotations);
  AddPrimitive("mac0", keyset_info.key_info(0), mac_set_builder);
  AddPrimitive("mac1", keyset_info.key_info(1), mac_set_builder);
  // Set the last as primary.
  AddPrimaryPrimitive("mac2", keyset_info.key_info(2), mac_set_builder);
  absl::StatusOr<PrimitiveSet<Mac>> mac_primitive_set =
      std::move(mac_set_builder).Build();
  ASSERT_THAT(mac_primitive_set, IsOk());
  // Record the ID of the primary key.
  const uint32_t primary_key_id = keyset_info.key_info(2).key_id();

  // Create a MAC and compute an authentication tag
  absl::StatusOr<std::unique_ptr<Mac>> mac = MacWrapper().Wrap(
      std::make_unique<PrimitiveSet<Mac>>(*std::move(mac_primitive_set)));
  ASSERT_THAT(mac, IsOkAndHolds(NotNull()));

  constexpr absl::string_view message = "This is some message!";

  // Check that calling ComputeMac triggers a Log() call.
  EXPECT_CALL(*compute_monitoring_client_, Log(primary_key_id, message.size()));
  EXPECT_THAT((*mac)->ComputeMac(message).status(), IsOk());
}

// Test that successful VerifyMac operations are logged.
TEST_P(MacSetWrapperWithMonitoringTest,
       WrapKeysetWithMonitoringVerifySuccess) {
  // Create a primitive set and fill it with some entries
  KeysetInfo keyset_info = CreateTestKeysetInfo();
  const absl::flat_hash_map<std::string, std::string> annotations = {
      {"key1", "value1"}, {"key2", "value2"}, {"key3", "value3"}};
  PrimitiveSet<Mac>::Builder mac_set_builder;
  mac_set_builder.AddAnnotations(annotations);
  AddPrimitive("mac0", keyset_info.key_info(0), mac_set_builder);
  AddPrimitive("mac1", keyset_info.key_info(1), mac_set_builder);
  // Set the last as primary.
  AddPrimaryPrimitive("mac2", keyset_info.key_info(2), mac_set_builder);
  absl::StatusOr<PrimitiveSet<Mac>> mac_primitive_set =
      std::move(mac_set_builder).Build();
  ASSERT_THAT(mac_primitive_set, IsOk());
  // Record the ID of the primary key.
  const uint32_t primary_key_id = keyset_info.key_info(2).key_id();

  // Create a MAC, compute a Mac and verify it.
  absl::StatusOr<std::unique_ptr<Mac>> mac = MacWrapper().Wrap(
      std::make_unique<PrimitiveSet<Mac>>(*std::move(mac_primitive_set)));
  ASSERT_THAT(mac, IsOkAndHolds(NotNull()));

  constexpr absl::string_view message = "This is some message!";

  // Check that calling VerifyMac triggers a Log() call.
  absl::StatusOr<std::string> tag = (*mac)->ComputeMac(message);
  ASSERT_THAT(tag, IsOk());

  // In the log expect the size of the message.
  EXPECT_CALL(*verify_monitoring_client_, Log(primary_key_id, message.size()));
  EXPECT_THAT((*mac)->VerifyMac(*tag, message), IsOk());
}

TEST_P(MacSetWrapperWithMonitoringTest,
       WrapRawKeyWithMonitoringComputeVerifySuccess) {
  KeysetInfo keyset_info;
  *keyset_info.add_key_info() = PopulateKeyInfo(
      /*key_id=*/7213743, OutputPrefixType::RAW, KeyStatusType::ENABLED);
  PrimitiveSet<Mac>::Builder mac_set_builder;
  AddPrimaryPrimitive("mac0", keyset_info.key_info(0), mac_set_builder);
  absl::StatusOr<PrimitiveSet<Mac>> mac_primitive_set =
      std::move(mac_set_builder).Build();
  ASSERT_THAT(mac_primitive_set, IsOk());

  const uint32_t primary_key_id = keyset_info.key_info(0).key_id();
  absl::StatusOr<std::unique_ptr<Mac>> mac = MacWrapper().Wrap(
      std::make_unique<PrimitiveSet<Mac>>(*std::move(mac_primitive_set)));
  ASSERT_THAT(mac, IsOkAndHolds(NotNull()));

  constexpr absl::string_view message = "This is some message!";

  EXPECT_CALL(*compute_monitoring_client_, Log(primary_key_id, message.size()));
  absl::StatusOr<std::string> tag = (*mac)->ComputeMac(message);
  ASSERT_THAT(tag, IsOk());

  EXPECT_CALL(*verify_monitoring_client_, Log(primary_key_id, message.size()));
  EXPECT_THAT((*mac)->VerifyMac(*tag, message), IsOk());
}

TEST_P(MacSetWrapperWithMonitoringTest,
       WrapLegacyPrimaryWithMonitoringComputeVerifySuccess) {
  KeysetInfo keyset_info;
  *keyset_info.add_key_info() = PopulateKeyInfo(
      /*key_id=*/726329, OutputPrefixType::LEGACY, KeyStatusType::ENABLED);
  PrimitiveSet<Mac>::Builder mac_set_builder;
  AddPrimaryPrimitive("mac0", keyset_info.key_info(0), mac_set_builder);
  absl::StatusOr<PrimitiveSet<Mac>> mac_primitive_set =
      std::move(mac_set_builder).Build();
  ASSERT_THAT(mac_primitive_set, IsOk());

  const uint32_t primary_key_id = keyset_info.key_info(0).key_id();
  absl::StatusOr<std::unique_ptr<Mac>> mac = MacWrapper().Wrap(
      std::make_unique<PrimitiveSet<Mac>>(*std::move(mac_primitive_set)));
  ASSERT_THAT(mac, IsOkAndHolds(NotNull()));

  constexpr absl::string_view message = "This is some message!";

  EXPECT_CALL(*compute_monitoring_client_, Log(primary_key_id, message.size()));
  absl::StatusOr<std::string> tag = (*mac)->ComputeMac(message);
  ASSERT_THAT(tag, IsOk());

  EXPECT_CALL(*verify_monitoring_client_, Log(primary_key_id, message.size()));
  EXPECT_THAT((*mac)->VerifyMac(*tag, message), IsOk());
}

TEST_P(MacSetWrapperWithMonitoringTest,
       WrapKeysetWithMonitoringComputeFailures) {
  // Create a primitive set and fill it with some entries.
  KeysetInfo keyset_info = CreateTestKeysetInfo();
  const absl::flat_hash_map<std::string, std::string> annotations = {
      {"key1", "value1"}, {"key2", "value2"}, {"key3", "value3"}};
  PrimitiveSet<Mac>::Builder mac_set_builder;
  mac_set_builder.AddAnnotations(annotations);

  constexpr absl::string_view message = "This is some message!";
  if (UseFullPrimitives()) {
    mac_set_builder.AddPrimaryPrimitive(CreateAlwaysFailingMac("raw"),
                                        CreateAlwaysFailingMac("full"),
                                        keyset_info.key_info(2));
  } else {
    mac_set_builder.AddPrimaryPrimitive(CreateAlwaysFailingMac("raw"),
                                        keyset_info.key_info(2));
  }
  absl::StatusOr<PrimitiveSet<Mac>> mac_primitive_set =
      std::move(mac_set_builder).Build();
  ASSERT_THAT(mac_primitive_set, IsOk());

  // Create a MAC and compute a tag.
  absl::StatusOr<std::unique_ptr<Mac>> mac = MacWrapper().Wrap(
      std::make_unique<PrimitiveSet<Mac>>(*std::move(mac_primitive_set)));
  ASSERT_THAT(mac, IsOkAndHolds(NotNull()));

  // Check that calling ComputeMac triggers a LogFailure() call.
  EXPECT_CALL(*compute_monitoring_client_, LogFailure());
  EXPECT_THAT((*mac)->ComputeMac(message),
              StatusIs(absl::StatusCode::kInternal,
                       HasSubstr(UseFullPrimitives() ? "full" : "raw")));
}

// Test that monitoring logs verify failures correctly.
TEST_P(MacSetWrapperWithMonitoringTest,
       WrapKeysetWithMonitoringVerifyFailures) {
  // Create a primitive set and fill it with some entries.
  KeysetInfo keyset_info = CreateTestKeysetInfo();
  const absl::flat_hash_map<std::string, std::string> annotations = {
      {"key1", "value1"}, {"key2", "value2"}, {"key3", "value3"}};
  PrimitiveSet<Mac>::Builder mac_set_builder;
  mac_set_builder.AddAnnotations(annotations);

  constexpr absl::string_view message = "This is some message!";
  absl::StatusOr<std::string> key_identifier =
      CryptoFormat::GetOutputPrefix(keyset_info.key_info(2));
  ASSERT_THAT(key_identifier, IsOk());
  std::string tag_with_key_id =
      absl::StrCat(*key_identifier, "some invalid tag!");

  if (UseFullPrimitives()) {
    mac_set_builder.AddPrimaryPrimitive(CreateAlwaysFailingMac("raw"),
                                        CreateAlwaysFailingMac("full"),
                                        keyset_info.key_info(2));
  } else {
    mac_set_builder.AddPrimaryPrimitive(CreateAlwaysFailingMac("raw"),
                                        keyset_info.key_info(2));
  }
  absl::StatusOr<PrimitiveSet<Mac>> mac_primitive_set =
      std::move(mac_set_builder).Build();
  ASSERT_THAT(mac_primitive_set, IsOk());

  // Create a MAC and verify a tag.
  absl::StatusOr<std::unique_ptr<Mac>> mac = MacWrapper().Wrap(
      std::make_unique<PrimitiveSet<Mac>>(*std::move(mac_primitive_set)));
  ASSERT_THAT(mac, IsOkAndHolds(NotNull()));

  // Check that calling VerifyMac triggers a LogFailure() call.
  EXPECT_CALL(*verify_monitoring_client_, LogFailure());
  EXPECT_THAT((*mac)->VerifyMac(tag_with_key_id, message),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

}  // namespace
}  // namespace tink
}  // namespace crypto
