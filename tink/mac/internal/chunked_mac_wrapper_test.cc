// Copyright 2022 Google LLC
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

#include "tink/mac/internal/chunked_mac_wrapper.h"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/log/absl_check.h"
#include "absl/status/status.h"
#include "absl/status/status_matchers.h"
#include "absl/status/statusor.h"
#include "absl/strings/str_cat.h"
#include "absl/strings/string_view.h"
#include "tink/chunked_mac.h"
#include "tink/crypto_format.h"
#include "tink/insecure_secret_key_access.h"
#include "tink/internal/fips_utils.h"
#include "tink/internal/primitive_set.h"
#include "tink/mac/aes_cmac_key.h"
#include "tink/mac/aes_cmac_parameters.h"
#include "tink/mac/hmac_key.h"
#include "tink/mac/hmac_parameters.h"
#include "tink/mac/internal/aes_cmac_test_vectors.h"
#include "tink/mac/internal/chunked_mac_impl.h"
#include "tink/mac/internal/hmac_test_vectors.h"
#include "tink/mac/internal/stateful_mac.h"
#include "tink/partial_key_access.h"
#include "tink/restricted_data.h"
#include "tink/secret_data.h"
#include "tink/util/secret_data.h"
#include "proto/aes_cmac.pb.h"
#include "proto/common.pb.h"
#include "proto/hmac.pb.h"
#include "proto/tink.pb.h"

namespace crypto {
namespace tink {
namespace internal {
namespace {

using ::absl_testing::IsOk;
using ::absl_testing::IsOkAndHolds;
using ::absl_testing::StatusIs;
using ::crypto::tink::util::SecretDataFromStringView;
using AesCmacKeyProto = ::google::crypto::tink::AesCmacKey;
using HashTypeProto = ::google::crypto::tink::HashType;
using HmacKeyProto = ::google::crypto::tink::HmacKey;
using ::google::crypto::tink::KeysetInfo;
using ::google::crypto::tink::KeyStatusType;
using ::google::crypto::tink::OutputPrefixType;
using ::testing::HasSubstr;
using ::testing::StrictMock;
using ::testing::TestParamInfo;
using ::testing::TestWithParam;
using ::testing::Values;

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

absl::StatusOr<OutputPrefixType> ToOutputPrefixType(
    AesCmacParameters::Variant variant) {
  switch (variant) {
    case AesCmacParameters::Variant::kTink:
      return OutputPrefixType::TINK;
    case AesCmacParameters::Variant::kCrunchy:
      return OutputPrefixType::CRUNCHY;
    case AesCmacParameters::Variant::kLegacy:
      return OutputPrefixType::LEGACY;
    case AesCmacParameters::Variant::kNoPrefix:
      return OutputPrefixType::RAW;
    default:
      return absl::InvalidArgumentError("Unsupported AES-CMAC variant");
  }
}

absl::StatusOr<HashTypeProto> ToProtoHashType(
    HmacParameters::HashType hash_type) {
  switch (hash_type) {
    case HmacParameters::HashType::kSha1:
      return HashTypeProto::SHA1;
    case HmacParameters::HashType::kSha224:
      return HashTypeProto::SHA224;
    case HmacParameters::HashType::kSha256:
      return HashTypeProto::SHA256;
    case HmacParameters::HashType::kSha384:
      return HashTypeProto::SHA384;
    case HmacParameters::HashType::kSha512:
      return HashTypeProto::SHA512;
    default:
      return absl::InvalidArgumentError("Unsupported HMAC hash type");
  }
}

absl::StatusOr<std::unique_ptr<ChunkedMac>> CreateRawChunkedHmac(
    const HmacKey& key) {
  absl::StatusOr<HashTypeProto> hash_type =
      ToProtoHashType(key.GetParameters().GetHashType());
  if (!hash_type.ok()) {
    return hash_type.status();
  }
  HmacKeyProto key_proto;
  key_proto.mutable_params()->set_hash(*hash_type);
  key_proto.mutable_params()->set_tag_size(
      key.GetParameters().CryptographicTagSizeInBytes());
  key_proto.set_key_value(key.GetKeyBytes(GetPartialKeyAccess())
                              .GetSecret(InsecureSecretKeyAccess::Get()));
  return NewChunkedHmac(key_proto);
}

absl::StatusOr<std::unique_ptr<ChunkedMac>> CreateRawChunkedCmac(
    const AesCmacKey& key) {
  AesCmacKeyProto key_proto;
  key_proto.mutable_params()->set_tag_size(
      key.GetParameters().CryptographicTagSizeInBytes());
  key_proto.set_key_value(key.GetKeyBytes(GetPartialKeyAccess())
                              .GetSecret(InsecureSecretKeyAccess::Get()));
  return NewChunkedCmac(key_proto);
}

class FakeStatefulMac : public StatefulMac {
 public:
  explicit FakeStatefulMac(absl::string_view name) : name_(name) {}

  absl::Status Update(absl::string_view data) override {
    absl::StrAppend(&buffer_, data);
    return absl::OkStatus();
  }

  absl::StatusOr<SecretData> FinalizeAsSecretData() override {
    return SecretDataFromStringView(absl::StrCat(name_, buffer_));
  }

 private:
  const std::string name_;
  std::string buffer_;
};

class FakeStatefulMacFactory : public StatefulMacFactory {
 public:
  explicit FakeStatefulMacFactory(absl::string_view name) : name_(name) {}

  absl::StatusOr<std::unique_ptr<StatefulMac>> Create() const override {
    return std::unique_ptr<StatefulMac>(
        std::make_unique<FakeStatefulMac>(name_));
  }

 private:
  std::string name_;
};

class MockChunkedMac : public ChunkedMac {
 public:
  MOCK_METHOD(absl::StatusOr<std::unique_ptr<ChunkedMacComputation>>,
              CreateComputation, (), (const, override));
  MOCK_METHOD(absl::StatusOr<std::unique_ptr<ChunkedMacVerification>>,
              CreateVerification, (absl::string_view tag), (const, override));
};

std::unique_ptr<ChunkedMac> CreateFakeChunkedMac(absl::string_view name) {
  return std::make_unique<ChunkedMacImpl>(
      std::make_unique<FakeStatefulMacFactory>(name));
}

std::unique_ptr<ChunkedMac> CreateFakeFullChunkedMac(
    absl::string_view name, const KeysetInfo::KeyInfo& key_info) {
  absl::StatusOr<std::string> output_prefix =
      CryptoFormat::GetOutputPrefix(key_info);
  ABSL_CHECK_OK(output_prefix);
  absl::string_view message_suffix =
      key_info.output_prefix_type() == OutputPrefixType::LEGACY
          ? absl::string_view("\0", 1)
          : "";
  return std::make_unique<ChunkedMacImpl>(
      std::make_unique<FakeStatefulMacFactory>(name), *output_prefix,
      message_suffix);
}

KeysetInfo::KeyInfo CreateKeyInfo(uint32_t key_id,
                                  OutputPrefixType output_prefix_type) {
  KeysetInfo::KeyInfo key_info;
  key_info.set_output_prefix_type(output_prefix_type);
  key_info.set_key_id(key_id);
  key_info.set_status(KeyStatusType::ENABLED);
  return key_info;
}

void AddChunkedMacToBuilder(
    std::unique_ptr<ChunkedMac> primitive, bool use_full, bool is_primary,
    const KeysetInfo::KeyInfo& key_info,
    PrimitiveSet<ChunkedMac>::Builder& mac_set_builder) {
  if (use_full) {
    auto failing_raw = std::make_unique<StrictMock<MockChunkedMac>>();
    if (is_primary) {
      mac_set_builder.AddPrimaryPrimitive(std::move(failing_raw),
                                          std::move(primitive), key_info);
    } else {
      mac_set_builder.AddPrimitive(std::move(failing_raw), std::move(primitive),
                                   key_info);
    }
    return;
  }
  if (is_primary) {
    mac_set_builder.AddPrimaryPrimitive(std::move(primitive), key_info);
  } else {
    mac_set_builder.AddPrimitive(std::move(primitive), key_info);
  }
}

TEST(ChunkedMacWrapperTest, WrapNullptr) {
  EXPECT_THAT(ChunkedMacWrapper().Wrap(nullptr),
              StatusIs(absl::StatusCode::kInternal, HasSubstr("non-NULL")));
}

TEST(ChunkedMacWrapperTest, WrapEmpty) {
  auto mac_set = std::make_unique<PrimitiveSet<ChunkedMac>>();
  EXPECT_THAT(ChunkedMacWrapper().Wrap(std::move(mac_set)),
              StatusIs(absl::StatusCode::kInvalidArgument,
                       HasSubstr("no primary")));
}

TEST(ChunkedMacWrapperTest, ComputeMac) {
  PrimitiveSet<ChunkedMac>::Builder mac_set_builder;

  // Add primitives to the primitive set.
  mac_set_builder.AddPrimitive(
      CreateFakeChunkedMac("chunkedmac0:"),
      CreateKeyInfo(/*key_id=*/0x12d66f, OutputPrefixType::TINK));
  mac_set_builder.AddPrimitive(
      CreateFakeChunkedMac("chunkedmac1:"),
      CreateKeyInfo(/*key_id=*/0xb1539, OutputPrefixType::LEGACY));
  mac_set_builder.AddPrimaryPrimitive(
      CreateFakeChunkedMac("chunkedmac2:"),
      CreateKeyInfo(/*key_id=*/0x6e12af, OutputPrefixType::TINK));

  absl::StatusOr<PrimitiveSet<ChunkedMac>> mac_set =
      std::move(mac_set_builder).Build();
  ASSERT_THAT(mac_set, IsOk());

  // Wrap primitive set into a ChunkedMac.
  absl::StatusOr<std::unique_ptr<crypto::tink::ChunkedMac>> chunked_mac =
      ChunkedMacWrapper().Wrap(
          std::make_unique<PrimitiveSet<ChunkedMac>>(*std::move(mac_set)));
  ASSERT_THAT(chunked_mac, IsOk());

  absl::StatusOr<std::unique_ptr<ChunkedMacComputation>> computation =
      (*chunked_mac)->CreateComputation();
  ASSERT_THAT(computation, IsOk());
  ASSERT_THAT((*computation)->Update("inputdata"), IsOk());
  absl::StatusOr<std::string> tag = (*computation)->ComputeMac();
  const std::string output_prefix = std::string("\x01\x00\x6e\x12\xaf", 5);
  const std::string raw_tag = "chunkedmac2:inputdata";
  EXPECT_THAT(tag, IsOkAndHolds(absl::StrCat(output_prefix, raw_tag)));
}

class ChunkedMacSetWrapperVerifyTest : public TestWithParam<bool> {
 public:
  bool UseFullPrimitives() const { return GetParam(); }

  void AddPrimitive(absl::string_view name, const KeysetInfo::KeyInfo& key_info,
                    PrimitiveSet<ChunkedMac>::Builder& builder) {
    if (UseFullPrimitives()) {
      builder.AddPrimitive(std::make_unique<StrictMock<MockChunkedMac>>(),
                           CreateFakeFullChunkedMac(name, key_info), key_info);
    } else {
      builder.AddPrimitive(CreateFakeChunkedMac(name), key_info);
    }
  }

  void AddPrimaryPrimitive(absl::string_view name,
                           const KeysetInfo::KeyInfo& key_info,
                           PrimitiveSet<ChunkedMac>::Builder& builder) {
    if (UseFullPrimitives()) {
      builder.AddPrimaryPrimitive(
          std::make_unique<StrictMock<MockChunkedMac>>(),
          CreateFakeFullChunkedMac(name, key_info), key_info);
    } else {
      builder.AddPrimaryPrimitive(CreateFakeChunkedMac(name), key_info);
    }
  }
};

INSTANTIATE_TEST_SUITE_P(ChunkedMacSetWrapperVerifyTest,
                         ChunkedMacSetWrapperVerifyTest, Values(false, true),
                         [](const TestParamInfo<bool>& info) {
                           return info.param ? "FullPrimitives"
                                             : "LegacyPrimitives";
                         });

TEST_P(ChunkedMacSetWrapperVerifyTest, VerifyMacWithUniquePrefix) {
  PrimitiveSet<ChunkedMac>::Builder mac_set_builder;

  // Add primitives to primitive set.
  AddPrimitive("chunkedmac0:",
               CreateKeyInfo(/*key_id=*/0x12d66f, OutputPrefixType::TINK),
               mac_set_builder);
  AddPrimitive("chunkedmac1:",
               CreateKeyInfo(/*key_id=*/0xb1539, OutputPrefixType::LEGACY),
               mac_set_builder);
  AddPrimaryPrimitive("chunkedmac2:",
                      CreateKeyInfo(/*key_id=*/0x6e12af, OutputPrefixType::TINK),
                      mac_set_builder);

  absl::StatusOr<PrimitiveSet<ChunkedMac>> mac_set =
      std::move(mac_set_builder).Build();
  ASSERT_THAT(mac_set, IsOk());

  // Wrap primitive set into a ChunkedMac.
  absl::StatusOr<std::unique_ptr<crypto::tink::ChunkedMac>> chunked_mac =
      ChunkedMacWrapper().Wrap(
          std::make_unique<PrimitiveSet<ChunkedMac>>(*std::move(mac_set)));
  ASSERT_THAT(chunked_mac, IsOk());

  const std::string output_prefix = std::string("\x01\x00\x6e\x12\xaf", 5);
  const std::string raw_tag = "chunkedmac2:inputdata";
  absl::StatusOr<std::unique_ptr<ChunkedMacVerification>> verification =
      (*chunked_mac)->CreateVerification(absl::StrCat(output_prefix, raw_tag));
  ASSERT_THAT(verification, IsOk());
  ASSERT_THAT((*verification)->Update("inputdata"), IsOk());
  EXPECT_THAT((*verification)->VerifyMac(), IsOk());

  // Verify non-primary LEGACY key as well.
  const std::string legacy_output_prefix =
      std::string("\x00\x00\x0b\x15\x39", 5);
  const std::string legacy_raw_tag =
      absl::StrCat("chunkedmac1:inputdata", std::string("\0", 1));
  absl::StatusOr<std::unique_ptr<ChunkedMacVerification>> legacy_verification =
      (*chunked_mac)
          ->CreateVerification(
              absl::StrCat(legacy_output_prefix, legacy_raw_tag));
  ASSERT_THAT(legacy_verification, IsOk());
  ASSERT_THAT((*legacy_verification)->Update("inputdata"), IsOk());
  EXPECT_THAT((*legacy_verification)->VerifyMac(), IsOk());
}

TEST_P(ChunkedMacSetWrapperVerifyTest, VerifyMacWithDuplicatePrefix) {
  PrimitiveSet<ChunkedMac>::Builder mac_set_builder;

  // Add primitives to primitive set.
  AddPrimitive("chunkedmac0:",
               CreateKeyInfo(/*key_id=*/0x12d66f, OutputPrefixType::LEGACY),
               mac_set_builder);
  AddPrimitive("chunkedmac1:",
               CreateKeyInfo(/*key_id=*/0x6e12af, OutputPrefixType::TINK),
               mac_set_builder);
  AddPrimaryPrimitive("chunkedmac2:",
                      CreateKeyInfo(/*key_id=*/0x6e12af, OutputPrefixType::TINK),
                      mac_set_builder);

  absl::StatusOr<PrimitiveSet<ChunkedMac>> mac_set =
      std::move(mac_set_builder).Build();
  ASSERT_THAT(mac_set, IsOk());

  // Wrap primitive set into a ChunkedMac.
  absl::StatusOr<std::unique_ptr<crypto::tink::ChunkedMac>> chunked_mac =
      ChunkedMacWrapper().Wrap(
          std::make_unique<PrimitiveSet<ChunkedMac>>(*std::move(mac_set)));
  ASSERT_THAT(chunked_mac, IsOk());

  const std::string output_prefix = std::string("\x01\x00\x6e\x12\xaf", 5);
  const std::string raw_tag = "chunkedmac1:inputdata";
  absl::StatusOr<std::unique_ptr<ChunkedMacVerification>> verification =
      (*chunked_mac)->CreateVerification(absl::StrCat(output_prefix, raw_tag));
  ASSERT_THAT(verification, IsOk());
  ASSERT_THAT((*verification)->Update("inputdata"), IsOk());
  EXPECT_THAT((*verification)->VerifyMac(), IsOk());
}

TEST_P(ChunkedMacSetWrapperVerifyTest, VerifyMacWithRawTagStartingWithKeyId) {
  PrimitiveSet<ChunkedMac>::Builder mac_set_builder;

  const std::string key_id0 = std::string("\x01\x00\x12\xd6\x6f", 5);

  // Add primitives to primitive set.
  AddPrimitive("chunkedmac0:",
               CreateKeyInfo(/*key_id=*/0x12d66f, OutputPrefixType::TINK),
               mac_set_builder);
  AddPrimaryPrimitive(absl::StrCat(key_id0, ":chunkedmac1:"),
                      CreateKeyInfo(/*key_id=*/0x6e12af, OutputPrefixType::RAW),
                      mac_set_builder);

  absl::StatusOr<PrimitiveSet<ChunkedMac>> mac_set =
      std::move(mac_set_builder).Build();
  ASSERT_THAT(mac_set, IsOk());

  // Wrap primitive set into a ChunkedMac.
  absl::StatusOr<std::unique_ptr<crypto::tink::ChunkedMac>> chunked_mac =
      ChunkedMacWrapper().Wrap(
          std::make_unique<PrimitiveSet<ChunkedMac>>(*std::move(mac_set)));
  ASSERT_THAT(chunked_mac, IsOk());

  const std::string raw_tag = absl::StrCat(key_id0, ":chunkedmac1:inputdata");
  absl::StatusOr<std::unique_ptr<ChunkedMacVerification>> verification =
      (*chunked_mac)->CreateVerification(raw_tag);
  ASSERT_THAT(verification, IsOk());
  ASSERT_THAT((*verification)->Update("inputdata"), IsOk());
  EXPECT_THAT((*verification)->VerifyMac(), IsOk());
}

TEST_P(ChunkedMacSetWrapperVerifyTest, MixedFullAndLegacyPrimitives) {
  KeysetInfo::KeyInfo key_info_0 =
      CreateKeyInfo(/*key_id=*/0x12d66f, OutputPrefixType::TINK);
  KeysetInfo::KeyInfo key_info_1 =
      CreateKeyInfo(/*key_id=*/0xb1539, OutputPrefixType::LEGACY);
  KeysetInfo::KeyInfo key_info_2 =
      CreateKeyInfo(/*key_id=*/0x6e12af, OutputPrefixType::CRUNCHY);
  KeysetInfo::KeyInfo key_info_3 =
      CreateKeyInfo(/*key_id=*/0x7a12bc, OutputPrefixType::RAW);

  PrimitiveSet<ChunkedMac>::Builder mac_set_builder;
  mac_set_builder.AddPrimitive(
      std::make_unique<StrictMock<MockChunkedMac>>(),
      CreateFakeFullChunkedMac("chunkedmac0:", key_info_0), key_info_0);
  mac_set_builder.AddPrimitive(CreateFakeChunkedMac("chunkedmac1:"),
                               key_info_1);
  AddPrimitive("chunkedmac2:", key_info_2, mac_set_builder);
  AddPrimaryPrimitive("chunkedmac3:", key_info_3, mac_set_builder);

  absl::StatusOr<PrimitiveSet<ChunkedMac>> mac_set =
      std::move(mac_set_builder).Build();
  ASSERT_THAT(mac_set, IsOk());

  absl::StatusOr<std::unique_ptr<crypto::tink::ChunkedMac>> chunked_mac =
      ChunkedMacWrapper().Wrap(
          std::make_unique<PrimitiveSet<ChunkedMac>>(*std::move(mac_set)));
  ASSERT_THAT(chunked_mac, IsOk());

  const KeysetInfo::KeyInfo key_infos[] = {key_info_0, key_info_1, key_info_2,
                                           key_info_3};
  for (int i = 0; i < 4; ++i) {
    SCOPED_TRACE(absl::StrCat("i = ", i));
    absl::StatusOr<std::unique_ptr<ChunkedMacComputation>> comp =
        CreateFakeFullChunkedMac(absl::StrCat("chunkedmac", i, ":"),
                                 key_infos[i])
            ->CreateComputation();
    ASSERT_THAT(comp, IsOk());
    ASSERT_THAT((*comp)->Update("data"), IsOk());
    absl::StatusOr<std::string> tag = (*comp)->ComputeMac();
    ASSERT_THAT(tag, IsOk());

    absl::StatusOr<std::unique_ptr<ChunkedMacVerification>> ver =
        (*chunked_mac)->CreateVerification(*tag);
    ASSERT_THAT(ver, IsOk());
    ASSERT_THAT((*ver)->Update("data"), IsOk());
    EXPECT_THAT((*ver)->VerifyMac(), IsOk());

    absl::StatusOr<std::unique_ptr<ChunkedMacVerification>> bad_ver =
        (*chunked_mac)->CreateVerification(*tag);
    ASSERT_THAT(bad_ver, IsOk());
    ASSERT_THAT((*bad_ver)->Update("wrongdata"), IsOk());
    EXPECT_THAT((*bad_ver)->VerifyMac(), StatusIs(absl::StatusCode::kUnknown));
  }
}

class ChunkedMacWrapperOutputPrefixTest
    : public testing::TestWithParam<OutputPrefixType> {};

INSTANTIATE_TEST_SUITE_P(
    ChunkedMacWrapperOutputPrefixTestSuite, ChunkedMacWrapperOutputPrefixTest,
    Values(OutputPrefixType::LEGACY, OutputPrefixType::RAW,
           OutputPrefixType::CRUNCHY, OutputPrefixType::TINK));

TEST_P(ChunkedMacWrapperOutputPrefixTest, ComputeVerifyMac) {
  OutputPrefixType output_prefix_type = GetParam();

  PrimitiveSet<ChunkedMac>::Builder mac_set_builder;

  // Add primitives to primitive set.
  mac_set_builder.AddPrimaryPrimitive(
      CreateFakeChunkedMac("chunkedmac:"),
      CreateKeyInfo(/*key_id=*/0x12d66f, output_prefix_type));

  absl::StatusOr<PrimitiveSet<ChunkedMac>> mac_set =
      std::move(mac_set_builder).Build();
  ASSERT_THAT(mac_set, IsOk());

  // Wrap primitive set into a ChunkedMac.
  absl::StatusOr<std::unique_ptr<crypto::tink::ChunkedMac>> chunked_mac =
      ChunkedMacWrapper().Wrap(
          std::make_unique<PrimitiveSet<ChunkedMac>>(*std::move(mac_set)));
  ASSERT_THAT(chunked_mac, IsOk());

  // Compute MAC via wrapper.
  absl::StatusOr<std::unique_ptr<ChunkedMacComputation>> mac_computation =
      (*chunked_mac)->CreateComputation();
  ASSERT_THAT(mac_computation, IsOk());
  ASSERT_THAT((*mac_computation)->Update("inputdata"), IsOk());
  absl::StatusOr<std::string> tag = (*mac_computation)->ComputeMac();
  ASSERT_THAT(tag, IsOk());

  // Verify MAC via wrapper.
  absl::StatusOr<std::unique_ptr<ChunkedMacVerification>> mac_verification =
      (*chunked_mac)->CreateVerification(*tag);
  ASSERT_THAT(mac_verification, IsOk());
  ASSERT_THAT((*mac_verification)->Update("inputdata"), IsOk());
  EXPECT_THAT((*mac_verification)->VerifyMac(), IsOk());

  // Verify wrong data fails.
  absl::StatusOr<std::unique_ptr<ChunkedMacVerification>> bad_verification =
      (*chunked_mac)->CreateVerification(*tag);
  ASSERT_THAT(bad_verification, IsOk());
  ASSERT_THAT((*bad_verification)->Update("wrongdata"), IsOk());
  EXPECT_THAT((*bad_verification)->VerifyMac(),
              StatusIs(absl::StatusCode::kUnknown));
}

TEST(ChunkedMacWrapperTest, WrapFailsWhenEntryHasNoPrimitive) {
  absl::StatusOr<PrimitiveSet<ChunkedMac>> built_set =
      PrimitiveSet<ChunkedMac>::Builder()
          .AddPrimaryPrimitive(
              CreateFakeChunkedMac("chunkedmac:"),
              CreateKeyInfo(/*key_id=*/0x12d66f, OutputPrefixType::TINK))
          .Build();
  ASSERT_THAT(built_set, IsOk());
  auto mac_set =
      std::make_unique<PrimitiveSet<ChunkedMac>>(*std::move(built_set));
  mac_set->get_all()[0]->ReleasePrimitive();

  EXPECT_THAT(ChunkedMacWrapper().Wrap(std::move(mac_set)),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST_P(ChunkedMacSetWrapperVerifyTest, VerifyHmacTestVectors) {
  if (IsFipsModeEnabled() && !IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Test is skipped if kOnlyUseFips is set, but BoringCrypto "
                    "is not available.";
  }
  const std::vector<HmacTestVector>& test_vectors = CreateHmacTestVectors();
  PrimitiveSet<ChunkedMac>::Builder mac_set_builder;
  for (size_t i = 0; i < test_vectors.size(); ++i) {
    SCOPED_TRACE(absl::StrCat("i = ", i));
    const HmacTestVector& tv = test_vectors[i];
    absl::StatusOr<OutputPrefixType> prefix_type =
        ToOutputPrefixType(tv.key.GetParameters().GetVariant());
    ASSERT_THAT(prefix_type, IsOk());
    KeysetInfo::KeyInfo key_info =
        CreateKeyInfo(tv.key.GetIdRequirement().value_or(1000 + i),
                      *prefix_type);
    absl::StatusOr<std::unique_ptr<ChunkedMac>> primitive =
        UseFullPrimitives() ? NewChunkedHmac(tv.key)
                            : CreateRawChunkedHmac(tv.key);
    ASSERT_THAT(primitive, IsOk());
    AddChunkedMacToBuilder(*std::move(primitive), UseFullPrimitives(),
                           /*is_primary=*/i == 0, key_info, mac_set_builder);
  }

  absl::StatusOr<PrimitiveSet<ChunkedMac>> mac_set =
      std::move(mac_set_builder).Build();
  ASSERT_THAT(mac_set, IsOk());
  absl::StatusOr<std::unique_ptr<ChunkedMac>> chunked_mac =
      ChunkedMacWrapper().Wrap(
          std::make_unique<PrimitiveSet<ChunkedMac>>(*std::move(mac_set)));
  ASSERT_THAT(chunked_mac, IsOk());

  for (size_t i = 0; i < test_vectors.size(); ++i) {
    SCOPED_TRACE(absl::StrCat("i = ", i));
    const HmacTestVector& tv = test_vectors[i];
    absl::StatusOr<std::unique_ptr<ChunkedMacVerification>> ver =
        (*chunked_mac)->CreateVerification(tv.tag);
    ASSERT_THAT(ver, IsOk());
    size_t split = tv.message.size() / 2;
    absl::string_view message_view(tv.message);
    ASSERT_THAT((*ver)->Update(message_view.substr(0, split)), IsOk());
    ASSERT_THAT((*ver)->Update(message_view.substr(split)), IsOk());
    EXPECT_THAT((*ver)->VerifyMac(), IsOk());

    for (size_t j = 0; j < tv.tag.size(); ++j) {
      SCOPED_TRACE(absl::StrCat("j = ", j));
      std::string modified_tag = tv.tag;
      modified_tag[j] ^= 0x01;
      absl::StatusOr<std::unique_ptr<ChunkedMacVerification>> bad_ver =
          (*chunked_mac)->CreateVerification(modified_tag);
      ASSERT_THAT(bad_ver, IsOk());
      ASSERT_THAT((*bad_ver)->Update(tv.message), IsOk());
      EXPECT_THAT((*bad_ver)->VerifyMac(), StatusIs(absl::StatusCode::kUnknown));
    }
    for (size_t j = 0; j < tv.tag.size(); ++j) {
      SCOPED_TRACE(absl::StrCat("truncated_len = ", j));
      absl::StatusOr<std::unique_ptr<ChunkedMacVerification>> bad_ver =
          (*chunked_mac)
              ->CreateVerification(absl::string_view(tv.tag).substr(0, j));
      ASSERT_THAT(bad_ver, IsOk());
      ASSERT_THAT((*bad_ver)->Update(tv.message), IsOk());
      EXPECT_THAT((*bad_ver)->VerifyMac(), StatusIs(absl::StatusCode::kUnknown));
    }
    absl::StatusOr<std::unique_ptr<ChunkedMacVerification>> extended_ver =
        (*chunked_mac)->CreateVerification(tv.tag + "x");
    ASSERT_THAT(extended_ver, IsOk());
    ASSERT_THAT((*extended_ver)->Update(tv.message), IsOk());
    EXPECT_THAT((*extended_ver)->VerifyMac(),
                StatusIs(absl::StatusCode::kUnknown));

    absl::StatusOr<std::unique_ptr<ChunkedMacVerification>> bad_msg_ver =
        (*chunked_mac)->CreateVerification(tv.tag);
    ASSERT_THAT(bad_msg_ver, IsOk());
    ASSERT_THAT((*bad_msg_ver)->Update(tv.message + "x"), IsOk());
    EXPECT_THAT((*bad_msg_ver)->VerifyMac(),
                StatusIs(absl::StatusCode::kUnknown));
  }
}

TEST(ChunkedMacWrapperTest, VerifyMixedFullAndLegacyHmacTestVectors) {
  if (IsFipsModeEnabled() && !IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Test is skipped if kOnlyUseFips is set, but BoringCrypto "
                    "is not available.";
  }
  const std::vector<HmacTestVector>& test_vectors = CreateHmacTestVectors();
  PrimitiveSet<ChunkedMac>::Builder mac_set_builder;
  for (size_t i = 0; i < test_vectors.size(); ++i) {
    SCOPED_TRACE(absl::StrCat("i = ", i));
    const HmacTestVector& tv = test_vectors[i];
    absl::StatusOr<OutputPrefixType> prefix_type =
        ToOutputPrefixType(tv.key.GetParameters().GetVariant());
    ASSERT_THAT(prefix_type, IsOk());
    KeysetInfo::KeyInfo key_info =
        CreateKeyInfo(tv.key.GetIdRequirement().value_or(1000 + i),
                      *prefix_type);
    // Use full primitives for SHA1/SHA256 and legacy raw primitives for
    // SHA384/SHA512 so every colliding prefix bucket mixes both representations.
    HmacParameters::HashType hash_type = tv.key.GetParameters().GetHashType();
    bool use_full = hash_type == HmacParameters::HashType::kSha1 ||
                    hash_type == HmacParameters::HashType::kSha256;
    absl::StatusOr<std::unique_ptr<ChunkedMac>> primitive =
        use_full ? NewChunkedHmac(tv.key) : CreateRawChunkedHmac(tv.key);
    ASSERT_THAT(primitive, IsOk());
    AddChunkedMacToBuilder(*std::move(primitive), use_full,
                           /*is_primary=*/i == 0, key_info, mac_set_builder);
  }

  absl::StatusOr<PrimitiveSet<ChunkedMac>> mac_set =
      std::move(mac_set_builder).Build();
  ASSERT_THAT(mac_set, IsOk());
  absl::StatusOr<std::unique_ptr<ChunkedMac>> chunked_mac =
      ChunkedMacWrapper().Wrap(
          std::make_unique<PrimitiveSet<ChunkedMac>>(*std::move(mac_set)));
  ASSERT_THAT(chunked_mac, IsOk());

  for (size_t i = 0; i < test_vectors.size(); ++i) {
    SCOPED_TRACE(absl::StrCat("i = ", i));
    const HmacTestVector& tv = test_vectors[i];
    absl::StatusOr<std::unique_ptr<ChunkedMacVerification>> ver =
        (*chunked_mac)->CreateVerification(tv.tag);
    ASSERT_THAT(ver, IsOk());
    ASSERT_THAT((*ver)->Update(tv.message), IsOk());
    EXPECT_THAT((*ver)->VerifyMac(), IsOk());

    absl::StatusOr<std::unique_ptr<ChunkedMacVerification>> bad_ver =
        (*chunked_mac)->CreateVerification(tv.tag);
    ASSERT_THAT(bad_ver, IsOk());
    ASSERT_THAT((*bad_ver)->Update(tv.message + "x"), IsOk());
    EXPECT_THAT((*bad_ver)->VerifyMac(), StatusIs(absl::StatusCode::kUnknown));
  }
}

TEST_P(ChunkedMacSetWrapperVerifyTest, VerifyAesCmacTestVectors) {
  if (IsFipsModeEnabled()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode";
  }
  const std::vector<TinkAesCmacTestVector>& test_vectors =
      AesCmacTestVectors();
  PrimitiveSet<ChunkedMac>::Builder mac_set_builder;
  for (size_t i = 0; i < test_vectors.size(); ++i) {
    const TinkAesCmacTestVector& tv = test_vectors[i];
    SCOPED_TRACE(tv.test_name);
    absl::StatusOr<OutputPrefixType> prefix_type =
        ToOutputPrefixType(tv.key.GetParameters().GetVariant());
    ASSERT_THAT(prefix_type, IsOk());
    KeysetInfo::KeyInfo key_info =
        CreateKeyInfo(tv.key.GetIdRequirement().value_or(1000 + i),
                      *prefix_type);
    absl::StatusOr<std::unique_ptr<ChunkedMac>> primitive =
        UseFullPrimitives() ? NewChunkedCmac(tv.key)
                            : CreateRawChunkedCmac(tv.key);
    ASSERT_THAT(primitive, IsOk());
    AddChunkedMacToBuilder(*std::move(primitive), UseFullPrimitives(),
                           /*is_primary=*/i == 0, key_info, mac_set_builder);
  }

  absl::StatusOr<PrimitiveSet<ChunkedMac>> mac_set =
      std::move(mac_set_builder).Build();
  ASSERT_THAT(mac_set, IsOk());
  absl::StatusOr<std::unique_ptr<ChunkedMac>> chunked_mac =
      ChunkedMacWrapper().Wrap(
          std::make_unique<PrimitiveSet<ChunkedMac>>(*std::move(mac_set)));
  ASSERT_THAT(chunked_mac, IsOk());

  for (const TinkAesCmacTestVector& tv : test_vectors) {
    SCOPED_TRACE(tv.test_name);
    absl::StatusOr<std::unique_ptr<ChunkedMacVerification>> ver =
        (*chunked_mac)->CreateVerification(tv.tag);
    ASSERT_THAT(ver, IsOk());
    ASSERT_THAT((*ver)->Update(tv.message), IsOk());
    EXPECT_THAT((*ver)->VerifyMac(), IsOk());

    absl::StatusOr<std::unique_ptr<ChunkedMacVerification>> bad_ver =
        (*chunked_mac)->CreateVerification(tv.tag);
    ASSERT_THAT(bad_ver, IsOk());
    ASSERT_THAT((*bad_ver)->Update(tv.message + "x"), IsOk());
    EXPECT_THAT((*bad_ver)->VerifyMac(), StatusIs(absl::StatusCode::kUnknown));
  }
}

}  // namespace
}  // namespace internal
}  // namespace tink
}  // namespace crypto
