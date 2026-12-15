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
#include <tuple>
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
using ::testing::Combine;
using ::testing::Eq;
using ::testing::HasSubstr;
using ::testing::StrictMock;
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
}

std::string HmacTestVectorName(
    const TestParamInfo<std::tuple<PrimitiveMode, HmacTestVector>>& info) {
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

class ChunkedMacSetWrapperTest : public TestWithParam<bool> {
 public:
  bool UseFullPrimitives() const { return GetParam(); }

  void AddPrimitive(absl::string_view name, const KeysetInfo::KeyInfo& key_info,
                    PrimitiveSet<ChunkedMac>::Builder& builder) {
    std::unique_ptr<ChunkedMac> primitive =
        UseFullPrimitives() ? CreateFakeFullChunkedMac(name, key_info)
                            : CreateFakeChunkedMac(name);
    AddChunkedMacToBuilder(std::move(primitive), UseFullPrimitives(),
                           /*is_primary=*/false, key_info, builder);
  }

  void AddPrimaryPrimitive(absl::string_view name,
                           const KeysetInfo::KeyInfo& key_info,
                           PrimitiveSet<ChunkedMac>::Builder& builder) {
    std::unique_ptr<ChunkedMac> primitive =
        UseFullPrimitives() ? CreateFakeFullChunkedMac(name, key_info)
                            : CreateFakeChunkedMac(name);
    AddChunkedMacToBuilder(std::move(primitive), UseFullPrimitives(),
                           /*is_primary=*/true, key_info, builder);
  }
};

INSTANTIATE_TEST_SUITE_P(ChunkedMacSetWrapperTest, ChunkedMacSetWrapperTest,
                         Values(false, true),
                         [](const TestParamInfo<bool>& info) {
                           return info.param ? "FullPrimitives"
                                             : "LegacyPrimitives";
                         });

TEST_P(ChunkedMacSetWrapperTest, WrapNullptr) {
  EXPECT_THAT(ChunkedMacWrapper().Wrap(nullptr),
              StatusIs(absl::StatusCode::kInternal, HasSubstr("non-NULL")));
}

TEST_P(ChunkedMacSetWrapperTest, WrapEmpty) {
  auto mac_set = std::make_unique<PrimitiveSet<ChunkedMac>>();
  EXPECT_THAT(ChunkedMacWrapper().Wrap(std::move(mac_set)),
              StatusIs(absl::StatusCode::kInvalidArgument,
                       HasSubstr("no primary")));
}

TEST_P(ChunkedMacSetWrapperTest, ComputeMac) {
  PrimitiveSet<ChunkedMac>::Builder mac_set_builder;

  // Add primitives to the primitive set.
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

  absl::StatusOr<std::unique_ptr<ChunkedMacComputation>> computation =
      (*chunked_mac)->CreateComputation();
  ASSERT_THAT(computation, IsOk());
  ASSERT_THAT((*computation)->Update("inputdata"), IsOk());
  absl::StatusOr<std::string> tag = (*computation)->ComputeMac();
  const std::string output_prefix = std::string("\x01\x00\x6e\x12\xaf", 5);
  const std::string raw_tag = "chunkedmac2:inputdata";
  EXPECT_THAT(tag, IsOkAndHolds(absl::StrCat(output_prefix, raw_tag)));
}

TEST_P(ChunkedMacSetWrapperTest, VerifyMacWithUniquePrefix) {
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

TEST_P(ChunkedMacSetWrapperTest, VerifyMacWithDuplicatePrefix) {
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

TEST_P(ChunkedMacSetWrapperTest, VerifyMacWithRawTagStartingWithKeyId) {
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

TEST_P(ChunkedMacSetWrapperTest, MixedFullAndLegacyPrimitives) {
  KeysetInfo::KeyInfo key_info_0 =
      CreateKeyInfo(/*key_id=*/0x12d66f, OutputPrefixType::TINK);
  KeysetInfo::KeyInfo key_info_1 =
      CreateKeyInfo(/*key_id=*/0xb1539, OutputPrefixType::LEGACY);
  KeysetInfo::KeyInfo key_info_2 =
      CreateKeyInfo(/*key_id=*/0x6e12af, OutputPrefixType::LEGACY);

  PrimitiveSet<ChunkedMac>::Builder mac_set_builder;
  mac_set_builder.AddPrimitive(
      std::make_unique<StrictMock<MockChunkedMac>>(),
      CreateFakeFullChunkedMac("chunkedmac0:", key_info_0), key_info_0);
  mac_set_builder.AddPrimitive(CreateFakeChunkedMac("chunkedmac1:"),
                               key_info_1);
  AddPrimaryPrimitive("chunkedmac2:", key_info_2, mac_set_builder);

  absl::StatusOr<PrimitiveSet<ChunkedMac>> mac_set =
      std::move(mac_set_builder).Build();
  ASSERT_THAT(mac_set, IsOk());

  absl::StatusOr<std::unique_ptr<crypto::tink::ChunkedMac>> chunked_mac =
      ChunkedMacWrapper().Wrap(
          std::make_unique<PrimitiveSet<ChunkedMac>>(*std::move(mac_set)));
  ASSERT_THAT(chunked_mac, IsOk());

  absl::StatusOr<std::unique_ptr<ChunkedMacComputation>> computation =
      (*chunked_mac)->CreateComputation();
  ASSERT_THAT(computation, IsOk());
  ASSERT_THAT((*computation)->Update("data2"), IsOk());
  absl::StatusOr<std::string> tag_2 = (*computation)->ComputeMac();
  ASSERT_THAT(tag_2, IsOk());

  absl::StatusOr<std::unique_ptr<ChunkedMacVerification>> ver_2 =
      (*chunked_mac)->CreateVerification(*tag_2);
  ASSERT_THAT(ver_2, IsOk());
  ASSERT_THAT((*ver_2)->Update("data2"), IsOk());
  EXPECT_THAT((*ver_2)->VerifyMac(), IsOk());

  // Verify tag from key 0 (full) and key 1 (legacy).
  absl::StatusOr<std::unique_ptr<ChunkedMacComputation>> comp_0 =
      CreateFakeFullChunkedMac("chunkedmac0:", key_info_0)->CreateComputation();
  ASSERT_THAT(comp_0, IsOk());
  ASSERT_THAT((*comp_0)->Update("data0"), IsOk());
  absl::StatusOr<std::string> tag_0 = (*comp_0)->ComputeMac();
  ASSERT_THAT(tag_0, IsOk());

  absl::StatusOr<std::unique_ptr<ChunkedMacVerification>> ver_0 =
      (*chunked_mac)->CreateVerification(*tag_0);
  ASSERT_THAT(ver_0, IsOk());
  ASSERT_THAT((*ver_0)->Update("data0"), IsOk());
  EXPECT_THAT((*ver_0)->VerifyMac(), IsOk());

  absl::StatusOr<std::unique_ptr<ChunkedMacComputation>> comp_1 =
      CreateFakeFullChunkedMac("chunkedmac1:", key_info_1)->CreateComputation();
  ASSERT_THAT(comp_1, IsOk());
  ASSERT_THAT((*comp_1)->Update("data1"), IsOk());
  absl::StatusOr<std::string> tag_1 = (*comp_1)->ComputeMac();
  ASSERT_THAT(tag_1, IsOk());

  absl::StatusOr<std::unique_ptr<ChunkedMacVerification>> ver_1 =
      (*chunked_mac)->CreateVerification(*tag_1);
  ASSERT_THAT(ver_1, IsOk());
  ASSERT_THAT((*ver_1)->Update("data1"), IsOk());
  EXPECT_THAT((*ver_1)->VerifyMac(), IsOk());
}

TEST_P(ChunkedMacSetWrapperTest,
       WrapFailsWhenPrimaryHasNoPrimitiveOrFullPrimitive) {
  absl::StatusOr<PrimitiveSet<ChunkedMac>> built_set = [&] {
    PrimitiveSet<ChunkedMac>::Builder builder;
    AddPrimaryPrimitive(
        "chunkedmac:",
        CreateKeyInfo(/*key_id=*/0x12d66f, OutputPrefixType::TINK), builder);
    return std::move(builder).Build();
  }();
  ASSERT_THAT(built_set, IsOk());
  auto mac_set =
      std::make_unique<PrimitiveSet<ChunkedMac>>(*std::move(built_set));
  mac_set->get_all()[0]->ReleasePrimitive();
  if (UseFullPrimitives()) {
    mac_set->get_all()[0]->ReleaseFullPrimitive();
  }

  EXPECT_THAT(ChunkedMacWrapper().Wrap(std::move(mac_set)),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST_P(ChunkedMacSetWrapperTest,
       WrapFailsWhenNonPrimaryHasNoPrimitiveOrFullPrimitive) {
  PrimitiveSet<ChunkedMac>::Builder builder;
  AddPrimaryPrimitive(
      "chunkedmac0:",
      CreateKeyInfo(/*key_id=*/0x12d66f, OutputPrefixType::TINK), builder);
  AddPrimitive("chunkedmac1:",
               CreateKeyInfo(/*key_id=*/0xb1539, OutputPrefixType::LEGACY),
               builder);
  absl::StatusOr<PrimitiveSet<ChunkedMac>> built_set =
      std::move(builder).Build();
  ASSERT_THAT(built_set, IsOk());
  auto mac_set =
      std::make_unique<PrimitiveSet<ChunkedMac>>(*std::move(built_set));
  mac_set->get_all_in_keyset_order()[1]->ReleasePrimitive();
  if (UseFullPrimitives()) {
    mac_set->get_all_in_keyset_order()[1]->ReleaseFullPrimitive();
  }

  EXPECT_THAT(ChunkedMacWrapper().Wrap(std::move(mac_set)),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST(ChunkedMacWrapperTest, WrapSucceedsWithOnlyFullPrimitives) {
  KeysetInfo::KeyInfo key_info_0 =
      CreateKeyInfo(/*key_id=*/0x12d66f, OutputPrefixType::TINK);
  KeysetInfo::KeyInfo key_info_1 =
      CreateKeyInfo(/*key_id=*/0xb1539, OutputPrefixType::LEGACY);

  absl::StatusOr<PrimitiveSet<ChunkedMac>> built_set =
      PrimitiveSet<ChunkedMac>::Builder()
          .AddPrimitive(/*primitive=*/nullptr,
                        CreateFakeFullChunkedMac("chunkedmac0:", key_info_0),
                        key_info_0)
          .AddPrimaryPrimitive(
              /*primitive=*/nullptr,
              CreateFakeFullChunkedMac("chunkedmac1:", key_info_1), key_info_1)
          .Build();
  ASSERT_THAT(built_set, IsOk());
  auto mac_set =
      std::make_unique<PrimitiveSet<ChunkedMac>>(*std::move(built_set));

  absl::StatusOr<std::unique_ptr<crypto::tink::ChunkedMac>> chunked_mac =
      ChunkedMacWrapper().Wrap(std::move(mac_set));
  ASSERT_THAT(chunked_mac, IsOk());

  absl::StatusOr<std::unique_ptr<ChunkedMacComputation>> computation =
      (*chunked_mac)->CreateComputation();
  ASSERT_THAT(computation, IsOk());
  ASSERT_THAT((*computation)->Update("data1"), IsOk());
  absl::StatusOr<std::string> tag_1 = (*computation)->ComputeMac();
  ASSERT_THAT(tag_1, IsOk());

  absl::StatusOr<std::unique_ptr<ChunkedMacVerification>> ver_1 =
      (*chunked_mac)->CreateVerification(*tag_1);
  ASSERT_THAT(ver_1, IsOk());
  ASSERT_THAT((*ver_1)->Update("data1"), IsOk());
  EXPECT_THAT((*ver_1)->VerifyMac(), IsOk());

  absl::StatusOr<std::unique_ptr<ChunkedMacComputation>> comp_0 =
      CreateFakeFullChunkedMac("chunkedmac0:", key_info_0)->CreateComputation();
  ASSERT_THAT(comp_0, IsOk());
  ASSERT_THAT((*comp_0)->Update("data0"), IsOk());
  absl::StatusOr<std::string> tag_0 = (*comp_0)->ComputeMac();
  ASSERT_THAT(tag_0, IsOk());

  absl::StatusOr<std::unique_ptr<ChunkedMacVerification>> ver_0 =
      (*chunked_mac)->CreateVerification(*tag_0);
  ASSERT_THAT(ver_0, IsOk());
  ASSERT_THAT((*ver_0)->Update("data0"), IsOk());
  EXPECT_THAT((*ver_0)->VerifyMac(), IsOk());
}

class ChunkedMacWrapperOutputPrefixTest
    : public testing::TestWithParam<std::tuple<bool, OutputPrefixType>> {};

INSTANTIATE_TEST_SUITE_P(
    ChunkedMacWrapperOutputPrefixTestSuite, ChunkedMacWrapperOutputPrefixTest,
    Combine(Values(false, true),
            Values(OutputPrefixType::LEGACY, OutputPrefixType::RAW,
                   OutputPrefixType::CRUNCHY, OutputPrefixType::TINK)));

TEST_P(ChunkedMacWrapperOutputPrefixTest, ComputeVerifyMac) {
  auto [use_full_primitives, output_prefix_type] = GetParam();
  KeysetInfo::KeyInfo key_info =
      CreateKeyInfo(/*key_id=*/0x12d66f, output_prefix_type);

  PrimitiveSet<ChunkedMac>::Builder mac_set_builder;
  std::unique_ptr<ChunkedMac> primitive =
      use_full_primitives ? CreateFakeFullChunkedMac("chunkedmac:", key_info)
                          : CreateFakeChunkedMac("chunkedmac:");
  AddChunkedMacToBuilder(std::move(primitive), use_full_primitives,
                         /*is_primary=*/true, key_info, mac_set_builder);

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

TEST_P(ChunkedMacSetWrapperTest, VerifyHmacTestVectors) {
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

TEST_P(ChunkedMacSetWrapperTest, VerifyAesCmacTestVectors) {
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

using ChunkedMacSetWrapperHmacTest =
    TestWithParam<std::tuple<PrimitiveMode, HmacTestVector>>;

TEST_P(ChunkedMacSetWrapperHmacTest, ComputeAndVerifyMac) {
  if (IsFipsModeEnabled() && !IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Test is skipped if kOnlyUseFips is set, but BoringCrypto "
                    "is not available.";
  }
  const auto& [mode, tv] = GetParam();
  absl::StatusOr<OutputPrefixType> prefix_type =
      ToOutputPrefixType(tv.key.GetParameters().GetVariant());
  ASSERT_THAT(prefix_type, IsOk());
  KeysetInfo::KeyInfo key_info =
      CreateKeyInfo(tv.key.GetIdRequirement().value_or(1000), *prefix_type);

  PrimitiveSet<ChunkedMac>::Builder mac_set_builder;
  switch (mode) {
    case PrimitiveMode::kLegacy: {
      absl::StatusOr<std::unique_ptr<ChunkedMac>> raw_mac =
          CreateRawChunkedHmac(tv.key);
      ASSERT_THAT(raw_mac, IsOk());
      mac_set_builder.AddPrimaryPrimitive(*std::move(raw_mac), key_info);
      break;
    }
    case PrimitiveMode::kFull: {
      absl::StatusOr<std::unique_ptr<ChunkedMac>> full_mac =
          NewChunkedHmac(tv.key);
      ASSERT_THAT(full_mac, IsOk());
      mac_set_builder.AddPrimaryPrimitive(
          std::make_unique<StrictMock<MockChunkedMac>>(), *std::move(full_mac),
          key_info);
      break;
    }
    case PrimitiveMode::kOnlyFull: {
      absl::StatusOr<std::unique_ptr<ChunkedMac>> full_mac =
          NewChunkedHmac(tv.key);
      ASSERT_THAT(full_mac, IsOk());
      mac_set_builder.AddPrimaryPrimitive(
          /*primitive=*/nullptr, *std::move(full_mac), key_info);
      break;
    }
  }

  absl::StatusOr<PrimitiveSet<ChunkedMac>> mac_set =
      std::move(mac_set_builder).Build();
  ASSERT_THAT(mac_set, IsOk());
  absl::StatusOr<std::unique_ptr<ChunkedMac>> chunked_mac =
      ChunkedMacWrapper().Wrap(
          std::make_unique<PrimitiveSet<ChunkedMac>>(*std::move(mac_set)));
  ASSERT_THAT(chunked_mac, IsOk());

  size_t split = tv.message.size() / 2;
  absl::string_view message_view(tv.message);
  absl::StatusOr<std::unique_ptr<ChunkedMacComputation>> computation =
      (*chunked_mac)->CreateComputation();
  ASSERT_THAT(computation, IsOk());
  ASSERT_THAT((*computation)->Update(message_view.substr(0, split)), IsOk());
  ASSERT_THAT((*computation)->Update(message_view.substr(split)), IsOk());
  EXPECT_THAT((*computation)->ComputeMac(), IsOkAndHolds(Eq(tv.tag)));

  absl::StatusOr<std::unique_ptr<ChunkedMacVerification>> ver =
      (*chunked_mac)->CreateVerification(tv.tag);
  ASSERT_THAT(ver, IsOk());
  ASSERT_THAT((*ver)->Update(message_view.substr(0, split)), IsOk());
  ASSERT_THAT((*ver)->Update(message_view.substr(split)), IsOk());
  EXPECT_THAT((*ver)->VerifyMac(), IsOk());

  absl::StatusOr<std::unique_ptr<ChunkedMacVerification>> bad_msg_ver =
      (*chunked_mac)->CreateVerification(tv.tag);
  ASSERT_THAT(bad_msg_ver, IsOk());
  ASSERT_THAT((*bad_msg_ver)->Update(tv.message + "x"), IsOk());
  EXPECT_THAT((*bad_msg_ver)->VerifyMac(),
              StatusIs(absl::StatusCode::kUnknown));

  for (size_t j = 0; j < tv.tag.size(); ++j) {
    SCOPED_TRACE(absl::StrCat("j = ", j));
    std::string modified_tag = tv.tag;
    modified_tag[j] ^= 0x01;
    absl::StatusOr<std::unique_ptr<ChunkedMacVerification>> bad_tag_ver =
        (*chunked_mac)->CreateVerification(modified_tag);
    ASSERT_THAT(bad_tag_ver, IsOk());
    absl::Status update_status = (*bad_tag_ver)->Update(tv.message);
    if (j < tv.key.GetOutputPrefix().size()) {
      EXPECT_THAT(update_status, StatusIs(absl::StatusCode::kUnknown));
    } else {
      EXPECT_THAT(update_status, IsOk());
    }
    EXPECT_THAT((*bad_tag_ver)->VerifyMac(),
                StatusIs(absl::StatusCode::kUnknown));
  }
}

INSTANTIATE_TEST_SUITE_P(
    ChunkedMacSetWrapperHmacTests, ChunkedMacSetWrapperHmacTest,
    Combine(Values(PrimitiveMode::kLegacy, PrimitiveMode::kFull,
                   PrimitiveMode::kOnlyFull),
            ValuesIn(CreateHmacTestVectors())),
    HmacTestVectorName);

using ChunkedMacSetWrapperCmacTest =
    TestWithParam<std::tuple<PrimitiveMode, TinkAesCmacTestVector>>;

TEST_P(ChunkedMacSetWrapperCmacTest, ComputeAndVerifyMac) {
  if (IsFipsModeEnabled()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode";
  }
  const auto& [mode, tv] = GetParam();
  absl::StatusOr<OutputPrefixType> prefix_type =
      ToOutputPrefixType(tv.key.GetParameters().GetVariant());
  ASSERT_THAT(prefix_type, IsOk());
  KeysetInfo::KeyInfo key_info =
      CreateKeyInfo(tv.key.GetIdRequirement().value_or(1000), *prefix_type);

  PrimitiveSet<ChunkedMac>::Builder mac_set_builder;
  switch (mode) {
    case PrimitiveMode::kLegacy: {
      absl::StatusOr<std::unique_ptr<ChunkedMac>> raw_mac =
          CreateRawChunkedCmac(tv.key);
      ASSERT_THAT(raw_mac, IsOk());
      mac_set_builder.AddPrimaryPrimitive(*std::move(raw_mac), key_info);
      break;
    }
    case PrimitiveMode::kFull: {
      absl::StatusOr<std::unique_ptr<ChunkedMac>> full_mac =
          NewChunkedCmac(tv.key);
      ASSERT_THAT(full_mac, IsOk());
      mac_set_builder.AddPrimaryPrimitive(
          std::make_unique<StrictMock<MockChunkedMac>>(), *std::move(full_mac),
          key_info);
      break;
    }
    case PrimitiveMode::kOnlyFull: {
      absl::StatusOr<std::unique_ptr<ChunkedMac>> full_mac =
          NewChunkedCmac(tv.key);
      ASSERT_THAT(full_mac, IsOk());
      mac_set_builder.AddPrimaryPrimitive(
          /*primitive=*/nullptr, *std::move(full_mac), key_info);
      break;
    }
  }

  absl::StatusOr<PrimitiveSet<ChunkedMac>> mac_set =
      std::move(mac_set_builder).Build();
  ASSERT_THAT(mac_set, IsOk());
  absl::StatusOr<std::unique_ptr<ChunkedMac>> chunked_mac =
      ChunkedMacWrapper().Wrap(
          std::make_unique<PrimitiveSet<ChunkedMac>>(*std::move(mac_set)));
  ASSERT_THAT(chunked_mac, IsOk());

  absl::StatusOr<std::unique_ptr<ChunkedMacComputation>> computation =
      (*chunked_mac)->CreateComputation();
  ASSERT_THAT(computation, IsOk());
  ASSERT_THAT((*computation)->Update(tv.message), IsOk());
  EXPECT_THAT((*computation)->ComputeMac(), IsOkAndHolds(Eq(tv.tag)));

  absl::StatusOr<std::unique_ptr<ChunkedMacVerification>> ver =
      (*chunked_mac)->CreateVerification(tv.tag);
  ASSERT_THAT(ver, IsOk());
  ASSERT_THAT((*ver)->Update(tv.message), IsOk());
  EXPECT_THAT((*ver)->VerifyMac(), IsOk());

  absl::StatusOr<std::unique_ptr<ChunkedMacVerification>> bad_msg_ver =
      (*chunked_mac)->CreateVerification(tv.tag);
  ASSERT_THAT(bad_msg_ver, IsOk());
  ASSERT_THAT((*bad_msg_ver)->Update(tv.message + "x"), IsOk());
  EXPECT_THAT((*bad_msg_ver)->VerifyMac(),
              StatusIs(absl::StatusCode::kUnknown));
}

INSTANTIATE_TEST_SUITE_P(
    ChunkedMacSetWrapperCmacTests, ChunkedMacSetWrapperCmacTest,
    Combine(Values(PrimitiveMode::kLegacy, PrimitiveMode::kFull,
                   PrimitiveMode::kOnlyFull),
            ValuesIn(AesCmacTestVectors())),
    [](const TestParamInfo<std::tuple<PrimitiveMode, TinkAesCmacTestVector>>&
           info) {
      return absl::StrCat(PrimitiveModeName(std::get<0>(info.param)), "_",
                          std::get<1>(info.param).test_name);
    });

}  // namespace
}  // namespace internal
}  // namespace tink
}  // namespace crypto
