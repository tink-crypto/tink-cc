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

#include "tink/mac/internal/full_chunked_mac_adapter.h"

#include <cstddef>
#include <memory>
#include <string>
#include <utility>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/status/status.h"
#include "absl/status/status_matchers.h"
#include "absl/status/statusor.h"
#include "absl/strings/str_cat.h"
#include "absl/strings/string_view.h"
#include "tink/chunked_mac.h"
#include "tink/insecure_secret_key_access.h"
#include "tink/internal/fips_utils.h"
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
#include "proto/aes_cmac.pb.h"
#include "proto/common.pb.h"
#include "proto/hmac.pb.h"

namespace crypto {
namespace tink {
namespace internal {
namespace {

using ::absl_testing::IsOk;
using ::absl_testing::IsOkAndHolds;
using ::absl_testing::StatusIs;
using AesCmacKeyProto = ::google::crypto::tink::AesCmacKey;
using HashTypeProto = ::google::crypto::tink::HashType;
using HmacKeyProto = ::google::crypto::tink::HmacKey;
using ::testing::ByMove;
using ::testing::Eq;
using ::testing::HasSubstr;
using ::testing::Return;
using ::testing::StartsWith;
using ::testing::StrictMock;
using ::testing::TestParamInfo;
using ::testing::TestWithParam;
using ::testing::ValuesIn;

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

class FakeStatefulMac : public StatefulMac {
 public:
  explicit FakeStatefulMac(absl::string_view name) : name_(name) {}

  absl::Status Update(absl::string_view data) override {
    absl::StrAppend(&buffer_, data);
    return absl::OkStatus();
  }

  absl::StatusOr<SecretData> FinalizeAsSecretData() override {
    return SecretData(absl::StrCat(name_, buffer_));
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

class MockChunkedMacComputation : public ChunkedMacComputation {
 public:
  MOCK_METHOD(absl::Status, Update, (absl::string_view data), (override));
  MOCK_METHOD(absl::StatusOr<std::string>, ComputeMac, (), (override));
};

class MockChunkedMacVerification : public ChunkedMacVerification {
 public:
  MOCK_METHOD(absl::Status, Update, (absl::string_view data), (override));
  MOCK_METHOD(absl::Status, VerifyMac, (), (override));
};

std::unique_ptr<ChunkedMac> CreateFakeRawChunkedMac(absl::string_view name) {
  return std::make_unique<ChunkedMacImpl>(
      std::make_unique<FakeStatefulMacFactory>(name));
}

// Minimal in-memory ChunkedMac fake that does not reject post-finalization
// calls itself, so tests directly verify FullChunkedMacAdapter's finalization
// checks.
class FakeRawChunkedMacComputation : public ChunkedMacComputation {
 public:
  explicit FakeRawChunkedMacComputation(absl::string_view name)
      : name_(name) {}

  absl::Status Update(absl::string_view data) override {
    absl::StrAppend(&buffer_, data);
    return absl::OkStatus();
  }

  absl::StatusOr<std::string> ComputeMac() override {
    return absl::StrCat(name_, buffer_);
  }

 private:
  const std::string name_;
  std::string buffer_;
};

class FakeRawChunkedMacVerification : public ChunkedMacVerification {
 public:
  FakeRawChunkedMacVerification(absl::string_view name, absl::string_view tag)
      : name_(name), tag_(tag) {}

  absl::Status Update(absl::string_view data) override {
    absl::StrAppend(&buffer_, data);
    return absl::OkStatus();
  }

  absl::Status VerifyMac() override {
    if (tag_ != absl::StrCat(name_, buffer_)) {
      return absl::InvalidArgumentError("FakeRawChunkedMac mismatch");
    }
    return absl::OkStatus();
  }

 private:
  const std::string name_;
  const std::string tag_;
  std::string buffer_;
};

class FakeRawChunkedMac : public ChunkedMac {
 public:
  explicit FakeRawChunkedMac(absl::string_view name) : name_(name) {}

  absl::StatusOr<std::unique_ptr<ChunkedMacComputation>> CreateComputation()
      const override {
    return std::make_unique<FakeRawChunkedMacComputation>(name_);
  }

  absl::StatusOr<std::unique_ptr<ChunkedMacVerification>> CreateVerification(
      absl::string_view tag) const override {
    return std::make_unique<FakeRawChunkedMacVerification>(name_, tag);
  }

 private:
  const std::string name_;
};

TEST(FullChunkedMacAdapterTest, ComputeAndVerifyWithPrefix) {
  const std::string prefix = "\x01\x02\x03\x04\x05";
  std::unique_ptr<ChunkedMac> raw_mac = CreateFakeRawChunkedMac("cmac0:");
  FullChunkedMacAdapter full_mac(raw_mac.get(), prefix);

  absl::StatusOr<std::unique_ptr<ChunkedMacComputation>> computation =
      full_mac.CreateComputation();
  ASSERT_THAT(computation, IsOk());
  ASSERT_THAT((*computation)->Update("da"), IsOk());
  ASSERT_THAT((*computation)->Update("ta"), IsOk());
  absl::StatusOr<std::string> tag = (*computation)->ComputeMac();
  ASSERT_THAT(tag, IsOk());
  EXPECT_THAT(*tag, StartsWith(prefix));
  EXPECT_THAT(*tag, Eq(absl::StrCat(prefix, "cmac0:data")));

  absl::StatusOr<std::unique_ptr<ChunkedMacVerification>> verification =
      full_mac.CreateVerification(*tag);
  ASSERT_THAT(verification, IsOk());
  ASSERT_THAT((*verification)->Update("d"), IsOk());
  ASSERT_THAT((*verification)->Update("ata"), IsOk());
  EXPECT_THAT((*verification)->VerifyMac(), IsOk());
}

TEST(FullChunkedMacAdapterTest, ComputeAndVerifyWithPrefixAndSuffix) {
  const std::string prefix("\x00\x02\x03\x04\x05", 5);
  const std::string suffix("\x00", 1);
  std::unique_ptr<ChunkedMac> raw_mac = CreateFakeRawChunkedMac("cmac0:");
  FullChunkedMacAdapter full_mac(raw_mac.get(), prefix, suffix);

  absl::StatusOr<std::unique_ptr<ChunkedMacComputation>> computation =
      full_mac.CreateComputation();
  ASSERT_THAT(computation, IsOk());
  ASSERT_THAT((*computation)->Update("data"), IsOk());
  absl::StatusOr<std::string> tag = (*computation)->ComputeMac();
  ASSERT_THAT(tag, IsOk());
  EXPECT_THAT(*tag, Eq(absl::StrCat(prefix, "cmac0:data", suffix)));

  absl::StatusOr<std::unique_ptr<ChunkedMacVerification>> verification =
      full_mac.CreateVerification(*tag);
  ASSERT_THAT(verification, IsOk());
  ASSERT_THAT((*verification)->Update("data"), IsOk());
  EXPECT_THAT((*verification)->VerifyMac(), IsOk());

  // Verify on the raw ChunkedMac without suffix fails, and with suffix passes.
  absl::StatusOr<std::unique_ptr<ChunkedMacVerification>> raw_verification =
      raw_mac->CreateVerification(tag->substr(prefix.size()));
  ASSERT_THAT(raw_verification, IsOk());
  ASSERT_THAT((*raw_verification)->Update("data"), IsOk());
  EXPECT_THAT((*raw_verification)->VerifyMac(),
              StatusIs(absl::StatusCode::kInvalidArgument));

  absl::StatusOr<std::unique_ptr<ChunkedMacVerification>>
      raw_verification_with_suffix =
          raw_mac->CreateVerification(tag->substr(prefix.size()));
  ASSERT_THAT(raw_verification_with_suffix, IsOk());
  ASSERT_THAT(
      (*raw_verification_with_suffix)->Update(absl::StrCat("data", suffix)),
      IsOk());
  EXPECT_THAT((*raw_verification_with_suffix)->VerifyMac(), IsOk());
}

TEST(FullChunkedMacAdapterTest, ComputeAndVerifyWithEmptyPrefix) {
  std::unique_ptr<ChunkedMac> raw_mac = CreateFakeRawChunkedMac("cmac0:");
  FullChunkedMacAdapter full_mac(raw_mac.get(), "");

  absl::StatusOr<std::unique_ptr<ChunkedMacComputation>> computation =
      full_mac.CreateComputation();
  ASSERT_THAT(computation, IsOk());
  ASSERT_THAT((*computation)->Update("data"), IsOk());
  absl::StatusOr<std::string> tag = (*computation)->ComputeMac();
  ASSERT_THAT(tag, IsOkAndHolds("cmac0:data"));

  absl::StatusOr<std::unique_ptr<ChunkedMacVerification>> verification =
      full_mac.CreateVerification(*tag);
  ASSERT_THAT(verification, IsOk());
  ASSERT_THAT((*verification)->Update("data"), IsOk());
  EXPECT_THAT((*verification)->VerifyMac(), IsOk());
}

TEST(FullChunkedMacAdapterTest, VerifyFailsOnPrefixMismatch) {
  const std::string prefix = "\x01\x02\x03\x04\x05";
  StrictMock<MockChunkedMac> mock_mac;
  FullChunkedMacAdapter full_mac(&mock_mac, prefix);

  absl::StatusOr<std::unique_ptr<ChunkedMacVerification>> verification =
      full_mac.CreateVerification("wrong_prefix_tag");
  ASSERT_THAT(verification, IsOk());
  ASSERT_THAT((*verification)->Update("data"), IsOk());
  EXPECT_THAT((*verification)->VerifyMac(),
              StatusIs(absl::StatusCode::kInvalidArgument,
                       HasSubstr("output prefix mismatch")));
  EXPECT_THAT((*verification)->Update("more"),
              StatusIs(absl::StatusCode::kFailedPrecondition));
  EXPECT_THAT((*verification)->VerifyMac(),
              StatusIs(absl::StatusCode::kFailedPrecondition));
}

TEST(FullChunkedMacAdapterTest, OperationsFailAfterFinalize) {
  FakeRawChunkedMac raw_mac("cmac0:");
  FullChunkedMacAdapter full_mac(&raw_mac, "\x01\x02\x03\x04\x05");

  absl::StatusOr<std::unique_ptr<ChunkedMacComputation>> computation =
      full_mac.CreateComputation();
  ASSERT_THAT(computation, IsOk());
  ASSERT_THAT((*computation)->Update("data"), IsOk());
  absl::StatusOr<std::string> tag = (*computation)->ComputeMac();
  ASSERT_THAT(tag, IsOk());
  EXPECT_THAT((*computation)->Update("more"),
              StatusIs(absl::StatusCode::kFailedPrecondition));
  EXPECT_THAT((*computation)->ComputeMac(),
              StatusIs(absl::StatusCode::kFailedPrecondition));

  absl::StatusOr<std::unique_ptr<ChunkedMacVerification>> verification =
      full_mac.CreateVerification(*tag);
  ASSERT_THAT(verification, IsOk());
  ASSERT_THAT((*verification)->Update("data"), IsOk());
  ASSERT_THAT((*verification)->VerifyMac(), IsOk());
  EXPECT_THAT((*verification)->Update("more"),
              StatusIs(absl::StatusCode::kFailedPrecondition));
  EXPECT_THAT((*verification)->VerifyMac(),
              StatusIs(absl::StatusCode::kFailedPrecondition));

  absl::StatusOr<std::unique_ptr<ChunkedMacVerification>> failing_verification =
      full_mac.CreateVerification(*tag);
  ASSERT_THAT(failing_verification, IsOk());
  ASSERT_THAT((*failing_verification)->Update("wrong"), IsOk());
  EXPECT_THAT((*failing_verification)->VerifyMac(),
              StatusIs(absl::StatusCode::kInvalidArgument));
  EXPECT_THAT((*failing_verification)->Update("more"),
              StatusIs(absl::StatusCode::kFailedPrecondition));
  EXPECT_THAT((*failing_verification)->VerifyMac(),
              StatusIs(absl::StatusCode::kFailedPrecondition));
}

TEST(FullChunkedMacAdapterTest, OwnsPrefixAndSuffix) {
  std::unique_ptr<ChunkedMac> raw_mac = CreateFakeRawChunkedMac("cmac0:");
  std::unique_ptr<ChunkedMac> full_mac;
  {
    std::string prefix("\x00\x02\x03\x04\x05", 5);
    std::string suffix("\x00", 1);
    full_mac =
        std::make_unique<FullChunkedMacAdapter>(raw_mac.get(), prefix, suffix);
    prefix.assign(5, 'x');
    suffix.assign(1, 'y');
  }

  absl::StatusOr<std::unique_ptr<ChunkedMacComputation>> computation =
      full_mac->CreateComputation();
  ASSERT_THAT(computation, IsOk());
  ASSERT_THAT((*computation)->Update("data"), IsOk());
  absl::StatusOr<std::string> tag = (*computation)->ComputeMac();
  ASSERT_THAT(tag, IsOk());
  EXPECT_THAT(*tag, StartsWith(std::string("\x00\x02\x03\x04\x05", 5)));
  EXPECT_THAT(*tag, Eq(absl::StrCat(std::string("\x00\x02\x03\x04\x05", 5),
                                    "cmac0:data", std::string("\x00", 1))));

  absl::StatusOr<std::unique_ptr<ChunkedMacVerification>> raw_verification =
      raw_mac->CreateVerification(tag->substr(5));
  ASSERT_THAT(raw_verification, IsOk());
  ASSERT_THAT((*raw_verification)->Update(std::string("data\x00", 5)), IsOk());
  EXPECT_THAT((*raw_verification)->VerifyMac(), IsOk());

  absl::StatusOr<std::unique_ptr<ChunkedMacVerification>> bad_raw_verification =
      raw_mac->CreateVerification(tag->substr(5));
  ASSERT_THAT(bad_raw_verification, IsOk());
  ASSERT_THAT((*bad_raw_verification)->Update("data"), IsOk());
  EXPECT_THAT((*bad_raw_verification)->VerifyMac(),
              StatusIs(absl::StatusCode::kInvalidArgument));

  absl::StatusOr<std::unique_ptr<ChunkedMacVerification>> verification =
      full_mac->CreateVerification(*tag);
  ASSERT_THAT(verification, IsOk());
  ASSERT_THAT((*verification)->Update("data"), IsOk());
  EXPECT_THAT((*verification)->VerifyMac(), IsOk());
}

TEST(FullChunkedMacAdapterTest, ComputationOutlivesFullChunkedMacAdapter) {
  std::unique_ptr<ChunkedMac> raw_mac = CreateFakeRawChunkedMac("cmac0:");
  std::unique_ptr<ChunkedMacComputation> computation;
  {
    std::string prefix = "\x01\x02\x03\x04\x05";
    std::string suffix("\x00", 1);
    FullChunkedMacAdapter full_mac(raw_mac.get(), prefix, suffix);
    absl::StatusOr<std::unique_ptr<ChunkedMacComputation>> created =
        full_mac.CreateComputation();
    ASSERT_THAT(created, IsOk());
    computation = *std::move(created);
    prefix.assign(5, 'x');
    suffix.assign(1, 'y');
  }
  ASSERT_THAT(computation->Update("data"), IsOk());
  EXPECT_THAT(computation->ComputeMac(),
              IsOkAndHolds(absl::StrCat("\x01\x02\x03\x04\x05", "cmac0:data",
                                        absl::string_view("\x00", 1))));
}

TEST(FullChunkedMacAdapterTest, VerificationOutlivesFullChunkedMacAdapter) {
  std::unique_ptr<ChunkedMac> raw_mac = CreateFakeRawChunkedMac("cmac0:");
  std::unique_ptr<ChunkedMacVerification> verification;
  {
    std::string prefix = "\x01\x02\x03\x04\x05";
    std::string suffix("\x00", 1);
    FullChunkedMacAdapter full_mac(raw_mac.get(), prefix, suffix);
    absl::StatusOr<std::unique_ptr<ChunkedMacVerification>> created =
        full_mac.CreateVerification(
            absl::StrCat(prefix, "cmac0:data", absl::string_view("\x00", 1)));
    ASSERT_THAT(created, IsOk());
    verification = *std::move(created);
    prefix.assign(5, 'x');
    suffix.assign(1, 'y');
  }
  ASSERT_THAT(verification->Update("data"), IsOk());
  EXPECT_THAT(verification->VerifyMac(), IsOk());
}

TEST(FullChunkedMacAdapterTest, CreateComputationPropagatesError) {
  StrictMock<MockChunkedMac> mock_mac;
  EXPECT_CALL(mock_mac, CreateComputation())
      .WillOnce(
          Return(ByMove(absl::InternalError("create computation error"))));
  FullChunkedMacAdapter full_mac(&mock_mac,
                                 std::string("\x00\x02\x03\x04\x05", 5),
                                 std::string("\x00", 1));
  EXPECT_THAT(full_mac.CreateComputation(),
              StatusIs(absl::StatusCode::kInternal,
                       HasSubstr("create computation error")));
}

TEST(FullChunkedMacAdapterTest, ComputeMacPropagatesSuffixUpdateError) {
  const std::string prefix("\x00\x02\x03\x04\x05", 5);
  const std::string suffix("\x00", 1);
  StrictMock<MockChunkedMac> mock_mac;
  auto mock_computation =
      std::make_unique<StrictMock<MockChunkedMacComputation>>();
  EXPECT_CALL(*mock_computation, Update("data"))
      .WillOnce(Return(absl::OkStatus()));
  EXPECT_CALL(*mock_computation, Update(suffix))
      .WillOnce(Return(absl::InternalError("suffix error")));
  EXPECT_CALL(mock_mac, CreateComputation())
      .WillOnce(Return(ByMove(std::unique_ptr<ChunkedMacComputation>(
          std::move(mock_computation)))));
  FullChunkedMacAdapter full_mac(&mock_mac, prefix, suffix);

  absl::StatusOr<std::unique_ptr<ChunkedMacComputation>> comp =
      full_mac.CreateComputation();
  ASSERT_THAT(comp, IsOk());
  ASSERT_THAT((*comp)->Update("data"), IsOk());
  EXPECT_THAT((*comp)->ComputeMac(),
              StatusIs(absl::StatusCode::kInternal, HasSubstr("suffix error")));
  EXPECT_THAT((*comp)->Update("more"),
              StatusIs(absl::StatusCode::kFailedPrecondition));
  EXPECT_THAT((*comp)->ComputeMac(),
              StatusIs(absl::StatusCode::kFailedPrecondition));
}

TEST(FullChunkedMacAdapterTest, ComputeMacPropagatesFinalizationError) {
  StrictMock<MockChunkedMac> mock_mac;
  auto mock_comp_compute_err =
      std::make_unique<StrictMock<MockChunkedMacComputation>>();
  EXPECT_CALL(*mock_comp_compute_err, ComputeMac())
      .WillOnce(Return(absl::InternalError("raw compute error")));
  EXPECT_CALL(mock_mac, CreateComputation())
      .WillOnce(Return(ByMove(std::unique_ptr<ChunkedMacComputation>(
          std::move(mock_comp_compute_err)))));
  FullChunkedMacAdapter full_mac(&mock_mac,
                                 std::string("\x00\x02\x03\x04\x05", 5));

  absl::StatusOr<std::unique_ptr<ChunkedMacComputation>> comp =
      full_mac.CreateComputation();
  ASSERT_THAT(comp, IsOk());
  EXPECT_THAT((*comp)->ComputeMac(), StatusIs(absl::StatusCode::kInternal,
                                              HasSubstr("raw compute error")));
  EXPECT_THAT((*comp)->Update("more"),
              StatusIs(absl::StatusCode::kFailedPrecondition));
  EXPECT_THAT((*comp)->ComputeMac(),
              StatusIs(absl::StatusCode::kFailedPrecondition));
}

TEST(FullChunkedMacAdapterTest, CreateVerificationPropagatesError) {
  const std::string prefix("\x00\x02\x03\x04\x05", 5);
  StrictMock<MockChunkedMac> mock_mac;
  EXPECT_CALL(mock_mac, CreateVerification("raw_tag"))
      .WillOnce(
          Return(ByMove(absl::InternalError("create verification error"))));
  FullChunkedMacAdapter full_mac(&mock_mac, prefix, std::string("\x00", 1));

  EXPECT_THAT(full_mac.CreateVerification(absl::StrCat(prefix, "raw_tag")),
              StatusIs(absl::StatusCode::kInternal,
                       HasSubstr("create verification error")));
}

TEST(FullChunkedMacAdapterTest, VerifyMacPropagatesSuffixUpdateError) {
  const std::string prefix("\x00\x02\x03\x04\x05", 5);
  const std::string suffix("\x00", 1);
  StrictMock<MockChunkedMac> mock_mac;
  auto mock_ver_suffix_err =
      std::make_unique<StrictMock<MockChunkedMacVerification>>();
  EXPECT_CALL(*mock_ver_suffix_err, Update(suffix))
      .WillOnce(Return(absl::InternalError("ver suffix error")));
  EXPECT_CALL(mock_mac, CreateVerification("raw_tag"))
      .WillOnce(Return(ByMove(std::unique_ptr<ChunkedMacVerification>(
          std::move(mock_ver_suffix_err)))));
  FullChunkedMacAdapter full_mac(&mock_mac, prefix, suffix);

  absl::StatusOr<std::unique_ptr<ChunkedMacVerification>> ver_suffix =
      full_mac.CreateVerification(absl::StrCat(prefix, "raw_tag"));
  ASSERT_THAT(ver_suffix, IsOk());
  EXPECT_THAT(
      (*ver_suffix)->VerifyMac(),
      StatusIs(absl::StatusCode::kInternal, HasSubstr("ver suffix error")));
  EXPECT_THAT((*ver_suffix)->Update("more"),
              StatusIs(absl::StatusCode::kFailedPrecondition));
  EXPECT_THAT((*ver_suffix)->VerifyMac(),
              StatusIs(absl::StatusCode::kFailedPrecondition));
}

TEST(FullChunkedMacAdapterTest, VerifyMacPropagatesFinalizationError) {
  const std::string prefix("\x00\x02\x03\x04\x05", 5);
  const std::string suffix("\x00", 1);
  StrictMock<MockChunkedMac> mock_mac;
  auto mock_verification =
      std::make_unique<StrictMock<MockChunkedMacVerification>>();
  EXPECT_CALL(*mock_verification, Update("data"))
      .WillOnce(Return(absl::OkStatus()));
  EXPECT_CALL(*mock_verification, Update(suffix))
      .WillOnce(Return(absl::OkStatus()));
  EXPECT_CALL(*mock_verification, VerifyMac())
      .WillOnce(Return(absl::InternalError("verify error")));
  EXPECT_CALL(mock_mac, CreateVerification("raw_tag"))
      .WillOnce(Return(ByMove(std::unique_ptr<ChunkedMacVerification>(
          std::move(mock_verification)))));
  FullChunkedMacAdapter full_mac(&mock_mac, prefix, suffix);

  absl::StatusOr<std::unique_ptr<ChunkedMacVerification>> ver =
      full_mac.CreateVerification(absl::StrCat(prefix, "raw_tag"));
  ASSERT_THAT(ver, IsOk());
  ASSERT_THAT((*ver)->Update("data"), IsOk());
  EXPECT_THAT((*ver)->VerifyMac(),
              StatusIs(absl::StatusCode::kInternal, HasSubstr("verify error")));
  EXPECT_THAT((*ver)->Update("more"),
              StatusIs(absl::StatusCode::kFailedPrecondition));
  EXPECT_THAT((*ver)->VerifyMac(),
              StatusIs(absl::StatusCode::kFailedPrecondition));
}

using FullChunkedMacAdapterHmacTest = TestWithParam<HmacTestVector>;

TEST_P(FullChunkedMacAdapterHmacTest, ComputeAndVerifyMac) {
  if (IsFipsModeEnabled() && !IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Test is skipped if kOnlyUseFips is set, but BoringCrypto "
                    "is not available.";
  }
  const HmacTestVector& test_vector = GetParam();
  absl::StatusOr<std::unique_ptr<ChunkedMac>> raw_mac =
      CreateRawChunkedHmac(test_vector.key);
  ASSERT_THAT(raw_mac, IsOk());

  std::string message_suffix = test_vector.key.GetParameters().GetVariant() ==
                                       HmacParameters::Variant::kLegacy
                                   ? std::string("\0", 1)
                                   : "";
  FullChunkedMacAdapter full_mac(raw_mac->get(),
                                 std::string(test_vector.key.GetOutputPrefix()),
                                 message_suffix);

  absl::StatusOr<std::unique_ptr<ChunkedMacComputation>> computation =
      full_mac.CreateComputation();
  ASSERT_THAT(computation, IsOk());
  size_t split = test_vector.message.size() / 2;
  absl::string_view message_view(test_vector.message);
  ASSERT_THAT((*computation)->Update(message_view.substr(0, split)), IsOk());
  ASSERT_THAT((*computation)->Update(message_view.substr(split)), IsOk());
  EXPECT_THAT((*computation)->ComputeMac(), IsOkAndHolds(Eq(test_vector.tag)));

  absl::StatusOr<std::unique_ptr<ChunkedMacVerification>> verification =
      full_mac.CreateVerification(test_vector.tag);
  ASSERT_THAT(verification, IsOk());
  ASSERT_THAT((*verification)->Update(message_view.substr(0, split)), IsOk());
  ASSERT_THAT((*verification)->Update(message_view.substr(split)), IsOk());
  EXPECT_THAT((*verification)->VerifyMac(), IsOk());

  if (test_vector.key.GetParameters().GetVariant() ==
      HmacParameters::Variant::kLegacy) {
    absl::string_view raw_tag =
        absl::string_view(test_vector.tag)
            .substr(test_vector.key.GetOutputPrefix().size());
    absl::StatusOr<std::unique_ptr<ChunkedMacVerification>> raw_verification =
        (*raw_mac)->CreateVerification(raw_tag);
    ASSERT_THAT(raw_verification, IsOk());
    ASSERT_THAT((*raw_verification)->Update(test_vector.message), IsOk());
    EXPECT_THAT((*raw_verification)->VerifyMac(),
                StatusIs(absl::StatusCode::kInvalidArgument));
  }
}

TEST_P(FullChunkedMacAdapterHmacTest, VerifyModifiedOrTruncatedMacFails) {
  if (IsFipsModeEnabled() && !IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Test is skipped if kOnlyUseFips is set, but BoringCrypto "
                    "is not available.";
  }
  const HmacTestVector& test_vector = GetParam();
  absl::StatusOr<std::unique_ptr<ChunkedMac>> raw_mac =
      CreateRawChunkedHmac(test_vector.key);
  ASSERT_THAT(raw_mac, IsOk());

  std::string message_suffix = test_vector.key.GetParameters().GetVariant() ==
                                       HmacParameters::Variant::kLegacy
                                   ? std::string("\0", 1)
                                   : "";
  FullChunkedMacAdapter full_mac(raw_mac->get(),
                                 std::string(test_vector.key.GetOutputPrefix()),
                                 message_suffix);

  for (size_t i = 0; i < test_vector.tag.size(); ++i) {
    std::string modified_tag = test_vector.tag;
    modified_tag[i] ^= 0x01;
    absl::StatusOr<std::unique_ptr<ChunkedMacVerification>> bad_verification =
        full_mac.CreateVerification(modified_tag);
    ASSERT_THAT(bad_verification, IsOk());
    ASSERT_THAT((*bad_verification)->Update(test_vector.message), IsOk());
    EXPECT_THAT((*bad_verification)->VerifyMac(),
                StatusIs(absl::StatusCode::kInvalidArgument));
  }
  for (size_t i = 0; i < test_vector.tag.size(); ++i) {
    absl::StatusOr<std::unique_ptr<ChunkedMacVerification>> bad_verification =
        full_mac.CreateVerification(
            absl::string_view(test_vector.tag).substr(0, i));
    ASSERT_THAT(bad_verification, IsOk());
    ASSERT_THAT((*bad_verification)->Update(test_vector.message), IsOk());
    EXPECT_THAT((*bad_verification)->VerifyMac(),
                StatusIs(absl::StatusCode::kInvalidArgument));
  }
  absl::StatusOr<std::unique_ptr<ChunkedMacVerification>> extended_verification =
      full_mac.CreateVerification(test_vector.tag + "x");
  ASSERT_THAT(extended_verification, IsOk());
  ASSERT_THAT((*extended_verification)->Update(test_vector.message), IsOk());
  EXPECT_THAT((*extended_verification)->VerifyMac(),
              StatusIs(absl::StatusCode::kInvalidArgument));

  absl::StatusOr<std::unique_ptr<ChunkedMacVerification>> bad_msg_verification =
      full_mac.CreateVerification(test_vector.tag);
  ASSERT_THAT(bad_msg_verification, IsOk());
  ASSERT_THAT((*bad_msg_verification)->Update(test_vector.message + "x"),
              IsOk());
  EXPECT_THAT((*bad_msg_verification)->VerifyMac(),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

INSTANTIATE_TEST_SUITE_P(FullChunkedMacAdapterHmacTests,
                         FullChunkedMacAdapterHmacTest,
                         ValuesIn(CreateHmacTestVectors()), HmacTestVectorName);

using FullChunkedMacAdapterCmacTest = TestWithParam<TinkAesCmacTestVector>;

TEST_P(FullChunkedMacAdapterCmacTest, ComputeAndVerifyMac) {
  if (IsFipsModeEnabled()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode";
  }
  const TinkAesCmacTestVector& test_vector = GetParam();
  absl::StatusOr<std::unique_ptr<ChunkedMac>> raw_mac =
      CreateRawChunkedCmac(test_vector.key);
  ASSERT_THAT(raw_mac, IsOk());

  std::string message_suffix = test_vector.key.GetParameters().GetVariant() ==
                                       AesCmacParameters::Variant::kLegacy
                                   ? std::string("\0", 1)
                                   : "";
  FullChunkedMacAdapter full_mac(raw_mac->get(),
                                 std::string(test_vector.key.GetOutputPrefix()),
                                 message_suffix);

  absl::StatusOr<std::unique_ptr<ChunkedMacComputation>> computation =
      full_mac.CreateComputation();
  ASSERT_THAT(computation, IsOk());
  ASSERT_THAT((*computation)->Update(test_vector.message), IsOk());
  EXPECT_THAT((*computation)->ComputeMac(), IsOkAndHolds(Eq(test_vector.tag)));

  absl::StatusOr<std::unique_ptr<ChunkedMacVerification>> verification =
      full_mac.CreateVerification(test_vector.tag);
  ASSERT_THAT(verification, IsOk());
  ASSERT_THAT((*verification)->Update(test_vector.message), IsOk());
  EXPECT_THAT((*verification)->VerifyMac(), IsOk());

  if (test_vector.key.GetParameters().GetVariant() ==
      AesCmacParameters::Variant::kLegacy) {
    absl::string_view raw_tag =
        absl::string_view(test_vector.tag)
            .substr(test_vector.key.GetOutputPrefix().size());
    absl::StatusOr<std::unique_ptr<ChunkedMacVerification>> raw_verification =
        (*raw_mac)->CreateVerification(raw_tag);
    ASSERT_THAT(raw_verification, IsOk());
    ASSERT_THAT((*raw_verification)->Update(test_vector.message), IsOk());
    EXPECT_THAT((*raw_verification)->VerifyMac(),
                StatusIs(absl::StatusCode::kInvalidArgument));
  }
}

TEST_P(FullChunkedMacAdapterCmacTest, VerifyModifiedOrTruncatedMacFails) {
  if (IsFipsModeEnabled()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode";
  }
  const TinkAesCmacTestVector& test_vector = GetParam();
  absl::StatusOr<std::unique_ptr<ChunkedMac>> raw_mac =
      CreateRawChunkedCmac(test_vector.key);
  ASSERT_THAT(raw_mac, IsOk());

  std::string message_suffix = test_vector.key.GetParameters().GetVariant() ==
                                       AesCmacParameters::Variant::kLegacy
                                   ? std::string("\0", 1)
                                   : "";
  FullChunkedMacAdapter full_mac(raw_mac->get(),
                                 std::string(test_vector.key.GetOutputPrefix()),
                                 message_suffix);

  for (size_t i = 0; i < test_vector.tag.size(); ++i) {
    SCOPED_TRACE(absl::StrCat("at modified tag byte ", i));
    std::string modified_tag = test_vector.tag;
    modified_tag[i] ^= 0x01;
    absl::StatusOr<std::unique_ptr<ChunkedMacVerification>> bad_tag_verification =
        full_mac.CreateVerification(modified_tag);
    ASSERT_THAT(bad_tag_verification, IsOk());
    ASSERT_THAT((*bad_tag_verification)->Update(test_vector.message), IsOk());
    EXPECT_THAT((*bad_tag_verification)->VerifyMac(),
                StatusIs(absl::StatusCode::kInvalidArgument));
  }
  for (size_t i = 0; i < test_vector.tag.size(); ++i) {
    SCOPED_TRACE(absl::StrCat("at truncated tag length ", i));
    absl::StatusOr<std::unique_ptr<ChunkedMacVerification>> bad_verification =
        full_mac.CreateVerification(
            absl::string_view(test_vector.tag).substr(0, i));
    ASSERT_THAT(bad_verification, IsOk());
    ASSERT_THAT((*bad_verification)->Update(test_vector.message), IsOk());
    EXPECT_THAT((*bad_verification)->VerifyMac(),
                StatusIs(absl::StatusCode::kInvalidArgument));
  }
  absl::StatusOr<std::unique_ptr<ChunkedMacVerification>> extended_verification =
      full_mac.CreateVerification(test_vector.tag + "x");
  ASSERT_THAT(extended_verification, IsOk());
  ASSERT_THAT((*extended_verification)->Update(test_vector.message), IsOk());
  EXPECT_THAT((*extended_verification)->VerifyMac(),
              StatusIs(absl::StatusCode::kInvalidArgument));
  absl::StatusOr<std::unique_ptr<ChunkedMacVerification>> bad_msg_verification =
      full_mac.CreateVerification(test_vector.tag);
  ASSERT_THAT(bad_msg_verification, IsOk());
  ASSERT_THAT((*bad_msg_verification)->Update(test_vector.message + "x"),
              IsOk());
  EXPECT_THAT((*bad_msg_verification)->VerifyMac(),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

INSTANTIATE_TEST_SUITE_P(
    FullChunkedMacAdapterCmacTests, FullChunkedMacAdapterCmacTest,
    ValuesIn(AesCmacTestVectors()),
    [](const TestParamInfo<TinkAesCmacTestVector>& info) {
      return info.param.test_name;
    });

}  // namespace
}  // namespace internal
}  // namespace tink
}  // namespace crypto
