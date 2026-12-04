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

#include "tink/signature/public_key_verify_wrapper.h"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/container/flat_hash_map.h"
#include "absl/memory/memory.h"
#include "absl/status/status.h"
#include "absl/status/status_matchers.h"
#include "absl/strings/str_cat.h"
#include "absl/strings/string_view.h"
#include "tink/crypto_format.h"
#include "tink/internal/monitoring.h"
#include "tink/internal/monitoring_client_mocks.h"
#include "tink/internal/primitive_set.h"
#include "tink/internal/registry_impl.h"
#include "tink/public_key_sign.h"
#include "tink/public_key_verify.h"
#include "tink/registry.h"
#include "tink/signature/failing_signature.h"
#include "tink/util/status.h"
#include "tink/util/statusor.h"
#include "tink/util/test_matchers.h"
#include "tink/util/test_util.h"
#include "proto/tink.pb.h"

namespace crypto {
namespace tink {
namespace {

using ::absl_testing::IsOk;
using ::absl_testing::IsOkAndHolds;
using ::absl_testing::StatusIs;
using ::crypto::tink::internal::PrimitiveSet;
using ::crypto::tink::test::DummyPublicKeySign;
using ::crypto::tink::test::DummyPublicKeyVerify;
using ::google::crypto::tink::KeysetInfo;
using ::google::crypto::tink::KeyStatusType;
using ::google::crypto::tink::OutputPrefixType;
using ::testing::_;
using ::testing::ByMove;
using ::testing::IsNull;
using ::testing::Not;
using ::testing::NotNull;
using ::testing::Return;
using ::testing::StrictMock;
using ::testing::Test;
using ::testing::TestParamInfo;
using ::testing::TestWithParam;
using ::testing::Values;

class PublicKeyVerifySetWrapperTest : public ::testing::Test {
 protected:
  void SetUp() override {}
  void TearDown() override {}
};

TEST_F(PublicKeyVerifySetWrapperTest, testBasic) {
  {  // pk_verify_set is nullptr.
    auto pk_verify_result = PublicKeyVerifyWrapper().Wrap(nullptr);
    EXPECT_THAT(pk_verify_result, Not(IsOk()));
    EXPECT_EQ(absl::StatusCode::kInternal, pk_verify_result.status().code());
    EXPECT_PRED_FORMAT2(testing::IsSubstring, "non-NULL",
                        std::string(pk_verify_result.status().message()));
  }

  {  // pk_verify_set has no primary primitive.
    auto pk_verify_set = std::make_unique<PrimitiveSet<PublicKeyVerify>>();
    auto pk_verify_result =
        PublicKeyVerifyWrapper().Wrap(std::move(pk_verify_set));
    EXPECT_THAT(pk_verify_result, Not(IsOk()));
    EXPECT_EQ(absl::StatusCode::kInvalidArgument,
              pk_verify_result.status().code());
    EXPECT_PRED_FORMAT2(testing::IsSubstring, "no primary",
                        std::string(pk_verify_result.status().message()));
  }

  {  // Correct pk_verify_set;
    KeysetInfo::KeyInfo* key_info;
    KeysetInfo keyset_info;

    uint32_t key_id_0 = 1234543;
    key_info = keyset_info.add_key_info();
    key_info->set_output_prefix_type(OutputPrefixType::RAW);
    key_info->set_key_id(key_id_0);
    key_info->set_status(KeyStatusType::ENABLED);

    uint32_t key_id_1 = 726329;
    key_info = keyset_info.add_key_info();
    key_info->set_output_prefix_type(OutputPrefixType::LEGACY);
    key_info->set_key_id(key_id_1);
    key_info->set_status(KeyStatusType::ENABLED);

    uint32_t key_id_2 = 7213743;
    key_info = keyset_info.add_key_info();
    key_info->set_output_prefix_type(OutputPrefixType::TINK);
    key_info->set_key_id(key_id_2);
    key_info->set_status(KeyStatusType::ENABLED);

    std::string signature_name_0 = "signature_0";
    std::string signature_name_1 = "signature_1";
    std::string signature_name_2 = "signature_2";
    PrimitiveSet<PublicKeyVerify>::Builder pk_verify_set_builder;
    pk_verify_set_builder.AddPrimitive(
        std::make_unique<DummyPublicKeyVerify>(signature_name_0),
        keyset_info.key_info(0));
    pk_verify_set_builder.AddPrimitive(
        std::make_unique<DummyPublicKeyVerify>(signature_name_1),
        keyset_info.key_info(1));
    pk_verify_set_builder.AddPrimaryPrimitive(
        std::make_unique<DummyPublicKeyVerify>(signature_name_2),
        keyset_info.key_info(2));
    absl::StatusOr<PrimitiveSet<PublicKeyVerify>> pk_verify_set =
        std::move(pk_verify_set_builder).Build();
    ASSERT_THAT(pk_verify_set, IsOk());

    // Wrap pk_verify_set and test the resulting PublicKeyVerify.
    auto pk_verify_result = PublicKeyVerifyWrapper().Wrap(
        std::make_unique<PrimitiveSet<PublicKeyVerify>>(
            *std::move(pk_verify_set)));
    ASSERT_THAT(pk_verify_result, IsOk());
    std::unique_ptr<PublicKeyVerify> pk_verify =
        std::move(pk_verify_result.value());
    std::string data = "some data to sign";
    std::unique_ptr<PublicKeySign> pk_sign(
        new DummyPublicKeySign(signature_name_0));
    std::string signature = pk_sign->Sign(data).value();
    absl::Status status = pk_verify->Verify(signature, data);
    EXPECT_THAT(status, IsOk());
  }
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

constexpr absl::string_view kData = "some data to sign";

struct TestKey {
  absl::string_view name;
  uint32_t key_id;
  OutputPrefixType prefix_type;
};

struct PrefixVector {
  TestKey key;
  absl::string_view prefix_hex;
  absl::string_view signed_suffix;
};

// PrimitiveSet leaves the identifier empty for WITH_ID_REQUIREMENT (no prefix
// is added to the signature).
constexpr PrefixVector kWithIdVector = {
    {"with_id", 0xddeeff00, OutputPrefixType::WITH_ID_REQUIREMENT}, "", ""};
constexpr PrefixVector kRawVector = {
    {"raw", 0x01020304, OutputPrefixType::RAW}, "", ""};
constexpr PrefixVector kTinkVector = {
    {"tink", 0x11223344, OutputPrefixType::TINK}, "0111223344", ""};
constexpr PrefixVector kCrunchyVector = {
    {"crunchy", 0x55667788, OutputPrefixType::CRUNCHY}, "0055667788", ""};
constexpr PrefixVector kLegacyVector = {
    {"legacy", 0x99aabbcc, OutputPrefixType::LEGACY},
    "0099aabbcc",
    absl::string_view("\0", 1)};

std::string PrefixVectorName(const TestParamInfo<PrefixVector>& info) {
  return std::string(info.param.key.name);
}

absl::StatusOr<std::unique_ptr<PublicKeyVerify>> WrapTestKeys(
    const std::vector<TestKey>& keys) {
  PrimitiveSet<PublicKeyVerify>::Builder builder;
  for (size_t i = 0; i < keys.size(); ++i) {
    KeysetInfo::KeyInfo info = PopulateKeyInfo(
        keys[i].key_id, keys[i].prefix_type, KeyStatusType::ENABLED);
    auto primitive = std::make_unique<DummyPublicKeyVerify>(keys[i].name);
    if (i == 0) {
      builder.AddPrimaryPrimitive(std::move(primitive), info);
    } else {
      builder.AddPrimitive(std::move(primitive), info);
    }
  }
  absl::StatusOr<PrimitiveSet<PublicKeyVerify>> primitive_set =
      std::move(builder).Build();
  if (!primitive_set.ok()) {
    return primitive_set.status();
  }
  return PublicKeyVerifyWrapper().Wrap(
      std::make_unique<PrimitiveSet<PublicKeyVerify>>(
          *std::move(primitive_set)));
}

absl::StatusOr<std::string> SignVector(const PrefixVector& vec,
                                       absl::string_view data) {
  absl::StatusOr<std::string> raw_sig =
      DummyPublicKeySign(vec.key.name)
          .Sign(absl::StrCat(data, vec.signed_suffix));
  if (!raw_sig.ok()) {
    return raw_sig.status();
  }
  return absl::StrCat(test::HexDecodeOrDie(vec.prefix_hex), *raw_sig);
}

class AlwaysOkPublicKeyVerify final : public PublicKeyVerify {
 public:
  absl::Status Verify(absl::string_view /*signature*/,
                      absl::string_view /*data*/) const override {
    return absl::OkStatus();
  }
};

absl::StatusOr<std::unique_ptr<PublicKeyVerify>> WrapSingleAlwaysOk(
    uint32_t key_id, OutputPrefixType prefix_type) {
  PrimitiveSet<PublicKeyVerify>::Builder builder;
  builder.AddPrimaryPrimitive(
      std::make_unique<AlwaysOkPublicKeyVerify>(),
      PopulateKeyInfo(key_id, prefix_type, KeyStatusType::ENABLED));
  absl::StatusOr<PrimitiveSet<PublicKeyVerify>> primitive_set =
      std::move(builder).Build();
  if (!primitive_set.ok()) {
    return primitive_set.status();
  }
  return PublicKeyVerifyWrapper().Wrap(
      std::make_unique<PrimitiveSet<PublicKeyVerify>>(
          *std::move(primitive_set)));
}

// All 5 output prefix types in a single keyset.
class PublicKeyVerifyOutputPrefixTest : public TestWithParam<PrefixVector> {
 protected:
  void SetUp() override {
    absl::StatusOr<std::unique_ptr<PublicKeyVerify>> verifier =
        WrapTestKeys({kWithIdVector.key, kRawVector.key, kTinkVector.key,
                      kCrunchyVector.key, kLegacyVector.key});
    ASSERT_THAT(verifier, IsOk());
    verifier_ = *std::move(verifier);
  }

  std::unique_ptr<PublicKeyVerify> verifier_;
};

TEST_P(PublicKeyVerifyOutputPrefixTest, VerifyValidSignature) {
  absl::StatusOr<std::string> sig = SignVector(GetParam(), kData);
  ASSERT_THAT(sig, IsOk());
  EXPECT_THAT(verifier_->Verify(*sig, kData), IsOk());
}

INSTANTIATE_TEST_SUITE_P(
    AllPrefixTypes, PublicKeyVerifyOutputPrefixTest,
    Values(kWithIdVector, kRawVector, kTinkVector, kCrunchyVector,
           kLegacyVector),
    PrefixVectorName);

// Negative checks for prefixed keys (TINK, CRUNCHY, LEGACY).
class PublicKeyVerifyPrefixedKeyTest : public TestWithParam<PrefixVector> {
 protected:
  void SetUp() override {
    absl::StatusOr<std::unique_ptr<PublicKeyVerify>> verifier =
        WrapTestKeys({kTinkVector.key, kCrunchyVector.key, kLegacyVector.key});
    ASSERT_THAT(verifier, IsOk());
    verifier_ = *std::move(verifier);
  }

  std::unique_ptr<PublicKeyVerify> verifier_;
};

TEST_P(PublicKeyVerifyPrefixedKeyTest, RejectsWrongPrefixVersionByte) {
  absl::StatusOr<std::string> sig = SignVector(GetParam(), kData);
  ASSERT_THAT(sig, IsOk());
  ASSERT_THAT(verifier_->Verify(*sig, kData), IsOk());

  std::string swapped_start_byte = *sig;
  swapped_start_byte[0] ^= 0x01;
  EXPECT_THAT(verifier_->Verify(swapped_start_byte, kData),
              StatusIs(absl::StatusCode::kInvalidArgument));

  std::string unknown_start_byte = *sig;
  unknown_start_byte[0] = 0x02;
  EXPECT_THAT(verifier_->Verify(unknown_start_byte, kData),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST_P(PublicKeyVerifyPrefixedKeyTest, RejectsWrongKeyId) {
  absl::StatusOr<std::string> sig = SignVector(GetParam(), kData);
  ASSERT_THAT(sig, IsOk());
  ASSERT_THAT(verifier_->Verify(*sig, kData), IsOk());

  std::string wrong_msb_key_id = *sig;
  wrong_msb_key_id[1] ^= 0x01;
  EXPECT_THAT(verifier_->Verify(wrong_msb_key_id, kData),
              StatusIs(absl::StatusCode::kInvalidArgument));

  std::string wrong_lsb_key_id = *sig;
  wrong_lsb_key_id[4] ^= 0x01;
  EXPECT_THAT(verifier_->Verify(wrong_lsb_key_id, kData),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST_P(PublicKeyVerifyPrefixedKeyTest, RejectsUnprefixedSignature) {
  absl::StatusOr<std::string> raw_sig =
      DummyPublicKeySign(GetParam().key.name).Sign(kData);
  ASSERT_THAT(raw_sig, IsOk());
  EXPECT_THAT(verifier_->Verify(*raw_sig, kData),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

INSTANTIATE_TEST_SUITE_P(PrefixedTypes, PublicKeyVerifyPrefixedKeyTest,
                         Values(kTinkVector, kCrunchyVector, kLegacyVector),
                         PrefixVectorName);

// Unprefixed keys (RAW, WITH_ID_REQUIREMENT) must not strip prefixes.
class PublicKeyVerifyUnprefixedKeyTest : public TestWithParam<PrefixVector> {
 protected:
  void SetUp() override {
    absl::StatusOr<std::unique_ptr<PublicKeyVerify>> verifier =
        WrapTestKeys({kRawVector.key, kWithIdVector.key, kTinkVector.key});
    ASSERT_THAT(verifier, IsOk());
    verifier_ = *std::move(verifier);
  }

  std::unique_ptr<PublicKeyVerify> verifier_;
};

TEST_P(PublicKeyVerifyUnprefixedKeyTest, DoesNotStripPrefix) {
  const TestKey& key = GetParam().key;
  absl::StatusOr<std::string> raw_sig = SignVector(GetParam(), kData);
  ASSERT_THAT(raw_sig, IsOk());
  ASSERT_THAT(verifier_->Verify(*raw_sig, kData), IsOk());

  absl::StatusOr<std::string> tink_prefix = CryptoFormat::GetOutputPrefix(
      PopulateKeyInfo(key.key_id, OutputPrefixType::TINK,
                      KeyStatusType::ENABLED));
  ASSERT_THAT(tink_prefix, IsOk());
  EXPECT_THAT(verifier_->Verify(absl::StrCat(*tink_prefix, *raw_sig), kData),
              StatusIs(absl::StatusCode::kInvalidArgument));

  absl::StatusOr<std::string> legacy_prefix = CryptoFormat::GetOutputPrefix(
      PopulateKeyInfo(key.key_id, OutputPrefixType::LEGACY,
                      KeyStatusType::ENABLED));
  ASSERT_THAT(legacy_prefix, IsOk());
  EXPECT_THAT(verifier_->Verify(absl::StrCat(*legacy_prefix, *raw_sig), kData),
              StatusIs(absl::StatusCode::kInvalidArgument));

  const std::string zero_prefix(CryptoFormat::kNonRawPrefixSize, '\0');
  EXPECT_THAT(verifier_->Verify(absl::StrCat(zero_prefix, *raw_sig), kData),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

INSTANTIATE_TEST_SUITE_P(UnprefixedTypes, PublicKeyVerifyUnprefixedKeyTest,
                         Values(kRawVector, kWithIdVector), PrefixVectorName);

TEST_F(PublicKeyVerifySetWrapperTest, VerifyRejectsLegacyWithoutNullByte) {
  absl::StatusOr<std::unique_ptr<PublicKeyVerify>> verifier =
      WrapTestKeys({kLegacyVector.key, kTinkVector.key});
  ASSERT_THAT(verifier, IsOk());

  absl::StatusOr<std::string> raw_sig =
      DummyPublicKeySign(kLegacyVector.key.name).Sign(kData);
  ASSERT_THAT(raw_sig, IsOk());
  EXPECT_THAT((*verifier)->Verify(
                  absl::StrCat(test::HexDecodeOrDie(kLegacyVector.prefix_hex),
                               *raw_sig),
                  kData),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST_F(PublicKeyVerifySetWrapperTest,
       VerifyRejectsUnprefixedLegacyWithNullByte) {
  absl::StatusOr<std::unique_ptr<PublicKeyVerify>> verifier =
      WrapTestKeys({kLegacyVector.key, kTinkVector.key});
  ASSERT_THAT(verifier, IsOk());

  absl::StatusOr<std::string> legacy_raw_sig =
      DummyPublicKeySign(kLegacyVector.key.name)
          .Sign(absl::StrCat(kData, kLegacyVector.signed_suffix));
  ASSERT_THAT(legacy_raw_sig, IsOk());
  EXPECT_THAT((*verifier)->Verify(*legacy_raw_sig, kData),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST_F(PublicKeyVerifySetWrapperTest, VerifyRejectsShortRawSignatures) {
  absl::StatusOr<std::unique_ptr<PublicKeyVerify>> verifier =
      WrapSingleAlwaysOk(kRawVector.key.key_id, OutputPrefixType::RAW);
  ASSERT_THAT(verifier, IsOk());

  EXPECT_THAT((*verifier)->Verify("", kData),
              StatusIs(absl::StatusCode::kInvalidArgument));
  EXPECT_THAT((*verifier)->Verify("1234", kData),
              StatusIs(absl::StatusCode::kInvalidArgument));
  EXPECT_THAT((*verifier)->Verify("12345", kData),
              StatusIs(absl::StatusCode::kInvalidArgument));
  EXPECT_THAT((*verifier)->Verify("123456", kData), IsOk());
}

TEST_F(PublicKeyVerifySetWrapperTest, VerifyRejectsShortPrefixedSignatures) {
  absl::StatusOr<std::unique_ptr<PublicKeyVerify>> verifier =
      WrapSingleAlwaysOk(kTinkVector.key.key_id, OutputPrefixType::TINK);
  ASSERT_THAT(verifier, IsOk());

  const std::string tink_prefix = test::HexDecodeOrDie(kTinkVector.prefix_hex);
  EXPECT_THAT((*verifier)->Verify("", kData),
              StatusIs(absl::StatusCode::kInvalidArgument));
  EXPECT_THAT((*verifier)->Verify(tink_prefix, kData),
              StatusIs(absl::StatusCode::kInvalidArgument));
  EXPECT_THAT((*verifier)->Verify(absl::StrCat(tink_prefix, "x"), kData),
              IsOk());
}

TEST_F(PublicKeyVerifySetWrapperTest, VerifyFallsBackAcrossDuplicatePrefix) {
  absl::StatusOr<std::unique_ptr<PublicKeyVerify>> verifier = WrapTestKeys({
      {"tink_first", kTinkVector.key.key_id, OutputPrefixType::TINK},
      {"tink_second", kTinkVector.key.key_id, OutputPrefixType::TINK},
  });
  ASSERT_THAT(verifier, IsOk());

  const std::string tink_prefix = test::HexDecodeOrDie(kTinkVector.prefix_hex);
  absl::StatusOr<std::string> second_sig =
      DummyPublicKeySign("tink_second").Sign(kData);
  ASSERT_THAT(second_sig, IsOk());
  EXPECT_THAT(
      (*verifier)->Verify(absl::StrCat(tink_prefix, *second_sig), kData),
      IsOk());
}

TEST_F(PublicKeyVerifySetWrapperTest, VerifyFallsBackFromPrefixedKeyToRawKey) {
  PrimitiveSet<PublicKeyVerify>::Builder builder;
  builder.AddPrimaryPrimitive(
      std::make_unique<DummyPublicKeyVerify>("tink_first"),
      PopulateKeyInfo(kTinkVector.key.key_id, OutputPrefixType::TINK,
                      KeyStatusType::ENABLED));
  builder.AddPrimitive(
      std::make_unique<AlwaysOkPublicKeyVerify>(),
      PopulateKeyInfo(kRawVector.key.key_id, OutputPrefixType::RAW,
                      KeyStatusType::ENABLED));
  absl::StatusOr<PrimitiveSet<PublicKeyVerify>> primitive_set =
      std::move(builder).Build();
  ASSERT_THAT(primitive_set, IsOk());
  absl::StatusOr<std::unique_ptr<PublicKeyVerify>> verifier =
      PublicKeyVerifyWrapper().Wrap(
          std::make_unique<PrimitiveSet<PublicKeyVerify>>(
              *std::move(primitive_set)));
  ASSERT_THAT(verifier, IsOk());

  const std::string tink_prefix = test::HexDecodeOrDie(kTinkVector.prefix_hex);
  EXPECT_THAT(
      (*verifier)->Verify(absl::StrCat(tink_prefix, "raw_fallback"), kData),
      IsOk());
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

// Tests for the monitoring behavior.
class PublicKeyVerifySetWrapperWithMonitoringTest : public Test {
 protected:
  // Perform some common initialization: reset the global registry, set expected
  // calls for the mock monitoring factory and the returned clients.
  void SetUp() override {
    Registry::Reset();

    // Setup mocks for catching Monitoring calls.
    auto monitoring_client_factory =
        std::make_unique<internal::MockMonitoringClientFactory>();
    auto verify_monitoring_client =
        std::make_unique<StrictMock<internal::MockMonitoringClient>>();
    verify_monitoring_client_ = verify_monitoring_client.get();

    // Monitoring tests expect that the client factory will create the
    // corresponding internal::MockMonitoringClients.
    EXPECT_CALL(*monitoring_client_factory, New(_))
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
  ~PublicKeyVerifySetWrapperWithMonitoringTest() override { Registry::Reset(); }

  internal::MockMonitoringClient* verify_monitoring_client_;
};

// Test that successful sign operations are logged.
TEST_F(PublicKeyVerifySetWrapperWithMonitoringTest,
       WrapKeysetWithMonitoringVerifySuccess) {
  KeysetInfo keyset_info = CreateTestKeysetInfo();
  const absl::flat_hash_map<std::string, std::string> kAnnotations = {
      {"key1", "value1"}, {"key2", "value2"}, {"key3", "value3"}};
  PrimitiveSet<PublicKeyVerify>::Builder pk_verify_set_builder;
  pk_verify_set_builder.AddAnnotations(kAnnotations);
  pk_verify_set_builder.AddPrimitive(
      std::make_unique<DummyPublicKeyVerify>("verify0"),
      keyset_info.key_info(0));
  pk_verify_set_builder.AddPrimitive(
      std::make_unique<DummyPublicKeyVerify>("sign1"), keyset_info.key_info(1));
  pk_verify_set_builder.AddPrimaryPrimitive(
      std::make_unique<DummyPublicKeyVerify>("sign2"), keyset_info.key_info(2));
  absl::StatusOr<PrimitiveSet<PublicKeyVerify>>
      public_key_verify_primitive_set =
          std::move(pk_verify_set_builder).Build();
  ASSERT_THAT(public_key_verify_primitive_set, IsOk());

  // Record the ID of the primary key.
  const uint32_t primary_key_id = keyset_info.key_info(2).key_id();

  // Create a PublicKeyVerify primitive to verify a signature.
  absl::StatusOr<std::unique_ptr<PublicKeyVerify>> public_key_verify =
      PublicKeyVerifyWrapper().Wrap(
          std::make_unique<PrimitiveSet<PublicKeyVerify>>(
              *std::move(public_key_verify_primitive_set)));
  ASSERT_THAT(public_key_verify, IsOkAndHolds(NotNull()));

  // Create a PublicKeySign primitive and sign some data we can verify.
  constexpr absl::string_view message = "This is some message!";
  std::string signature = absl::StrCat(
      CryptoFormat::GetOutputPrefix(keyset_info.key_info(2)).value(),
      DummyPublicKeySign("sign2").Sign(message).value());

  // Check that calling Verify triggers a Log() call.
  EXPECT_CALL(*verify_monitoring_client_, Log(primary_key_id, message.size()));
  EXPECT_THAT((*public_key_verify)->Verify(signature, message), IsOk());
}

TEST_F(PublicKeyVerifySetWrapperWithMonitoringTest,
       WrapKeysetWithMonitoringVerifyFailures) {
  // Create a primitive set and fill it with some entries
  KeysetInfo keyset_info = CreateTestKeysetInfo();
  const absl::flat_hash_map<std::string, std::string> kAnnotations = {
      {"key1", "value1"}, {"key2", "value2"}, {"key3", "value3"}};
  PrimitiveSet<PublicKeyVerify>::Builder pk_verify_set_builder;
  pk_verify_set_builder.AddAnnotations(kAnnotations);
  pk_verify_set_builder.AddPrimitive(
      CreateAlwaysFailingPublicKeyVerify("sign0"), keyset_info.key_info(0));
  pk_verify_set_builder.AddPrimitive(
      CreateAlwaysFailingPublicKeyVerify("sign1"), keyset_info.key_info(1));
  pk_verify_set_builder.AddPrimaryPrimitive(
      CreateAlwaysFailingPublicKeyVerify("sign2"), keyset_info.key_info(2));
  absl::StatusOr<PrimitiveSet<PublicKeyVerify>>
      public_key_verify_primitive_set =
          std::move(pk_verify_set_builder).Build();
  ASSERT_THAT(public_key_verify_primitive_set, IsOk());

  // Create a PublicKeySign and sign some data we can verify.
  absl::StatusOr<std::unique_ptr<PublicKeyVerify>> public_key_verify =
      PublicKeyVerifyWrapper().Wrap(
          std::make_unique<PrimitiveSet<PublicKeyVerify>>(
              *std::move(public_key_verify_primitive_set)));
  ASSERT_THAT(public_key_verify, IsOkAndHolds(NotNull()));

  constexpr absl::string_view message = "This is some message!";
  constexpr absl::string_view signature = "This is some invalid signature!";

  // Check that calling Verify triggers a LogFailure() call.
  EXPECT_CALL(*verify_monitoring_client_, LogFailure());
  EXPECT_THAT((*public_key_verify)->Verify(signature, message),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST_F(PublicKeyVerifySetWrapperWithMonitoringTest,
       WrapKeysetWithMonitoringVerifyRawKeySuccess) {
  absl::StatusOr<std::unique_ptr<PublicKeyVerify>> verifier =
      WrapTestKeys({kTinkVector.key, kRawVector.key});
  ASSERT_THAT(verifier, IsOkAndHolds(NotNull()));

  constexpr absl::string_view kMessage = "This is some message!";
  absl::StatusOr<std::string> sig = SignVector(kRawVector, kMessage);
  ASSERT_THAT(sig, IsOk());

  EXPECT_CALL(*verify_monitoring_client_,
              Log(kRawVector.key.key_id, kMessage.size()));
  EXPECT_THAT((*verifier)->Verify(*sig, kMessage), IsOk());
}

TEST_F(PublicKeyVerifySetWrapperWithMonitoringTest,
       WrapKeysetWithMonitoringVerifyPrefixedKeyFailure) {
  absl::StatusOr<std::unique_ptr<PublicKeyVerify>> verifier =
      WrapTestKeys({kTinkVector.key, kCrunchyVector.key});
  ASSERT_THAT(verifier, IsOkAndHolds(NotNull()));

  constexpr absl::string_view kMessage = "This is some message!";
  const std::string bad_sig =
      absl::StrCat(test::HexDecodeOrDie(kTinkVector.prefix_hex), "invalid");
  EXPECT_CALL(*verify_monitoring_client_, LogFailure());
  EXPECT_THAT((*verifier)->Verify(bad_sig, kMessage),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST_F(PublicKeyVerifySetWrapperTest, WrapFailsWhenEntryHasNoPrimitive) {
  KeysetInfo::KeyInfo key_info;
  key_info.set_output_prefix_type(OutputPrefixType::TINK);
  key_info.set_key_id(1234543);
  key_info.set_status(KeyStatusType::ENABLED);
  absl::StatusOr<PrimitiveSet<PublicKeyVerify>> built_set =
      PrimitiveSet<PublicKeyVerify>::Builder()
          .AddPrimaryPrimitive(
              std::make_unique<DummyPublicKeyVerify>("verify0"), key_info)
          .Build();
  ASSERT_THAT(built_set, IsOk());
  auto verify_set =
      std::make_unique<PrimitiveSet<PublicKeyVerify>>(*std::move(built_set));
  verify_set->get_all()[0]->ReleasePrimitive();

  EXPECT_THAT(PublicKeyVerifyWrapper().Wrap(std::move(verify_set)).status(),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST_F(PublicKeyVerifySetWrapperTest, WrapFailsWhenOnlyFullPrimitiveIsPresent) {
  KeysetInfo::KeyInfo key_info;
  key_info.set_output_prefix_type(OutputPrefixType::TINK);
  key_info.set_key_id(1234);
  key_info.set_status(KeyStatusType::ENABLED);

  PrimitiveSet<PublicKeyVerify>::Builder builder;
  builder.AddPrimaryPrimitive(
      /*primitive=*/nullptr, std::make_unique<DummyPublicKeyVerify>("key"),
      key_info);
  absl::StatusOr<PrimitiveSet<PublicKeyVerify>> primitive_set =
      std::move(builder).Build();
  ASSERT_THAT(primitive_set, IsOk());

  EXPECT_THAT(PublicKeyVerifyWrapper()
                  .Wrap(std::make_unique<PrimitiveSet<PublicKeyVerify>>(
                      *std::move(primitive_set)))
                  .status(),
              StatusIs(absl::StatusCode::kInvalidArgument));
}
}  // namespace
}  // namespace tink
}  // namespace crypto
