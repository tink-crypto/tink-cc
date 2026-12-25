// Copyright 2018 Google Inc.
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

#include "tink/daead/deterministic_aead_wrapper.h"

#include <cstdint>
#include <memory>
#include <string>
#include <utility>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/container/flat_hash_map.h"
#include "absl/log/absl_check.h"
#include "absl/memory/memory.h"
#include "absl/status/status.h"
#include "absl/status/status_matchers.h"
#include "absl/status/statusor.h"
#include "absl/strings/str_cat.h"
#include "absl/strings/string_view.h"
#include "tink/crypto_format.h"
#include "tink/deterministic_aead.h"
#include "tink/internal/monitoring.h"
#include "tink/internal/monitoring_client_mocks.h"
#include "tink/internal/primitive_set.h"
#include "tink/internal/registry_impl.h"
#include "tink/registry.h"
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
using ::crypto::tink::test::DummyDeterministicAead;
using ::google::crypto::tink::KeysetInfo;
using ::google::crypto::tink::KeyStatusType;
using ::google::crypto::tink::OutputPrefixType;
using ::testing::_;
using ::testing::ByMove;
using ::testing::HasSubstr;
using ::testing::IsNull;
using ::testing::IsSubstring;
using ::testing::NiceMock;
using ::testing::Not;
using ::testing::NotNull;
using ::testing::Return;
using ::testing::StartsWith;
using ::testing::StrictMock;
using ::testing::TestParamInfo;
using ::testing::TestWithParam;
using ::testing::Values;

class MockDeterministicAead : public DeterministicAead {
 public:
  MOCK_METHOD(absl::StatusOr<std::string>, EncryptDeterministically,
              (absl::string_view plaintext, absl::string_view associated_data),
              (const, override));
  MOCK_METHOD(absl::StatusOr<std::string>, DecryptDeterministically,
              (absl::string_view ciphertext, absl::string_view associated_data),
              (const, override));
};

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

class DeterministicAeadSetWrapperTest : public TestWithParam<bool> {
 public:
  bool UseFullPrimitives() const { return GetParam(); }

  void AddPrimitive(absl::string_view name, const KeysetInfo::KeyInfo& key_info,
                    PrimitiveSet<DeterministicAead>::Builder& builder) {
    if (UseFullPrimitives()) {
      absl::StatusOr<std::string> output_prefix =
          CryptoFormat::GetOutputPrefix(key_info);
      ABSL_CHECK_OK(output_prefix);
      builder.AddPrimitive(
          std::make_unique<StrictMock<MockDeterministicAead>>(),
          std::make_unique<DummyDeterministicAead>(name, *output_prefix),
          key_info);
    } else {
      builder.AddPrimitive(std::make_unique<DummyDeterministicAead>(name),
                           key_info);
    }
  }

  void AddPrimaryPrimitive(absl::string_view name,
                           const KeysetInfo::KeyInfo& key_info,
                           PrimitiveSet<DeterministicAead>::Builder& builder) {
    if (UseFullPrimitives()) {
      absl::StatusOr<std::string> output_prefix =
          CryptoFormat::GetOutputPrefix(key_info);
      ABSL_CHECK_OK(output_prefix);
      builder.AddPrimaryPrimitive(
          std::make_unique<StrictMock<MockDeterministicAead>>(),
          std::make_unique<DummyDeterministicAead>(name, *output_prefix),
          key_info);
    } else {
      builder.AddPrimaryPrimitive(
          std::make_unique<DummyDeterministicAead>(name), key_info);
    }
  }
};

INSTANTIATE_TEST_SUITE_P(DeterministicAeadSetWrapperTest,
                         DeterministicAeadSetWrapperTest, Values(false, true),
                         [](const TestParamInfo<bool>& info) {
                           return info.param ? "FullPrimitives"
                                             : "LegacyPrimitives";
                         });

TEST_P(DeterministicAeadSetWrapperTest, WrapNullptr) {
  auto daead_result = DeterministicAeadWrapper().Wrap(nullptr);
  EXPECT_THAT(daead_result, StatusIs(absl::StatusCode::kInternal));
  EXPECT_PRED_FORMAT2(IsSubstring, "non-NULL",
                      std::string(daead_result.status().message()));
}

TEST_P(DeterministicAeadSetWrapperTest, WrapEmpty) {
  absl::StatusOr<PrimitiveSet<DeterministicAead>> empty_daead_set =
      PrimitiveSet<DeterministicAead>::Builder().Build();
  ASSERT_THAT(empty_daead_set, IsOk());
  auto daead_result = DeterministicAeadWrapper().Wrap(
      std::make_unique<PrimitiveSet<DeterministicAead>>(
          *std::move(empty_daead_set)));
  EXPECT_THAT(daead_result, StatusIs(absl::StatusCode::kInvalidArgument));
  EXPECT_PRED_FORMAT2(IsSubstring, "no primary",
                      std::string(daead_result.status().message()));
}

TEST_P(DeterministicAeadSetWrapperTest, Basic) {
  KeysetInfo keyset_info = CreateTestKeysetInfo();

  std::string daead_name_0 = "daead0";
  std::string daead_name_1 = "daead1";
  std::string daead_name_2 = "daead2";
  PrimitiveSet<DeterministicAead>::Builder daead_set_builder;
  AddPrimitive(daead_name_0, keyset_info.key_info(0), daead_set_builder);
  AddPrimitive(daead_name_1, keyset_info.key_info(1), daead_set_builder);
  AddPrimaryPrimitive(daead_name_2, keyset_info.key_info(2), daead_set_builder);
  absl::StatusOr<PrimitiveSet<DeterministicAead>> daead_set =
      std::move(daead_set_builder).Build();
  ASSERT_THAT(daead_set, IsOk());

  // Wrap daead_set and test the resulting DeterministicAead.
  auto daead_result = DeterministicAeadWrapper().Wrap(
      std::make_unique<PrimitiveSet<DeterministicAead>>(*std::move(daead_set)));
  ASSERT_THAT(daead_result, IsOk());
  std::unique_ptr<DeterministicAead> daead = std::move(daead_result.value());
  std::string plaintext = "some_plaintext";
  std::string associated_data = "some_associated_data";

  absl::StatusOr<std::string> primary_prefix =
      CryptoFormat::GetOutputPrefix(keyset_info.key_info(2));
  ASSERT_THAT(primary_prefix, IsOk());

  auto encrypt_result =
      daead->EncryptDeterministically(plaintext, associated_data);
  ASSERT_THAT(encrypt_result, IsOk());
  std::string ciphertext = encrypt_result.value();
  EXPECT_THAT(ciphertext, StartsWith(*primary_prefix));
  EXPECT_PRED_FORMAT2(IsSubstring, daead_name_2, ciphertext);

  auto decrypt_result =
      daead->DecryptDeterministically(ciphertext, associated_data);
  ASSERT_THAT(decrypt_result, IsOk());
  EXPECT_EQ(plaintext, decrypt_result.value());

  decrypt_result =
      daead->DecryptDeterministically("some bad ciphertext", associated_data);
  EXPECT_THAT(decrypt_result, StatusIs(absl::StatusCode::kInvalidArgument,
                                       HasSubstr("decryption failed")));
}

TEST_P(DeterministicAeadSetWrapperTest, DecryptNonPrimary) {
  KeysetInfo keyset_info = CreateTestKeysetInfo();
  constexpr absl::string_view kPlaintext = "some_plaintext";
  constexpr absl::string_view kAad = "some_associated_data";

  absl::StatusOr<std::string> raw_ciphertext =
      DummyDeterministicAead("daead0").EncryptDeterministically(kPlaintext,
                                                                kAad);
  ASSERT_THAT(raw_ciphertext, IsOk());
  absl::StatusOr<std::string> identifier_0 =
      CryptoFormat::GetOutputPrefix(keyset_info.key_info(0));
  ASSERT_THAT(identifier_0, IsOk());
  std::string complete_ciphertext =
      absl::StrCat(*identifier_0, *raw_ciphertext);

  PrimitiveSet<DeterministicAead>::Builder daead_set_builder;
  AddPrimitive("daead0", keyset_info.key_info(0), daead_set_builder);
  AddPrimitive("daead1", keyset_info.key_info(1), daead_set_builder);
  AddPrimaryPrimitive("daead2", keyset_info.key_info(2), daead_set_builder);
  absl::StatusOr<PrimitiveSet<DeterministicAead>> daead_set =
      std::move(daead_set_builder).Build();
  ASSERT_THAT(daead_set, IsOk());

  absl::StatusOr<std::unique_ptr<DeterministicAead>> daead =
      DeterministicAeadWrapper().Wrap(
          std::make_unique<PrimitiveSet<DeterministicAead>>(
              *std::move(daead_set)));
  ASSERT_THAT(daead, IsOk());
  EXPECT_THAT((*daead)->DecryptDeterministically(complete_ciphertext, kAad),
              IsOkAndHolds(kPlaintext));
}

TEST_P(DeterministicAeadSetWrapperTest, EncryptAndDecryptRawKeys) {
  KeysetInfo keyset_info;
  *keyset_info.add_key_info() = PopulateKeyInfo(
      /*key_id=*/1234543, OutputPrefixType::TINK, KeyStatusType::ENABLED);
  *keyset_info.add_key_info() = PopulateKeyInfo(
      /*key_id=*/726329, OutputPrefixType::RAW, KeyStatusType::ENABLED);
  *keyset_info.add_key_info() = PopulateKeyInfo(
      /*key_id=*/7213743, OutputPrefixType::RAW, KeyStatusType::ENABLED);

  PrimitiveSet<DeterministicAead>::Builder daead_set_builder;
  AddPrimitive("daead0", keyset_info.key_info(0), daead_set_builder);
  AddPrimitive("daead1", keyset_info.key_info(1), daead_set_builder);
  AddPrimaryPrimitive("daead2", keyset_info.key_info(2), daead_set_builder);
  absl::StatusOr<PrimitiveSet<DeterministicAead>> daead_set =
      std::move(daead_set_builder).Build();
  ASSERT_THAT(daead_set, IsOk());

  absl::StatusOr<std::unique_ptr<DeterministicAead>> daead =
      DeterministicAeadWrapper().Wrap(
          std::make_unique<PrimitiveSet<DeterministicAead>>(
              *std::move(daead_set)));
  ASSERT_THAT(daead, IsOk());

  constexpr absl::string_view kAad = "some_associated_data";
  absl::StatusOr<std::string> primary_ciphertext =
      (*daead)->EncryptDeterministically("plaintext_primary", kAad);
  ASSERT_THAT(primary_ciphertext, IsOk());
  EXPECT_THAT((*daead)->DecryptDeterministically(*primary_ciphertext, kAad),
              IsOkAndHolds("plaintext_primary"));

  absl::StatusOr<std::string> non_primary_raw_ciphertext =
      DummyDeterministicAead("daead1").EncryptDeterministically("plaintext_raw",
                                                                kAad);
  ASSERT_THAT(non_primary_raw_ciphertext, IsOk());
  EXPECT_THAT(
      (*daead)->DecryptDeterministically(*non_primary_raw_ciphertext, kAad),
      IsOkAndHolds("plaintext_raw"));

  EXPECT_THAT((*daead)->DecryptDeterministically("some bad ciphertext", kAad),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST_P(DeterministicAeadSetWrapperTest, MixedFullAndLegacyPrimitives) {
  KeysetInfo keyset_info = CreateTestKeysetInfo();
  absl::StatusOr<std::string> prefix_0 =
      CryptoFormat::GetOutputPrefix(keyset_info.key_info(0));
  ASSERT_THAT(prefix_0, IsOk());
  absl::StatusOr<std::string> prefix_1 =
      CryptoFormat::GetOutputPrefix(keyset_info.key_info(1));
  ASSERT_THAT(prefix_1, IsOk());

  PrimitiveSet<DeterministicAead>::Builder daead_set_builder;
  // Key 0: full primitive (raw primitive is StrictMock to ensure unused).
  daead_set_builder.AddPrimitive(
      std::make_unique<StrictMock<MockDeterministicAead>>(),
      std::make_unique<DummyDeterministicAead>("daead0", *prefix_0),
      keyset_info.key_info(0));
  // Key 1: legacy raw primitive only.
  daead_set_builder.AddPrimitive(
      std::make_unique<DummyDeterministicAead>("daead1"),
      keyset_info.key_info(1));
  // Key 2 (primary): full or legacy according to test parameter.
  AddPrimaryPrimitive("daead2", keyset_info.key_info(2), daead_set_builder);

  absl::StatusOr<PrimitiveSet<DeterministicAead>> daead_set =
      std::move(daead_set_builder).Build();
  ASSERT_THAT(daead_set, IsOk());

  absl::StatusOr<std::unique_ptr<DeterministicAead>> daead =
      DeterministicAeadWrapper().Wrap(
          std::make_unique<PrimitiveSet<DeterministicAead>>(
              *std::move(daead_set)));
  ASSERT_THAT(daead, IsOk());

  constexpr absl::string_view kAad = "some_associated_data";
  absl::StatusOr<std::string> ciphertext_2 =
      (*daead)->EncryptDeterministically("pt2", kAad);
  ASSERT_THAT(ciphertext_2, IsOk());
  EXPECT_THAT((*daead)->DecryptDeterministically(*ciphertext_2, kAad),
              IsOkAndHolds("pt2"));

  absl::StatusOr<std::string> ciphertext_0 =
      DummyDeterministicAead("daead0", *prefix_0)
          .EncryptDeterministically("pt0", kAad);
  ASSERT_THAT(ciphertext_0, IsOk());
  EXPECT_THAT((*daead)->DecryptDeterministically(*ciphertext_0, kAad),
              IsOkAndHolds("pt0"));

  absl::StatusOr<std::string> raw_ciphertext_1 =
      DummyDeterministicAead("daead1").EncryptDeterministically("pt1", kAad);
  ASSERT_THAT(raw_ciphertext_1, IsOk());
  EXPECT_THAT((*daead)->DecryptDeterministically(
                  absl::StrCat(*prefix_1, *raw_ciphertext_1), kAad),
              IsOkAndHolds("pt1"));
}

TEST_P(DeterministicAeadSetWrapperTest,
       WrapFailsWhenPrimaryHasNoPrimitiveOrFullPrimitive) {
  KeysetInfo::KeyInfo key_info = PopulateKeyInfo(
      /*key_id=*/1234543, OutputPrefixType::TINK, KeyStatusType::ENABLED);
  PrimitiveSet<DeterministicAead>::Builder daead_set_builder;
  AddPrimaryPrimitive("daead0", key_info, daead_set_builder);
  absl::StatusOr<PrimitiveSet<DeterministicAead>> built_set =
      std::move(daead_set_builder).Build();
  ASSERT_THAT(built_set, IsOk());
  auto daead_set = std::make_unique<PrimitiveSet<DeterministicAead>>(
      *std::move(built_set));
  daead_set->get_all()[0]->ReleasePrimitive();
  if (UseFullPrimitives()) {
    daead_set->get_all()[0]->ReleaseFullPrimitive();
  }

  EXPECT_THAT(DeterministicAeadWrapper().Wrap(std::move(daead_set)),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST_P(DeterministicAeadSetWrapperTest,
       WrapFailsWhenNonPrimaryHasNoPrimitiveOrFullPrimitive) {
  KeysetInfo keyset_info = CreateTestKeysetInfo();
  PrimitiveSet<DeterministicAead>::Builder daead_set_builder;
  AddPrimaryPrimitive("daead0", keyset_info.key_info(0), daead_set_builder);
  AddPrimitive("daead1", keyset_info.key_info(1), daead_set_builder);
  absl::StatusOr<PrimitiveSet<DeterministicAead>> built_set =
      std::move(daead_set_builder).Build();
  ASSERT_THAT(built_set, IsOk());
  auto daead_set = std::make_unique<PrimitiveSet<DeterministicAead>>(
      *std::move(built_set));
  daead_set->get_all_in_keyset_order()[1]->ReleasePrimitive();
  if (UseFullPrimitives()) {
    daead_set->get_all_in_keyset_order()[1]->ReleaseFullPrimitive();
  }

  EXPECT_THAT(DeterministicAeadWrapper().Wrap(std::move(daead_set)),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST(DeterministicAeadWrapperTest, WrapSucceedsWithOnlyFullPrimitives) {
  KeysetInfo keyset_info = CreateTestKeysetInfo();
  absl::StatusOr<std::string> prefix_0 =
      CryptoFormat::GetOutputPrefix(keyset_info.key_info(0));
  ASSERT_THAT(prefix_0, IsOk());
  absl::StatusOr<std::string> prefix_1 =
      CryptoFormat::GetOutputPrefix(keyset_info.key_info(1));
  ASSERT_THAT(prefix_1, IsOk());

  absl::StatusOr<PrimitiveSet<DeterministicAead>> built_set =
      PrimitiveSet<DeterministicAead>::Builder()
          .AddPrimitive(
              std::make_unique<StrictMock<MockDeterministicAead>>(),
              std::make_unique<DummyDeterministicAead>("daead0", *prefix_0),
              keyset_info.key_info(0))
          .AddPrimaryPrimitive(
              std::make_unique<StrictMock<MockDeterministicAead>>(),
              std::make_unique<DummyDeterministicAead>("daead1", *prefix_1),
              keyset_info.key_info(1))
          .Build();
  ASSERT_THAT(built_set, IsOk());
  auto daead_set = std::make_unique<PrimitiveSet<DeterministicAead>>(
      *std::move(built_set));
  for (auto* entry : daead_set->get_all()) {
    entry->ReleasePrimitive();
  }

  absl::StatusOr<std::unique_ptr<DeterministicAead>> daead =
      DeterministicAeadWrapper().Wrap(std::move(daead_set));
  ASSERT_THAT(daead, IsOk());

  constexpr absl::string_view kAad = "some_associated_data";
  absl::StatusOr<std::string> ciphertext_1 =
      (*daead)->EncryptDeterministically("pt1", kAad);
  ASSERT_THAT(ciphertext_1, IsOk());
  EXPECT_THAT((*daead)->DecryptDeterministically(*ciphertext_1, kAad),
              IsOkAndHolds("pt1"));

  absl::StatusOr<std::string> ciphertext_0 =
      DummyDeterministicAead("daead0", *prefix_0)
          .EncryptDeterministically("pt0", kAad);
  ASSERT_THAT(ciphertext_0, IsOk());
  EXPECT_THAT((*daead)->DecryptDeterministically(*ciphertext_0, kAad),
              IsOkAndHolds("pt0"));
}

// Tests for the monitoring behavior.
class DeterministicAeadSetWrapperWithMonitoringTest
    : public DeterministicAeadSetWrapperTest {
 protected:
  // Perform some common initialization: reset the global registry, set expected
  // calls for the mock monitoring factory and the returned clients.
  void SetUp() override {
    Registry::Reset();

    // Setup mocks for catching Monitoring calls.
    auto monitoring_client_factory =
        std::make_unique<internal::MockMonitoringClientFactory>();
    auto encryption_monitoring_client =
        std::make_unique<NiceMock<internal::MockMonitoringClient>>();
    encryption_monitoring_client_ = encryption_monitoring_client.get();
    auto decryption_monitoring_client =
        std::make_unique<NiceMock<internal::MockMonitoringClient>>();
    decryption_monitoring_client_ = decryption_monitoring_client.get();

    // Monitoring tests expect that the client factory will create the
    // corresponding internal::MockMonitoringClients.
    EXPECT_CALL(*monitoring_client_factory, New(_))
        .WillOnce(Return(
            ByMove(absl::StatusOr<std::unique_ptr<internal::MonitoringClient>>(
                std::move(encryption_monitoring_client)))))
        .WillOnce(Return(
            ByMove(absl::StatusOr<std::unique_ptr<internal::MonitoringClient>>(
                std::move(decryption_monitoring_client)))));

    ASSERT_THAT(internal::RegistryImpl::GlobalInstance()
                    .RegisterMonitoringClientFactory(
                        std::move(monitoring_client_factory)),
                IsOk());
    ASSERT_THAT(
        internal::RegistryImpl::GlobalInstance().GetMonitoringClientFactory(),
        Not(IsNull()));
  }

  // Cleanup the registry to avoid mock leaks.
  ~DeterministicAeadSetWrapperWithMonitoringTest() override {
    Registry::Reset();
  }

  internal::MockMonitoringClient* encryption_monitoring_client_;
  internal::MockMonitoringClient* decryption_monitoring_client_;
};

INSTANTIATE_TEST_SUITE_P(DeterministicAeadSetWrapperWithMonitoringTest,
                         DeterministicAeadSetWrapperWithMonitoringTest,
                         Values(false, true),
                         [](const TestParamInfo<bool>& info) {
                           return info.param ? "FullPrimitives"
                                             : "LegacyPrimitives";
                         });

// Test that successful encrypt operations are logged.
TEST_P(DeterministicAeadSetWrapperWithMonitoringTest,
       WrapKeysetWithMonitoringEncryptSuccess) {
  KeysetInfo keyset_info = CreateTestKeysetInfo();
  const absl::flat_hash_map<std::string, std::string> annotations = {
      {"key1", "value1"}, {"key2", "value2"}, {"key3", "value3"}};
  PrimitiveSet<DeterministicAead>::Builder daead_set_builder;
  daead_set_builder.AddAnnotations(annotations);
  AddPrimitive("daead0", keyset_info.key_info(0), daead_set_builder);
  AddPrimitive("daead1", keyset_info.key_info(1), daead_set_builder);
  AddPrimaryPrimitive("daead2", keyset_info.key_info(2), daead_set_builder);
  absl::StatusOr<PrimitiveSet<DeterministicAead>> daead_primitive_set =
      std::move(daead_set_builder).Build();
  ASSERT_THAT(daead_primitive_set, IsOk());

  // Record the ID of the primary key.
  const uint32_t primary_key_id = keyset_info.key_info(2).key_id();

  // Create a deterministic AEAD and encrypt some data.
  absl::StatusOr<std::unique_ptr<DeterministicAead>> daead =
      DeterministicAeadWrapper().Wrap(
          std::make_unique<PrimitiveSet<DeterministicAead>>(
              *std::move(daead_primitive_set)));
  ASSERT_THAT(daead, IsOkAndHolds(NotNull()));

  constexpr absl::string_view plaintext = "This is some plaintext!";
  constexpr absl::string_view associated_data = "Some associated data!";

  // Check that calling EncryptDeterministically triggers a Log() call.
  EXPECT_CALL(*encryption_monitoring_client_,
              Log(primary_key_id, plaintext.size()));
  absl::StatusOr<std::string> ciphertext =
      (*daead)->EncryptDeterministically(plaintext, associated_data);
  EXPECT_THAT(ciphertext, IsOk());
}

// Test that successful decrypt operations are logged.
TEST_P(DeterministicAeadSetWrapperWithMonitoringTest,
       WrapKeysetWithMonitoringDecryptSuccess) {
  KeysetInfo keyset_info = CreateTestKeysetInfo();
  const absl::flat_hash_map<std::string, std::string> annotations = {
      {"key1", "value1"}, {"key2", "value2"}, {"key3", "value3"}};
  PrimitiveSet<DeterministicAead>::Builder daead_set_builder;
  daead_set_builder.AddAnnotations(annotations);
  AddPrimitive("daead0", keyset_info.key_info(0), daead_set_builder);
  AddPrimitive("daead1", keyset_info.key_info(1), daead_set_builder);
  AddPrimaryPrimitive("daead2", keyset_info.key_info(2), daead_set_builder);
  absl::StatusOr<PrimitiveSet<DeterministicAead>> daead_primitive_set =
      std::move(daead_set_builder).Build();
  ASSERT_THAT(daead_primitive_set, IsOk());

  // Record the ID of the primary key.
  const uint32_t primary_key_id = keyset_info.key_info(2).key_id();

  // Create a deterministic AEAD and encrypt/decrypt some data.
  absl::StatusOr<std::unique_ptr<DeterministicAead>> daead =
      DeterministicAeadWrapper().Wrap(
          std::make_unique<PrimitiveSet<DeterministicAead>>(
              *std::move(daead_primitive_set)));
  ASSERT_THAT(daead, IsOkAndHolds(NotNull()));

  constexpr absl::string_view plaintext = "This is some plaintext!";
  constexpr absl::string_view associated_data = "Some associated data!";

  // Check that calling DecryptDeterministically triggers a Log() call.
  absl::StatusOr<std::string> ciphertext =
      (*daead)->EncryptDeterministically(plaintext, associated_data);
  ASSERT_THAT(ciphertext, IsOk());

  // In the log expect the size of the full ciphertext, regardless of whether
  // full primitives are used.
  EXPECT_CALL(*decryption_monitoring_client_,
              Log(primary_key_id, ciphertext->size()));
  EXPECT_THAT(
      (*daead)->DecryptDeterministically(*ciphertext, associated_data).status(),
      IsOk());
}

TEST_P(DeterministicAeadSetWrapperWithMonitoringTest,
       WrapRawKeyWithMonitoringEncryptDecryptSuccess) {
  KeysetInfo keyset_info;
  *keyset_info.add_key_info() = PopulateKeyInfo(
      /*key_id=*/7213743, OutputPrefixType::RAW, KeyStatusType::ENABLED);
  PrimitiveSet<DeterministicAead>::Builder daead_set_builder;
  AddPrimaryPrimitive("daead0", keyset_info.key_info(0), daead_set_builder);
  absl::StatusOr<PrimitiveSet<DeterministicAead>> daead_primitive_set =
      std::move(daead_set_builder).Build();
  ASSERT_THAT(daead_primitive_set, IsOk());

  const uint32_t primary_key_id = keyset_info.key_info(0).key_id();
  absl::StatusOr<std::unique_ptr<DeterministicAead>> daead =
      DeterministicAeadWrapper().Wrap(
          std::make_unique<PrimitiveSet<DeterministicAead>>(
              *std::move(daead_primitive_set)));
  ASSERT_THAT(daead, IsOkAndHolds(NotNull()));

  constexpr absl::string_view plaintext = "This is some plaintext!";
  constexpr absl::string_view associated_data = "Some associated data!";

  EXPECT_CALL(*encryption_monitoring_client_,
              Log(primary_key_id, plaintext.size()));
  absl::StatusOr<std::string> ciphertext =
      (*daead)->EncryptDeterministically(plaintext, associated_data);
  ASSERT_THAT(ciphertext, IsOk());

  EXPECT_CALL(*decryption_monitoring_client_,
              Log(primary_key_id, ciphertext->size()));
  EXPECT_THAT(
      (*daead)->DecryptDeterministically(*ciphertext, associated_data).status(),
      IsOk());
}

TEST_P(DeterministicAeadSetWrapperWithMonitoringTest,
       WrapKeysetWithMonitoringEncryptFailures) {
  KeysetInfo keyset_info = CreateTestKeysetInfo();
  const absl::flat_hash_map<std::string, std::string> annotations = {
      {"key1", "value1"}, {"key2", "value2"}, {"key3", "value3"}};
  PrimitiveSet<DeterministicAead>::Builder daead_set_builder;
  daead_set_builder.AddAnnotations(annotations);

  constexpr absl::string_view plaintext = "This is some plaintext!";
  constexpr absl::string_view associated_data = "Some associated data!";

  auto mock_daead = std::make_unique<StrictMock<MockDeterministicAead>>();
  EXPECT_CALL(*mock_daead, EncryptDeterministically(plaintext, associated_data))
      .WillOnce(
          Return(absl::Status(absl::StatusCode::kInternal, "encrypt failed")));

  if (UseFullPrimitives()) {
    daead_set_builder.AddPrimaryPrimitive(
        std::make_unique<StrictMock<MockDeterministicAead>>(),
        std::move(mock_daead), keyset_info.key_info(2));
  } else {
    daead_set_builder.AddPrimaryPrimitive(std::move(mock_daead),
                                          keyset_info.key_info(2));
  }
  absl::StatusOr<PrimitiveSet<DeterministicAead>> daead_primitive_set =
      std::move(daead_set_builder).Build();
  ASSERT_THAT(daead_primitive_set, IsOk());

  // Create a deterministic AEAD and encrypt.
  absl::StatusOr<std::unique_ptr<DeterministicAead>> daead =
      DeterministicAeadWrapper().Wrap(
          std::make_unique<PrimitiveSet<DeterministicAead>>(
              *std::move(daead_primitive_set)));
  ASSERT_THAT(daead, IsOkAndHolds(NotNull()));

  // Check that calling EncryptDeterministically triggers a LogFailure() call.
  EXPECT_CALL(*encryption_monitoring_client_, LogFailure());
  absl::StatusOr<std::string> ciphertext =
      (*daead)->EncryptDeterministically(plaintext, associated_data);
  EXPECT_THAT(ciphertext.status(), StatusIs(absl::StatusCode::kInternal));
}

// Test that monitoring logs decryption failures correctly.
TEST_P(DeterministicAeadSetWrapperWithMonitoringTest,
       WrapKeysetWithMonitoringDecryptFailures) {
  KeysetInfo keyset_info = CreateTestKeysetInfo();
  const absl::flat_hash_map<std::string, std::string> annotations = {
      {"key1", "value1"}, {"key2", "value2"}, {"key3", "value3"}};
  PrimitiveSet<DeterministicAead>::Builder daead_set_builder;
  daead_set_builder.AddAnnotations(annotations);

  constexpr absl::string_view associated_data = "Some associated data!";
  constexpr absl::string_view raw_ciphertext = "This is some ciphertext!";

  absl::StatusOr<std::string> key_identifier =
      CryptoFormat::GetOutputPrefix(keyset_info.key_info(2));
  ASSERT_THAT(key_identifier, IsOk());
  std::string ciphertext_with_key_id =
      absl::StrCat(*key_identifier, raw_ciphertext);
  absl::string_view expected_decrypt_ciphertext =
      UseFullPrimitives() ? absl::string_view(ciphertext_with_key_id)
                          : raw_ciphertext;

  auto mock_daead = std::make_unique<StrictMock<MockDeterministicAead>>();
  EXPECT_CALL(*mock_daead, DecryptDeterministically(expected_decrypt_ciphertext,
                                                    associated_data))
      .WillOnce(
          Return(absl::Status(absl::StatusCode::kInternal, "decrypt failed")));

  if (UseFullPrimitives()) {
    daead_set_builder.AddPrimaryPrimitive(
        std::make_unique<StrictMock<MockDeterministicAead>>(),
        std::move(mock_daead), keyset_info.key_info(2));
  } else {
    daead_set_builder.AddPrimaryPrimitive(std::move(mock_daead),
                                          keyset_info.key_info(2));
  }
  absl::StatusOr<PrimitiveSet<DeterministicAead>> daead_primitive_set =
      std::move(daead_set_builder).Build();
  ASSERT_THAT(daead_primitive_set, IsOk());

  // Create a deterministic AEAD and decrypt.
  absl::StatusOr<std::unique_ptr<DeterministicAead>> daead =
      DeterministicAeadWrapper().Wrap(
          std::make_unique<PrimitiveSet<DeterministicAead>>(
              *std::move(daead_primitive_set)));
  ASSERT_THAT(daead, IsOkAndHolds(NotNull()));

  // Check that calling DecryptDeterministically triggers a LogFailure() call.
  EXPECT_CALL(*decryption_monitoring_client_, LogFailure());
  EXPECT_THAT(
      (*daead)
          ->DecryptDeterministically(ciphertext_with_key_id, associated_data)
          .status(),
      StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST(DeterministicAeadWrapperNullNormalizationTest,
     DecryptWithDefaultConstructedEmptyCiphertextNormalizesPointer) {
  auto mock_daead = std::make_unique<StrictMock<MockDeterministicAead>>();
  EXPECT_CALL(*mock_daead, DecryptDeterministically(_, _))
      .WillOnce(
          [](absl::string_view ciphertext,
             absl::string_view associated_data) -> absl::StatusOr<std::string> {
            EXPECT_THAT(ciphertext.data(), NotNull());
            EXPECT_THAT(associated_data.data(), NotNull());
            return absl::InvalidArgumentError("short ciphertext");
          });

  KeysetInfo::KeyInfo raw_key_info = PopulateKeyInfo(
      /*key_id=*/42, OutputPrefixType::RAW, KeyStatusType::ENABLED);
  PrimitiveSet<DeterministicAead>::Builder daead_set_builder;
  daead_set_builder.AddPrimaryPrimitive(std::move(mock_daead), raw_key_info);
  absl::StatusOr<PrimitiveSet<DeterministicAead>> daead_primitive_set =
      std::move(daead_set_builder).Build();
  ASSERT_THAT(daead_primitive_set, IsOk());

  absl::StatusOr<std::unique_ptr<DeterministicAead>> daead =
      DeterministicAeadWrapper().Wrap(
          std::make_unique<PrimitiveSet<DeterministicAead>>(
              *std::move(daead_primitive_set)));
  ASSERT_THAT(daead, IsOkAndHolds(NotNull()));

  absl::string_view empty_null;
  EXPECT_THAT(
      (*daead)->DecryptDeterministically(empty_null, empty_null).status(),
      StatusIs(absl::StatusCode::kInvalidArgument));
}

}  // namespace
}  // namespace tink
}  // namespace crypto
