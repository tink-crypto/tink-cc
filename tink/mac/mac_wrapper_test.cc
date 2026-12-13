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

#include <cstdint>
#include <memory>
#include <string>
#include <utility>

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
#include "tink/mac.h"
#include "tink/mac/failing_mac.h"
#include "tink/registry.h"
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
using ::crypto::tink::test::DummyMac;
using ::google::crypto::tink::KeysetInfo;
using ::google::crypto::tink::KeyStatusType;
using ::google::crypto::tink::OutputPrefixType;
using ::testing::_;
using ::testing::ByMove;
using ::testing::IsNull;
using ::testing::NiceMock;
using ::testing::Not;
using ::testing::NotNull;
using ::testing::Return;
using ::testing::Test;

TEST(MacWrapperTest, WrapNullptr) {
  auto mac_result = MacWrapper().Wrap(nullptr);
  EXPECT_THAT(mac_result, Not(IsOk()));
  EXPECT_EQ(absl::StatusCode::kInternal, mac_result.status().code());
  EXPECT_PRED_FORMAT2(testing::IsSubstring, "non-NULL",
                      std::string(mac_result.status().message()));
}

TEST(MacWrapperTest, WrapEmpty) {
  auto mac_set = std::make_unique<PrimitiveSet<Mac>>();
  auto mac_result = MacWrapper().Wrap(std::move(mac_set));
  EXPECT_THAT(mac_result, Not(IsOk()));
  EXPECT_EQ(absl::StatusCode::kInvalidArgument, mac_result.status().code());
  EXPECT_PRED_FORMAT2(testing::IsSubstring, "no primary",
                      std::string(mac_result.status().message()));
}

TEST(MacWrapperTest, Basic) {
  KeysetInfo::KeyInfo* key_info;
  KeysetInfo keyset_info;

  uint32_t key_id_0 = 1234543;
  key_info = keyset_info.add_key_info();
  key_info->set_output_prefix_type(OutputPrefixType::TINK);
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

  std::string mac_name_0 = "mac0";
  std::string mac_name_1 = "mac1";
  std::string mac_name_2 = "mac2";
  PrimitiveSet<Mac>::Builder mac_set_builder;
  mac_set_builder.AddPrimitive(std::make_unique<DummyMac>(mac_name_0),
                               keyset_info.key_info(0));
  mac_set_builder.AddPrimitive(std::make_unique<DummyMac>(mac_name_1),
                               keyset_info.key_info(1));
  mac_set_builder.AddPrimaryPrimitive(std::make_unique<DummyMac>(mac_name_2),
                                      keyset_info.key_info(2));
  absl::StatusOr<PrimitiveSet<Mac>> mac_set =
      std::move(mac_set_builder).Build();
  ASSERT_THAT(mac_set, IsOk());

  // Wrap mac_set and test the resulting Mac.
  auto mac_result = MacWrapper().Wrap(
      std::make_unique<PrimitiveSet<Mac>>(*std::move(mac_set)));
  EXPECT_THAT(mac_result, IsOk());
  std::unique_ptr<Mac> mac = std::move(mac_result.value());
  std::string data = "some_data_for_mac";

  auto compute_mac_result = mac->ComputeMac(data);
  EXPECT_THAT(compute_mac_result, IsOk());
  std::string mac_value = compute_mac_result.value();
  EXPECT_PRED_FORMAT2(testing::IsSubstring, mac_name_2, mac_value);

  absl::Status status = mac->VerifyMac(mac_value, data);
  EXPECT_THAT(status, IsOk());

  status = mac->VerifyMac("some bad mac", data);
  EXPECT_THAT(status, Not(IsOk()));
  EXPECT_EQ(absl::StatusCode::kInvalidArgument, status.code());
  EXPECT_PRED_FORMAT2(testing::IsSubstring, "verification failed",
                      std::string(status.message()));
}

TEST(MacWrapperTest, testLegacyAuthentication) {
  // Prepare a set for the wrapper.
  KeysetInfo::KeyInfo key_info;
  uint32_t key_id = 1234543;
  key_info.set_output_prefix_type(OutputPrefixType::LEGACY);
  key_info.set_key_id(key_id);
  key_info.set_status(KeyStatusType::ENABLED);
  std::string mac_name = "SomeLegacyMac";

  PrimitiveSet<Mac>::Builder mac_set_builder;
  mac_set_builder.AddPrimaryPrimitive(std::make_unique<DummyMac>(mac_name),
                                      key_info);
  absl::StatusOr<PrimitiveSet<Mac>> mac_set =
      std::move(mac_set_builder).Build();
  ASSERT_THAT(mac_set, IsOk());

  // Wrap mac_set and test the resulting Mac.
  auto mac_result = MacWrapper().Wrap(
      std::make_unique<PrimitiveSet<Mac>>(*std::move(mac_set)));
  EXPECT_THAT(mac_result, IsOk());
  std::unique_ptr<Mac> mac = std::move(mac_result.value());
  std::string data = "Some data to authenticate";

  // Compute and verify MAC via wrapper.
  auto compute_mac_result = mac->ComputeMac(data);
  EXPECT_THAT(compute_mac_result, IsOk());
  std::string mac_value = compute_mac_result.value();
  EXPECT_PRED_FORMAT2(testing::IsSubstring, mac_name, mac_value);
  auto status = mac->VerifyMac(mac_value, data);
  EXPECT_THAT(status, IsOk());

  // Try verifying on raw Mac-primitive using original data.
  std::unique_ptr<Mac> raw_mac(new DummyMac(mac_name));  // same as in wrapper
  std::string raw_mac_value = mac_value.substr(CryptoFormat::kNonRawPrefixSize);
  status = raw_mac->VerifyMac(raw_mac_value, data);
  EXPECT_THAT(status, Not(IsOk()));
  EXPECT_EQ(absl::StatusCode::kInvalidArgument, status.code());

  // Verify on raw Mac-primitive using legacy-formatted data.
  std::string legacy_data = data;
  legacy_data.append(1, CryptoFormat::kLegacyStartByte);
  status = raw_mac->VerifyMac(raw_mac_value, legacy_data);
  EXPECT_THAT(status, IsOk());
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
    if (mac != ComputeMac(data).value()) {
      return absl::InvalidArgumentError("Wrong mac");
    }
    return absl::OkStatus();
  }
};

// Checks that a raw tag can be verified after a legacy tag is verified with
// the same output prefix. (To prevent regression of b/173013224).
TEST(MacWrapperTest, VerifyRawAfterLegacy) {
  PrimitiveSet<Mac>::Builder mac_set_builder;

  KeysetInfo::KeyInfo key_info_0;
  key_info_0.set_output_prefix_type(OutputPrefixType::RAW);
  key_info_0.set_key_id(1234);
  key_info_0.set_status(KeyStatusType::ENABLED);
  mac_set_builder.AddPrimitive(std::make_unique<TryBreakLegacyMac>(),
                               key_info_0);

  KeysetInfo::KeyInfo key_info_1;
  key_info_1.set_output_prefix_type(OutputPrefixType::LEGACY);
  key_info_1.set_key_id(0xffffffff);
  key_info_1.set_status(KeyStatusType::ENABLED);

  mac_set_builder.AddPrimaryPrimitive(std::make_unique<DummyMac>(""),
                                      key_info_1);

  absl::StatusOr<PrimitiveSet<Mac>> mac_set =
      std::move(mac_set_builder).Build();
  ASSERT_THAT(mac_set, IsOk());

  // Wrap mac_set and test the resulting Mac.
  auto wrapped_mac = MacWrapper().Wrap(
      std::make_unique<PrimitiveSet<Mac>>(*std::move(mac_set)));
  EXPECT_THAT(wrapped_mac, IsOk());

  std::string data = "some data";
  std::string mac_tag = TryBreakLegacyMac().ComputeMac(data).value();
  EXPECT_THAT(wrapped_mac.value()->VerifyMac(mac_tag, data), IsOk());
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

// Tests for the monitoring behavior.
class MacSetWrapperWithMonitoringTest : public Test {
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

  internal::MockMonitoringClient *compute_monitoring_client_;
  internal::MockMonitoringClient *verify_monitoring_client_;
};

// Tests that successful ComputeMac operations are logged.
TEST_F(MacSetWrapperWithMonitoringTest,
       WrapKeysetWithMonitoringComputeSuccess) {
  // Create a primitive set and fill it with some entries
  KeysetInfo keyset_info = CreateTestKeysetInfo();
  const absl::flat_hash_map<std::string, std::string> annotations = {
      {"key1", "value1"}, {"key2", "value2"}, {"key3", "value3"}};
  PrimitiveSet<Mac>::Builder mac_set_builder;
  mac_set_builder.AddAnnotations(annotations);
  mac_set_builder.AddPrimitive(std::make_unique<DummyMac>("mac0"),
                               keyset_info.key_info(0));
  mac_set_builder.AddPrimitive(std::make_unique<DummyMac>("mac1"),
                               keyset_info.key_info(1));
  // Set the last as primary.
  mac_set_builder.AddPrimaryPrimitive(std::make_unique<DummyMac>("mac2"),
                                      keyset_info.key_info(2));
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
TEST_F(MacSetWrapperWithMonitoringTest,
       WrapKeysetWithMonitoringVerifySuccess) {
  // Create a primitive set and fill it with some entries
  KeysetInfo keyset_info = CreateTestKeysetInfo();
  const absl::flat_hash_map<std::string, std::string> annotations = {
      {"key1", "value1"}, {"key2", "value2"}, {"key3", "value3"}};
  PrimitiveSet<Mac>::Builder mac_set_builder;
  mac_set_builder.AddAnnotations(annotations);
  mac_set_builder.AddPrimitive(std::make_unique<DummyMac>("mac0"),
                               keyset_info.key_info(0));
  mac_set_builder.AddPrimitive(std::make_unique<DummyMac>("mac1"),
                               keyset_info.key_info(1));
  // Set the last as primary.
  mac_set_builder.AddPrimaryPrimitive(std::make_unique<DummyMac>("mac2"),
                                      keyset_info.key_info(2));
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
  EXPECT_THAT(tag.status(), IsOk());

  // In the log expect the size of the message without the non-raw prefix.
  EXPECT_CALL(*verify_monitoring_client_, Log(primary_key_id, message.size()));
  EXPECT_THAT((*mac)->VerifyMac(*tag, message), IsOk());
}

TEST_F(MacSetWrapperWithMonitoringTest,
       WrapKeysetWithMonitoringComputeFailures) {
  // Create a primitive set and fill it with some entries.
  KeysetInfo keyset_info = CreateTestKeysetInfo();
  const absl::flat_hash_map<std::string, std::string> annotations = {
      {"key1", "value1"}, {"key2", "value2"}, {"key3", "value3"}};
  PrimitiveSet<Mac>::Builder mac_set_builder;
  mac_set_builder.AddAnnotations(annotations);
  mac_set_builder.AddPrimitive(CreateAlwaysFailingMac("mac "),
                               keyset_info.key_info(0));
  mac_set_builder.AddPrimitive(CreateAlwaysFailingMac("mac "),
                               keyset_info.key_info(1));
  // Set the last as primary.
  mac_set_builder.AddPrimaryPrimitive(CreateAlwaysFailingMac("mac "),
                                      keyset_info.key_info(2));
  absl::StatusOr<PrimitiveSet<Mac>> mac_primitive_set =
      std::move(mac_set_builder).Build();
  ASSERT_THAT(mac_primitive_set, IsOk());

  // Create a MAC and compute a tag.
  absl::StatusOr<std::unique_ptr<Mac>> mac = MacWrapper().Wrap(
      std::make_unique<PrimitiveSet<Mac>>(*std::move(mac_primitive_set)));
  ASSERT_THAT(mac, IsOkAndHolds(NotNull()));

  constexpr absl::string_view message = "This is some message!";

  // Check that calling ComputeMac triggers a LogFailure() call.
  EXPECT_CALL(*compute_monitoring_client_, LogFailure());
  EXPECT_THAT((*mac)->ComputeMac(message).status(),
              StatusIs(absl::StatusCode::kInternal));
}

// Test that monitoring logs verify failures correctly.
TEST_F(MacSetWrapperWithMonitoringTest,
       WrapKeysetWithMonitoringVerifyFailures) {
  // Create a primitive set and fill it with some entries.
  KeysetInfo keyset_info = CreateTestKeysetInfo();
  const absl::flat_hash_map<std::string, std::string> annotations = {
      {"key1", "value1"}, {"key2", "value2"}, {"key3", "value3"}};
  PrimitiveSet<Mac>::Builder mac_set_builder;
  mac_set_builder.AddAnnotations(annotations);
  mac_set_builder.AddPrimitive(CreateAlwaysFailingMac("mac "),
                               keyset_info.key_info(0));
  mac_set_builder.AddPrimitive(CreateAlwaysFailingMac("mac "),
                               keyset_info.key_info(1));
  // Set the last as primary.
  mac_set_builder.AddPrimaryPrimitive(CreateAlwaysFailingMac("mac "),
                                      keyset_info.key_info(2));
  absl::StatusOr<PrimitiveSet<Mac>> mac_primitive_set =
      std::move(mac_set_builder).Build();
  ASSERT_THAT(mac_primitive_set, IsOk());

  // Create a MAC and verify a tag.
  absl::StatusOr<std::unique_ptr<Mac>> mac = MacWrapper().Wrap(
      std::make_unique<PrimitiveSet<Mac>>(*std::move(mac_primitive_set)));
  ASSERT_THAT(mac, IsOkAndHolds(NotNull()));

  constexpr absl::string_view message = "This is some message!";
  constexpr absl::string_view tag = "some invalid tag!";

  // Check that calling VerifyMac triggers a LogFailure() call.
  EXPECT_CALL(*verify_monitoring_client_, LogFailure());
  EXPECT_THAT((*mac)->VerifyMac(tag, message),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST(MacWrapperTest, WrapFailsWhenEntryHasNoPrimitive) {
  KeysetInfo::KeyInfo key_info;
  key_info.set_output_prefix_type(OutputPrefixType::TINK);
  key_info.set_key_id(1234543);
  key_info.set_status(KeyStatusType::ENABLED);
  absl::StatusOr<PrimitiveSet<Mac>> built_set =
      PrimitiveSet<Mac>::Builder()
          .AddPrimaryPrimitive(std::make_unique<DummyMac>("mac0"), key_info)
          .Build();
  ASSERT_THAT(built_set, IsOk());
  auto mac_set = std::make_unique<PrimitiveSet<Mac>>(*std::move(built_set));
  mac_set->get_all()[0]->ReleasePrimitive();

  EXPECT_THAT(MacWrapper().Wrap(std::move(mac_set)).status(),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST(MacWrapperTest, WrapFailsWhenOnlyFullPrimitiveIsPresent) {
  KeysetInfo::KeyInfo key_info;
  key_info.set_output_prefix_type(OutputPrefixType::TINK);
  key_info.set_key_id(1234);
  key_info.set_status(KeyStatusType::ENABLED);

  PrimitiveSet<Mac>::Builder mac_set_builder;
  mac_set_builder.AddPrimaryPrimitive(
      /*primitive=*/nullptr, std::make_unique<DummyMac>("full_mac"), key_info);
  absl::StatusOr<PrimitiveSet<Mac>> mac_primitive_set =
      std::move(mac_set_builder).Build();
  ASSERT_THAT(mac_primitive_set, IsOk());

  EXPECT_THAT(MacWrapper()
                  .Wrap(std::make_unique<PrimitiveSet<Mac>>(
                      *std::move(mac_primitive_set)))
                  .status(),
              StatusIs(absl::StatusCode::kInvalidArgument));
}
}  // namespace
}  // namespace tink
}  // namespace crypto
