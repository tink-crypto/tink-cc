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

#include "tink/aead/aead_wrapper.h"

#include <stdint.h>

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
#include "tink/aead.h"
#include "tink/aead/internal/aead_from_zero_copy.h"
#include "tink/aead/internal/dummy_zero_copy_aead.h"
#include "tink/aead/internal/mock_zero_copy_aead.h"
#include "tink/aead/mock_aead.h"
#include "tink/crypto_format.h"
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
using ::crypto::tink::internal::AeadFromZeroCopy;
using ::crypto::tink::internal::DummyZeroCopyAead;
using ::crypto::tink::internal::MockZeroCopyAead;
using ::crypto::tink::internal::PrimitiveSet;
using ::crypto::tink::test::DummyAead;
using ::google::crypto::tink::KeysetInfo;
using ::google::crypto::tink::KeyStatusType;
using ::google::crypto::tink::OutputPrefixType;
using ::testing::_;
using ::testing::ByMove;
using ::testing::HasSubstr;
using ::testing::IsNull;
using ::testing::IsSubstring;
using ::testing::Not;
using ::testing::Return;
using ::testing::StartsWith;
using ::testing::StrictMock;
using ::testing::TestWithParam;
using ::testing::Values;

enum class AeadType { Aead, ZeroCopyAead };

struct TestCase {
  AeadType aead_type;
  bool use_full_primitives;
};

template <typename Sink>
void AbslStringify(Sink& sink, const TestCase& test_case) {
  switch (test_case.aead_type) {
    case AeadType::Aead:
      sink.Append("Aead");
      break;
    case AeadType::ZeroCopyAead:
      sink.Append("ZeroCopyAead");
      break;
  }
  if (test_case.use_full_primitives) {
    sink.Append("WithFullPrimitives");
  }
}

class AeadSetWrapperTest : public TestWithParam<TestCase> {
 public:
  AeadType GetAeadType() const { return GetParam().aead_type; }
  bool UseFullPrimitives() const { return GetParam().use_full_primitives; }

  std::unique_ptr<Aead> MakeAead(absl::string_view name,
                                 absl::string_view output_prefix = "") {
    switch (GetAeadType()) {
      case AeadType::Aead:
        return std::make_unique<DummyAead>(name, output_prefix);
      case AeadType::ZeroCopyAead:
        return std::make_unique<AeadFromZeroCopy>(
            std::make_unique<DummyZeroCopyAead>(name, kAad.size(),
                                                output_prefix));
    }
    return nullptr;
  }

  void AddPrimitive(absl::string_view name, const KeysetInfo::KeyInfo& key_info,
                    PrimitiveSet<Aead>::Builder& builder) {
    if (UseFullPrimitives()) {
      absl::StatusOr<std::string> output_prefix =
          CryptoFormat::GetOutputPrefix(key_info);
      ABSL_CHECK_OK(output_prefix);
      builder.AddPrimitive(std::make_unique<StrictMock<MockAead>>(),
                           MakeAead(name, *output_prefix), key_info);
    } else {
      builder.AddPrimitive(MakeAead(name), key_info);
    }
  }

  void AddPrimaryPrimitive(absl::string_view name,
                           const KeysetInfo::KeyInfo& key_info,
                           PrimitiveSet<Aead>::Builder& builder) {
    if (UseFullPrimitives()) {
      absl::StatusOr<std::string> output_prefix =
          CryptoFormat::GetOutputPrefix(key_info);
      ABSL_CHECK_OK(output_prefix);
      builder.AddPrimaryPrimitive(std::make_unique<StrictMock<MockAead>>(),
                                  MakeAead(name, *output_prefix), key_info);
    } else {
      builder.AddPrimaryPrimitive(MakeAead(name), key_info);
    }
  }

  static constexpr absl::string_view kAad = "some_aad";
};

INSTANTIATE_TEST_SUITE_P(
    AeadSetWrapperTest, AeadSetWrapperTest,
    Values(TestCase{AeadType::Aead, /*use_full_primitives=*/false},
           TestCase{AeadType::ZeroCopyAead, /*use_full_primitives=*/false},
           TestCase{AeadType::Aead, /*use_full_primitives=*/true},
           TestCase{AeadType::ZeroCopyAead, /*use_full_primitives=*/true}));

void PopulateKeyInfo(KeysetInfo::KeyInfo* key_info, uint32_t key_id,
                     OutputPrefixType out_prefix_type, KeyStatusType status) {
  key_info->set_output_prefix_type(out_prefix_type);
  key_info->set_key_id(key_id);
  key_info->set_status(status);
}

// Creates a test keyset info object.
KeysetInfo CreateTestKeysetInfo() {
  KeysetInfo keyset_info;
  PopulateKeyInfo(keyset_info.add_key_info(), /*key_id=*/1234543,
                  OutputPrefixType::TINK,
                  /*status=*/KeyStatusType::ENABLED);
  PopulateKeyInfo(keyset_info.add_key_info(), /*key_id=*/726329,
                  OutputPrefixType::LEGACY,
                  /*status=*/KeyStatusType::ENABLED);
  PopulateKeyInfo(keyset_info.add_key_info(), /*key_id=*/7213743,
                  OutputPrefixType::TINK,
                  /*status=*/KeyStatusType::ENABLED);
  return keyset_info;
}

TEST_P(AeadSetWrapperTest, WrapNullptr) {
  AeadWrapper wrapper;
  absl::StatusOr<std::unique_ptr<Aead>> aead = wrapper.Wrap(nullptr);
  EXPECT_THAT(aead, Not(IsOk()));
  EXPECT_THAT(aead.status(), StatusIs(absl::StatusCode::kInternal));
  EXPECT_PRED_FORMAT2(IsSubstring, "non-NULL",
                      std::string(aead.status().message()));
}

TEST_P(AeadSetWrapperTest, WrapEmpty) {
  absl::StatusOr<PrimitiveSet<Aead>> empty_aead_set =
      PrimitiveSet<Aead>::Builder().Build();
  ASSERT_THAT(empty_aead_set, IsOk());
  AeadWrapper wrapper;
  absl::StatusOr<std::unique_ptr<Aead>> aead = wrapper.Wrap(
      std::make_unique<PrimitiveSet<Aead>>(*std::move(empty_aead_set)));
  EXPECT_THAT(aead, Not(IsOk()));
  EXPECT_THAT(aead.status(), StatusIs(absl::StatusCode::kInvalidArgument));
  EXPECT_PRED_FORMAT2(IsSubstring, "no primary",
                      std::string(aead.status().message()));
}

TEST_P(AeadSetWrapperTest, Basic) {
  KeysetInfo keyset_info = CreateTestKeysetInfo();

  std::string aead_name_0 = "aead0";
  std::string aead_name_1 = "aead1";
  std::string aead_name_2 = "aead2";
  PrimitiveSet<Aead>::Builder aead_set_builder;
  AddPrimitive(aead_name_0, keyset_info.key_info(0), aead_set_builder);
  AddPrimitive(aead_name_1, keyset_info.key_info(1), aead_set_builder);
  AddPrimaryPrimitive(aead_name_2, keyset_info.key_info(2), aead_set_builder);
  absl::StatusOr<PrimitiveSet<Aead>> aead_set =
      std::move(aead_set_builder).Build();
  ASSERT_THAT(aead_set, IsOk());

  // Wrap aead_set and test the resulting Aead.
  AeadWrapper wrapper;
  absl::StatusOr<std::unique_ptr<Aead>> aead_result =
      wrapper.Wrap(std::make_unique<PrimitiveSet<Aead>>(*std::move(aead_set)));
  ASSERT_THAT(aead_result, IsOk());
  std::unique_ptr<Aead> aead = std::move(*aead_result);
  std::string plaintext = "some_plaintext";

  absl::StatusOr<std::string> primary_prefix =
      CryptoFormat::GetOutputPrefix(keyset_info.key_info(2));
  ASSERT_THAT(primary_prefix, IsOk());

  absl::StatusOr<std::string> encrypt_result = aead->Encrypt(plaintext, kAad);
  ASSERT_THAT(encrypt_result, IsOk());
  std::string ciphertext = *encrypt_result;
  EXPECT_THAT(ciphertext, StartsWith(*primary_prefix));
  EXPECT_PRED_FORMAT2(testing::IsSubstring, aead_name_2, ciphertext);

  absl::StatusOr<std::string> resulting_plaintext =
      aead->Decrypt(ciphertext, kAad);
  ASSERT_THAT(resulting_plaintext, IsOk());
  EXPECT_EQ(*resulting_plaintext, plaintext);

  resulting_plaintext = aead->Decrypt("some bad ciphertext", kAad);
  EXPECT_THAT(resulting_plaintext, Not(IsOk()));
  EXPECT_THAT(resulting_plaintext.status(),
              StatusIs(absl::StatusCode::kInvalidArgument));
  EXPECT_PRED_FORMAT2(IsSubstring, "decryption failed",
                      std::string(resulting_plaintext.status().message()));
}

TEST_P(AeadSetWrapperTest, DecryptNonPrimary) {
  KeysetInfo keyset_info = CreateTestKeysetInfo();
  std::string aead_name_0 = "aead0";
  std::string aead_name_1 = "aead1";
  std::string aead_name_2 = "aead2";

  // Encrypt some message with the first aead.
  std::string plaintext = "some_plaintext";
  absl::StatusOr<std::string> ciphertext =
      MakeAead(aead_name_0)->Encrypt(plaintext, kAad);
  ASSERT_THAT(ciphertext, IsOk());

  // Get the identifier for key 0.
  absl::StatusOr<std::string> identifier_0 =
      CryptoFormat::GetOutputPrefix(keyset_info.key_info(0));
  ASSERT_THAT(identifier_0, IsOk());
  // The complete ciphertext is of the form: | key_id | ciphertext |.
  std::string complete_ciphertext = absl::StrCat(*identifier_0, *ciphertext);

  PrimitiveSet<Aead>::Builder aead_set_builder;
  AddPrimitive(aead_name_0, keyset_info.key_info(0), aead_set_builder);
  AddPrimitive(aead_name_1, keyset_info.key_info(1), aead_set_builder);
  AddPrimaryPrimitive(aead_name_2, keyset_info.key_info(2), aead_set_builder);
  absl::StatusOr<PrimitiveSet<Aead>> aead_set =
      std::move(aead_set_builder).Build();
  ASSERT_THAT(aead_set, IsOk());

  // Wrap aead_set and test the resulting Aead.
  AeadWrapper wrapper;
  absl::StatusOr<std::unique_ptr<Aead>> aead_wrapped =
      wrapper.Wrap(std::make_unique<PrimitiveSet<Aead>>(*std::move(aead_set)));
  ASSERT_THAT(aead_wrapped, IsOk());
  std::unique_ptr<Aead> aead = std::move(*aead_wrapped);
  EXPECT_THAT(complete_ciphertext, HasSubstr(aead_name_0));

  // Primary key is different from the one we used to encrypt. This
  // should still be decryptable as we have the correct key in the set.
  EXPECT_THAT(aead->Decrypt(complete_ciphertext, kAad),
              IsOkAndHolds(plaintext));
}

TEST_P(AeadSetWrapperTest, EncryptAndDecryptRawKeys) {
  KeysetInfo keyset_info;
  PopulateKeyInfo(keyset_info.add_key_info(), /*key_id=*/1234543,
                  OutputPrefixType::TINK, KeyStatusType::ENABLED);
  PopulateKeyInfo(keyset_info.add_key_info(), /*key_id=*/726329,
                  OutputPrefixType::RAW, KeyStatusType::ENABLED);
  PopulateKeyInfo(keyset_info.add_key_info(), /*key_id=*/7213743,
                  OutputPrefixType::RAW, KeyStatusType::ENABLED);

  PrimitiveSet<Aead>::Builder aead_set_builder;
  AddPrimitive("aead0", keyset_info.key_info(0), aead_set_builder);
  AddPrimitive("aead1", keyset_info.key_info(1), aead_set_builder);
  AddPrimaryPrimitive("aead2", keyset_info.key_info(2), aead_set_builder);
  absl::StatusOr<PrimitiveSet<Aead>> aead_set =
      std::move(aead_set_builder).Build();
  ASSERT_THAT(aead_set, IsOk());

  absl::StatusOr<std::unique_ptr<Aead>> aead = AeadWrapper().Wrap(
      std::make_unique<PrimitiveSet<Aead>>(*std::move(aead_set)));
  ASSERT_THAT(aead, IsOk());

  // Encrypt with the RAW primary key and decrypt via the RAW key fallback.
  absl::StatusOr<std::string> primary_ciphertext =
      (*aead)->Encrypt("plaintext_primary", kAad);
  ASSERT_THAT(primary_ciphertext, IsOk());
  EXPECT_THAT((*aead)->Decrypt(*primary_ciphertext, kAad),
              IsOkAndHolds("plaintext_primary"));

  // Decrypt a ciphertext produced by the non-primary RAW key.
  absl::StatusOr<std::string> non_primary_raw_ciphertext =
      MakeAead("aead1")->Encrypt("plaintext_raw", kAad);
  ASSERT_THAT(non_primary_raw_ciphertext, IsOk());
  EXPECT_THAT((*aead)->Decrypt(*non_primary_raw_ciphertext, kAad),
              IsOkAndHolds("plaintext_raw"));

  EXPECT_THAT((*aead)->Decrypt("some bad ciphertext", kAad),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST_P(AeadSetWrapperTest, MixedFullAndLegacyPrimitives) {
  KeysetInfo keyset_info = CreateTestKeysetInfo();
  absl::StatusOr<std::string> prefix_0 =
      CryptoFormat::GetOutputPrefix(keyset_info.key_info(0));
  ASSERT_THAT(prefix_0, IsOk());
  absl::StatusOr<std::string> prefix_2 =
      CryptoFormat::GetOutputPrefix(keyset_info.key_info(2));
  ASSERT_THAT(prefix_2, IsOk());

  PrimitiveSet<Aead>::Builder aead_set_builder;
  // Key 0: full primitive (raw primitive is StrictMock to ensure unused).
  aead_set_builder.AddPrimitive(std::make_unique<StrictMock<MockAead>>(),
                                MakeAead("aead0", *prefix_0),
                                keyset_info.key_info(0));
  // Key 1: legacy raw primitive only.
  aead_set_builder.AddPrimitive(MakeAead("aead1"), keyset_info.key_info(1));
  // Key 2 (primary): full or legacy according to test parameter.
  AddPrimaryPrimitive("aead2", keyset_info.key_info(2), aead_set_builder);

  absl::StatusOr<PrimitiveSet<Aead>> aead_set =
      std::move(aead_set_builder).Build();
  ASSERT_THAT(aead_set, IsOk());

  absl::StatusOr<std::unique_ptr<Aead>> aead = AeadWrapper().Wrap(
      std::make_unique<PrimitiveSet<Aead>>(*std::move(aead_set)));
  ASSERT_THAT(aead, IsOk());

  // Encrypt & decrypt with primary (key 2).
  absl::StatusOr<std::string> ciphertext_2 = (*aead)->Encrypt("pt2", kAad);
  ASSERT_THAT(ciphertext_2, IsOk());
  EXPECT_THAT((*aead)->Decrypt(*ciphertext_2, kAad), IsOkAndHolds("pt2"));

  // Decrypt ciphertext from full-primitive non-primary (key 0).
  absl::StatusOr<std::string> ciphertext_0 =
      MakeAead("aead0", *prefix_0)->Encrypt("pt0", kAad);
  ASSERT_THAT(ciphertext_0, IsOk());
  EXPECT_THAT((*aead)->Decrypt(*ciphertext_0, kAad), IsOkAndHolds("pt0"));

  // Decrypt ciphertext from legacy-only non-primary (key 1).
  absl::StatusOr<std::string> prefix_1 =
      CryptoFormat::GetOutputPrefix(keyset_info.key_info(1));
  ASSERT_THAT(prefix_1, IsOk());
  absl::StatusOr<std::string> raw_ciphertext_1 =
      MakeAead("aead1")->Encrypt("pt1", kAad);
  ASSERT_THAT(raw_ciphertext_1, IsOk());
  EXPECT_THAT(
      (*aead)->Decrypt(absl::StrCat(*prefix_1, *raw_ciphertext_1), kAad),
      IsOkAndHolds("pt1"));
}

TEST_P(AeadSetWrapperTest, WrapFailsWhenPrimaryHasNoPrimitiveOrFullPrimitive) {
  KeysetInfo::KeyInfo key_info;
  PopulateKeyInfo(&key_info, /*key_id=*/1234543, OutputPrefixType::TINK,
                  KeyStatusType::ENABLED);
  PrimitiveSet<Aead>::Builder aead_set_builder;
  AddPrimaryPrimitive("aead0", key_info, aead_set_builder);
  absl::StatusOr<PrimitiveSet<Aead>> built_set =
      std::move(aead_set_builder).Build();
  ASSERT_THAT(built_set, IsOk());
  auto aead_set = std::make_unique<PrimitiveSet<Aead>>(*std::move(built_set));
  aead_set->get_all()[0]->ReleasePrimitive();
  if (UseFullPrimitives()) {
    aead_set->get_all()[0]->ReleaseFullPrimitive();
  }

  EXPECT_THAT(AeadWrapper().Wrap(std::move(aead_set)),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST_P(AeadSetWrapperTest,
       WrapFailsWhenNonPrimaryHasNoPrimitiveOrFullPrimitive) {
  KeysetInfo keyset_info = CreateTestKeysetInfo();
  PrimitiveSet<Aead>::Builder aead_set_builder;
  AddPrimaryPrimitive("aead0", keyset_info.key_info(0), aead_set_builder);
  AddPrimitive("aead1", keyset_info.key_info(1), aead_set_builder);
  absl::StatusOr<PrimitiveSet<Aead>> built_set =
      std::move(aead_set_builder).Build();
  ASSERT_THAT(built_set, IsOk());
  auto aead_set = std::make_unique<PrimitiveSet<Aead>>(*std::move(built_set));
  aead_set->get_all_in_keyset_order()[1]->ReleasePrimitive();
  if (UseFullPrimitives()) {
    aead_set->get_all_in_keyset_order()[1]->ReleaseFullPrimitive();
  }

  EXPECT_THAT(AeadWrapper().Wrap(std::move(aead_set)),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST(AeadWrapperTest, WrapSucceedsWithOnlyFullPrimitives) {
  KeysetInfo keyset_info = CreateTestKeysetInfo();
  absl::StatusOr<std::string> prefix_0 =
      CryptoFormat::GetOutputPrefix(keyset_info.key_info(0));
  ASSERT_THAT(prefix_0, IsOk());
  absl::StatusOr<std::string> prefix_1 =
      CryptoFormat::GetOutputPrefix(keyset_info.key_info(1));
  ASSERT_THAT(prefix_1, IsOk());

  absl::StatusOr<PrimitiveSet<Aead>> built_set =
      PrimitiveSet<Aead>::Builder()
          .AddPrimitive(std::make_unique<StrictMock<MockAead>>(),
                        std::make_unique<DummyAead>("aead0", *prefix_0),
                        keyset_info.key_info(0))
          .AddPrimaryPrimitive(std::make_unique<StrictMock<MockAead>>(),
                               std::make_unique<DummyAead>("aead1", *prefix_1),
                               keyset_info.key_info(1))
          .Build();
  ASSERT_THAT(built_set, IsOk());
  auto aead_set = std::make_unique<PrimitiveSet<Aead>>(*std::move(built_set));
  for (auto* entry : aead_set->get_all()) {
    entry->ReleasePrimitive();
  }

  absl::StatusOr<std::unique_ptr<Aead>> aead =
      AeadWrapper().Wrap(std::move(aead_set));
  ASSERT_THAT(aead, IsOk());

  constexpr absl::string_view kAad = "some_aad";
  absl::StatusOr<std::string> ciphertext_1 = (*aead)->Encrypt("pt1", kAad);
  ASSERT_THAT(ciphertext_1, IsOk());
  EXPECT_THAT((*aead)->Decrypt(*ciphertext_1, kAad), IsOkAndHolds("pt1"));

  absl::StatusOr<std::string> ciphertext_0 =
      DummyAead("aead0", *prefix_0).Encrypt("pt0", kAad);
  ASSERT_THAT(ciphertext_0, IsOk());
  EXPECT_THAT((*aead)->Decrypt(*ciphertext_0, kAad), IsOkAndHolds("pt0"));
}

// Tests with monitoring enabled.
class AeadSetWrapperTestWithMonitoring : public AeadSetWrapperTest {
 protected:
  // Perform some common initialization: reset the global registry, set expected
  // calls for the mock monitoring factory and the returned clients.
  void SetUp() override {
    Registry::Reset();
    auto monitoring_client_factory =
        std::make_unique<internal::MockMonitoringClientFactory>();

    auto encryption_monitoring_client =
        std::make_unique<StrictMock<internal::MockMonitoringClient>>();
    encryption_monitoring_client_ptr_ = encryption_monitoring_client.get();
    auto decryption_monitoring_client =
        std::make_unique<StrictMock<internal::MockMonitoringClient>>();
    decryption_monitoring_client_ptr_ = decryption_monitoring_client.get();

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
  void TearDown() override { Registry::Reset(); }

  internal::MockMonitoringClient *encryption_monitoring_client_ptr_;
  internal::MockMonitoringClient *decryption_monitoring_client_ptr_;
};

INSTANTIATE_TEST_SUITE_P(
    AeadSetWrapperTestWithMonitoring, AeadSetWrapperTestWithMonitoring,
    Values(TestCase{AeadType::Aead, /*use_full_primitives=*/false},
           TestCase{AeadType::ZeroCopyAead, /*use_full_primitives=*/false},
           TestCase{AeadType::Aead, /*use_full_primitives=*/true},
           TestCase{AeadType::ZeroCopyAead, /*use_full_primitives=*/true}));

// Test that successful encrypt/decrypt operations are logged.
TEST_P(AeadSetWrapperTestWithMonitoring,
       WrapKeysetWithMonitoringEncryptDecryptSuccess) {
  // Populate a primitive set.

  KeysetInfo keyset_info = CreateTestKeysetInfo();
  const absl::flat_hash_map<std::string, std::string> kAnnotations = {
      {"key1", "value1"}, {"key2", "value2"}, {"key3", "value3"}};
  PrimitiveSet<Aead>::Builder aead_set_builder;
  aead_set_builder.AddAnnotations(kAnnotations);
  AddPrimitive("aead0", keyset_info.key_info(0), aead_set_builder);
  AddPrimitive("aead1", keyset_info.key_info(1), aead_set_builder);
  AddPrimaryPrimitive("aead2", keyset_info.key_info(2), aead_set_builder);
  absl::StatusOr<PrimitiveSet<Aead>> aead_set =
      std::move(aead_set_builder).Build();
  ASSERT_THAT(aead_set, IsOk());

  // Record the ID of the primary key.
  const uint32_t kPrimaryKeyId = keyset_info.key_info(2).key_id();

  absl::StatusOr<std::unique_ptr<Aead>> aead = AeadWrapper().Wrap(
      std::make_unique<PrimitiveSet<Aead>>(*std::move(aead_set)));
  ASSERT_THAT(aead, IsOk());

  constexpr absl::string_view kPlaintext = "This is some plaintext!";
  EXPECT_CALL(*encryption_monitoring_client_ptr_,
              Log(kPrimaryKeyId, kPlaintext.size()));
  absl::StatusOr<std::string> ciphertext = (*aead)->Encrypt(kPlaintext, kAad);
  ASSERT_THAT(ciphertext, IsOk());

  // In the log expect the size of the full ciphertext, regardless of whether
  // full primitives are used.
  EXPECT_CALL(*decryption_monitoring_client_ptr_,
              Log(kPrimaryKeyId, ciphertext->size()));
  EXPECT_THAT((*aead)->Decrypt(*ciphertext, kAad), IsOk());
}

TEST_P(AeadSetWrapperTestWithMonitoring,
       WrapRawKeyWithMonitoringEncryptDecryptSuccess) {
  KeysetInfo keyset_info;
  PopulateKeyInfo(keyset_info.add_key_info(), /*key_id=*/7213743,
                  OutputPrefixType::RAW, KeyStatusType::ENABLED);
  PrimitiveSet<Aead>::Builder aead_set_builder;
  AddPrimaryPrimitive("aead0", keyset_info.key_info(0), aead_set_builder);
  absl::StatusOr<PrimitiveSet<Aead>> aead_set =
      std::move(aead_set_builder).Build();
  ASSERT_THAT(aead_set, IsOk());

  const uint32_t kPrimaryKeyId = keyset_info.key_info(0).key_id();
  absl::StatusOr<std::unique_ptr<Aead>> aead = AeadWrapper().Wrap(
      std::make_unique<PrimitiveSet<Aead>>(*std::move(aead_set)));
  ASSERT_THAT(aead, IsOk());

  constexpr absl::string_view kPlaintext = "This is some plaintext!";
  EXPECT_CALL(*encryption_monitoring_client_ptr_,
              Log(kPrimaryKeyId, kPlaintext.size()));
  absl::StatusOr<std::string> ciphertext = (*aead)->Encrypt(kPlaintext, kAad);
  ASSERT_THAT(ciphertext, IsOk());

  EXPECT_CALL(*decryption_monitoring_client_ptr_,
              Log(kPrimaryKeyId, ciphertext->size()));
  EXPECT_THAT((*aead)->Decrypt(*ciphertext, kAad), IsOk());
}

// Test that monitoring logs encryption and decryption failures correctly.
TEST_P(AeadSetWrapperTestWithMonitoring,
       WrapKeysetWithMonitoringEncryptDecryptFailures) {
  // Populate a primitive set.
  KeysetInfo keyset_info = CreateTestKeysetInfo();

  const absl::flat_hash_map<std::string, std::string> kAnnotations = {
      {"key1", "value1"}, {"key2", "value2"}, {"key3", "value3"}};

  PrimitiveSet<Aead>::Builder aead_set_builder;
  aead_set_builder.AddAnnotations(kAnnotations);

  constexpr absl::string_view kPlaintext = "A plaintext!!";
  constexpr absl::string_view kCiphertext = "A ciphertext!";
  constexpr absl::string_view kAssociatedData = "Some associated data!";

  // We must prepend the identifier to the ciphertext to make sure our mock gets
  // called.
  absl::StatusOr<std::string> key_identifier =
      CryptoFormat::GetOutputPrefix(keyset_info.key_info(2));
  ASSERT_THAT(key_identifier, IsOk());
  std::string ciphertext_with_key_id =
      absl::StrCat(*key_identifier, kCiphertext);
  absl::string_view expected_decrypt_ciphertext =
      UseFullPrimitives() ? absl::string_view(ciphertext_with_key_id)
                          : kCiphertext;

  // Assume encryption and decryption always fail.
  std::unique_ptr<Aead> failing_aead;
  switch (GetAeadType()) {
    case AeadType::Aead: {
      auto mock_aead = std::make_unique<StrictMock<MockAead>>();
      EXPECT_CALL(*mock_aead, Encrypt(kPlaintext, kAssociatedData))
          .WillOnce(Return(absl::Status(absl::StatusCode::kInternal,
                                        "Oh no encryption failed :(!")));
      EXPECT_CALL(*mock_aead,
                  Decrypt(expected_decrypt_ciphertext, kAssociatedData))
          .WillOnce(Return(absl::Status(absl::StatusCode::kInternal,
                                        "Oh no decryption failed :(!")));
      failing_aead = std::move(mock_aead);
      break;
    }
    case AeadType::ZeroCopyAead: {
      auto mock_zero_copy_aead = std::make_unique<MockZeroCopyAead>();
      ON_CALL(*mock_zero_copy_aead, MaxEncryptionSize(_))
          .WillByDefault(Return(100));
      ON_CALL(*mock_zero_copy_aead, MaxDecryptionSize(_))
          .WillByDefault(Return(100));
      EXPECT_CALL(*mock_zero_copy_aead, Encrypt(kPlaintext, kAssociatedData, _))
          .WillOnce(Return(absl::Status(absl::StatusCode::kInternal,
                                        "Oh no encryption failed :(!")));
      EXPECT_CALL(*mock_zero_copy_aead,
                  Decrypt(expected_decrypt_ciphertext, kAssociatedData, _))
          .WillOnce(Return(absl::Status(absl::StatusCode::kInternal,
                                        "Oh no decryption failed :(!")));
      failing_aead =
          std::make_unique<AeadFromZeroCopy>(std::move(mock_zero_copy_aead));
      break;
    }
  }

  if (UseFullPrimitives()) {
    aead_set_builder.AddPrimaryPrimitive(
        std::make_unique<StrictMock<MockAead>>(), std::move(failing_aead),
        keyset_info.key_info(2));
  } else {
    aead_set_builder.AddPrimaryPrimitive(std::move(failing_aead),
                                         keyset_info.key_info(2));
  }

  absl::StatusOr<PrimitiveSet<Aead>> aead_set =
      std::move(aead_set_builder).Build();
  ASSERT_THAT(aead_set, IsOk());

  absl::StatusOr<std::unique_ptr<Aead>> aead = AeadWrapper().Wrap(
      std::make_unique<PrimitiveSet<Aead>>(*std::move(aead_set)));
  ASSERT_THAT(aead, IsOk());

  // Expect encryption failure gets logged.
  EXPECT_CALL(*encryption_monitoring_client_ptr_, LogFailure());
  absl::StatusOr<std::string> ciphertext =
      (*aead)->Encrypt(kPlaintext, kAssociatedData);
  EXPECT_THAT(ciphertext, Not(IsOk()));

  // Expect decryption failure gets logged.
  EXPECT_CALL(*decryption_monitoring_client_ptr_, LogFailure());
  EXPECT_THAT(
      (*aead)->Decrypt(ciphertext_with_key_id, kAssociatedData).status(),
      Not(IsOk()));
}

}  // namespace
}  // namespace tink
}  // namespace crypto
