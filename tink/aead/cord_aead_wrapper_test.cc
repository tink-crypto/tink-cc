// Copyright 2020 Google LLC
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

#include "tink/aead/cord_aead_wrapper.h"

#include <stdint.h>

#include <memory>
#include <string>
#include <utility>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/memory/memory.h"
#include "absl/status/status.h"
#include "absl/status/status_matchers.h"
#include "absl/status/statusor.h"
#include "absl/strings/cord.h"
#include "absl/strings/cord_test_helpers.h"
#include "absl/strings/str_cat.h"
#include "absl/strings/str_split.h"
#include "absl/strings/string_view.h"
#include "tink/aead/cord_aead.h"
#include "tink/crypto_format.h"
#include "tink/internal/primitive_set.h"
#include "tink/util/status.h"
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
using ::crypto::tink::test::DummyCordAead;
using ::google::crypto::tink::KeysetInfo;
using ::google::crypto::tink::KeyStatusType;
using ::google::crypto::tink::OutputPrefixType;
using ::testing::Eq;

class FailingCordAead : public CordAead {
 public:
  absl::StatusOr<absl::Cord> Encrypt(absl::Cord, absl::Cord) const override {
    return absl::InternalError("unexpected Encrypt call");
  }
  absl::StatusOr<absl::Cord> Decrypt(absl::Cord, absl::Cord) const override {
    return absl::InternalError("unexpected Decrypt call");
  }
};

KeysetInfo::KeyInfo MakeKeyInfo(uint32_t key_id,
                                OutputPrefixType output_prefix_type) {
  KeysetInfo::KeyInfo key_info;
  key_info.set_key_id(key_id);
  key_info.set_output_prefix_type(output_prefix_type);
  key_info.set_status(KeyStatusType::ENABLED);
  return key_info;
}

TEST(AeadSetWrapperTest, WrapNullptr) {
  CordAeadWrapper wrapper;
  auto aead_result = wrapper.Wrap(nullptr);
  EXPECT_THAT(aead_result.status(),
              StatusIs(absl::StatusCode::kInternal,
                       testing::HasSubstr("non-NULL")));
}

TEST(AeadSetWrapperTest, WrapEmpty) {
  absl::StatusOr<PrimitiveSet<CordAead>> empty_aead_set =
      PrimitiveSet<CordAead>::Builder().Build();
  ASSERT_THAT(empty_aead_set, IsOk());
  CordAeadWrapper wrapper;
  auto aead_result = wrapper.Wrap(
      std::make_unique<PrimitiveSet<CordAead>>(*std::move(empty_aead_set)));
  EXPECT_THAT(aead_result.status(),
              StatusIs(absl::StatusCode::kInvalidArgument,
                       testing::HasSubstr("no primary")));
}

TEST(AeadSetWrapperTest, WrapperEncryptDecrypt) {
  uint32_t key_id = 1234543;
  KeysetInfo::KeyInfo key_info;
  key_info.set_output_prefix_type(OutputPrefixType::TINK);
  key_info.set_key_id(key_id);
  key_info.set_status(KeyStatusType::ENABLED);
  std::string aead_name = "aead0";
  auto aead_set_builder = PrimitiveSet<CordAead>::Builder();
  std::unique_ptr<CordAead> aead = std::make_unique<DummyCordAead>(aead_name);
  aead_set_builder.AddPrimaryPrimitive(std::move(aead), key_info);
  auto aead_set = std::move(aead_set_builder).Build();
  ASSERT_THAT(aead_set, IsOk());

  CordAeadWrapper wrapper;
  auto aead_result = wrapper.Wrap(
      std::make_unique<PrimitiveSet<CordAead>>(*std::move(aead_set)));
  ASSERT_THAT(aead_result, IsOk());
  auto wrapped_aead = std::move(aead_result.value());
  absl::Cord plaintext;
  plaintext.Append("some_plaintext");
  absl::Cord aad;
  aad.Append("some_aad");

  auto encrypt_result = wrapped_aead->Encrypt(plaintext, aad);
  EXPECT_THAT(encrypt_result, IsOk());
  absl::Cord ciphertext = encrypt_result.value();

  auto decrypt_result = wrapped_aead->Decrypt(ciphertext, aad);
  EXPECT_THAT(decrypt_result, IsOk());
  EXPECT_EQ(plaintext, decrypt_result.value());
}

TEST(AeadSetWrapperTest, WrapperEncryptDecryptMultipleKeys) {
  // Prepare key info for the primary key
  uint32_t key_id_0 = 1234543;
  KeysetInfo::KeyInfo key_info_0;
  key_info_0.set_output_prefix_type(OutputPrefixType::TINK);
  key_info_0.set_key_id(key_id_0);
  key_info_0.set_status(KeyStatusType::ENABLED);
  std::string aead_name_0 = "aead0";

  // Build PrimitiveSet with only the primary key
  auto primary_aead_set_builder = PrimitiveSet<CordAead>::Builder();
  std::unique_ptr<CordAead> primary_aead =
      std::make_unique<DummyCordAead>(aead_name_0);
  primary_aead_set_builder.AddPrimaryPrimitive(std::move(primary_aead),
                                               key_info_0);
  auto primary_aead_set = std::move(primary_aead_set_builder).Build();
  ASSERT_THAT(primary_aead_set, IsOk());

  // Encrypt with the primary key Aead
  absl::Cord plaintext;
  plaintext.Append("some_plaintext");
  absl::Cord aad;
  aad.Append("some_aad");
  CordAeadWrapper wrapper;
  auto wrapped_primary_aead_result = wrapper.Wrap(
      std::make_unique<PrimitiveSet<CordAead>>(*std::move(primary_aead_set)));
  ASSERT_THAT(wrapped_primary_aead_result, IsOk());
  auto wrapped_primary_aead = std::move(wrapped_primary_aead_result.value());
  auto encrypt_result = wrapped_primary_aead->Encrypt(plaintext, aad);
  EXPECT_THAT(encrypt_result, IsOk());
  absl::Cord ciphertext = encrypt_result.value();

  // Builder for the multi-key PrimitiveSet
  auto multi_aead_set_builder = PrimitiveSet<CordAead>::Builder();
  std::unique_ptr<CordAead> aead0 =
      std::make_unique<DummyCordAead>(aead_name_0);
  multi_aead_set_builder.AddPrimaryPrimitive(std::move(aead0), key_info_0);
  uint32_t key_id_1 = 42;
  KeysetInfo::KeyInfo key_info_1;
  key_info_1.set_output_prefix_type(OutputPrefixType::TINK);
  key_info_1.set_key_id(key_id_1);
  key_info_1.set_status(KeyStatusType::ENABLED);
  std::string aead_name_1 = "aead1";
  std::unique_ptr<CordAead> aead_1 =
      std::make_unique<DummyCordAead>(aead_name_1);
  multi_aead_set_builder.AddPrimitive(std::move(aead_1), key_info_1);
  auto multi_aead_set = std::move(multi_aead_set_builder).Build();
  auto wrapped_multi_aead_result = wrapper.Wrap(
      std::make_unique<PrimitiveSet<CordAead>>(*std::move(multi_aead_set)));
  ASSERT_THAT(wrapped_multi_aead_result, IsOk());
  auto wrapped_multi_aead = std::move(wrapped_multi_aead_result.value());

  auto decrypt_result = wrapped_multi_aead->Decrypt(ciphertext, aad);
  EXPECT_THAT(decrypt_result, IsOk());
  EXPECT_EQ(plaintext, decrypt_result.value());
}

TEST(AeadSetWrapperTest, WrapperEncryptDecryptManyChunks) {
  uint32_t key_id = 1234543;
  KeysetInfo::KeyInfo key_info;
  key_info.set_output_prefix_type(OutputPrefixType::TINK);
  key_info.set_key_id(key_id);
  key_info.set_status(KeyStatusType::ENABLED);
  std::string aead_name = "aead0";
  auto aead_set_builder = PrimitiveSet<CordAead>::Builder();
  std::unique_ptr<CordAead> aead = std::make_unique<DummyCordAead>(aead_name);
  aead_set_builder.AddPrimaryPrimitive(std::move(aead), key_info);
  auto aead_set = std::move(aead_set_builder).Build();

  CordAeadWrapper wrapper;
  auto aead_result = wrapper.Wrap(
      std::make_unique<PrimitiveSet<CordAead>>(*std::move(aead_set)));
  ASSERT_THAT(aead_result, IsOk());
  auto wrapped_aead = std::move(aead_result.value());

  std::string plaintext = "";
  for (int i = 0; i < 1000; i++) {
    plaintext += "chunk" + std::to_string(i);
  }
  absl::Cord plaintext_cord =
      absl::MakeFragmentedCord(absl::StrSplit(plaintext, absl::ByLength(5)));
  absl::Cord aad;
  aad.Append("some_aad");

  auto encrypt_result = wrapped_aead->Encrypt(plaintext_cord, aad);
  EXPECT_THAT(encrypt_result, IsOk());
  absl::Cord ciphertext = encrypt_result.value();

  auto decrypt_result = wrapped_aead->Decrypt(ciphertext, aad);
  EXPECT_THAT(decrypt_result, IsOk());
  EXPECT_EQ(plaintext, decrypt_result.value());
}

TEST(AeadSetWrapperTest, WrapperEncryptBadDecrypt) {
  // Wrap aead_set and test the resulting Aead.
  uint32_t key_id = 1234543;
  KeysetInfo::KeyInfo key_info;
  key_info.set_output_prefix_type(OutputPrefixType::TINK);
  key_info.set_key_id(key_id);
  key_info.set_status(KeyStatusType::ENABLED);
  std::string aead_name = "aead0";
  auto aead_set_builder = PrimitiveSet<CordAead>::Builder();
  std::unique_ptr<CordAead> aead = std::make_unique<DummyCordAead>(aead_name);
  aead_set_builder.AddPrimaryPrimitive(std::move(aead), key_info);
  auto aead_set = std::move(aead_set_builder).Build();
  ASSERT_THAT(aead_set, IsOk());

  CordAeadWrapper wrapper;
  auto aead_result = wrapper.Wrap(
      std::make_unique<PrimitiveSet<CordAead>>(*std::move(aead_set)));
  ASSERT_THAT(aead_result, IsOk());
  // Encrypt with the primary key
  auto wrapped_aead = std::move(aead_result.value());
  absl::Cord plaintext;
  plaintext.Append("some_plaintext");
  absl::Cord aad;
  aad.Append("some_aad");

  absl::Cord bad_ciphertext;
  bad_ciphertext.Append("some bad ciphertext");
  auto decrypt_result = wrapped_aead->Decrypt(bad_ciphertext, aad);
  EXPECT_THAT(decrypt_result.status(),
              StatusIs(absl::StatusCode::kInvalidArgument,
                       testing::HasSubstr("decryption failed")));
}

TEST(AeadSetWrapperTest, WrapFailsWhenEntryHasNoPrimitive) {
  KeysetInfo::KeyInfo key_info_0;
  key_info_0.set_output_prefix_type(OutputPrefixType::TINK);
  key_info_0.set_key_id(1234543);
  key_info_0.set_status(KeyStatusType::ENABLED);
  KeysetInfo::KeyInfo key_info_1;
  key_info_1.set_output_prefix_type(OutputPrefixType::TINK);
  key_info_1.set_key_id(42);
  key_info_1.set_status(KeyStatusType::ENABLED);

  {
    auto builder = PrimitiveSet<CordAead>::Builder();
    builder.AddPrimaryPrimitive(std::make_unique<DummyCordAead>("aead0"),
                                key_info_0);
    absl::StatusOr<PrimitiveSet<CordAead>> built_set =
        std::move(builder).Build();
    ASSERT_THAT(built_set, IsOk());
    auto aead_set =
        std::make_unique<PrimitiveSet<CordAead>>(*std::move(built_set));
    aead_set->get_all()[0]->ReleasePrimitive();

    EXPECT_THAT(CordAeadWrapper().Wrap(std::move(aead_set)).status(),
                StatusIs(absl::StatusCode::kInvalidArgument));
  }
  {
    auto builder = PrimitiveSet<CordAead>::Builder();
    builder.AddPrimaryPrimitive(std::make_unique<DummyCordAead>("aead0"),
                                key_info_0);
    builder.AddPrimitive(std::make_unique<DummyCordAead>("aead1"), key_info_1);
    absl::StatusOr<PrimitiveSet<CordAead>> built_set =
        std::move(builder).Build();
    ASSERT_THAT(built_set, IsOk());
    auto aead_set =
        std::make_unique<PrimitiveSet<CordAead>>(*std::move(built_set));
    for (auto* entry : aead_set->get_all()) {
      if (entry->get_key_id() == 42) {
        entry->ReleasePrimitive();
      }
    }

    EXPECT_THAT(CordAeadWrapper().Wrap(std::move(aead_set)).status(),
                StatusIs(absl::StatusCode::kInvalidArgument));
  }
}

TEST(AeadSetWrapperTest, FullPrimitivesOnlyEncryptAndDecrypt) {
  KeysetInfo::KeyInfo primary_info =
      MakeKeyInfo(/*key_id=*/1234543, OutputPrefixType::TINK);
  KeysetInfo::KeyInfo non_primary_info =
      MakeKeyInfo(/*key_id=*/42, OutputPrefixType::TINK);
  KeysetInfo::KeyInfo raw_info =
      MakeKeyInfo(/*key_id=*/99, OutputPrefixType::RAW);
  absl::StatusOr<std::string> primary_prefix =
      CryptoFormat::GetOutputPrefix(primary_info);
  ASSERT_THAT(primary_prefix, IsOk());
  absl::StatusOr<std::string> non_primary_prefix =
      CryptoFormat::GetOutputPrefix(non_primary_info);
  ASSERT_THAT(non_primary_prefix, IsOk());

  absl::StatusOr<PrimitiveSet<CordAead>> built_set =
      PrimitiveSet<CordAead>::Builder()
          .AddPrimaryPrimitive(
              /*primitive=*/nullptr,
              std::make_unique<DummyCordAead>("aead0", *primary_prefix),
              primary_info)
          .AddPrimitive(/*primitive=*/nullptr,
                        std::make_unique<FailingCordAead>(), non_primary_info)
          .AddPrimitive(
              /*primitive=*/nullptr,
              std::make_unique<DummyCordAead>("aead1", *non_primary_prefix),
              non_primary_info)
          .AddPrimitive(/*primitive=*/nullptr,
                        std::make_unique<FailingCordAead>(), raw_info)
          .AddPrimitive(/*primitive=*/nullptr,
                        std::make_unique<DummyCordAead>("aead2"), raw_info)
          .Build();
  ASSERT_THAT(built_set, IsOk());

  absl::StatusOr<std::unique_ptr<CordAead>> wrapped = CordAeadWrapper().Wrap(
      std::make_unique<PrimitiveSet<CordAead>>(*std::move(built_set)));
  ASSERT_THAT(wrapped, IsOk());

  absl::Cord aad("some_aad");
  absl::StatusOr<absl::Cord> ciphertext =
      (*wrapped)->Encrypt(absl::Cord("pt0"), aad);
  ASSERT_THAT(ciphertext, IsOk());
  absl::StatusOr<absl::Cord> expected_ciphertext =
      DummyCordAead("aead0", *primary_prefix).Encrypt(absl::Cord("pt0"), aad);
  ASSERT_THAT(expected_ciphertext, IsOk());
  EXPECT_THAT(*ciphertext, Eq(*expected_ciphertext));
  EXPECT_THAT((*wrapped)->Decrypt(*ciphertext, aad),
              IsOkAndHolds(absl::Cord("pt0")));

  absl::StatusOr<absl::Cord> non_primary_ct =
      DummyCordAead("aead1", *non_primary_prefix)
          .Encrypt(absl::Cord("pt1"), aad);
  ASSERT_THAT(non_primary_ct, IsOk());
  EXPECT_THAT((*wrapped)->Decrypt(*non_primary_ct, aad),
              IsOkAndHolds(absl::Cord("pt1")));

  absl::StatusOr<absl::Cord> raw_ct =
      DummyCordAead("aead2").Encrypt(absl::Cord("pt2"), aad);
  ASSERT_THAT(raw_ct, IsOk());
  EXPECT_THAT((*wrapped)->Decrypt(*raw_ct, aad),
              IsOkAndHolds(absl::Cord("pt2")));

  EXPECT_THAT((*wrapped)->Decrypt(absl::Cord("bad ciphertext"), aad),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST(AeadSetWrapperTest, MixedFullAndLegacyPrimitives) {
  KeysetInfo::KeyInfo primary_info =
      MakeKeyInfo(/*key_id=*/1234543, OutputPrefixType::TINK);
  KeysetInfo::KeyInfo legacy_tink_info =
      MakeKeyInfo(/*key_id=*/42, OutputPrefixType::TINK);
  KeysetInfo::KeyInfo legacy_raw_info =
      MakeKeyInfo(/*key_id=*/99, OutputPrefixType::RAW);
  absl::StatusOr<std::string> primary_prefix =
      CryptoFormat::GetOutputPrefix(primary_info);
  ASSERT_THAT(primary_prefix, IsOk());
  absl::StatusOr<std::string> legacy_tink_prefix =
      CryptoFormat::GetOutputPrefix(legacy_tink_info);
  ASSERT_THAT(legacy_tink_prefix, IsOk());

  absl::StatusOr<PrimitiveSet<CordAead>> built_set =
      PrimitiveSet<CordAead>::Builder()
          // Primary carries both legacy and full primitives; full must be used.
          .AddPrimaryPrimitive(
              std::make_unique<FailingCordAead>(),
              std::make_unique<DummyCordAead>("aead0", *primary_prefix),
              primary_info)
          .AddPrimitive(std::make_unique<DummyCordAead>("aead1"),
                        legacy_tink_info)
          .AddPrimitive(std::make_unique<DummyCordAead>("aead2"),
                        legacy_raw_info)
          .Build();
  ASSERT_THAT(built_set, IsOk());

  absl::StatusOr<std::unique_ptr<CordAead>> wrapped = CordAeadWrapper().Wrap(
      std::make_unique<PrimitiveSet<CordAead>>(*std::move(built_set)));
  ASSERT_THAT(wrapped, IsOk());

  absl::Cord aad("some_aad");
  absl::StatusOr<absl::Cord> primary_ct =
      (*wrapped)->Encrypt(absl::Cord("pt0"), aad);
  ASSERT_THAT(primary_ct, IsOk());
  EXPECT_THAT((*wrapped)->Decrypt(*primary_ct, aad),
              IsOkAndHolds(absl::Cord("pt0")));

  absl::StatusOr<absl::Cord> raw_tink_ct =
      DummyCordAead("aead1").Encrypt(absl::Cord("pt1"), aad);
  ASSERT_THAT(raw_tink_ct, IsOk());
  EXPECT_THAT((*wrapped)->Decrypt(
                  absl::Cord(absl::StrCat(*legacy_tink_prefix, *raw_tink_ct)),
                  aad),
              IsOkAndHolds(absl::Cord("pt1")));

  absl::StatusOr<absl::Cord> legacy_raw_ct =
      DummyCordAead("aead2").Encrypt(absl::Cord("pt2"), aad);
  ASSERT_THAT(legacy_raw_ct, IsOk());
  EXPECT_THAT((*wrapped)->Decrypt(*legacy_raw_ct, aad),
              IsOkAndHolds(absl::Cord("pt2")));
}

TEST(AeadSetWrapperTest, RawPrimaryEncryptAndDecrypt) {
  KeysetInfo::KeyInfo raw_info =
      MakeKeyInfo(/*key_id=*/99, OutputPrefixType::RAW);
  absl::Cord plaintext("pt_raw");
  absl::Cord aad("some_aad");
  absl::StatusOr<absl::Cord> expected_ct =
      DummyCordAead("aead_raw").Encrypt(plaintext, aad);
  ASSERT_THAT(expected_ct, IsOk());

  // Full primitive RAW primary.
  absl::StatusOr<PrimitiveSet<CordAead>> full_set =
      PrimitiveSet<CordAead>::Builder()
          .AddPrimaryPrimitive(/*primitive=*/nullptr,
                               std::make_unique<DummyCordAead>("aead_raw"),
                               raw_info)
          .Build();
  ASSERT_THAT(full_set, IsOk());
  absl::StatusOr<std::unique_ptr<CordAead>> full_wrapped =
      CordAeadWrapper().Wrap(
          std::make_unique<PrimitiveSet<CordAead>>(*std::move(full_set)));
  ASSERT_THAT(full_wrapped, IsOk());
  EXPECT_THAT((*full_wrapped)->Encrypt(plaintext, aad),
              IsOkAndHolds(*expected_ct));
  EXPECT_THAT((*full_wrapped)->Decrypt(*expected_ct, aad),
              IsOkAndHolds(plaintext));

  // Legacy primitive RAW primary.
  absl::StatusOr<PrimitiveSet<CordAead>> legacy_set =
      PrimitiveSet<CordAead>::Builder()
          .AddPrimaryPrimitive(std::make_unique<DummyCordAead>("aead_raw"),
                               raw_info)
          .Build();
  ASSERT_THAT(legacy_set, IsOk());
  absl::StatusOr<std::unique_ptr<CordAead>> legacy_wrapped =
      CordAeadWrapper().Wrap(
          std::make_unique<PrimitiveSet<CordAead>>(*std::move(legacy_set)));
  ASSERT_THAT(legacy_wrapped, IsOk());
  EXPECT_THAT((*legacy_wrapped)->Encrypt(plaintext, aad),
              IsOkAndHolds(*expected_ct));
  EXPECT_THAT((*legacy_wrapped)->Decrypt(*expected_ct, aad),
              IsOkAndHolds(plaintext));
}

}  // namespace
}  // namespace tink
}  // namespace crypto
