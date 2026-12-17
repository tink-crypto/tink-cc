// Copyright 2020 Google LLC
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
#include "tink/internal/keyset_wrapper_impl.h"

#include <cstddef>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/cleanup/cleanup.h"
#include "absl/container/flat_hash_map.h"
#include "absl/status/status.h"
#include "absl/status/status_matchers.h"
#include "absl/status/statusor.h"
#include "absl/strings/escaping.h"
#include "absl/strings/match.h"
#include "absl/strings/str_cat.h"
#include "absl/strings/string_view.h"
#include "tink/aead.h"
#include "tink/aead/aead_wrapper.h"
#include "tink/insecure_secret_key_access.h"
#include "tink/internal/key_gen_configuration_impl.h"
#include "tink/internal/key_parser.h"
#include "tink/internal/keyset_wrapper.h"
#include "tink/internal/mutable_serialization_registry.h"
#include "tink/internal/primitive_mode.h"
#include "tink/internal/primitive_set.h"
#include "tink/internal/proto_key_serialization.h"
#include "tink/internal/testing/test_only_key.h"
#include "tink/key.h"
#include "tink/key_gen_configuration.h"
#include "tink/key_status.h"
#include "tink/keyset_handle.h"
#include "tink/partial_key_access.h"
#include "tink/primitive_wrapper.h"
#include "tink/restricted_data.h"
#include "tink/rtti.h"
#include "tink/secret_key_access_token.h"
#include "tink/util/test_keyset_handle.h"
#include "tink/util/test_util.h"
#include "proto/test_only_key.pb.h"
#include "proto/tink.pb.h"

namespace crypto {
namespace tink {
namespace internal {

namespace {

using ::absl_testing::IsOk;
using ::absl_testing::IsOkAndHolds;
using ::absl_testing::StatusIs;
using ::crypto::tink::test::AddKeyData;
using ::google::crypto::tink::Keyset;
using ::testing::ElementsAre;
using ::testing::Eq;
using ::testing::HasSubstr;
using ::testing::IsEmpty;
using ::testing::Not;
using ::testing::Pair;
using ::testing::SizeIs;
using ::testing::UnorderedElementsAre;

struct InputPrimitive {
  explicit InputPrimitive(absl::string_view value) : value(value) {}

  std::string value;

 private:
  TINK_INTERNAL_RTTI_SET_TYPE_ID(30034);
};

struct OutputPrimitive {
  std::vector<std::pair<int, std::string>> entries;

 private:
  TINK_INTERNAL_RTTI_SET_TYPE_ID(30035);
};

// This "Wrapper" wraps primitives of type InputPrimitive into primitives of
// type OutputPrimitive simply by returning pairs {key_id, string}. It appends
// " (primary)" to the string for the primary id.
class Wrapper : public PrimitiveWrapper<InputPrimitive, OutputPrimitive> {
 public:
  absl::StatusOr<std::unique_ptr<OutputPrimitive>> Wrap(
      std::unique_ptr<PrimitiveSet<InputPrimitive>> primitive_set)
      const override {
    auto result = std::make_unique<OutputPrimitive>();
    for (const auto* entry : primitive_set->get_all()) {
      if (!entry->has_primitive()) {
        return absl::Status(absl::StatusCode::kInvalidArgument,
                            "Entry has no primitive.");
      }
      result->entries.push_back(
          std::make_pair(entry->get_key_id(), entry->get_primitive().value));
      if (entry->get_key_id() == primitive_set->get_primary()->get_key_id()) {
        result->entries.back().second.append(" (primary)");
      }
    }
    return std::move(result);
  }
};

absl::StatusOr<std::unique_ptr<InputPrimitive>> CreateIn(
    const google::crypto::tink::KeyData& key_data) {
  if (absl::StartsWith(key_data.type_url(), "error:")) {
    return absl::Status(absl::StatusCode::kInvalidArgument,
                        key_data.type_url());
  } else {
    return std::make_unique<InputPrimitive>(key_data.type_url());
  }
}

absl::StatusOr<std::unique_ptr<InputPrimitive>> CreateInFromKey(
    const Key& key) {
  return std::make_unique<InputPrimitive>("input primitive from key");
}

absl::StatusOr<std::unique_ptr<InputPrimitive>> CreateInFromKeyUnregistered(
    const Key& key) {
  return nullptr;
}

// Returns a fake Aead for a test-only key proto: these tests exercise the
// keyset wrapper, not the AEAD. Consistent with `NewTestOnlyAead`.
absl::StatusOr<std::unique_ptr<Aead>> GetPrimitiveFromTestOnlyKeyData(
    const google::crypto::tink::KeyData& key_data) {
  google::crypto::tink::TestOnlyKey key;
  if (!key.ParseFromString(key_data.value())) {
    return absl::Status(absl::StatusCode::kInvalidArgument,
                        "Failed to parse TestOnlyKey proto");
  }
  return {std::make_unique<::crypto::tink::test::DummyAead>(
      absl::BytesToHexString(key.key_value()))};
}

// Returns a fake Aead for a TestOnlySymmetricKey.
absl::StatusOr<std::unique_ptr<Aead>> GetPrimitiveFromTestOnlyKey(
    const Key& key) {
  const TestOnlySymmetricKey* test_only_key =
      DynamicCast<const TestOnlySymmetricKey*>(&key);
  if (test_only_key == nullptr) {
    return absl::Status(absl::StatusCode::kInvalidArgument,
                        "Expected TestOnlySymmetricKey");
  }
  return NewTestOnlyAead(*test_only_key);
}

google::crypto::tink::KeyData OnlyTypeUrlKeyData(absl::string_view type_url) {
  google::crypto::tink::KeyData result;
  result.set_type_url(type_url);
  return result;
}

google::crypto::tink::Keyset CreateKeyset(
    const std::vector<std::pair<int, std::string>>& keydata) {
  google::crypto::tink::Keyset keyset;
  for (const auto& pair : keydata) {
    AddKeyData(OnlyTypeUrlKeyData(pair.second), pair.first,
               google::crypto::tink::OutputPrefixType::TINK,
               google::crypto::tink::KeyStatusType::ENABLED, &keyset);
  }
  return keyset;
}

TEST(KeysetWrapperImplTest, Basic) {
  Wrapper wrapper;
  auto wrapper_impl =
      std::make_unique<KeysetWrapperImpl<InputPrimitive, OutputPrimitive>>(
          &wrapper, &CreateIn, &CreateInFromKeyUnregistered);
  std::vector<std::pair<int, std::string>> keydata = {
      {111, "one"}, {222, "two"}, {333, "three"}};
  google::crypto::tink::Keyset keyset = CreateKeyset(keydata);
  keyset.set_primary_key_id(222);

  absl::StatusOr<std::unique_ptr<OutputPrimitive>> wrapped =
      wrapper_impl->Wrap(keyset, /*annotations=*/{});

  ASSERT_THAT(wrapped, IsOk());
  ASSERT_THAT(wrapped.value()->entries,
              UnorderedElementsAre(Pair(111, "one"), Pair(222, "two (primary)"),
                                   Pair(333, "three")));
}

using KeysetWrapperImplTest =
    testing::TestWithParam<TestOnlyParameters::Variant>;

INSTANTIATE_TEST_SUITE_P(
    KeysetWrapperImplTestSuite, KeysetWrapperImplTest,
    testing::Values(TestOnlyParameters::Variant::kTink,
                    TestOnlyParameters::Variant::kNoPrefix));

TEST_P(KeysetWrapperImplTest, BasicFromKey) {
  ASSERT_THAT(RegisterTestOnlyProtoSerialization(), IsOk());
  TestOnlyParameters::Variant variant = GetParam();
  absl::StatusOr<TestOnlyParameters> params =
      TestOnlyParameters::Create(variant);

  KeyGenConfiguration key_gen_config;
  ASSERT_THAT(
      internal::KeyGenConfigurationImpl::AddKeyCreator<TestOnlyParameters>(
          CreateTestOnlyKey, key_gen_config),
      IsOk());

  KeysetHandleBuilder::Entry entry0 =
      KeysetHandleBuilder::Entry::CreateFromCopyableParams(
          *params, KeyStatus::kEnabled,
          /*is_primary=*/true, /*id=*/111);

  KeysetHandleBuilder::Entry entry1 =
      KeysetHandleBuilder::Entry::CreateFromCopyableParams(
          *params, KeyStatus::kEnabled, /*is_primary=*/false, /*id=*/222);

  absl::StatusOr<KeysetHandle> handle = KeysetHandleBuilder()
                                            .AddEntry(std::move(entry0))
                                            .AddEntry(std::move(entry1))
                                            .Build(key_gen_config);
  ASSERT_THAT(handle.status(), IsOk());

  Wrapper wrapper;
  auto wrapper_impl =
      std::make_unique<KeysetWrapperImpl<InputPrimitive, OutputPrimitive>>(
          &wrapper, &CreateIn, &CreateInFromKey);

  absl::StatusOr<std::unique_ptr<OutputPrimitive>> wrapped = wrapper_impl->Wrap(
      TestKeysetHandle::GetKeyset(*handle), /*annotations=*/{});
  ASSERT_THAT(wrapped, IsOk());
  ASSERT_THAT(
      wrapped.value()->entries,
      UnorderedElementsAre(Pair(111, "input primitive from key (primary)"),
                           Pair(222, "input primitive from key")));
}

TEST_P(KeysetWrapperImplTest, AeadEncryptDecryptWorks) {
  ASSERT_THAT(RegisterTestOnlyProtoSerialization(), IsOk());
  TestOnlyParameters::Variant variant = GetParam();
  absl::StatusOr<TestOnlyParameters> params =
      TestOnlyParameters::Create(variant);

  KeyGenConfiguration key_gen_config;
  ASSERT_THAT(
      internal::KeyGenConfigurationImpl::AddKeyCreator<TestOnlyParameters>(
          CreateTestOnlyKey, key_gen_config),
      IsOk());

  KeysetHandleBuilder::Entry entry0 =
      KeysetHandleBuilder::Entry::CreateFromCopyableParams(
          *params, KeyStatus::kEnabled,
          /*is_primary=*/true, /*id=*/111);

  KeysetHandleBuilder::Entry entry1 =
      KeysetHandleBuilder::Entry::CreateFromCopyableParams(
          *params, KeyStatus::kEnabled, /*is_primary=*/false, /*id=*/222);

  absl::StatusOr<KeysetHandle> handle = KeysetHandleBuilder()
                                            .AddEntry(std::move(entry0))
                                            .AddEntry(std::move(entry1))
                                            .Build(key_gen_config);
  ASSERT_THAT(handle.status(), IsOk());

  AeadWrapper wrapper;
  auto wrapper_impl = std::make_unique<KeysetWrapperImpl<Aead, Aead>>(
      &wrapper, &GetPrimitiveFromTestOnlyKeyData, &GetPrimitiveFromTestOnlyKey);
  absl::StatusOr<std::unique_ptr<Aead>> aead = wrapper_impl->Wrap(
      TestKeysetHandle::GetKeyset(*handle), /*annotations=*/{});
  ASSERT_THAT(aead, IsOk());

  // Check that encrypt/decrypt works.
  const std::string plaintext = "plaintext";
  const std::string associated_data = "associated_data";
  absl::StatusOr<std::string> encryption =
      (*aead)->Encrypt(plaintext, associated_data);
  ASSERT_THAT(encryption, IsOk());
  absl::StatusOr<std::string> decryption =
      (*aead)->Decrypt(*encryption, associated_data);
  ASSERT_THAT(decryption, IsOk());
  EXPECT_THAT(*decryption, Eq(plaintext));
}

TEST_P(KeysetWrapperImplTest,
       AeadEncryptDecryptUnregisteredPrimitiveGetterFromKeyFallsBackToKeyData) {
  ASSERT_THAT(RegisterTestOnlyProtoSerialization(), IsOk());
  TestOnlyParameters::Variant variant = GetParam();
  absl::StatusOr<TestOnlyParameters> params =
      TestOnlyParameters::Create(variant);

  KeyGenConfiguration key_gen_config;
  ASSERT_THAT(
      internal::KeyGenConfigurationImpl::AddKeyCreator<TestOnlyParameters>(
          CreateTestOnlyKey, key_gen_config),
      IsOk());

  KeysetHandleBuilder::Entry entry0 =
      KeysetHandleBuilder::Entry::CreateFromCopyableParams(
          *params, KeyStatus::kEnabled,
          /*is_primary=*/true, /*id=*/111);

  KeysetHandleBuilder::Entry entry1 =
      KeysetHandleBuilder::Entry::CreateFromCopyableParams(
          *params, KeyStatus::kEnabled, /*is_primary=*/false, /*id=*/222);

  absl::StatusOr<KeysetHandle> handle = KeysetHandleBuilder()
                                            .AddEntry(std::move(entry0))
                                            .AddEntry(std::move(entry1))
                                            .Build(key_gen_config);
  ASSERT_THAT(handle.status(), IsOk());

  auto aead_primitive_getter_unregistered =
      [](const Key& key) -> absl::StatusOr<std::unique_ptr<Aead>> {
    return nullptr;
  };
  AeadWrapper wrapper;
  auto wrapper_impl = std::make_unique<KeysetWrapperImpl<Aead, Aead>>(
      &wrapper, &GetPrimitiveFromTestOnlyKeyData,
      aead_primitive_getter_unregistered);
  absl::StatusOr<std::unique_ptr<Aead>> aead = wrapper_impl->Wrap(
      TestKeysetHandle::GetKeyset(*handle), /*annotations=*/{});
  ASSERT_THAT(aead, IsOk());

  // Check that encrypt/decrypt works.
  const std::string plaintext = "plaintext";
  const std::string associated_data = "associated_data";
  absl::StatusOr<std::string> encryption =
      (*aead)->Encrypt(plaintext, associated_data);
  ASSERT_THAT(encryption, IsOk());
  absl::StatusOr<std::string> decryption =
      (*aead)->Decrypt(*encryption, associated_data);
  ASSERT_THAT(decryption, IsOk());
  EXPECT_THAT(*decryption, Eq(plaintext));
}

// Checks the ciphertext layout for a key with a fixed key ID, and the
// decryption of a fixed ciphertext.
TEST(KeysetWrapperImpl2Test, AeadEncryptDecryptFixedValuesWorks) {
  ASSERT_THAT(RegisterTestOnlyProtoSerialization(), IsOk());
  const std::string hex_key_bytes =
      "ab1562faea9f47af3ae1c3d6d030e3af230255dff3df583ced6fbbcbf9d606a9";
  absl::StatusOr<TestOnlyParameters> params =
      TestOnlyParameters::Create(TestOnlyParameters::Variant::kTink);
  ASSERT_THAT(params, IsOk());
  absl::StatusOr<TestOnlySymmetricKey> key = TestOnlySymmetricKey::Create(
      *params,
      RestrictedData(test::HexDecodeOrDie(hex_key_bytes),
                     InsecureSecretKeyAccess::Get()),
      /*id_requirement=*/0x02030405, GetPartialKeyAccess());
  ASSERT_THAT(key, IsOk());
  KeysetHandleBuilder::Entry entry0 =
      KeysetHandleBuilder::Entry::CreateFromCopyableKey(*key,
                                                        KeyStatus::kEnabled,
                                                        /*is_primary=*/true);

  absl::StatusOr<KeysetHandle> handle =
      KeysetHandleBuilder().AddEntry(std::move(entry0)).Build();
  ASSERT_THAT(handle.status(), IsOk());
  AeadWrapper wrapper;
  auto wrapper_impl = std::make_unique<KeysetWrapperImpl<Aead, Aead>>(
      &wrapper, &GetPrimitiveFromTestOnlyKeyData, &GetPrimitiveFromTestOnlyKey);
  absl::StatusOr<std::unique_ptr<Aead>> aead = wrapper_impl->Wrap(
      TestKeysetHandle::GetKeyset(*handle), /*annotations=*/{});
  ASSERT_THAT(aead, IsOk());

  // DummyAead ciphertexts are "<name size>:<ad size>:<name><ad><plaintext>",
  // and the name is the hex-encoded key bytes.
  std::string tink_prefix = test::HexDecodeOrDie(
      absl::StrCat(/*tink_prefix*/ "01", /*key_id*/ "02030405"));
  absl::StatusOr<std::string> encryption =
      (*aead)->Encrypt(/*plaintext=*/"", /*associated_data=*/"");
  ASSERT_THAT(encryption, IsOk());
  EXPECT_THAT(*encryption,
              Eq(absl::StrCat(tink_prefix, "64:0:", hex_key_bytes)));
  EXPECT_THAT((*aead)->Decrypt(*encryption, /*associated_data=*/""),
              IsOkAndHolds(""));

  // Check decryption with a fixed ciphertext.
  std::string fixed_ct =
      absl::StrCat(tink_prefix, "64:0:", hex_key_bytes, "plaintext");
  EXPECT_THAT((*aead)->Decrypt(fixed_ct, /*associated_data=*/""),
              IsOkAndHolds("plaintext"));
}

TEST(KeysetWrapperImplTest, FailingGetPrimitive) {
  Wrapper wrapper;
  auto wrapper_impl =
      std::make_unique<KeysetWrapperImpl<InputPrimitive, OutputPrimitive>>(
          &wrapper, &CreateIn, &CreateInFromKeyUnregistered);
  std::vector<std::pair<int, std::string>> keydata = {{1, "ok:one"},
                                                      {2, "error:two"}};
  google::crypto::tink::Keyset keyset = CreateKeyset(keydata);
  keyset.set_primary_key_id(1);

  absl::StatusOr<std::unique_ptr<OutputPrimitive>> wrapped =
      wrapper_impl->Wrap(keyset, /*annotations=*/{});

  ASSERT_THAT(wrapped, Not(IsOk()));
  ASSERT_THAT(std::string(wrapped.status().message()), HasSubstr("error:two"));
}

// This test checks that validate keyset is called. We simply pass an empty
// keyset.
TEST(KeysetWrapperImplTest, ValidatesKeyset) {
  Wrapper wrapper;
  auto wrapper_impl =
      std::make_unique<KeysetWrapperImpl<InputPrimitive, OutputPrimitive>>(
          &wrapper, &CreateIn, &CreateInFromKey);
  absl::StatusOr<std::unique_ptr<OutputPrimitive>> wrapped =
      wrapper_impl->Wrap(google::crypto::tink::Keyset(), /*annotations=*/{});

  ASSERT_THAT(wrapped, Not(IsOk()));
}

// This test checks that only enabled keys are used to create the primitive set.
TEST(KeysetWrapperImplTest, OnlyEnabled) {
  Wrapper wrapper;
  auto wrapper_impl =
      std::make_unique<KeysetWrapperImpl<InputPrimitive, OutputPrimitive>>(
          &wrapper, &CreateIn, &CreateInFromKey);
  std::vector<std::pair<int, std::string>> keydata = {
      {111, "one"}, {222, "two"}, {333, "three"}, {444, "four"}};
  google::crypto::tink::Keyset keyset = CreateKeyset(keydata);
  keyset.set_primary_key_id(222);
  // KeyId 333 is index 2.
  keyset.mutable_key(2)->set_status(google::crypto::tink::DISABLED);
  absl::StatusOr<std::unique_ptr<OutputPrimitive>> wrapped =
      wrapper_impl->Wrap(keyset, /*annotations=*/{});

  ASSERT_THAT(wrapped, IsOk());
  // Parsing failed, so fell back to the legacy way.
  ASSERT_THAT(wrapped.value()->entries,
              UnorderedElementsAre(Pair(111, "one"), Pair(222, "two (primary)"),
                                   Pair(444, "four")));
}

// Mock PrimitiveWrapper with input primitive I and output primitive O.
template <class I, class O>
class MockWrapper : public PrimitiveWrapper<I, O> {
 public:
  MOCK_METHOD(absl::StatusOr<std::unique_ptr<O>>, Wrap,
              (std::unique_ptr<PrimitiveSet<I>> primitive_set),
              (const, override));
};

// Returns a valid output primitive.
std::unique_ptr<OutputPrimitive> GetOutputPrimitiveForTesting() {
  auto output_primitive = std::make_unique<OutputPrimitive>();
  output_primitive->entries.push_back({111, "one"});
  output_primitive->entries.push_back({222, "two (primary)"});
  output_primitive->entries.push_back({333, "three"});
  output_primitive->entries.push_back({444, "four"});
  return output_primitive;
}

// Tests that annotations are correctly passed on to the generated PrimitiveSet.
TEST(KeysetWrapperImplTest, WrapWithAnnotationCorrectlyWrittenToPrimitiveSet) {
  MockWrapper<InputPrimitive, OutputPrimitive> wrapper;
  auto keyset_wrapper =
      std::make_unique<KeysetWrapperImpl<InputPrimitive, OutputPrimitive>>(
          &wrapper, CreateIn, CreateInFromKeyUnregistered);
  Keyset keyset = CreateKeyset(
      /*keydata=*/{{111, "one"}, {222, "two"}, {333, "three"}, {444, "four"}});
  keyset.set_primary_key_id(222);
  const absl::flat_hash_map<std::string, std::string> kExpectedAnnotations = {
      {"key1", "value1"}, {"key2", "value2"}};

  absl::flat_hash_map<std::string, std::string> generated_annotations;
  EXPECT_CALL(wrapper, Wrap(testing::_))
      .WillOnce(
          [&generated_annotations](std::unique_ptr<PrimitiveSet<InputPrimitive>>
                                       generated_primitive_set) {
            // We are interested to check if the annotations are what we
            // expected, so we copy them to `generated_annotations`.
            generated_annotations = generated_primitive_set->get_annotations();
            // Return a valid output primitive.
            return GetOutputPrimitiveForTesting();
          });

  absl::StatusOr<std::unique_ptr<OutputPrimitive>> wrapped_primitive =
      keyset_wrapper->Wrap(keyset, kExpectedAnnotations);

  EXPECT_EQ(generated_annotations, kExpectedAnnotations);
  ASSERT_THAT(wrapped_primitive, IsOk());
  EXPECT_THAT((*wrapped_primitive)->entries,
              UnorderedElementsAre(Pair(111, "one"), Pair(222, "two (primary)"),
                                   Pair(333, "three"), Pair(444, "four")));
}

TEST_P(KeysetWrapperImplTest, PopulatesFullPrimitiveFromKey) {
  ASSERT_THAT(RegisterTestOnlyProtoSerialization(), IsOk());
  TestOnlyParameters::Variant variant = GetParam();
  absl::StatusOr<TestOnlyParameters> params =
      TestOnlyParameters::Create(variant);
  ASSERT_THAT(params, IsOk());

  KeyGenConfiguration key_gen_config;
  ASSERT_THAT(
      internal::KeyGenConfigurationImpl::AddKeyCreator<TestOnlyParameters>(
          CreateTestOnlyKey, key_gen_config),
      IsOk());

  KeysetHandleBuilder::Entry entry0 =
      KeysetHandleBuilder::Entry::CreateFromCopyableParams(
          *params, KeyStatus::kEnabled, /*is_primary=*/true, /*id=*/111);
  KeysetHandleBuilder::Entry entry1 =
      KeysetHandleBuilder::Entry::CreateFromCopyableParams(
          *params, KeyStatus::kEnabled, /*is_primary=*/false, /*id=*/222);

  absl::StatusOr<KeysetHandle> handle = KeysetHandleBuilder()
                                            .AddEntry(std::move(entry0))
                                            .AddEntry(std::move(entry1))
                                            .Build(key_gen_config);
  ASSERT_THAT(handle, IsOk());

  MockWrapper<Aead, Aead> wrapper;
  auto wrapper_impl = std::make_unique<KeysetWrapperImpl<Aead, Aead>>(
      &wrapper, &GetPrimitiveFromTestOnlyKeyData, &GetPrimitiveFromTestOnlyKey,
      PrimitiveMode::kPreferFull);

  std::unique_ptr<PrimitiveSet<Aead>> captured_set;
  EXPECT_CALL(wrapper, Wrap(testing::_))
      .WillOnce([&captured_set](std::unique_ptr<PrimitiveSet<Aead>> pset) {
        captured_set = std::move(pset);
        return std::make_unique<::crypto::tink::test::DummyAead>("wrapped");
      });

  ASSERT_THAT(wrapper_impl->Wrap(TestKeysetHandle::GetKeyset(*handle),
                                 /*annotations=*/{}),
              IsOk());
  ASSERT_NE(captured_set, nullptr);
  ASSERT_NE(captured_set->get_primary(), nullptr);
  EXPECT_EQ(captured_set->get_primary()->get_key_id(), 111);
  ASSERT_EQ(captured_set->get_all().size(), 2);

  for (const PrimitiveSet<Aead>::Entry<Aead>* entry : captured_set->get_all()) {
    EXPECT_FALSE(entry->has_primitive());
    ASSERT_TRUE(entry->has_full_primitive());
    absl::StatusOr<std::string> full_ciphertext =
        entry->get_full_primitive().Encrypt("plaintext", "ad");
    ASSERT_THAT(full_ciphertext, IsOk());
    EXPECT_THAT(entry->get_full_primitive().Decrypt(*full_ciphertext, "ad"),
                IsOkAndHolds("plaintext"));
  }
}

TEST_P(KeysetWrapperImplTest, FallbackToKeyDataDoesNotPopulateFullPrimitive) {
  ASSERT_THAT(RegisterTestOnlyProtoSerialization(), IsOk());
  TestOnlyParameters::Variant variant = GetParam();
  absl::StatusOr<TestOnlyParameters> params =
      TestOnlyParameters::Create(variant);
  ASSERT_THAT(params, IsOk());

  KeyGenConfiguration key_gen_config;
  ASSERT_THAT(
      internal::KeyGenConfigurationImpl::AddKeyCreator<TestOnlyParameters>(
          CreateTestOnlyKey, key_gen_config),
      IsOk());

  KeysetHandleBuilder::Entry entry0 =
      KeysetHandleBuilder::Entry::CreateFromCopyableParams(
          *params, KeyStatus::kEnabled, /*is_primary=*/true, /*id=*/111);
  KeysetHandleBuilder::Entry entry1 =
      KeysetHandleBuilder::Entry::CreateFromCopyableParams(
          *params, KeyStatus::kEnabled, /*is_primary=*/false, /*id=*/222);

  absl::StatusOr<KeysetHandle> handle = KeysetHandleBuilder()
                                            .AddEntry(std::move(entry0))
                                            .AddEntry(std::move(entry1))
                                            .Build(key_gen_config);
  ASSERT_THAT(handle, IsOk());

  MockWrapper<Aead, Aead> wrapper;
  auto wrapper_impl = std::make_unique<KeysetWrapperImpl<Aead, Aead>>(
      &wrapper, &GetPrimitiveFromTestOnlyKeyData,
      [](const Key&) -> absl::StatusOr<std::unique_ptr<Aead>> {
        return nullptr;
      },
      PrimitiveMode::kPreferFull);

  std::unique_ptr<PrimitiveSet<Aead>> captured_set;
  EXPECT_CALL(wrapper, Wrap(testing::_))
      .WillOnce([&captured_set](std::unique_ptr<PrimitiveSet<Aead>> pset) {
        captured_set = std::move(pset);
        return std::make_unique<::crypto::tink::test::DummyAead>("wrapped");
      });

  ASSERT_THAT(wrapper_impl->Wrap(TestKeysetHandle::GetKeyset(*handle),
                                 /*annotations=*/{}),
              IsOk());
  ASSERT_NE(captured_set, nullptr);
  ASSERT_EQ(captured_set->get_all().size(), 2);
  for (const PrimitiveSet<Aead>::Entry<Aead>* entry : captured_set->get_all()) {
    EXPECT_FALSE(entry->has_full_primitive());
  }
}

TEST_P(KeysetWrapperImplTest, DoesNotPopulateFullPrimitiveWhenNotWanted) {
  ASSERT_THAT(RegisterTestOnlyProtoSerialization(), IsOk());
  TestOnlyParameters::Variant variant = GetParam();
  absl::StatusOr<TestOnlyParameters> params =
      TestOnlyParameters::Create(variant);
  ASSERT_THAT(params, IsOk());

  KeyGenConfiguration key_gen_config;
  ASSERT_THAT(
      internal::KeyGenConfigurationImpl::AddKeyCreator<TestOnlyParameters>(
          CreateTestOnlyKey, key_gen_config),
      IsOk());

  KeysetHandleBuilder::Entry entry0 =
      KeysetHandleBuilder::Entry::CreateFromCopyableParams(
          *params, KeyStatus::kEnabled, /*is_primary=*/true, /*id=*/111);
  KeysetHandleBuilder::Entry entry1 =
      KeysetHandleBuilder::Entry::CreateFromCopyableParams(
          *params, KeyStatus::kEnabled, /*is_primary=*/false, /*id=*/222);

  absl::StatusOr<KeysetHandle> handle = KeysetHandleBuilder()
                                            .AddEntry(std::move(entry0))
                                            .AddEntry(std::move(entry1))
                                            .Build(key_gen_config);
  ASSERT_THAT(handle, IsOk());

  int primitive_getter_calls = 0;
  MockWrapper<Aead, Aead> wrapper;
  auto wrapper_impl = std::make_unique<KeysetWrapperImpl<Aead, Aead>>(
      &wrapper, &GetPrimitiveFromTestOnlyKeyData,
      [&primitive_getter_calls](const Key& key) {
        ++primitive_getter_calls;
        return GetPrimitiveFromTestOnlyKey(key);
      },
      PrimitiveMode::kLegacyOnly);

  std::unique_ptr<PrimitiveSet<Aead>> captured_set;
  EXPECT_CALL(wrapper, Wrap(testing::_))
      .WillOnce([&captured_set](std::unique_ptr<PrimitiveSet<Aead>> pset) {
        captured_set = std::move(pset);
        return std::make_unique<::crypto::tink::test::DummyAead>("wrapped");
      });

  ASSERT_THAT(wrapper_impl->Wrap(TestKeysetHandle::GetKeyset(*handle),
                                 /*annotations=*/{}),
              IsOk());
  EXPECT_EQ(primitive_getter_calls, 2);
  ASSERT_NE(captured_set, nullptr);
  ASSERT_EQ(captured_set->get_all().size(), 2);
  for (const PrimitiveSet<Aead>::Entry<Aead>* entry : captured_set->get_all()) {
    EXPECT_FALSE(entry->has_full_primitive());
  }
}

absl::StatusOr<Keyset> CreateTestOnlyKeyset(
    TestOnlyParameters::Variant variant, const std::vector<int>& key_ids) {
  absl::Status status = RegisterTestOnlyProtoSerialization();
  if (!status.ok()) {
    return status;
  }
  absl::StatusOr<TestOnlyParameters> params =
      TestOnlyParameters::Create(variant);
  if (!params.ok()) {
    return params.status();
  }
  KeyGenConfiguration key_gen_config;
  status = internal::KeyGenConfigurationImpl::AddKeyCreator<TestOnlyParameters>(
      CreateTestOnlyKey, key_gen_config);
  if (!status.ok()) {
    return status;
  }
  KeysetHandleBuilder builder;
  for (size_t i = 0; i < key_ids.size(); ++i) {
    builder.AddEntry(KeysetHandleBuilder::Entry::CreateFromCopyableParams(
        *params, KeyStatus::kEnabled, /*is_primary=*/i == 0,
        /*id=*/key_ids[i]));
  }
  absl::StatusOr<KeysetHandle> handle =
      std::move(builder).Build(key_gen_config);
  if (!handle.ok()) {
    return handle.status();
  }
  return TestKeysetHandle::GetKeyset(*handle);
}

TEST_P(KeysetWrapperImplTest, BuildsOnlyFullPrimitiveInPreferFullMode) {
  absl::StatusOr<Keyset> keyset = CreateTestOnlyKeyset(GetParam(), {111, 222});
  ASSERT_THAT(keyset, IsOk());

  std::vector<std::optional<int>> observed_id_requirements;
  int key_data_getter_calls = 0;
  MockWrapper<Aead, Aead> wrapper;
  auto wrapper_impl = std::make_unique<KeysetWrapperImpl<Aead, Aead>>(
      &wrapper,
      [&key_data_getter_calls](const google::crypto::tink::KeyData& key_data) {
        ++key_data_getter_calls;
        return GetPrimitiveFromTestOnlyKeyData(key_data);
      },
      [&observed_id_requirements](const Key& key) {
        observed_id_requirements.push_back(key.GetIdRequirement());
        return GetPrimitiveFromTestOnlyKey(key);
      },
      PrimitiveMode::kPreferFull);

  EXPECT_CALL(wrapper, Wrap(testing::_))
      .WillOnce([](std::unique_ptr<PrimitiveSet<Aead>> pset) {
        return std::make_unique<::crypto::tink::test::DummyAead>("wrapped");
      });

  ASSERT_THAT(wrapper_impl->Wrap(*keyset, /*annotations=*/{}), IsOk());
  if (GetParam() == TestOnlyParameters::Variant::kTink) {
    EXPECT_THAT(observed_id_requirements, ElementsAre(111, 222));
  } else {
    EXPECT_THAT(observed_id_requirements,
                ElementsAre(std::nullopt, std::nullopt));
  }
  EXPECT_EQ(key_data_getter_calls, 0);
}

TEST(KeysetWrapperImpl2Test,
     PreferFullWithoutRegisteredParserFallsBackToKeyDataWithoutFullPrimitive) {
  MockWrapper<InputPrimitive, OutputPrimitive> wrapper;
  auto wrapper_impl =
      std::make_unique<KeysetWrapperImpl<InputPrimitive, OutputPrimitive>>(
          &wrapper, &CreateIn, &CreateInFromKey, PrimitiveMode::kPreferFull);
  Keyset keyset = CreateKeyset({{111, "one"}, {222, "two"}});
  keyset.set_primary_key_id(222);

  std::unique_ptr<PrimitiveSet<InputPrimitive>> captured_set;
  EXPECT_CALL(wrapper, Wrap(testing::_))
      .WillOnce([&captured_set](
                    std::unique_ptr<PrimitiveSet<InputPrimitive>> pset) {
        captured_set = std::move(pset);
        return GetOutputPrimitiveForTesting();
      });

  ASSERT_THAT(wrapper_impl->Wrap(keyset, /*annotations=*/{}), IsOk());
  ASSERT_NE(captured_set, nullptr);
  ASSERT_EQ(captured_set->get_all().size(), 2);
  for (const PrimitiveSet<InputPrimitive>::Entry<InputPrimitive>* entry :
       captured_set->get_all()) {
    EXPECT_FALSE(entry->has_full_primitive());
  }
  EXPECT_EQ(captured_set->get_primary()->get_primitive().value, "two");
}

TEST(KeysetWrapperImpl2Test,
     PreferFullPropagatesFullPrimitiveErrorEvenWhenLegacyPrimitiveSucceeds) {
  absl::StatusOr<Keyset> keyset =
      CreateTestOnlyKeyset(TestOnlyParameters::Variant::kTink, {111});
  ASSERT_THAT(keyset, IsOk());

  MockWrapper<Aead, Aead> wrapper;
  auto wrapper_impl = std::make_unique<KeysetWrapperImpl<Aead, Aead>>(
      &wrapper, &GetPrimitiveFromTestOnlyKeyData,
      [](const Key& key) -> absl::StatusOr<std::unique_ptr<Aead>> {
        if (key.GetIdRequirement().has_value()) {
          return absl::Status(absl::StatusCode::kInvalidArgument,
                              "Full primitive error");
        }
        return GetPrimitiveFromTestOnlyKey(key);
      },
      PrimitiveMode::kPreferFull);

  EXPECT_THAT(wrapper_impl->Wrap(*keyset, /*annotations=*/{}),
              StatusIs(absl::StatusCode::kInvalidArgument,
                       HasSubstr("Full primitive error")));
}

TEST(KeysetWrapperImpl2Test,
     PreferFullPropagatesParseKeyErrorEvenWhenLegacyPrimitiveSucceeds) {
  absl::StatusOr<Keyset> keyset =
      CreateTestOnlyKeyset(TestOnlyParameters::Variant::kTink, {111});
  ASSERT_THAT(keyset, IsOk());
  // WITH_ID_REQUIREMENT is rejected by TestOnlyProtoSerialization::ParseKey
  // with kInvalidArgument, while kLegacyOnly rewrites the prefix to kRaw.
  keyset->mutable_key(0)->set_output_prefix_type(
      google::crypto::tink::OutputPrefixType::WITH_ID_REQUIREMENT);

  MockWrapper<Aead, Aead> wrapper;
  auto wrapper_impl = std::make_unique<KeysetWrapperImpl<Aead, Aead>>(
      &wrapper, &GetPrimitiveFromTestOnlyKeyData, &GetPrimitiveFromTestOnlyKey,
      PrimitiveMode::kPreferFull);

  EXPECT_THAT(wrapper_impl->Wrap(*keyset, /*annotations=*/{}),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST(KeysetWrapperImpl2Test,
     LegacyOnlyPropagatesParseKeyErrorWhenNoLegacyKeyManager) {
  absl::StatusOr<Keyset> keyset =
      CreateTestOnlyKeyset(TestOnlyParameters::Variant::kTink, {111});
  ASSERT_THAT(keyset, IsOk());
  keyset->mutable_key(0)->mutable_key_data()->set_value("invalid_proto");

  MockWrapper<Aead, Aead> wrapper;
  auto wrapper_impl = std::make_unique<KeysetWrapperImpl<Aead, Aead>>(
      &wrapper,
      [](const google::crypto::tink::KeyData&)
          -> absl::StatusOr<std::unique_ptr<Aead>> { return nullptr; },
      &GetPrimitiveFromTestOnlyKey, PrimitiveMode::kLegacyOnly);

  EXPECT_THAT(wrapper_impl->Wrap(*keyset, /*annotations=*/{}),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST(KeysetWrapperImpl2Test,
     LegacyOnlyFallsBackToLegacyKeyManagerOnParseKeyError) {
  absl::StatusOr<Keyset> keyset =
      CreateTestOnlyKeyset(TestOnlyParameters::Variant::kTink, {111});
  ASSERT_THAT(keyset, IsOk());
  keyset->mutable_key(0)->mutable_key_data()->set_value("invalid_proto");

  MockWrapper<Aead, Aead> wrapper;
  std::unique_ptr<PrimitiveSet<Aead>> captured_set;
  EXPECT_CALL(wrapper, Wrap(testing::_))
      .WillOnce([&captured_set](std::unique_ptr<PrimitiveSet<Aead>> pset) {
        captured_set = std::move(pset);
        return std::make_unique<::crypto::tink::test::DummyAead>("wrapped");
      });
  auto wrapper_impl = std::make_unique<KeysetWrapperImpl<Aead, Aead>>(
      &wrapper,
      [](const google::crypto::tink::KeyData&)
          -> absl::StatusOr<std::unique_ptr<Aead>> {
        return std::make_unique<::crypto::tink::test::DummyAead>("legacy");
      },
      &GetPrimitiveFromTestOnlyKey, PrimitiveMode::kLegacyOnly);

  ASSERT_THAT(wrapper_impl->Wrap(*keyset, /*annotations=*/{}), IsOk());
  ASSERT_NE(captured_set, nullptr);
  ASSERT_EQ(captured_set->get_all().size(), 1);
  EXPECT_FALSE(captured_set->get_primary()->has_full_primitive());
  ASSERT_TRUE(captured_set->get_primary()->has_primitive());
  absl::StatusOr<std::string> ciphertext =
      captured_set->get_primary()->get_primitive().Encrypt("plaintext", "ad");
  ASSERT_THAT(ciphertext, IsOk());
  EXPECT_THAT(
      captured_set->get_primary()->get_primitive().Decrypt(*ciphertext, "ad"),
      IsOkAndHolds("plaintext"));
}

TEST(KeysetWrapperImpl2Test,
     LegacyOnlyPropagatesLegacyKeyManagerErrorOnParseKeyError) {
  absl::StatusOr<Keyset> keyset =
      CreateTestOnlyKeyset(TestOnlyParameters::Variant::kTink, {111});
  ASSERT_THAT(keyset, IsOk());
  keyset->mutable_key(0)->mutable_key_data()->set_value("invalid_proto");

  MockWrapper<Aead, Aead> wrapper;
  auto wrapper_impl = std::make_unique<KeysetWrapperImpl<Aead, Aead>>(
      &wrapper,
      [](const google::crypto::tink::KeyData&)
          -> absl::StatusOr<std::unique_ptr<Aead>> {
        return absl::Status(absl::StatusCode::kFailedPrecondition,
                            "Legacy key manager error");
      },
      &GetPrimitiveFromTestOnlyKey, PrimitiveMode::kLegacyOnly);

  EXPECT_THAT(wrapper_impl->Wrap(*keyset, /*annotations=*/{}),
              StatusIs(absl::StatusCode::kFailedPrecondition,
                       HasSubstr("Legacy key manager error")));
}

TEST(KeysetWrapperImpl2Test,
     LegacyOnlyPropagatesLegacyKeyManagerNotFoundOnParseKeyError) {
  absl::StatusOr<Keyset> keyset =
      CreateTestOnlyKeyset(TestOnlyParameters::Variant::kTink, {111});
  ASSERT_THAT(keyset, IsOk());
  keyset->mutable_key(0)->mutable_key_data()->set_value("invalid_proto");

  MockWrapper<Aead, Aead> wrapper;
  auto wrapper_impl = std::make_unique<KeysetWrapperImpl<Aead, Aead>>(
      &wrapper,
      [](const google::crypto::tink::KeyData&)
          -> absl::StatusOr<std::unique_ptr<Aead>> {
        return absl::NotFoundError("Legacy key manager dependency missing");
      },
      &GetPrimitiveFromTestOnlyKey, PrimitiveMode::kLegacyOnly);

  EXPECT_THAT(wrapper_impl->Wrap(*keyset, /*annotations=*/{}),
              StatusIs(absl::StatusCode::kNotFound,
                       HasSubstr("Legacy key manager dependency missing")));
}

TEST(KeysetWrapperImpl2Test,
     PreferFullFallsBackToLegacyKeyPrimitiveWhenUnregistered) {
  absl::StatusOr<Keyset> keyset =
      CreateTestOnlyKeyset(TestOnlyParameters::Variant::kTink, {111});
  ASSERT_THAT(keyset, IsOk());

  MockWrapper<Aead, Aead> wrapper;
  auto wrapper_impl = std::make_unique<KeysetWrapperImpl<Aead, Aead>>(
      &wrapper, &GetPrimitiveFromTestOnlyKeyData,
      [](const Key& key) -> absl::StatusOr<std::unique_ptr<Aead>> {
        if (key.GetIdRequirement().has_value()) {
          return nullptr;
        }
        return GetPrimitiveFromTestOnlyKey(key);
      },
      PrimitiveMode::kPreferFull);

  std::unique_ptr<PrimitiveSet<Aead>> captured_set;
  EXPECT_CALL(wrapper, Wrap(testing::_))
      .WillOnce([&captured_set](std::unique_ptr<PrimitiveSet<Aead>> pset) {
        captured_set = std::move(pset);
        return std::make_unique<::crypto::tink::test::DummyAead>("wrapped");
      });

  ASSERT_THAT(wrapper_impl->Wrap(*keyset, /*annotations=*/{}), IsOk());
  ASSERT_NE(captured_set, nullptr);
  ASSERT_EQ(captured_set->get_all().size(), 1);
  EXPECT_FALSE(captured_set->get_primary()->has_full_primitive());
  ASSERT_TRUE(captured_set->get_primary()->has_primitive());
  absl::StatusOr<std::string> raw_ciphertext =
      captured_set->get_primary()->get_primitive().Encrypt("plaintext", "ad");
  ASSERT_THAT(raw_ciphertext, IsOk());
  EXPECT_THAT(captured_set->get_primary()->get_primitive().Decrypt(
                  *raw_ciphertext, "ad"),
              IsOkAndHolds("plaintext"));
}

TEST(KeysetWrapperImpl2Test,
     PreferFullPropagatesNotFoundFromKeyGetterWithoutRetries) {
  absl::StatusOr<Keyset> keyset =
      CreateTestOnlyKeyset(TestOnlyParameters::Variant::kTink, {111});
  ASSERT_THAT(keyset, IsOk());

  int key_getter_calls = 0;
  int legacy_getter_calls = 0;
  MockWrapper<Aead, Aead> wrapper;
  auto wrapper_impl = std::make_unique<KeysetWrapperImpl<Aead, Aead>>(
      &wrapper,
      [&legacy_getter_calls](const google::crypto::tink::KeyData&)
          -> absl::StatusOr<std::unique_ptr<Aead>> {
        ++legacy_getter_calls;
        return nullptr;
      },
      [&key_getter_calls](const Key&) -> absl::StatusOr<std::unique_ptr<Aead>> {
        ++key_getter_calls;
        return absl::NotFoundError("KMS key not found");
      },
      PrimitiveMode::kPreferFull);

  EXPECT_THAT(
      wrapper_impl->Wrap(*keyset, /*annotations=*/{}),
      StatusIs(absl::StatusCode::kNotFound, HasSubstr("KMS key not found")));
  EXPECT_EQ(key_getter_calls, 1);
  EXPECT_EQ(legacy_getter_calls, 0);
}

TEST(KeysetWrapperImpl2Test,
     LegacyOnlyPropagatesNotFoundFromKeyGetterWithoutFallback) {
  absl::StatusOr<Keyset> keyset =
      CreateTestOnlyKeyset(TestOnlyParameters::Variant::kTink, {111});
  ASSERT_THAT(keyset, IsOk());

  int key_getter_calls = 0;
  int legacy_getter_calls = 0;
  MockWrapper<Aead, Aead> wrapper;
  auto wrapper_impl = std::make_unique<KeysetWrapperImpl<Aead, Aead>>(
      &wrapper,
      [&legacy_getter_calls](const google::crypto::tink::KeyData&)
          -> absl::StatusOr<std::unique_ptr<Aead>> {
        ++legacy_getter_calls;
        return nullptr;
      },
      [&key_getter_calls](const Key&) -> absl::StatusOr<std::unique_ptr<Aead>> {
        ++key_getter_calls;
        return absl::NotFoundError("KMS key not found");
      },
      PrimitiveMode::kLegacyOnly);

  EXPECT_THAT(
      wrapper_impl->Wrap(*keyset, /*annotations=*/{}),
      StatusIs(absl::StatusCode::kNotFound, HasSubstr("KMS key not found")));
  EXPECT_EQ(key_getter_calls, 1);
  EXPECT_EQ(legacy_getter_calls, 0);
}

TEST_P(KeysetWrapperImplTest,
       PreferFullPropagatesMandatoryLegacyPrimitiveError) {
  absl::StatusOr<Keyset> keyset = CreateTestOnlyKeyset(GetParam(), {111});
  ASSERT_THAT(keyset, IsOk());

  MockWrapper<Aead, Aead> wrapper;
  auto wrapper_impl = std::make_unique<KeysetWrapperImpl<Aead, Aead>>(
      &wrapper,
      [](const google::crypto::tink::KeyData&)
          -> absl::StatusOr<std::unique_ptr<Aead>> {
        return absl::Status(absl::StatusCode::kInvalidArgument,
                            "Legacy getter failed intentionally");
      },
      [](const Key&) -> absl::StatusOr<std::unique_ptr<Aead>> {
        return nullptr;
      },
      PrimitiveMode::kPreferFull);

  EXPECT_THAT(wrapper_impl->Wrap(*keyset, /*annotations=*/{}),
              StatusIs(absl::StatusCode::kInvalidArgument,
                       HasSubstr("Legacy getter failed intentionally")));
}

// A test keyset wrapper implementation that returns a configured primitive or
//  error.
class TestKeysetWrapper : public KeysetWrapper<std::string> {
 public:
  explicit TestKeysetWrapper(
      absl::StatusOr<std::string> result = std::string("wrapped_primitive"))
      : result_(std::move(result)) {}

  absl::StatusOr<std::unique_ptr<std::string>> Wrap(
      const google::crypto::tink::Keyset& keyset,
      const absl::flat_hash_map<std::string, std::string>& annotations)
      const override {
    if (!result_.ok()) {
      return result_.status();
    }
    return std::make_unique<std::string>(*result_);
  }

 private:
  absl::StatusOr<std::string> result_;
};

TEST(KeysetWrapperTest, WrapVoidSuccess) {
  TestKeysetWrapper wrapper("wrapped_primitive");
  const UntypedKeysetWrapper& untyped_wrapper = wrapper;
  const absl::flat_hash_map<std::string, std::string> kAnnotations = {
      {"key1", "val1"}};
  google::crypto::tink::Keyset keyset;
  keyset.set_primary_key_id(42);

  absl::StatusOr<void*> result = untyped_wrapper.WrapVoid(keyset, kAnnotations);
  ASSERT_THAT(result, IsOk());
  ASSERT_NE(*result, nullptr);

  std::unique_ptr<std::string> primitive(static_cast<std::string*>(*result));
  EXPECT_EQ(*primitive, "wrapped_primitive");
}

TEST(KeysetWrapperTest, WrapVoidPropagatesError) {
  TestKeysetWrapper failing_wrapper(
      absl::Status(absl::StatusCode::kInvalidArgument, "wrapping failed"));
  const UntypedKeysetWrapper& untyped_wrapper = failing_wrapper;
  const absl::flat_hash_map<std::string, std::string> kAnnotations = {
      {"key1", "val1"}};
  google::crypto::tink::Keyset keyset;

  absl::StatusOr<void*> result = untyped_wrapper.WrapVoid(keyset, kAnnotations);
  EXPECT_THAT(result, StatusIs(absl::StatusCode::kInvalidArgument,
                               HasSubstr("wrapping failed")));
}

TEST(KeysetWrapperTest, WrapVoidWithConcreteKeysetWrapperImpl) {
  Wrapper wrapper;
  KeysetWrapperImpl<InputPrimitive, OutputPrimitive> wrapper_impl(
      &wrapper, &CreateIn, &CreateInFromKeyUnregistered);
  const UntypedKeysetWrapper& untyped_wrapper = wrapper_impl;

  std::vector<std::pair<int, std::string>> keydata = {
      {111, "one"}, {222, "two"}, {333, "three"}};
  google::crypto::tink::Keyset keyset = CreateKeyset(keydata);
  keyset.set_primary_key_id(222);

  absl::StatusOr<void*> wrapped_void =
      untyped_wrapper.WrapVoid(keyset, /*annotations=*/{});
  ASSERT_THAT(wrapped_void, IsOk());
  ASSERT_NE(*wrapped_void, nullptr);

  std::unique_ptr<OutputPrimitive> wrapped(
      static_cast<OutputPrimitive*>(*wrapped_void));
  EXPECT_THAT(wrapped->entries,
              UnorderedElementsAre(Pair(111, "one"), Pair(222, "two (primary)"),
                                   Pair(333, "three")));
}

TEST(KeysetWrapperImplWrapperTest, WrapFailsWhenEntryHasNoPrimitive) {
  google::crypto::tink::KeysetInfo::KeyInfo key_info;
  key_info.set_key_id(111);
  key_info.set_output_prefix_type(google::crypto::tink::OutputPrefixType::TINK);
  key_info.set_status(google::crypto::tink::KeyStatusType::ENABLED);

  PrimitiveSet<InputPrimitive>::Builder builder;
  builder.AddPrimaryPrimitive(std::make_unique<InputPrimitive>("one"),
                              key_info);
  absl::StatusOr<PrimitiveSet<InputPrimitive>> built_set =
      std::move(builder).Build();
  ASSERT_THAT(built_set, IsOk());
  auto primitive_set =
      std::make_unique<PrimitiveSet<InputPrimitive>>(*std::move(built_set));
  primitive_set->get_all()[0]->ReleasePrimitive();

  EXPECT_THAT(Wrapper().Wrap(std::move(primitive_set)).status(),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

// Tests of `Wrap` with the `Key` objects of the keys. The key-based primitive
// getter records the keys it is called with and does not know `unknown_key_`.
// The primitive wrapper captures the primitive set it is given.
class KeysetWrapperImplWithKeysTest : public ::testing::Test {
 protected:
  void SetUp() override {
    absl::StatusOr<TestOnlyParameters> params =
        TestOnlyParameters::Create(TestOnlyParameters::Variant::kTink);
    ASSERT_THAT(params, IsOk());
    absl::StatusOr<TestOnlySymmetricKey> key = TestOnlySymmetricKey::Create(
        *params,
        RestrictedData("0123456789abcdef", InsecureSecretKeyAccess::Get()),
        /*id_requirement=*/111, GetPartialKeyAccess());
    ASSERT_THAT(key, IsOk());
    key_ = *key;
    ON_CALL(wrapper_, Wrap)
        .WillByDefault(
            [this](
                std::unique_ptr<PrimitiveSet<InputPrimitive>> primitive_set) {
              primitive_set_ = std::move(primitive_set);
              return GetOutputPrimitiveForTesting();
            });
  }

  KeysetWrapperImpl<InputPrimitive, OutputPrimitive> WrapperImpl(
      PrimitiveMode primitive_mode) {
    return KeysetWrapperImpl<InputPrimitive, OutputPrimitive>(
        &wrapper_, &CreateIn,
        [this](
            const Key& key) -> absl::StatusOr<std::unique_ptr<InputPrimitive>> {
          received_keys_.push_back(&key);
          if (&key == unknown_key_) {
            return nullptr;
          }
          if (&key == not_found_error_key_) {
            return absl::NotFoundError("dependency missing");
          }
          return std::make_unique<InputPrimitive>("from key");
        },
        primitive_mode);
  }

  std::optional<TestOnlySymmetricKey> key_;
  testing::NiceMock<MockWrapper<InputPrimitive, OutputPrimitive>> wrapper_;
  std::unique_ptr<PrimitiveSet<InputPrimitive>> primitive_set_;
  std::vector<const Key*> received_keys_;
  const Key* unknown_key_ = nullptr;
  const Key* not_found_error_key_ = nullptr;
};

TEST_F(KeysetWrapperImplWithKeysTest, IgnoresKeysInLegacyOnlyMode) {
  // The proto key cannot be deserialized, so only `key_` could be passed to
  // the key-based primitive getter.
  Keyset keyset = CreateKeyset({{111, "unregistered"}});
  keyset.set_primary_key_id(111);
  std::vector<const Key*> keys = {&*key_};

  absl::StatusOr<std::unique_ptr<OutputPrimitive>> wrapped =
      WrapperImpl(PrimitiveMode::kLegacyOnly)
          .Wrap(keyset, keys, /*annotations=*/{});

  ASSERT_THAT(wrapped, IsOk());
  EXPECT_THAT(received_keys_, IsEmpty());
  ASSERT_NE(primitive_set_, nullptr);
  EXPECT_FALSE(primitive_set_->get_primary()->has_full_primitive());
  EXPECT_EQ(primitive_set_->get_primary()->get_primitive().value,
            "unregistered");
}

TEST_F(KeysetWrapperImplWithKeysTest,
       FallsBackToProtoKeyIfNoPrimitiveGetterForKey) {
  // The key-based primitive getter does not know the `key_` object itself, but
  // it knows the keys deserialized from its proto serialization, as for a
  // `LegacyProtoKey` entry whose proto serialization got registered later.
  ASSERT_THAT(RegisterTestOnlyProtoSerialization(), IsOk());
  absl::StatusOr<KeysetHandle> handle =
      KeysetHandleBuilder()
          .AddEntry(KeysetHandleBuilder::Entry::CreateFromCopyableKey(
              *key_, KeyStatus::kEnabled, /*is_primary=*/true))
          .Build();
  ASSERT_THAT(handle, IsOk());
  unknown_key_ = &*key_;
  std::vector<const Key*> keys = {&*key_};

  absl::StatusOr<std::unique_ptr<OutputPrimitive>> wrapped =
      WrapperImpl(PrimitiveMode::kPreferFull)
          .Wrap(TestKeysetHandle::GetKeyset(*handle), keys, /*annotations=*/{});

  ASSERT_THAT(wrapped, IsOk());
  // `key_`, then the key deserialized from its proto serialization.
  EXPECT_THAT(received_keys_, SizeIs(2));
  ASSERT_NE(primitive_set_, nullptr);
  ASSERT_TRUE(primitive_set_->get_primary()->has_full_primitive());
  EXPECT_EQ(primitive_set_->get_primary()->get_full_primitive().value,
            "from key");
}

TEST_F(KeysetWrapperImplWithKeysTest,
       PropagatesNotFoundErrorFromKeyWithoutFallingBackToProtoKey) {
  ASSERT_THAT(RegisterTestOnlyProtoSerialization(), IsOk());
  absl::StatusOr<KeysetHandle> handle =
      KeysetHandleBuilder()
          .AddEntry(KeysetHandleBuilder::Entry::CreateFromCopyableKey(
              *key_, KeyStatus::kEnabled, /*is_primary=*/true))
          .Build();
  ASSERT_THAT(handle, IsOk());
  not_found_error_key_ = &*key_;
  std::vector<const Key*> keys = {&*key_};

  EXPECT_THAT(
      WrapperImpl(PrimitiveMode::kPreferFull)
          .Wrap(TestKeysetHandle::GetKeyset(*handle), keys,
                /*annotations=*/{}),
      StatusIs(absl::StatusCode::kNotFound, HasSubstr("dependency missing")));
  EXPECT_THAT(received_keys_, SizeIs(1));
}

TEST(KeysetWrapperImpl2Test,
     PreferFullPropagatesNotFoundFromRegisteredKeyParser) {
  absl::StatusOr<Keyset> keyset =
      CreateTestOnlyKeyset(TestOnlyParameters::Variant::kTink, {111});
  ASSERT_THAT(keyset, IsOk());

  MutableSerializationRegistry::GlobalInstance().Reset();
  KeyParserImpl<ProtoKeySerialization, TestOnlySymmetricKey> failing_parser(
      kTestOnlyKeyTypeUrl,
      +[](const ProtoKeySerialization&, std::optional<SecretKeyAccessToken>)
          -> absl::StatusOr<TestOnlySymmetricKey> {
        return absl::NotFoundError("registered parser not found");
      });
  absl::Cleanup reset_registry = [] {
    MutableSerializationRegistry::GlobalInstance().Reset();
  };
  ASSERT_THAT(MutableSerializationRegistry::GlobalInstance().RegisterKeyParser(
                  &failing_parser),
              IsOk());

  int legacy_calls = 0;
  MockWrapper<Aead, Aead> wrapper;
  KeysetWrapperImpl<Aead, Aead> wrapper_impl(
      &wrapper,
      [&legacy_calls](const google::crypto::tink::KeyData& key_data) {
        ++legacy_calls;
        return GetPrimitiveFromTestOnlyKeyData(key_data);
      },
      &GetPrimitiveFromTestOnlyKey, PrimitiveMode::kPreferFull);

  EXPECT_THAT(
      wrapper_impl.Wrap(*keyset, /*annotations=*/{}).status(),
      StatusIs(absl::StatusCode::kNotFound, "registered parser not found"));
  EXPECT_EQ(legacy_calls, 0);
}

TEST(KeysetWrapperImpl2Test,
     LegacyOnlyPropagatesNotFoundFromRegisteredKeyParserWhenNoLegacyManager) {
  absl::StatusOr<Keyset> keyset =
      CreateTestOnlyKeyset(TestOnlyParameters::Variant::kTink, {111});
  ASSERT_THAT(keyset, IsOk());

  MutableSerializationRegistry::GlobalInstance().Reset();
  KeyParserImpl<ProtoKeySerialization, TestOnlySymmetricKey> failing_parser(
      kTestOnlyKeyTypeUrl,
      +[](const ProtoKeySerialization&, std::optional<SecretKeyAccessToken>)
          -> absl::StatusOr<TestOnlySymmetricKey> {
        return absl::NotFoundError("registered parser not found");
      });
  absl::Cleanup reset_registry = [] {
    MutableSerializationRegistry::GlobalInstance().Reset();
  };
  ASSERT_THAT(MutableSerializationRegistry::GlobalInstance().RegisterKeyParser(
                  &failing_parser),
              IsOk());

  MockWrapper<Aead, Aead> wrapper;
  KeysetWrapperImpl<Aead, Aead> wrapper_impl(
      &wrapper,
      [](const google::crypto::tink::KeyData&)
          -> absl::StatusOr<std::unique_ptr<Aead>> { return nullptr; },
      &GetPrimitiveFromTestOnlyKey, PrimitiveMode::kLegacyOnly);

  EXPECT_THAT(
      wrapper_impl.Wrap(*keyset, /*annotations=*/{}).status(),
      StatusIs(absl::StatusCode::kNotFound, "registered parser not found"));
}

}  // namespace

}  // namespace internal
}  // namespace tink
}  // namespace crypto
