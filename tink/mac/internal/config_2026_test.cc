// Copyright 2023 Google LLC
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

#include "tink/mac/internal/config_2026.h"

#include <cstddef>
#include <memory>
#include <string>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/status/status.h"
#include "absl/status/status_matchers.h"
#include "absl/status/statusor.h"
#include "absl/strings/string_view.h"
#include "tink/chunked_mac.h"
#include "tink/configuration.h"
#include "tink/insecure_secret_key_access.h"
#include "tink/internal/configuration_impl.h"
#include "tink/internal/key_gen_configuration_impl.h"
#include "tink/internal/key_type_info_store.h"
#include "tink/internal/keyset_wrapper_store.h"
#include "tink/internal/mutable_serialization_registry.h"
#include "tink/internal/primitive_mode.h"
#include "tink/internal/proto_key_serialization.h"
#include "tink/internal/proto_parameters_serialization.h"
#include "tink/internal/serialization.h"
#include "tink/internal/serialization_registry.h"
#include "tink/key.h"
#include "tink/key_gen_configuration.h"
#include "tink/key_status.h"
#include "tink/keyset_handle.h"
#include "tink/mac.h"
#include "tink/mac/aes_cmac_key.h"
#include "tink/mac/aes_cmac_key_manager.h"
#include "tink/mac/aes_cmac_parameters.h"
#include "tink/mac/hmac_key_manager.h"
#include "tink/mac/hmac_parameters.h"
#include "tink/mac/internal/aes_cmac_test_vectors.h"
#include "tink/mac/internal/hmac_test_vectors.h"
#include "tink/mac/internal/key_gen_config_2026.h"
#include "tink/mac/mac_key.h"
#include "tink/mac/mac_key_templates.h"
#include "tink/parameters.h"
#include "proto/tink.pb.h"

namespace crypto {
namespace tink {
namespace internal {
namespace {

using ::absl_testing::IsOk;
using ::absl_testing::IsOkAndHolds;
using ::absl_testing::StatusIs;
using ::google::crypto::tink::KeyTemplate;
using ::testing::Eq;
using ::testing::StartsWith;
using ::testing::TestWithParam;
using ::testing::Values;

TEST(Mac2026Test, PrimitiveWrappers) {
  Configuration config;
  ASSERT_THAT(AddMac2026(config), IsOk());
  absl::StatusOr<const KeysetWrapperStore*> store =
      ConfigurationImpl::GetKeysetWrapperStore(config);
  ASSERT_THAT(store, IsOk());

  EXPECT_THAT((*store)->Get<Mac>(), IsOk());
  EXPECT_THAT((*store)->GetPrimitiveMode<Mac>(),
              IsOkAndHolds(PrimitiveMode::kPreferFull));
  EXPECT_THAT((*store)->Get<ChunkedMac>(), IsOk());
  EXPECT_THAT((*store)->GetPrimitiveMode<ChunkedMac>(),
              IsOkAndHolds(PrimitiveMode::kPreferFull));
}

TEST(Mac2026Test, KeyManagers) {
  Configuration config;
  ASSERT_THAT(AddMac2026(config), IsOk());
  absl::StatusOr<const KeyTypeInfoStore*> store =
      ConfigurationImpl::GetKeyTypeInfoStore(config);
  ASSERT_THAT(store, IsOk());

  EXPECT_THAT((*store)->Get(AesCmacKeyManager().get_key_type()), IsOk());
  EXPECT_THAT((*store)->Get(HmacKeyManager().get_key_type()), IsOk());
}

using Mac2026KeyTypesTest = TestWithParam<KeyTemplate>;

INSTANTIATE_TEST_SUITE_P(Mac2026KeyTypesTestSuite, Mac2026KeyTypesTest,
                         Values(MacKeyTemplates::AesCmac(),
                                MacKeyTemplates::HmacSha256()));

TEST_P(Mac2026KeyTypesTest, GetPrimitive) {
  KeyGenConfiguration key_gen_config;
  ASSERT_THAT(AddMacKeyGen2026(key_gen_config), IsOk());
  Configuration config;
  ASSERT_THAT(AddMac2026(config), IsOk());

  absl::StatusOr<std::unique_ptr<KeysetHandle>> handle =
      KeysetHandle::GenerateNew(GetParam(), key_gen_config);
  ASSERT_THAT(handle, IsOk());

  absl::StatusOr<std::unique_ptr<Mac>> mac =
      (*handle)->GetPrimitive<Mac>(config);
  ASSERT_THAT(mac, IsOk());

  std::string data = "data";
  absl::StatusOr<std::string> tag = (*mac)->ComputeMac(data);
  ASSERT_THAT(tag, IsOk());
  EXPECT_THAT((*mac)->VerifyMac(*tag, data), IsOk());
}

TEST_P(Mac2026KeyTypesTest, GetPrimitiveChunkedMac) {
  KeyGenConfiguration key_gen_config;
  ASSERT_THAT(AddMacKeyGen2026(key_gen_config), IsOk());
  Configuration config;
  ASSERT_THAT(AddMac2026(config), IsOk());

  absl::StatusOr<std::unique_ptr<KeysetHandle>> handle =
      KeysetHandle::GenerateNew(GetParam(), key_gen_config);
  ASSERT_THAT(handle, IsOk());

  absl::StatusOr<std::unique_ptr<ChunkedMac>> chunked_mac =
      (*handle)->GetPrimitive<ChunkedMac>(config);
  ASSERT_THAT(chunked_mac, IsOk());

  std::string data1 = "da";
  std::string data2 = "ta";

  absl::StatusOr<std::unique_ptr<ChunkedMacComputation>> compute =
      (*chunked_mac)->CreateComputation();
  ASSERT_THAT(compute, IsOk());
  ASSERT_THAT((*compute)->Update(data1), IsOk());
  ASSERT_THAT((*compute)->Update(data2), IsOk());
  absl::StatusOr<std::string> tag = (*compute)->ComputeMac();
  ASSERT_THAT(tag, IsOk());

  absl::StatusOr<std::unique_ptr<ChunkedMacVerification>> verify =
      (*chunked_mac)->CreateVerification(*tag);
  ASSERT_THAT(verify, IsOk());
  ASSERT_THAT((*verify)->Update(data1), IsOk());
  ASSERT_THAT((*verify)->Update(data2), IsOk());
  EXPECT_THAT((*verify)->VerifyMac(), IsOk());
}

TEST(Mac2026Test, GenerateNewFromAesCmacParameters) {
  KeyGenConfiguration key_gen_config;
  ASSERT_THAT(AddMacKeyGen2026(key_gen_config), IsOk());
  Configuration config;
  ASSERT_THAT(AddMac2026(config), IsOk());

  absl::StatusOr<AesCmacParameters> params = AesCmacParameters::Create(
      /*key_size_in_bytes=*/32, /*cryptographic_tag_size_in_bytes=*/16,
      AesCmacParameters::Variant::kTink);
  ASSERT_THAT(params, IsOk());

  absl::StatusOr<std::unique_ptr<KeysetHandle>> handle =
      KeysetHandle::GenerateNewFromParameters(*params, key_gen_config);
  ASSERT_THAT(handle, IsOk());

  absl::StatusOr<std::unique_ptr<Mac>> mac =
      (*handle)->GetPrimitive<Mac>(config);
  ASSERT_THAT(mac, IsOk());

  std::string data = "data";
  absl::StatusOr<std::string> tag = (*mac)->ComputeMac(data);
  ASSERT_THAT(tag, IsOk());
  EXPECT_THAT((*mac)->VerifyMac(*tag, data), IsOk());
}

TEST(Mac2026Test, GenerateNewFromHmacParameters) {
  KeyGenConfiguration key_gen_config;
  ASSERT_THAT(AddMacKeyGen2026(key_gen_config), IsOk());
  Configuration config;
  ASSERT_THAT(AddMac2026(config), IsOk());

  absl::StatusOr<HmacParameters> params = HmacParameters::Create(
      /*key_size_in_bytes=*/32, /*cryptographic_tag_size_in_bytes=*/16,
      HmacParameters::HashType::kSha256, HmacParameters::Variant::kTink);
  ASSERT_THAT(params, IsOk());

  absl::StatusOr<std::unique_ptr<KeysetHandle>> handle =
      KeysetHandle::GenerateNewFromParameters(*params, key_gen_config);
  ASSERT_THAT(handle, IsOk());

  absl::StatusOr<std::unique_ptr<Mac>> mac =
      (*handle)->GetPrimitive<Mac>(config);
  ASSERT_THAT(mac, IsOk());

  std::string data = "data";
  absl::StatusOr<std::string> tag = (*mac)->ComputeMac(data);
  ASSERT_THAT(tag, IsOk());
  EXPECT_THAT((*mac)->VerifyMac(*tag, data), IsOk());
}

struct NamedKey {
  std::string test_name;
  const Key* key;
};

using Mac2026KeysTest = TestWithParam<NamedKey>;

INSTANTIATE_TEST_SUITE_P(
    Mac2026KeysTestSuite, Mac2026KeysTest,
    Values(NamedKey{"AesCmac",
                    &GetAesCmacTestVector(/*key_size_in_bytes=*/32).key},
           NamedKey{"Hmac",
                    &GetHmacTestVector(/*key_size_in_bytes=*/40,
                                       HmacParameters::HashType::kSha256,
                                       HmacParameters::Variant::kTink)
                         .key}),
    [](const testing::TestParamInfo<NamedKey>& info) {
      return info.param.test_name;
    });

TEST_P(Mac2026KeysTest, SerializationRegistry) {
  Configuration config;
  ASSERT_THAT(AddMac2026(config), IsOk());
  absl::StatusOr<SerializationRegistry*> registry =
      ConfigurationImpl::GetSerializationRegistry(config);
  ASSERT_THAT(registry, IsOk());

  KeyGenConfiguration key_gen_config;
  ASSERT_THAT(AddMacKeyGen2026(key_gen_config), IsOk());
  absl::StatusOr<SerializationRegistry*> key_gen_registry =
      KeyGenConfigurationImpl::GetSerializationRegistry(key_gen_config);
  ASSERT_THAT(key_gen_registry, IsOk());

  struct NamedRegistry {
    std::string name;
    const SerializationRegistry* registry;
  };
  const Key& key = *GetParam().key;
  for (const NamedRegistry& entry :
       {NamedRegistry{"Configuration", *registry},
        NamedRegistry{"KeyGenConfiguration", *key_gen_registry}}) {
    SCOPED_TRACE(entry.name);
    const SerializationRegistry* serialization_registry = entry.registry;
    absl::StatusOr<std::unique_ptr<Serialization>> serialized_params =
        serialization_registry
            ->SerializeParameters<ProtoParametersSerialization>(
                key.GetParameters());
    ASSERT_THAT(serialized_params, IsOk());
    absl::StatusOr<std::unique_ptr<Parameters>> parsed_params =
        serialization_registry->ParseParameters(**serialized_params);
    ASSERT_THAT(parsed_params, IsOk());
    EXPECT_EQ(**parsed_params, key.GetParameters());

    absl::StatusOr<std::unique_ptr<Serialization>> serialized_key =
        serialization_registry->SerializeKey<ProtoKeySerialization>(
            key, InsecureSecretKeyAccess::Get());
    ASSERT_THAT(serialized_key, IsOk());
    absl::StatusOr<std::unique_ptr<Key>> parsed_key =
        serialization_registry->ParseKey(**serialized_key,
                                         InsecureSecretKeyAccess::Get());
    ASSERT_THAT(parsed_key, IsOk());
    EXPECT_EQ(**parsed_key, key);
  }
}

TEST_P(Mac2026KeysTest, CreateKey) {
  KeyGenConfiguration key_gen_config;
  ASSERT_THAT(AddMacKeyGen2026(key_gen_config), IsOk());

  const Key& expected_key = *GetParam().key;
  absl::StatusOr<std::unique_ptr<Key>> key =
      KeyGenConfigurationImpl::CreateKey(expected_key.GetParameters(),
                                         expected_key.GetIdRequirement(),
                                         key_gen_config);
  ASSERT_THAT(key, IsOk());
  EXPECT_EQ((*key)->GetParameters(), expected_key.GetParameters());
  EXPECT_EQ((*key)->GetIdRequirement(), expected_key.GetIdRequirement());
}

TEST_P(Mac2026KeysTest, GlobalSerializationRegistry) {
  MutableSerializationRegistry::GlobalInstance().Reset();
  Configuration config;
  ASSERT_THAT(AddMac2026(config), IsOk());

  const Key& key = *GetParam().key;
  absl::StatusOr<std::unique_ptr<ProtoKeySerialization>> serialized_key =
      MutableSerializationRegistry::GlobalInstance()
          .SerializeKey<ProtoKeySerialization>(key,
                                               InsecureSecretKeyAccess::Get());
  ASSERT_THAT(serialized_key, IsOk());
  absl::StatusOr<std::unique_ptr<Key>> parsed_key =
      MutableSerializationRegistry::GlobalInstance().ParseKey(
          **serialized_key, InsecureSecretKeyAccess::Get());
  ASSERT_THAT(parsed_key, IsOk());
  EXPECT_EQ(**parsed_key, key);
}

struct MacTestVectorEntry {
  std::string test_name;
  const MacKey* key;
  std::string message;
  std::string tag;
};

using Mac2026VectorsTest = TestWithParam<MacTestVectorEntry>;

INSTANTIATE_TEST_SUITE_P(
    Mac2026VectorsTestSuite, Mac2026VectorsTest,
    Values(
        MacTestVectorEntry{
            /*test_name=*/"AesCmacRaw",
            &GetAesCmacTestVector(/*key_size_in_bytes=*/32).key,
            GetAesCmacTestVector(/*key_size_in_bytes=*/32).message,
            GetAesCmacTestVector(/*key_size_in_bytes=*/32).tag,
        },
        MacTestVectorEntry{
            /*test_name=*/"HmacNoPrefix",
            &GetHmacTestVector(/*key_size_in_bytes=*/16,
                               HmacParameters::HashType::kSha256,
                               HmacParameters::Variant::kNoPrefix)
                 .key,
            GetHmacTestVector(/*key_size_in_bytes=*/16,
                              HmacParameters::HashType::kSha256,
                              HmacParameters::Variant::kNoPrefix)
                .message,
            GetHmacTestVector(/*key_size_in_bytes=*/16,
                              HmacParameters::HashType::kSha256,
                              HmacParameters::Variant::kNoPrefix)
                .tag,
        },
        MacTestVectorEntry{
            /*test_name=*/"HmacTink",
            &GetHmacTestVector(/*key_size_in_bytes=*/40,
                               HmacParameters::HashType::kSha256,
                               HmacParameters::Variant::kTink)
                 .key,
            GetHmacTestVector(/*key_size_in_bytes=*/40,
                              HmacParameters::HashType::kSha256,
                              HmacParameters::Variant::kTink)
                .message,
            GetHmacTestVector(/*key_size_in_bytes=*/40,
                              HmacParameters::HashType::kSha256,
                              HmacParameters::Variant::kTink)
                .tag,
        },
        MacTestVectorEntry{
            /*test_name=*/"HmacCrunchy",
            &GetHmacTestVector(/*key_size_in_bytes=*/20,
                               HmacParameters::HashType::kSha384,
                               HmacParameters::Variant::kCrunchy)
                 .key,
            GetHmacTestVector(/*key_size_in_bytes=*/20,
                              HmacParameters::HashType::kSha384,
                              HmacParameters::Variant::kCrunchy)
                .message,
            GetHmacTestVector(/*key_size_in_bytes=*/20,
                              HmacParameters::HashType::kSha384,
                              HmacParameters::Variant::kCrunchy)
                .tag,
        },
        MacTestVectorEntry{
            /*test_name=*/"HmacLegacy",
            &GetHmacTestVector(/*key_size_in_bytes=*/32,
                               HmacParameters::HashType::kSha1,
                               HmacParameters::Variant::kLegacy)
                 .key,
            GetHmacTestVector(/*key_size_in_bytes=*/32,
                              HmacParameters::HashType::kSha1,
                              HmacParameters::Variant::kLegacy)
                .message,
            GetHmacTestVector(/*key_size_in_bytes=*/32,
                              HmacParameters::HashType::kSha1,
                              HmacParameters::Variant::kLegacy)
                .tag,
        }),
    [](const testing::TestParamInfo<MacTestVectorEntry>& info) {
      return info.param.test_name;
    });

TEST_P(Mac2026VectorsTest, GetPrimitiveFromKey) {
  Configuration config;
  ASSERT_THAT(AddMac2026(config), IsOk());

  const MacTestVectorEntry& entry = GetParam();
  absl::StatusOr<std::unique_ptr<Mac>> mac =
      ConfigurationImpl::GetPrimitiveFromKey<Mac>(config, *entry.key);
  ASSERT_THAT(mac, IsOk());
  EXPECT_THAT((*mac)->ComputeMac(entry.message), IsOkAndHolds(Eq(entry.tag)));
  EXPECT_THAT((*mac)->VerifyMac(entry.tag, entry.message), IsOk());
  EXPECT_THAT((*mac)->VerifyMac(entry.tag, entry.message + "x"),
              StatusIs(absl::StatusCode::kInvalidArgument));

  absl::StatusOr<std::unique_ptr<ChunkedMac>> chunked_mac =
      ConfigurationImpl::GetPrimitiveFromKey<ChunkedMac>(config, *entry.key);
  ASSERT_THAT(chunked_mac, IsOk());
  size_t split = entry.message.size() / 2;
  absl::string_view message_view(entry.message);
  absl::StatusOr<std::unique_ptr<ChunkedMacComputation>> computation =
      (*chunked_mac)->CreateComputation();
  ASSERT_THAT(computation, IsOk());
  ASSERT_THAT((*computation)->Update(message_view.substr(0, split)), IsOk());
  ASSERT_THAT((*computation)->Update(message_view.substr(split)), IsOk());
  absl::StatusOr<std::string> chunked_tag = (*computation)->ComputeMac();
  ASSERT_THAT(chunked_tag, IsOk());
  EXPECT_THAT(*chunked_tag, StartsWith(entry.key->GetOutputPrefix()));
  EXPECT_THAT(*chunked_tag, Eq(entry.tag));

  absl::StatusOr<std::unique_ptr<ChunkedMacVerification>> verification =
      (*chunked_mac)->CreateVerification(entry.tag);
  ASSERT_THAT(verification, IsOk());
  ASSERT_THAT((*verification)->Update(message_view.substr(0, split)), IsOk());
  ASSERT_THAT((*verification)->Update(message_view.substr(split)), IsOk());
  EXPECT_THAT((*verification)->VerifyMac(), IsOk());

  absl::StatusOr<std::unique_ptr<ChunkedMacVerification>> bad_verification =
      (*chunked_mac)->CreateVerification(entry.tag);
  ASSERT_THAT(bad_verification, IsOk());
  ASSERT_THAT((*bad_verification)->Update(entry.message + "x"), IsOk());
  EXPECT_THAT((*bad_verification)->VerifyMac(),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST_P(Mac2026VectorsTest, GetPrimitiveViaKeysetHandle) {
  KeyGenConfiguration key_gen_config;
  ASSERT_THAT(AddMacKeyGen2026(key_gen_config), IsOk());
  Configuration config;
  ASSERT_THAT(AddMac2026(config), IsOk());

  const MacTestVectorEntry& entry = GetParam();
  absl::StatusOr<KeysetHandle> handle =
      KeysetHandleBuilder()
          .AddEntry(KeysetHandleBuilder::Entry::CreateFromKey(
              entry.key->Clone(), KeyStatus::kEnabled, /*is_primary=*/true))
          .Build(key_gen_config);
  ASSERT_THAT(handle, IsOk());

  absl::StatusOr<std::unique_ptr<Mac>> mac = handle->GetPrimitive<Mac>(config);
  ASSERT_THAT(mac, IsOk());
  EXPECT_THAT((*mac)->ComputeMac(entry.message), IsOkAndHolds(Eq(entry.tag)));
  EXPECT_THAT((*mac)->VerifyMac(entry.tag, entry.message), IsOk());
  EXPECT_THAT((*mac)->VerifyMac(entry.tag, entry.message + "x"),
              StatusIs(absl::StatusCode::kInvalidArgument));

  absl::StatusOr<std::unique_ptr<ChunkedMac>> chunked_mac =
      handle->GetPrimitive<ChunkedMac>(config);
  ASSERT_THAT(chunked_mac, IsOk());
  size_t split = entry.message.size() / 2;
  absl::string_view message_view(entry.message);
  absl::StatusOr<std::unique_ptr<ChunkedMacComputation>> computation =
      (*chunked_mac)->CreateComputation();
  ASSERT_THAT(computation, IsOk());
  ASSERT_THAT((*computation)->Update(message_view.substr(0, split)), IsOk());
  ASSERT_THAT((*computation)->Update(message_view.substr(split)), IsOk());
  EXPECT_THAT((*computation)->ComputeMac(), IsOkAndHolds(Eq(entry.tag)));

  absl::StatusOr<std::unique_ptr<ChunkedMacVerification>> verification =
      (*chunked_mac)->CreateVerification(entry.tag);
  ASSERT_THAT(verification, IsOk());
  ASSERT_THAT((*verification)->Update(message_view.substr(0, split)), IsOk());
  ASSERT_THAT((*verification)->Update(message_view.substr(split)), IsOk());
  EXPECT_THAT((*verification)->VerifyMac(), IsOk());

  absl::StatusOr<std::unique_ptr<ChunkedMacVerification>> bad_verification =
      (*chunked_mac)->CreateVerification(entry.tag);
  ASSERT_THAT(bad_verification, IsOk());
  ASSERT_THAT((*bad_verification)->Update(entry.message + "x"), IsOk());
  EXPECT_THAT((*bad_verification)->VerifyMac(),
              StatusIs(absl::StatusCode::kUnknown));
}

TEST(Mac2026Test, AesCmacInvalidKeySizeFails) {
  KeyGenConfiguration key_gen_config;
  ASSERT_THAT(AddMacKeyGen2026(key_gen_config), IsOk());
  Configuration config;
  ASSERT_THAT(AddMac2026(config), IsOk());

  const AesCmacKey& key = GetAesCmacTestVector(/*key_size_in_bytes=*/16).key;
  EXPECT_THAT(ConfigurationImpl::GetPrimitiveFromKey<Mac>(config, key),
              StatusIs(absl::StatusCode::kInvalidArgument));
  EXPECT_THAT(ConfigurationImpl::GetPrimitiveFromKey<ChunkedMac>(config, key),
              StatusIs(absl::StatusCode::kInvalidArgument));

  absl::StatusOr<KeysetHandle> handle =
      KeysetHandleBuilder()
          .AddEntry(KeysetHandleBuilder::Entry::CreateFromCopyableKey(
              key, KeyStatus::kEnabled, /*is_primary=*/true))
          .Build(key_gen_config);
  ASSERT_THAT(handle, IsOk());
  EXPECT_THAT(handle->GetPrimitive<Mac>(config),
              StatusIs(absl::StatusCode::kInvalidArgument));
  EXPECT_THAT(handle->GetPrimitive<ChunkedMac>(config),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

}  // namespace
}  // namespace internal
}  // namespace tink
}  // namespace crypto
