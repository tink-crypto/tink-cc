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

#include "tink/internal/testing/test_only_key_managers.h"

#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/status/status_matchers.h"
#include "absl/status/statusor.h"
#include "absl/strings/str_cat.h"
#include "absl/strings/string_view.h"
#include "tink/aead.h"
#include "tink/aead/aead_wrapper.h"
#include "tink/config/global_registry.h"
#include "tink/configuration.h"
#include "tink/core/key_type_manager.h"
#include "tink/internal/configuration_impl.h"
#include "tink/internal/testing/test_only_key.h"
#include "tink/internal/testing/test_only_private_key.h"
#include "tink/internal/testing/test_only_public_key.h"
#include "tink/keyset_handle.h"
#include "tink/public_key_sign.h"
#include "tink/public_key_verify.h"
#include "tink/registry.h"
#include "tink/rtti.h"
#include "tink/signature/public_key_sign_wrapper.h"
#include "tink/signature/public_key_verify_wrapper.h"
#include "proto/test_only_key.pb.h"
#include "proto/tink.pb.h"

namespace crypto {
namespace tink {
namespace internal {
namespace {

using ::absl_testing::IsOk;
using ::absl_testing::IsOkAndHolds;
using ::google::crypto::tink::KeyTemplate;
using ::google::crypto::tink::OutputPrefixType;
using ::google::crypto::tink::TestOnlyKey;
using ::google::crypto::tink::TestOnlyKeyFormat;
using TestOnlyPrivateKeyProto = ::google::crypto::tink::TestOnlyPrivateKey;
using TestOnlyPublicKeyProto = ::google::crypto::tink::TestOnlyPublicKey;
using ::testing::Eq;
using ::testing::IsNull;
using ::testing::Ne;
using ::testing::Not;
using ::testing::SizeIs;

TEST(TestOnlyKeyTemplatesTest, KeyTemplates) {
  TestOnlyKeyFormat key_format;
  key_format.set_key_size(kTestOnlyKeySizeInBytes);

  KeyTemplate key_template = TestOnlyKeyTemplate();
  EXPECT_THAT(key_template.type_url(), Eq(kTestOnlyKeyTypeUrl));
  EXPECT_THAT(key_template.output_prefix_type(), Eq(OutputPrefixType::TINK));
  EXPECT_THAT(key_template.value(), Eq(key_format.SerializeAsString()));

  KeyTemplate private_key_template =
      TestOnlyPrivateKeyTemplate(OutputPrefixType::RAW);
  EXPECT_THAT(private_key_template.type_url(), Eq(kTestOnlyPrivateKeyTypeUrl));
  EXPECT_THAT(private_key_template.output_prefix_type(),
              Eq(OutputPrefixType::RAW));
  EXPECT_THAT(private_key_template.value(), Eq(key_format.SerializeAsString()));
}

class TestOnlyKeyTypeManagerTest : public ::testing::Test {
 protected:
  void SetUp() override { Registry::Reset(); }
  void TearDown() override { Registry::Reset(); }
};

TEST_F(TestOnlyKeyTypeManagerTest, CreateKey) {
  TestOnlyKeyFormat key_format;
  key_format.set_key_size(kTestOnlyKeySizeInBytes);

  absl::StatusOr<TestOnlyKey> key =
      TestOnlyKeyTypeManager().CreateKey(key_format);
  ASSERT_THAT(key, IsOk());
  EXPECT_THAT(key->version(), Eq(0));
  EXPECT_THAT(key->key_value(), SizeIs(kTestOnlyKeySizeInBytes));
  EXPECT_THAT(TestOnlyKeyTypeManager().ValidateKey(*key), IsOk());
}

TEST_F(TestOnlyKeyTypeManagerTest, ValidateInvalidKeyAndKeyFormatFails) {
  TestOnlyKey key;
  key.set_version(1);
  key.set_key_value("key");
  TestOnlyKeyFormat key_format;
  key_format.set_key_size(0);

  EXPECT_THAT(TestOnlyKeyTypeManager().ValidateKey(key), Not(IsOk()));
  EXPECT_THAT(TestOnlyKeyTypeManager().ValidateKeyFormat(key_format),
              Not(IsOk()));
}

TEST_F(TestOnlyKeyTypeManagerTest, GeneratesUsableKeys) {
  ASSERT_THAT(
      Registry::RegisterKeyTypeManager(
          std::make_unique<TestOnlyKeyTypeManager>(), /*new_key_allowed=*/true),
      IsOk());
  Configuration config;
  ASSERT_THAT(ConfigurationImpl::AddPrimitiveWrapper(
                  std::make_unique<AeadWrapper>(), config),
              IsOk());
  ASSERT_THAT(ConfigurationImpl::AddKeyTypeManager(
                  std::make_unique<TestOnlyKeyTypeManager>(), config),
              IsOk());

  absl::StatusOr<std::unique_ptr<KeysetHandle>> handle =
      KeysetHandle::GenerateNew(TestOnlyKeyTemplate(OutputPrefixType::RAW),
                                KeyGenConfigGlobalRegistry());
  ASSERT_THAT(handle, IsOk());
  absl::StatusOr<std::unique_ptr<Aead>> aead =
      (*handle)->GetPrimitive<Aead>(config);
  ASSERT_THAT(aead, IsOk());
  absl::StatusOr<std::string> ciphertext = (*aead)->Encrypt("plaintext", "ad");
  ASSERT_THAT(ciphertext, IsOk());
  EXPECT_THAT((*aead)->Decrypt(*ciphertext, "ad"), IsOkAndHolds("plaintext"));
}

class TestOnlyPrivateKeyTypeManagerTest : public ::testing::Test {
 protected:
  void SetUp() override { Registry::Reset(); }
  void TearDown() override { Registry::Reset(); }
};

TEST_F(TestOnlyPrivateKeyTypeManagerTest, CreateKeyAndGetPublicKey) {
  TestOnlyKeyFormat key_format;
  key_format.set_key_size(kTestOnlyKeySizeInBytes);

  absl::StatusOr<TestOnlyPrivateKeyProto> private_key =
      TestOnlyPrivateKeyTypeManager().CreateKey(key_format);
  ASSERT_THAT(private_key, IsOk());
  EXPECT_THAT(private_key->version(), Eq(0));
  EXPECT_THAT(private_key->key_value(), SizeIs(kTestOnlyKeySizeInBytes));
  EXPECT_THAT(TestOnlyPrivateKeyTypeManager().ValidateKey(*private_key),
              IsOk());

  absl::StatusOr<TestOnlyPublicKeyProto> public_key =
      TestOnlyPrivateKeyTypeManager().GetPublicKey(*private_key);
  ASSERT_THAT(public_key, IsOk());
  EXPECT_THAT(public_key->version(), Eq(0));
  EXPECT_THAT(public_key->key_value(),
              Eq(std::string(private_key->key_value().rbegin(),
                             private_key->key_value().rend())));
  EXPECT_THAT(TestOnlyPublicKeyTypeManager().ValidateKey(*public_key), IsOk());
}

TEST_F(TestOnlyPrivateKeyTypeManagerTest, ValidateInvalidKeysFails) {
  TestOnlyPrivateKeyProto private_key;
  private_key.set_key_value("ab");
  private_key.mutable_public_key()->set_key_value("ba");
  ASSERT_THAT(TestOnlyPrivateKeyTypeManager().ValidateKey(private_key), IsOk());

  TestOnlyPrivateKeyProto wrong_version = private_key;
  wrong_version.set_version(1);
  TestOnlyPrivateKeyProto wrong_public_key_version = private_key;
  wrong_public_key_version.mutable_public_key()->set_version(1);
  TestOnlyPrivateKeyProto wrong_public_key = private_key;
  wrong_public_key.mutable_public_key()->set_key_value("ab");

  EXPECT_THAT(TestOnlyPrivateKeyTypeManager().ValidateKey(wrong_version),
              Not(IsOk()));
  EXPECT_THAT(
      TestOnlyPrivateKeyTypeManager().ValidateKey(wrong_public_key_version),
      Not(IsOk()));
  EXPECT_THAT(TestOnlyPrivateKeyTypeManager().ValidateKey(wrong_public_key),
              Not(IsOk()));
  EXPECT_THAT(TestOnlyPublicKeyTypeManager().ValidateKey(
                  wrong_public_key_version.public_key()),
              Not(IsOk()));
}

TEST_F(TestOnlyPrivateKeyTypeManagerTest,
       PublicKeyVerifiesSignaturesOfPrivateKey) {
  ASSERT_THAT(Registry::RegisterAsymmetricKeyManagers(
                  std::make_unique<TestOnlyPrivateKeyTypeManager>(),
                  std::make_unique<TestOnlyPublicKeyTypeManager>(),
                  /*new_key_allowed=*/true),
              IsOk());
  Configuration config;
  ASSERT_THAT(ConfigurationImpl::AddPrimitiveWrapper(
                  std::make_unique<PublicKeySignWrapper>(), config),
              IsOk());
  ASSERT_THAT(ConfigurationImpl::AddPrimitiveWrapper(
                  std::make_unique<PublicKeyVerifyWrapper>(), config),
              IsOk());
  ASSERT_THAT(ConfigurationImpl::AddAsymmetricKeyManagers(
                  std::make_unique<TestOnlyPrivateKeyTypeManager>(),
                  std::make_unique<TestOnlyPublicKeyTypeManager>(), config),
              IsOk());

  absl::StatusOr<std::unique_ptr<KeysetHandle>> private_handle =
      KeysetHandle::GenerateNew(
          TestOnlyPrivateKeyTemplate(OutputPrefixType::RAW),
          KeyGenConfigGlobalRegistry());
  ASSERT_THAT(private_handle, IsOk());
  absl::StatusOr<std::unique_ptr<KeysetHandle>> public_handle =
      (*private_handle)->GetPublicKeysetHandle(KeyGenConfigGlobalRegistry());
  ASSERT_THAT(public_handle, IsOk());

  absl::StatusOr<std::unique_ptr<PublicKeySign>> sign =
      (*private_handle)->GetPrimitive<PublicKeySign>(config);
  ASSERT_THAT(sign, IsOk());
  absl::StatusOr<std::unique_ptr<PublicKeyVerify>> verify =
      (*public_handle)->GetPrimitive<PublicKeyVerify>(config);
  ASSERT_THAT(verify, IsOk());
  absl::StatusOr<std::string> signature = (*sign)->Sign("data");
  ASSERT_THAT(signature, IsOk());
  EXPECT_THAT((*verify)->Verify(*signature, "data"), IsOk());
  EXPECT_THAT((*verify)->Verify(*signature, "other data"), Not(IsOk()));
}

TEST_F(TestOnlyPrivateKeyTypeManagerTest, CompatibleWithKeyClasses) {
  ASSERT_THAT(RegisterTestOnlyProtoSerialization(), IsOk());
  ASSERT_THAT(Registry::RegisterAsymmetricKeyManagers(
                  std::make_unique<TestOnlyPrivateKeyTypeManager>(),
                  std::make_unique<TestOnlyPublicKeyTypeManager>(),
                  /*new_key_allowed=*/true),
              IsOk());
  Configuration key_manager_config;
  ASSERT_THAT(ConfigurationImpl::AddPrimitiveWrapper(
                  std::make_unique<PublicKeySignWrapper>(), key_manager_config),
              IsOk());
  ASSERT_THAT(
      ConfigurationImpl::AddPrimitiveWrapper(
          std::make_unique<PublicKeyVerifyWrapper>(), key_manager_config),
      IsOk());
  ASSERT_THAT(
      ConfigurationImpl::AddAsymmetricKeyManagers(
          std::make_unique<TestOnlyPrivateKeyTypeManager>(),
          std::make_unique<TestOnlyPublicKeyTypeManager>(), key_manager_config),
      IsOk());
  Configuration key_class_config;
  ASSERT_THAT(ConfigurationImpl::AddPrimitiveWrapper(
                  std::make_unique<PublicKeySignWrapper>(), key_class_config),
              IsOk());
  ASSERT_THAT(ConfigurationImpl::AddPrimitiveWrapper(
                  std::make_unique<PublicKeyVerifyWrapper>(), key_class_config),
              IsOk());
  ASSERT_THAT(
      (ConfigurationImpl::AddPrimitiveGetter<PublicKeySign, TestOnlyPrivateKey>(
          NewTestOnlyPublicKeySign, key_class_config)),
      IsOk());
  ASSERT_THAT((ConfigurationImpl::AddPrimitiveGetter<PublicKeyVerify,
                                                     TestOnlyPublicKey>(
                  NewTestOnlyPublicKeyVerify, key_class_config)),
              IsOk());

  absl::StatusOr<std::unique_ptr<KeysetHandle>> private_handle =
      KeysetHandle::GenerateNew(
          TestOnlyPrivateKeyTemplate(OutputPrefixType::TINK),
          KeyGenConfigGlobalRegistry());
  ASSERT_THAT(private_handle, IsOk());
  absl::StatusOr<std::unique_ptr<KeysetHandle>> public_handle =
      (*private_handle)->GetPublicKeysetHandle(KeyGenConfigGlobalRegistry());
  ASSERT_THAT(public_handle, IsOk());

  const std::vector<std::pair<absl::string_view, const Configuration*>>
      configs = {{"key managers", &key_manager_config},
                 {"key classes", &key_class_config}};
  for (const auto& [sign_name, sign_config] : configs) {
    for (const auto& [verify_name, verify_config] : configs) {
      SCOPED_TRACE(
          absl::StrCat("sign with ", sign_name, ", verify with ", verify_name));
      absl::StatusOr<std::unique_ptr<PublicKeySign>> sign =
          (*private_handle)->GetPrimitive<PublicKeySign>(*sign_config);
      ASSERT_THAT(sign, IsOk());
      absl::StatusOr<std::unique_ptr<PublicKeyVerify>> verify =
          (*public_handle)->GetPrimitive<PublicKeyVerify>(*verify_config);
      ASSERT_THAT(verify, IsOk());
      absl::StatusOr<std::string> signature = (*sign)->Sign("data");
      ASSERT_THAT(signature, IsOk());
      EXPECT_THAT((*verify)->Verify(*signature, "data"), IsOk());
    }
  }
}

TEST(TestOnlyKeyManagersTest, DynamicCastAndTypeIndex) {
  TestOnlyKeyTypeManager symmetric_manager;
  TestOnlyPrivateKeyTypeManager private_manager;
  TestOnlyPublicKeyTypeManager public_manager;

  const KeyTypeManagerBase* symmetric_base = &symmetric_manager;
  const KeyTypeManagerBase* private_base = &private_manager;
  const KeyTypeManagerBase* public_base = &public_manager;

  EXPECT_THAT(GetTypeIndex(*symmetric_base),
              Eq(GetStaticTypeIndex<TestOnlyKeyTypeManager>()));
  EXPECT_THAT(GetTypeIndex(*private_base),
              Eq(GetStaticTypeIndex<TestOnlyPrivateKeyTypeManager>()));
  EXPECT_THAT(GetTypeIndex(*public_base),
              Eq(GetStaticTypeIndex<TestOnlyPublicKeyTypeManager>()));

  EXPECT_THAT(GetTypeIndex(*symmetric_base),
              Ne(GetStaticTypeIndex<KeyTypeManagerBase>()));
  EXPECT_THAT(GetTypeIndex(*private_base),
              Ne(GetStaticTypeIndex<KeyTypeManagerBase>()));
  EXPECT_THAT(GetTypeIndex(*public_base),
              Ne(GetStaticTypeIndex<KeyTypeManagerBase>()));

  EXPECT_THAT(DynamicCast<const KeyTypeManagerBase*>(symmetric_base),
              Eq(symmetric_base));
  EXPECT_THAT(DynamicCast<const TestOnlyKeyTypeManager*>(symmetric_base),
              Eq(&symmetric_manager));
  EXPECT_THAT(DynamicCast<const TestOnlyKeyTypeManager*>(private_base),
              IsNull());

  EXPECT_THAT(DynamicCast<const KeyTypeManagerBase*>(private_base),
              Eq(private_base));
  EXPECT_THAT(DynamicCast<const TestOnlyPrivateKeyTypeManager*>(private_base),
              Eq(&private_manager));
  EXPECT_THAT(DynamicCast<const TestOnlyPrivateKeyTypeManager*>(public_base),
              IsNull());

  EXPECT_THAT(DynamicCast<const KeyTypeManagerBase*>(public_base),
              Eq(public_base));
  EXPECT_THAT(DynamicCast<const TestOnlyPublicKeyTypeManager*>(public_base),
              Eq(&public_manager));
  EXPECT_THAT(DynamicCast<const TestOnlyPublicKeyTypeManager*>(symmetric_base),
              IsNull());
}

}  // namespace
}  // namespace internal
}  // namespace tink
}  // namespace crypto
