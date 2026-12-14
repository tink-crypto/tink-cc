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
///////////////////////////////////////////////////////////////////////////////

#include "tink/internal/key_type_info_store.h"

#include <cstdint>
#include <memory>
#include <optional>
#include <string>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/status/status.h"
#include "absl/status/status_matchers.h"
#include "absl/status/statusor.h"
#include "tink/aead.h"
#include "tink/aead/cord_aead.h"
#include "tink/core/key_manager_impl.h"
#include "tink/core/key_type_manager.h"
#include "tink/core/template_util.h"
#include "tink/input_stream.h"
#include "tink/internal/fips_utils.h"
#include "tink/internal/testing/test_only_key_managers.h"
#include "tink/key_manager.h"
#include "tink/public_key_sign.h"
#include "tink/public_key_verify.h"
#include "tink/rtti.h"
#include "tink/util/input_stream_util.h"
#include "tink/util/secret_data.h"
#include "tink/util/test_util.h"
#include "tink/util/validation.h"
#include "proto/aes_gcm.pb.h"
#include "proto/tink.pb.h"

namespace crypto {
namespace tink {
namespace internal {
namespace {

using ::absl_testing::IsOk;
using ::absl_testing::StatusIs;
using ::google::crypto::tink::AesGcmKey;
using ::google::crypto::tink::AesGcmKeyFormat;
using ::google::crypto::tink::KeyData;
using ::testing::AllOf;
using ::testing::HasSubstr;

// A KeyTypeManager for AES-GCM key protos that returns fake Aead and CordAead
// primitives, so that these tests do not depend on an AEAD implementation.
class FakeAeadKeyTypeManager
    : public KeyTypeManager<AesGcmKey, AesGcmKeyFormat, List<Aead, CordAead>> {
 public:
  class AeadFactory : public PrimitiveFactory<Aead> {
    absl::StatusOr<std::unique_ptr<Aead>> Create(
        const AesGcmKey& key) const override {
      return {
          std::make_unique<::crypto::tink::test::DummyAead>(key.key_value())};
    }
  };
  class CordAeadFactory : public PrimitiveFactory<CordAead> {
    absl::StatusOr<std::unique_ptr<CordAead>> Create(
        const AesGcmKey& key) const override {
      return {std::make_unique<::crypto::tink::test::DummyCordAead>(
          key.key_value())};
    }
  };

  FakeAeadKeyTypeManager()
      : KeyTypeManager(std::make_unique<AeadFactory>(),
                       std::make_unique<CordAeadFactory>()) {}

  uint32_t get_version() const override { return 0; }

  KeyData::KeyMaterialType key_material_type() const override {
    return KeyData::SYMMETRIC;
  }

  const std::string& get_key_type() const override { return key_type_; }

  absl::Status ValidateKey(const AesGcmKey& key) const override {
    return ValidateAesKeySize(key.key_value().size());
  }

  absl::Status ValidateKeyFormat(
      const AesGcmKeyFormat& key_format) const override {
    return ValidateAesKeySize(key_format.key_size());
  }

  absl::StatusOr<AesGcmKey> CreateKey(
      const AesGcmKeyFormat& key_format) const override {
    AesGcmKey key;
    key.set_version(get_version());
    key.set_key_value(std::string(key_format.key_size(), 'k'));
    return key;
  }

  absl::StatusOr<AesGcmKey> DeriveKey(
      const AesGcmKeyFormat& key_format,
      InputStream* input_stream) const override {
    absl::StatusOr<SecretData> randomness =
        ReadSecretBytesFromStream(key_format.key_size(), input_stream);
    if (!randomness.ok()) {
      return randomness.status();
    }
    AesGcmKey key;
    key.set_version(get_version());
    key.set_key_value(randomness->AsStringView());
    return key;
  }

  FipsCompatibility FipsStatus() const override {
    return FipsCompatibility::kRequiresBoringCrypto;
  }

 private:
  TINK_INTERNAL_RTTI_ADD_METHODS_DERIVED(KeyTypeManagerBase);
  TINK_INTERNAL_RTTI_SET_TYPE_ID(30028);

  const std::string key_type_ =
      "type.googleapis.com/google.crypto.tink.AesGcmKey";
};

TEST(KeyTypeInfoStoreTest, AddKeyTypeManager) {
  KeyTypeInfoStore store;
  ASSERT_THAT(
      store.AddKeyTypeManager(std::make_unique<FakeAeadKeyTypeManager>(),
                              /*new_key_allowed=*/true),
      IsOk());

  std::string type_url = FakeAeadKeyTypeManager().get_key_type();
  absl::StatusOr<KeyTypeInfoStore::Info *> info = store.Get(type_url);
  ASSERT_THAT(info, IsOk());
  EXPECT_EQ((*info)->new_key_allowed(), true);

  absl::StatusOr<const KeyManager<Aead> *> manager =
      (*info)->get_key_manager<Aead>(type_url);
  ASSERT_THAT(manager, IsOk());
  EXPECT_EQ((*manager)->get_key_type(), type_url);
}

TEST(KeyTypeInfoStoreTest, AddKeyTypeManagerNoBoringCrypto) {
  if (!IsFipsModeEnabled() || IsFipsEnabledInSsl()) {
    GTEST_SKIP()
        << "Only supported in FIPS-mode with BoringCrypto not available.";
  }
  KeyTypeInfoStore store;
  EXPECT_THAT(
      store.AddKeyTypeManager(std::make_unique<FakeAeadKeyTypeManager>(),
                              /*new_key_allowed=*/true),
      StatusIs(absl::StatusCode::kInternal));
}

TEST(KeyTypeInfoStoreTest, AddKeyTypeManagerAndChangeNewKeyAllowed) {
  KeyTypeInfoStore store;
  ASSERT_THAT(
      store.AddKeyTypeManager(std::make_unique<FakeAeadKeyTypeManager>(),
                              /*new_key_allowed=*/true),
      IsOk());

  std::string type_url = FakeAeadKeyTypeManager().get_key_type();
  absl::StatusOr<KeyTypeInfoStore::Info *> info = store.Get(type_url);
  ASSERT_THAT(info, IsOk());
  EXPECT_EQ((*info)->new_key_allowed(), true);

  // new_key_allowed true -> true is allowed.
  ASSERT_THAT(
      store.AddKeyTypeManager(std::make_unique<FakeAeadKeyTypeManager>(),
                              /*new_key_allowed=*/true),
      IsOk());
  info = store.Get(type_url);
  ASSERT_THAT(info, IsOk());
  EXPECT_EQ((*info)->new_key_allowed(), true);

  // new_key_allowed true -> false is allowed.
  ASSERT_THAT(
      store.AddKeyTypeManager(std::make_unique<FakeAeadKeyTypeManager>(),
                              /*new_key_allowed=*/false),
      IsOk());
  info = store.Get(type_url);
  ASSERT_THAT(info, IsOk());
  EXPECT_EQ((*info)->new_key_allowed(), false);

  // new_key_allowed false -> false is allowed.
  ASSERT_THAT(
      store.AddKeyTypeManager(std::make_unique<FakeAeadKeyTypeManager>(),
                              /*new_key_allowed=*/false),
      IsOk());
  info = store.Get(type_url);
  ASSERT_THAT(info, IsOk());
  EXPECT_EQ((*info)->new_key_allowed(), false);

  // new_key_allowed false -> true is not allowed.
  ASSERT_THAT(
      store.AddKeyTypeManager(std::make_unique<FakeAeadKeyTypeManager>(),
                              /*new_key_allowed=*/true),
      StatusIs(absl::StatusCode::kAlreadyExists));
}

TEST(KeyTypeInfoStoreTest, AddAsymmetricKeyTypeManagers) {
  KeyTypeInfoStore store;
  ASSERT_THAT(store.AddAsymmetricKeyTypeManagers(
                  std::make_unique<TestOnlyPrivateKeyTypeManager>(),
                  std::make_unique<TestOnlyPublicKeyTypeManager>(),
                  /*new_key_allowed=*/true),
              IsOk());

  {
    std::string private_type_url =
        TestOnlyPrivateKeyTypeManager().get_key_type();
    absl::StatusOr<KeyTypeInfoStore::Info *> info = store.Get(private_type_url);
    ASSERT_THAT(info, IsOk());

    absl::StatusOr<const KeyManager<PublicKeySign> *> manager =
        (*info)->get_key_manager<PublicKeySign>(private_type_url);
    ASSERT_THAT(manager, IsOk());
    EXPECT_EQ((*manager)->get_key_type(), private_type_url);
  }
  {
    std::string public_type_url = TestOnlyPublicKeyTypeManager().get_key_type();
    absl::StatusOr<KeyTypeInfoStore::Info *> info = store.Get(public_type_url);
    ASSERT_THAT(info, IsOk());

    absl::StatusOr<const KeyManager<PublicKeyVerify> *> manager =
        (*info)->get_key_manager<PublicKeyVerify>(public_type_url);
    ASSERT_THAT(manager, IsOk());
    EXPECT_EQ((*manager)->get_key_type(), public_type_url);
  }
}

TEST(KeyTypeInfoStoreTest, AddAsymmetricKeyTypeManagersAlreadyExists) {
  {
    KeyTypeInfoStore store;
    ASSERT_THAT(store.AddKeyTypeManager(
                    std::make_unique<TestOnlyPrivateKeyTypeManager>(),
                    /*new_key_allowed=*/true),
                IsOk());
    EXPECT_THAT(store.AddAsymmetricKeyTypeManagers(
                    std::make_unique<TestOnlyPrivateKeyTypeManager>(),
                    std::make_unique<TestOnlyPublicKeyTypeManager>(),
                    /*new_key_allowed=*/true),
                StatusIs(absl::StatusCode::kInvalidArgument));
  }
  {
    KeyTypeInfoStore store;
    ASSERT_THAT(store.AddKeyTypeManager(
                    std::make_unique<TestOnlyPublicKeyTypeManager>(),
                    /*new_key_allowed=*/true),
                IsOk());
    EXPECT_THAT(store.AddAsymmetricKeyTypeManagers(
                    std::make_unique<TestOnlyPrivateKeyTypeManager>(),
                    std::make_unique<TestOnlyPublicKeyTypeManager>(),
                    /*new_key_allowed=*/true),
                StatusIs(absl::StatusCode::kInvalidArgument));
  }
  {
    KeyTypeInfoStore store;
    EXPECT_THAT(store.AddAsymmetricKeyTypeManagers(
                    std::make_unique<TestOnlyPrivateKeyTypeManager>(),
                    std::make_unique<TestOnlyPublicKeyTypeManager>(),
                    /*new_key_allowed=*/true),
                IsOk());
    EXPECT_THAT(store.AddAsymmetricKeyTypeManagers(
                    std::make_unique<TestOnlyPrivateKeyTypeManager>(),
                    std::make_unique<TestOnlyPublicKeyTypeManager>(),
                    /*new_key_allowed=*/true),
                IsOk());
  }
}

class OtherTestOnlyPublicKeyTypeManager : public TestOnlyPublicKeyTypeManager {
 public:
  const std::string& get_key_type() const override { return key_type_; }

 private:
  TINK_INTERNAL_RTTI_ADD_METHODS_DERIVED(TestOnlyPublicKeyTypeManager);
  TINK_INTERNAL_RTTI_SET_TYPE_ID(30078);

  const std::string key_type_ =
      "type.googleapis.com/google.crypto.tink.OtherTestOnlyPublicKey";
};

TEST(KeyTypeInfoStoreTest,
     AddAsymmetricKeyTypeManagersWithDifferentPublicManagerFails) {
  KeyTypeInfoStore store;
  ASSERT_THAT(store.AddAsymmetricKeyTypeManagers(
                  std::make_unique<TestOnlyPrivateKeyTypeManager>(),
                  std::make_unique<TestOnlyPublicKeyTypeManager>(),
                  /*new_key_allowed=*/true),
              IsOk());
  ASSERT_THAT(store.AddKeyTypeManager(
                  std::make_unique<OtherTestOnlyPublicKeyTypeManager>(),
                  /*new_key_allowed=*/true),
              IsOk());

  EXPECT_THAT(
      store.AddAsymmetricKeyTypeManagers(
          std::make_unique<TestOnlyPrivateKeyTypeManager>(),
          std::make_unique<OtherTestOnlyPublicKeyTypeManager>(),
          /*new_key_allowed=*/false),
      StatusIs(absl::StatusCode::kInvalidArgument,
               AllOf(HasSubstr("is already registered with"),
                     HasSubstr("cannot be re-registered with"))));

  // Verify the failed re-registration did not change `new_key_allowed`.
  absl::StatusOr<KeyTypeInfoStore::Info*> private_info =
      store.Get(TestOnlyPrivateKeyTypeManager().get_key_type());
  ASSERT_THAT(private_info, IsOk());
  EXPECT_EQ((*private_info)->new_key_allowed(), true);
}

TEST(KeyTypeInfoStoreTest, AddAsymmetricKeyTypeManagersAndChangeNewKeyAllowed) {
  KeyTypeInfoStore store;
  ASSERT_THAT(store.AddAsymmetricKeyTypeManagers(
                  std::make_unique<TestOnlyPrivateKeyTypeManager>(),
                  std::make_unique<TestOnlyPublicKeyTypeManager>(),
                  /*new_key_allowed=*/true),
              IsOk());

  std::string private_type_url = TestOnlyPrivateKeyTypeManager().get_key_type();
  std::string public_type_url = TestOnlyPublicKeyTypeManager().get_key_type();

  absl::StatusOr<KeyTypeInfoStore::Info *> private_info =
      store.Get(private_type_url);
  ASSERT_THAT(private_info, IsOk());
  EXPECT_EQ((*private_info)->new_key_allowed(), true);
  absl::StatusOr<KeyTypeInfoStore::Info *> public_info =
      store.Get(public_type_url);
  ASSERT_THAT(public_info, IsOk());
  EXPECT_EQ((*public_info)->new_key_allowed(), true);

  // new_key_allowed true -> true is allowed.
  ASSERT_THAT(store.AddAsymmetricKeyTypeManagers(
                  std::make_unique<TestOnlyPrivateKeyTypeManager>(),
                  std::make_unique<TestOnlyPublicKeyTypeManager>(),
                  /*new_key_allowed=*/true),
              IsOk());
  private_info = store.Get(private_type_url);
  ASSERT_THAT(private_info, IsOk());
  EXPECT_EQ((*private_info)->new_key_allowed(), true);
  public_info = store.Get(public_type_url);
  ASSERT_THAT(public_info, IsOk());
  EXPECT_EQ((*public_info)->new_key_allowed(), true);

  // new_key_allowed true -> false is allowed.
  ASSERT_THAT(store.AddAsymmetricKeyTypeManagers(
                  std::make_unique<TestOnlyPrivateKeyTypeManager>(),
                  std::make_unique<TestOnlyPublicKeyTypeManager>(),
                  /*new_key_allowed=*/false),
              IsOk());
  private_info = store.Get(private_type_url);
  ASSERT_THAT(private_info, IsOk());
  EXPECT_EQ((*private_info)->new_key_allowed(), false);
  public_info = store.Get(public_type_url);
  ASSERT_THAT(public_info, IsOk());
  EXPECT_EQ((*public_info)->new_key_allowed(), true);

  // new_key_allowed false -> false is allowed.
  ASSERT_THAT(store.AddAsymmetricKeyTypeManagers(
                  std::make_unique<TestOnlyPrivateKeyTypeManager>(),
                  std::make_unique<TestOnlyPublicKeyTypeManager>(),
                  /*new_key_allowed=*/false),
              IsOk());
  private_info = store.Get(private_type_url);
  ASSERT_THAT(private_info, IsOk());
  EXPECT_EQ((*private_info)->new_key_allowed(), false);
  public_info = store.Get(public_type_url);
  ASSERT_THAT(public_info, IsOk());
  EXPECT_EQ((*public_info)->new_key_allowed(), true);

  // new_key_allowed false -> true is not allowed.
  ASSERT_THAT(store.AddAsymmetricKeyTypeManagers(
                  std::make_unique<TestOnlyPrivateKeyTypeManager>(),
                  std::make_unique<TestOnlyPublicKeyTypeManager>(),
                  /*new_key_allowed=*/true),
              StatusIs(absl::StatusCode::kAlreadyExists));
}

TEST(KeyTypeInfoStoreTest, AddKeyManager) {
  KeyTypeInfoStore store;
  FakeAeadKeyTypeManager manager;
  ASSERT_THAT(store.AddKeyManager(MakeKeyManager<Aead>(&manager),
                                  /*new_key_allowed=*/true),
              IsOk());

  std::string type_url = manager.get_key_type();
  absl::StatusOr<KeyTypeInfoStore::Info *> info = store.Get(type_url);
  ASSERT_THAT(info, IsOk());

  absl::StatusOr<const KeyManager<Aead> *> got_manager =
      (*info)->get_key_manager<Aead>(type_url);
  ASSERT_THAT(got_manager, IsOk());
  EXPECT_EQ((*got_manager)->get_key_type(), type_url);
}

TEST(KeyTypeInfoStoreTest, AddKeyManagerAndChangeNewKeyAllowed) {
  KeyTypeInfoStore store;
  FakeAeadKeyTypeManager manager;
  ASSERT_THAT(store.AddKeyManager(MakeKeyManager<Aead>(&manager),
                                  /*new_key_allowed=*/true),
              IsOk());

  std::string type_url = manager.get_key_type();
  absl::StatusOr<KeyTypeInfoStore::Info *> info = store.Get(type_url);
  ASSERT_THAT(info, IsOk());
  EXPECT_EQ((*info)->new_key_allowed(), true);

  // new_key_allowed true -> true is allowed.
  ASSERT_THAT(store.AddKeyManager(MakeKeyManager<Aead>(&manager),
                                  /*new_key_allowed=*/true),
              IsOk());
  info = store.Get(type_url);
  ASSERT_THAT(info, IsOk());
  EXPECT_EQ((*info)->new_key_allowed(), true);

  // new_key_allowed true -> false is allowed.
  ASSERT_THAT(store.AddKeyManager(MakeKeyManager<Aead>(&manager),
                                  /*new_key_allowed=*/false),
              IsOk());
  info = store.Get(type_url);
  ASSERT_THAT(info, IsOk());
  EXPECT_EQ((*info)->new_key_allowed(), false);

  // new_key_allowed false -> false is allowed.
  ASSERT_THAT(store.AddKeyManager(MakeKeyManager<Aead>(&manager),
                                  /*new_key_allowed=*/false),
              IsOk());
  info = store.Get(type_url);
  ASSERT_THAT(info, IsOk());
  EXPECT_EQ((*info)->new_key_allowed(), false);

  // new_key_allowed false -> true is not allowed.
  ASSERT_THAT(store.AddKeyManager(MakeKeyManager<Aead>(&manager),
                                  /*new_key_allowed=*/true),
              StatusIs(absl::StatusCode::kAlreadyExists));
}

TEST(KeyTypeInfoStoreTest, Get) {
  KeyTypeInfoStore store;
  ASSERT_THAT(
      store.AddKeyTypeManager(std::make_unique<FakeAeadKeyTypeManager>(),
                              /*new_key_allowed=*/true),
      IsOk());
  absl::StatusOr<KeyTypeInfoStore::Info*> info =
      store.Get(FakeAeadKeyTypeManager().get_key_type());
  EXPECT_THAT(info, IsOk());

  EXPECT_THAT(store.Get("nonexistent.type.url").status(),
              StatusIs(absl::StatusCode::kNotFound));
}

TEST(KeyTypeInfoStoreTest, IsEmpty) {
  KeyTypeInfoStore store;
  EXPECT_EQ(store.IsEmpty(), true);

  ASSERT_THAT(
      store.AddKeyTypeManager(std::make_unique<FakeAeadKeyTypeManager>(),
                              /*new_key_allowed=*/true),
      IsOk());
  EXPECT_THAT(store.IsEmpty(), false);
}

TEST(KeyTypeInfoStoreInfoTest, KeyTypeManager) {
  KeyTypeInfoStore::Info info(
      std::make_unique<FakeAeadKeyTypeManager>().release(),
      /*new_key_allowed=*/false);

  EXPECT_EQ(info.key_manager_type_index(),
            GetStaticTypeIndex<FakeAeadKeyTypeManager>());
  EXPECT_EQ(info.public_key_type_manager_type_index(), std::nullopt);

  EXPECT_EQ(info.new_key_allowed(), false);
  info.set_new_key_allowed(true);
  EXPECT_EQ(info.new_key_allowed(), true);

  std::string type_url = FakeAeadKeyTypeManager().get_key_type();
  absl::StatusOr<const KeyManager<Aead> *> aead_manager =
      info.get_key_manager<Aead>(type_url);
  ASSERT_THAT(aead_manager, IsOk());
  EXPECT_EQ((*aead_manager)->DoesSupport(type_url), true);
  absl::StatusOr<const KeyManager<CordAead> *> cord_aead_manager =
      info.get_key_manager<CordAead>(type_url);
  ASSERT_THAT(aead_manager, IsOk());
  EXPECT_EQ((*aead_manager)->DoesSupport(type_url), true);

  AesGcmKeyFormat format;
  format.set_key_size(32);
  EXPECT_THAT(info.key_factory().NewKeyData(format.SerializeAsString()),
              IsOk());

  EXPECT_EQ((bool)info.key_deriver(), true);
}

TEST(KeyTypeInfoStoreInfoTest, AsymmetricKeyTypeManagers) {
  KeyTypeInfoStore::Info info(
      std::make_unique<TestOnlyPrivateKeyTypeManager>().release(),
      std::make_unique<TestOnlyPublicKeyTypeManager>().get(),
      /*new_key_allowed=*/false);

  EXPECT_EQ(info.key_manager_type_index(),
            GetStaticTypeIndex<TestOnlyPrivateKeyTypeManager>());
  EXPECT_EQ(info.public_key_type_manager_type_index(),
            GetStaticTypeIndex<TestOnlyPublicKeyTypeManager>());

  EXPECT_EQ(info.new_key_allowed(), false);
  info.set_new_key_allowed(true);
  EXPECT_EQ(info.new_key_allowed(), true);

  std::string type_url = TestOnlyPrivateKeyTypeManager().get_key_type();
  absl::StatusOr<const KeyManager<PublicKeySign> *> manager =
      info.get_key_manager<PublicKeySign>(type_url);
  ASSERT_THAT(manager, IsOk());
  EXPECT_EQ((*manager)->DoesSupport(type_url), true);

  EXPECT_THAT(
      info.key_factory().NewKeyData(TestOnlyPrivateKeyTemplate().value()),
      IsOk());

  EXPECT_EQ((bool)info.key_deriver(), true);
}

TEST(KeyTypeInfoStoreInfoTest, KeyManager) {
  FakeAeadKeyTypeManager key_type_manager;
  std::unique_ptr<KeyManager<Aead>> manager =
      MakeKeyManager<Aead>(&key_type_manager);
  TypeIndex type_index = GetTypeIndex(*manager);
  KeyTypeInfoStore::Info info(manager.release(),
                              /*new_key_allowed=*/false);

  EXPECT_EQ(info.key_manager_type_index(), type_index);
  EXPECT_EQ(info.public_key_type_manager_type_index(), std::nullopt);

  EXPECT_EQ(info.new_key_allowed(), false);
  info.set_new_key_allowed(true);
  EXPECT_EQ(info.new_key_allowed(), true);

  std::string type_url = FakeAeadKeyTypeManager().get_key_type();
  absl::StatusOr<const KeyManager<Aead> *> got_manager =
      info.get_key_manager<Aead>(type_url);
  ASSERT_THAT(got_manager, IsOk());
  EXPECT_EQ((*got_manager)->DoesSupport(type_url), true);
  // Inserted KeyManager only supports Aead, not CordAead.
  EXPECT_THAT(info.get_key_manager<CordAead>(type_url).status(),
              StatusIs(absl::StatusCode::kInvalidArgument));

  AesGcmKeyFormat format;
  format.set_key_size(32);
  EXPECT_THAT(info.key_factory().NewKeyData(format.SerializeAsString()),
              IsOk());

  EXPECT_EQ((bool)info.key_deriver(), false);
}

TEST(KeyTypeInfoStoreInfoTest, GetPrimitive) {
  KeyTypeInfoStore::Info info(
      std::make_unique<FakeAeadKeyTypeManager>().release(),
      /*new_key_allowed=*/false);

  AesGcmKeyFormat format;
  format.set_key_size(32);
  absl::StatusOr<std::unique_ptr<KeyData>> key_data =
      info.key_factory().NewKeyData(format.SerializeAsString());
  ASSERT_THAT(key_data, IsOk());

  absl::StatusOr<std::unique_ptr<Aead>> aead =
      info.GetPrimitive<Aead>(**key_data);
  ASSERT_THAT(aead, IsOk());
  absl::StatusOr<std::string> ciphertext = (*aead)->Encrypt("plaintext", "ad");
  ASSERT_THAT(ciphertext, IsOk());
  EXPECT_THAT((*aead)->Decrypt(*ciphertext, "ad"), IsOk());
}

TEST(KeyTypeInfoStoreTest, TryGetMissingReturnsNullptr) {
  KeyTypeInfoStore store;
  EXPECT_EQ(store.TryGet(FakeAeadKeyTypeManager().get_key_type()), nullptr);

  ASSERT_THAT(
      store.AddKeyTypeManager(std::make_unique<FakeAeadKeyTypeManager>(),
                              /*new_key_allowed=*/true),
      IsOk());
  EXPECT_EQ(store.TryGet("nonexistent.type.url"), nullptr);
}

TEST(KeyTypeInfoStoreTest, TryGetRegisteredReturnsInfo) {
  KeyTypeInfoStore store;
  std::string type_url = FakeAeadKeyTypeManager().get_key_type();
  ASSERT_THAT(
      store.AddKeyTypeManager(std::make_unique<FakeAeadKeyTypeManager>(),
                              /*new_key_allowed=*/true),
      IsOk());

  KeyTypeInfoStore::Info* info = store.TryGet(type_url);
  ASSERT_NE(info, nullptr);
  EXPECT_TRUE(info->new_key_allowed());
}

}  // namespace
}  // namespace internal
}  // namespace tink
}  // namespace crypto
