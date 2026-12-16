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

#include "tink/internal/configuration_impl.h"

#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <utility>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/status/status.h"
#include "absl/status/status_matchers.h"
#include "absl/status/statusor.h"
#include "absl/strings/string_view.h"
#include "tink/cleartext_keyset_handle.h"
#include "tink/configuration.h"
#include "tink/core/key_manager_impl.h"
#include "tink/core/key_type_manager.h"
#include "tink/core/private_key_type_manager.h"
#include "tink/core/template_util.h"
#include "tink/input_stream.h"
#include "tink/insecure_secret_key_access.h"
#include "tink/internal/key_type_info_store.h"
#include "tink/internal/keyset_wrapper.h"
#include "tink/internal/keyset_wrapper_store.h"
#include "tink/internal/primitive_mode.h"
#include "tink/internal/primitive_set.h"
#include "tink/internal/proto_key_serialization.h"
#include "tink/internal/proto_parameters_serialization.h"
#include "tink/internal/serialization.h"
#include "tink/internal/serialization_registry.h"
#include "tink/internal/testing/test_only_key.h"
#include "tink/key_manager.h"
#include "tink/keyset_handle.h"
#include "tink/partial_key_access.h"
#include "tink/primitive_wrapper.h"
#include "tink/public_key_sign.h"
#include "tink/public_key_verify.h"
#include "tink/registry.h"
#include "tink/restricted_data.h"
#include "tink/rtti.h"
#include "tink/subtle/random.h"
#include "tink/util/test_util.h"
#include "proto/aes_gcm.pb.h"
#include "proto/rsa_ssa_pss.pb.h"
#include "proto/test_only_key.pb.h"
#include "proto/tink.pb.h"

namespace crypto {
namespace tink {
namespace internal {
namespace {

using ::absl_testing::IsOk;
using ::absl_testing::IsOkAndHolds;
using ::absl_testing::StatusIs;
using ::google::crypto::tink::AesGcmKeyFormat;
using ::google::crypto::tink::KeyData;
using ::google::crypto::tink::Keyset;
using ::google::crypto::tink::KeyStatusType;
using ::google::crypto::tink::OutputPrefixType;
using ::google::crypto::tink::RsaSsaPssKeyFormat;
using ::google::crypto::tink::RsaSsaPssParams;
using ::google::crypto::tink::RsaSsaPssPrivateKey;
using ::google::crypto::tink::RsaSsaPssPublicKey;
using ::testing::Eq;
using ::testing::HasSubstr;
using ::testing::IsNull;
using ::testing::NotNull;
using ::testing::Pointee;

class FakePrimitive {
 public:
  explicit FakePrimitive(absl::string_view s) : s_(s) {}
  std::string get() { return s_; }

 private:
  TINK_INTERNAL_RTTI_SET_TYPE_ID(30037);

  std::string s_;
};

class FakePrimitive2 {
 public:
  explicit FakePrimitive2(absl::string_view s) : s_(s) {}
  std::string get() { return s_ + "2"; }

 private:
  TINK_INTERNAL_RTTI_SET_TYPE_ID(30038);

  std::string s_;
};

// Transforms AesGcmKey into FakePrimitive.
class FakeKeyTypeManager
    : public KeyTypeManager<google::crypto::tink::AesGcmKey, AesGcmKeyFormat,
                            List<FakePrimitive>> {
 public:
  class FakePrimitiveFactory : public PrimitiveFactory<FakePrimitive> {
   public:
    absl::StatusOr<std::unique_ptr<FakePrimitive>> Create(
        const google::crypto::tink::AesGcmKey& key) const override {
      return std::make_unique<FakePrimitive>(key.key_value());
    }
  };

  FakeKeyTypeManager()
      : FakeKeyTypeManager(std::make_unique<FakePrimitiveFactory>()) {}

  explicit FakeKeyTypeManager(
      std::unique_ptr<PrimitiveFactory<FakePrimitive>> factory)
      : KeyTypeManager(std::move(factory)) {}

  KeyData::KeyMaterialType key_material_type() const override {
    return KeyData::SYMMETRIC;
  }

  uint32_t get_version() const override { return 0; }

  const std::string& get_key_type() const override { return key_type_; }

  absl::Status ValidateKey(
      const google::crypto::tink::AesGcmKey& key) const override {
    return absl::OkStatus();
  }

  absl::Status ValidateKeyFormat(
      const AesGcmKeyFormat& key_format) const override {
    return absl::OkStatus();
  }

  absl::StatusOr<google::crypto::tink::AesGcmKey> CreateKey(
      const AesGcmKeyFormat& key_format) const override {
    return google::crypto::tink::AesGcmKey();
  }

  absl::StatusOr<google::crypto::tink::AesGcmKey> DeriveKey(
      const AesGcmKeyFormat& key_format,
      InputStream* input_stream) const override {
    return google::crypto::tink::AesGcmKey();
  }

 private:
  TINK_INTERNAL_RTTI_ADD_METHODS_DERIVED(KeyTypeManagerBase);
  TINK_INTERNAL_RTTI_SET_TYPE_ID(30039);

  const std::string key_type_ =
      "type.googleapis.com/google.crypto.tink.AesGcmKey";
};

using FakePrimitiveWrapperBase =
    PrimitiveWrapper<FakePrimitive, FakePrimitive>;

// Transforms FakePrimitive into FakePrimitive.
class FakePrimitiveWrapper : public FakePrimitiveWrapperBase {
 public:
  absl::StatusOr<std::unique_ptr<FakePrimitive>> Wrap(
      std::unique_ptr<PrimitiveSet<FakePrimitive>> primitive_set)
      const override {
    const auto* primary = primitive_set->get_primary();
    if (primary == nullptr || !primary->has_primitive()) {
      return absl::Status(absl::StatusCode::kInvalidArgument,
                          "Primary entry has no primitive.");
    }
    return std::make_unique<FakePrimitive>(primary->get_primitive().get());
  }

 private:
  TINK_INTERNAL_RTTI_ADD_METHODS_DERIVED(FakePrimitiveWrapperBase);
  TINK_INTERNAL_RTTI_SET_TYPE_ID(30040);
};

using FakePrimitiveWrapper2Base =
    PrimitiveWrapper<FakePrimitive2, FakePrimitive>;

// Transforms FakePrimitive2 into FakePrimitive.
class FakePrimitiveWrapper2 : public FakePrimitiveWrapper2Base {
 public:
  absl::StatusOr<std::unique_ptr<FakePrimitive>> Wrap(
      std::unique_ptr<PrimitiveSet<FakePrimitive2>> primitive_set)
      const override {
    const auto* primary = primitive_set->get_primary();
    if (primary == nullptr || !primary->has_primitive()) {
      return absl::Status(absl::StatusCode::kInvalidArgument,
                          "Primary entry has no primitive.");
    }
    return std::make_unique<FakePrimitive>(primary->get_primitive().get());
  }

 private:
  TINK_INTERNAL_RTTI_ADD_METHODS_DERIVED(FakePrimitiveWrapper2Base);
  TINK_INTERNAL_RTTI_SET_TYPE_ID(30041);
};

std::function<absl::StatusOr<std::unique_ptr<FakePrimitive>>(
    const TestOnlySymmetricKey& key)>
FakePrimitiveGetterFromKey() {
  return [](const TestOnlySymmetricKey& key) {
    return std::make_unique<FakePrimitive>("primitive from key");
  };
}

std::string AddAesGcmKeyToKeyset(Keyset& keyset, uint32_t key_id,
                                 OutputPrefixType output_prefix_type,
                                 KeyStatusType key_status_type) {
  google::crypto::tink::AesGcmKey key;
  key.set_version(0);
  key.set_key_value(subtle::Random::GetRandomBytes(16));
  KeyData key_data;
  key_data.set_value(key.SerializeAsString());
  key_data.set_type_url("type.googleapis.com/google.crypto.tink.AesGcmKey");
  test::AddKeyData(key_data, key_id, output_prefix_type, key_status_type,
                   &keyset);
  return std::string(key.key_value());
}

void AddTestOnlyKeyToKeyset(Keyset& keyset, uint32_t key_id,
                            OutputPrefixType output_prefix_type,
                            KeyStatusType key_status_type) {
  google::crypto::tink::TestOnlyKey key;
  key.set_version(0);
  key.set_key_value(subtle::Random::GetRandomBytes(kTestOnlyKeySizeInBytes));
  KeyData key_data;
  key_data.set_value(key.SerializeAsString());
  key_data.set_type_url(kTestOnlyKeyTypeUrl);
  key_data.set_key_material_type(KeyData::SYMMETRIC);
  test::AddKeyData(key_data, key_id, output_prefix_type, key_status_type,
                   &keyset);
}

TEST(ConfigurationImplTest, AddPrimitiveWrapper) {
  Configuration config;
  EXPECT_THAT((ConfigurationImpl::AddPrimitiveWrapper(
                  std::make_unique<FakePrimitiveWrapper>(), config)),
              IsOk());
}

TEST(ConfigurationImplTest, AddKeyTypeManager) {
  Configuration config;
  EXPECT_THAT(ConfigurationImpl::AddKeyTypeManager(
                  std::make_unique<FakeKeyTypeManager>(), config),
              IsOk());
}

TEST(ConfigurationImplTest, AddLegacyKeyManager) {
  Configuration config;
  FakeKeyTypeManager manager;
  EXPECT_THAT(ConfigurationImpl::AddLegacyKeyManager(
                  MakeKeyManager<FakePrimitive>(&manager), config),
              IsOk());
}

TEST(ConfigurationImplTest, AddPrimitiveGetter) {
  Configuration config;
  EXPECT_THAT((ConfigurationImpl::AddPrimitiveGetter<FakePrimitive,
                                                     TestOnlySymmetricKey>(
                  FakePrimitiveGetterFromKey(), config)),
              IsOk());
}

TEST(ConfigurationImplTest, AddPrimitiveGetterForSameTupleTwiceFails) {
  Configuration config;
  EXPECT_THAT((ConfigurationImpl::AddPrimitiveGetter<FakePrimitive,
                                                     TestOnlySymmetricKey>(
                  FakePrimitiveGetterFromKey(), config)),
              IsOk());
  EXPECT_THAT((ConfigurationImpl::AddPrimitiveGetter<FakePrimitive,
                                                     TestOnlySymmetricKey>(
                  FakePrimitiveGetterFromKey(), config)),
              StatusIs(absl::StatusCode::kAlreadyExists));
}

TEST(ConfigurationImplTest, GetPrimitiveFromKey) {
  absl::StatusOr<TestOnlyParameters> params =
      TestOnlyParameters::Create(TestOnlyParameters::Variant::kTink);
  ASSERT_THAT(params, IsOk());
  absl::StatusOr<TestOnlySymmetricKey> key = TestOnlySymmetricKey::Create(
      *params, RestrictedData(16), /*id_requirement=*/13,
      GetPartialKeyAccess());
  ASSERT_THAT(key, IsOk());

  Configuration config;
  EXPECT_THAT(
      ConfigurationImpl::GetPrimitiveFromKey<FakePrimitive>(config, *key)
          .status(),
      StatusIs(absl::StatusCode::kNotFound));

  ASSERT_THAT((ConfigurationImpl::AddPrimitiveGetter<FakePrimitive,
                                                     TestOnlySymmetricKey>(
                  FakePrimitiveGetterFromKey(), config)),
              IsOk());

  absl::StatusOr<std::unique_ptr<FakePrimitive>> primitive =
      ConfigurationImpl::GetPrimitiveFromKey<FakePrimitive>(config, *key);
  ASSERT_THAT(primitive, IsOk());
  EXPECT_EQ((*primitive)->get(), "primitive from key");

  EXPECT_THAT(
      ConfigurationImpl::GetPrimitiveFromKey<FakePrimitive2>(config, *key)
          .status(),
      StatusIs(absl::StatusCode::kNotFound));

  ASSERT_THAT((ConfigurationImpl::AddPrimitiveGetter<FakePrimitive2,
                                                     TestOnlySymmetricKey>(
                  [](const TestOnlySymmetricKey&)
                      -> absl::StatusOr<std::unique_ptr<FakePrimitive2>> {
                    return absl::Status(absl::StatusCode::kInternal,
                                        "getter failed");
                  },
                  config)),
              IsOk());
  EXPECT_THAT(
      ConfigurationImpl::GetPrimitiveFromKey<FakePrimitive2>(config, *key)
          .status(),
      StatusIs(absl::StatusCode::kInternal));
}

TEST(ConfigurationImplTest, GetKeyTypeInfoStore) {
  Configuration config;
  ASSERT_THAT(ConfigurationImpl::AddKeyTypeManager(
                  std::make_unique<FakeKeyTypeManager>(), config),
              IsOk());

  EXPECT_THAT(ConfigurationImpl::GetKeyTypeInfoStore(config), IsOk());
}

TEST(ConfigurationImplTest, GetKeyTypeManager) {
  Configuration config;
  ASSERT_THAT(ConfigurationImpl::AddKeyTypeManager(
                  std::make_unique<FakeKeyTypeManager>(), config),
              IsOk());

  absl::StatusOr<const KeyTypeInfoStore*> store =
      ConfigurationImpl::GetKeyTypeInfoStore(config);
  ASSERT_THAT(store, IsOk());
  std::string type_url = FakeKeyTypeManager().get_key_type();
  absl::StatusOr<const KeyTypeInfoStore::Info*> info = (*store)->Get(type_url);
  ASSERT_THAT(info, IsOk());

  absl::StatusOr<const KeyManager<FakePrimitive>*> key_manager =
      (*info)->get_key_manager<FakePrimitive>(type_url);
  ASSERT_THAT(key_manager, IsOk());
  EXPECT_EQ((*key_manager)->get_key_type(), type_url);
}

TEST(ConfigurationImplTest, GetLegacyKeyManager) {
  Configuration config;
  FakeKeyTypeManager manager;
  ASSERT_THAT(ConfigurationImpl::AddLegacyKeyManager(
                  MakeKeyManager<FakePrimitive>(&manager), config),
              IsOk());

  absl::StatusOr<const KeyTypeInfoStore*> store =
      ConfigurationImpl::GetKeyTypeInfoStore(config);
  ASSERT_THAT(store, IsOk());
  std::string type_url = FakeKeyTypeManager().get_key_type();
  absl::StatusOr<const KeyTypeInfoStore::Info*> info = (*store)->Get(type_url);
  ASSERT_THAT(info, IsOk());

  absl::StatusOr<const KeyManager<FakePrimitive>*> key_manager =
      (*info)->get_key_manager<FakePrimitive>(type_url);
  ASSERT_THAT(key_manager, IsOk());
  EXPECT_EQ((*key_manager)->get_key_type(), type_url);
}

TEST(ConfigurationImplTest, GetMissingKeyManagerFails) {
  Configuration config;
  absl::StatusOr<const KeyTypeInfoStore*> store =
      ConfigurationImpl::GetKeyTypeInfoStore(config);
  ASSERT_THAT(store, IsOk());
  EXPECT_THAT((*store)->Get("i.do.not.exist").status(),
              StatusIs(absl::StatusCode::kNotFound));
}

TEST(ConfigurationImplTest, GetKeysetWrapperStoreAndWrap) {
  Configuration config;
  ASSERT_THAT((ConfigurationImpl::AddPrimitiveWrapper(
                  std::make_unique<FakePrimitiveWrapper>(), config)),
              IsOk());
  ASSERT_THAT(ConfigurationImpl::AddKeyTypeManager(
                  std::make_unique<FakeKeyTypeManager>(), config),
              IsOk());

  absl::StatusOr<const KeysetWrapperStore*> store =
      ConfigurationImpl::GetKeysetWrapperStore(config);
  ASSERT_THAT(store, IsOk());
  absl::StatusOr<const KeysetWrapper<FakePrimitive>*> wrapper =
      (*store)->Get<FakePrimitive>();
  ASSERT_THAT(wrapper, IsOk());

  Keyset keyset;
  std::string raw_key = AddAesGcmKeyToKeyset(
      keyset, /*key_id=*/13, OutputPrefixType::TINK, KeyStatusType::ENABLED);
  keyset.set_primary_key_id(13);

  absl::StatusOr<std::unique_ptr<FakePrimitive>> aead =
      (*wrapper)->Wrap(keyset, /*annotations=*/{});
  ASSERT_THAT(aead, IsOk());
  EXPECT_EQ((*aead)->get(), raw_key);
}

TEST(ConfigurationImplTest, GetKeysetWrapperStoreAndWrapFromKey) {
  ASSERT_THAT(RegisterTestOnlyProtoSerialization(), IsOk());

  Configuration config;
  ASSERT_THAT((ConfigurationImpl::AddPrimitiveWrapper(
                  std::make_unique<FakePrimitiveWrapper>(), config)),
              IsOk());
  ASSERT_THAT((ConfigurationImpl::AddPrimitiveGetter<FakePrimitive,
                                                     TestOnlySymmetricKey>(
                  FakePrimitiveGetterFromKey(), config)),
              IsOk());

  absl::StatusOr<const KeysetWrapperStore*> store =
      ConfigurationImpl::GetKeysetWrapperStore(config);
  ASSERT_THAT(store, IsOk());
  absl::StatusOr<const KeysetWrapper<FakePrimitive>*> wrapper =
      (*store)->Get<FakePrimitive>();
  ASSERT_THAT(wrapper, IsOk());

  Keyset keyset;
  AddTestOnlyKeyToKeyset(keyset, /*key_id=*/13, OutputPrefixType::TINK,
                         KeyStatusType::ENABLED);
  keyset.set_primary_key_id(13);

  absl::StatusOr<std::unique_ptr<FakePrimitive>> aead =
      (*wrapper)->Wrap(keyset, /*annotations=*/{});
  ASSERT_THAT(aead, IsOk());
  EXPECT_EQ((*aead)->get(), "primitive from key");
}

TEST(ConfigurationImplTest, KeysetWrapperWrapMissingKeyTypeInfoFails) {
  Configuration config;
  ASSERT_THAT(ConfigurationImpl::AddPrimitiveWrapper(
                  std::make_unique<FakePrimitiveWrapper>(), config),
              IsOk());

  absl::StatusOr<const KeysetWrapperStore*> store =
      ConfigurationImpl::GetKeysetWrapperStore(config);
  ASSERT_THAT(store, IsOk());
  absl::StatusOr<const KeysetWrapper<FakePrimitive>*> wrapper =
      (*store)->Get<FakePrimitive>();
  ASSERT_THAT(wrapper, IsOk());

  Keyset keyset;
  [[maybe_unused]] std::string raw_key = AddAesGcmKeyToKeyset(
      keyset, /*key_id=*/13, OutputPrefixType::TINK, KeyStatusType::ENABLED);
  keyset.set_primary_key_id(13);

  EXPECT_THAT((*wrapper)->Wrap(keyset, /*annotations=*/{}).status(),
              StatusIs(absl::StatusCode::kNotFound));
}

TEST(ConfigurationImplTest, KeysetWrapperWrapMissingKeyManagerFails) {
  Configuration config;
  // Transforms FakePrimitive2 to FakePrimitive.
  ASSERT_THAT((ConfigurationImpl::AddPrimitiveWrapper(
                  std::make_unique<FakePrimitiveWrapper2>(), config)),
              IsOk());
  // Transforms KeyData to FakePrimitive.
  ASSERT_THAT(ConfigurationImpl::AddKeyTypeManager(
                  std::make_unique<FakeKeyTypeManager>(), config),
              IsOk());

  // AesGcmKey KeyData -> FakePrimitive2 -> FakePrimitive is the success path,
  // but the AesGcmKey KeyData -> FakePrimitive2 transformation is not
  // registered.
  absl::StatusOr<const KeysetWrapperStore*> store =
      ConfigurationImpl::GetKeysetWrapperStore(config);
  ASSERT_THAT(store, IsOk());
  absl::StatusOr<const KeysetWrapper<FakePrimitive>*> wrapper =
      (*store)->Get<FakePrimitive>();
  ASSERT_THAT(wrapper, IsOk());

  Keyset keyset;
  [[maybe_unused]] std::string raw_key = AddAesGcmKeyToKeyset(
      keyset, /*key_id=*/13, OutputPrefixType::TINK, KeyStatusType::ENABLED);
  keyset.set_primary_key_id(13);

  // FakeKeyTypeManager cannot transform AesGcmKey KeyData -> FakePrimitive2.
  EXPECT_THAT((*wrapper)->Wrap(keyset, /*annotations=*/{}).status(),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

class FakeSignKeyManager
    : public PrivateKeyTypeManager<RsaSsaPssPrivateKey, RsaSsaPssKeyFormat,
                                   RsaSsaPssPublicKey, List<PublicKeySign>> {
 public:
  class PublicKeySignFactory : public PrimitiveFactory<PublicKeySign> {
   public:
    absl::StatusOr<std::unique_ptr<PublicKeySign>> Create(
        const RsaSsaPssPrivateKey& key) const override {
      return {std::make_unique<test::DummyPublicKeySign>("a public key sign")};
    }
  };

  explicit FakeSignKeyManager()
      : PrivateKeyTypeManager(std::make_unique<PublicKeySignFactory>()) {}

  KeyData::KeyMaterialType key_material_type() const override {
    return KeyData::ASYMMETRIC_PRIVATE;
  }

  uint32_t get_version() const override { return 0; }

  const std::string& get_key_type() const override { return key_type_; }

  absl::Status ValidateKey(const RsaSsaPssPrivateKey& key) const override {
    return absl::OkStatus();
  }

  absl::Status ValidateKeyFormat(
      const RsaSsaPssKeyFormat& key_format) const override {
    return absl::OkStatus();
  }

  absl::StatusOr<RsaSsaPssPrivateKey> CreateKey(
      const RsaSsaPssKeyFormat& key_format) const override {
    return RsaSsaPssPrivateKey();
  }

  absl::StatusOr<RsaSsaPssPrivateKey> DeriveKey(
      const RsaSsaPssKeyFormat& key_format,
      InputStream* input_stream) const override {
    return RsaSsaPssPrivateKey();
  }

  absl::StatusOr<RsaSsaPssPublicKey> GetPublicKey(
      const RsaSsaPssPrivateKey& private_key) const override {
    return private_key.public_key();
  }

 private:
  TINK_INTERNAL_RTTI_ADD_METHODS_DERIVED(KeyTypeManagerBase);
  TINK_INTERNAL_RTTI_SET_TYPE_ID(30042);

  const std::string key_type_ = "some.sign.key.type";
};

class FakeVerifyKeyManager
    : public KeyTypeManager<RsaSsaPssPublicKey, void, List<PublicKeyVerify>> {
 public:
  class PublicKeyVerifyFactory : public PrimitiveFactory<PublicKeyVerify> {
   public:
    absl::StatusOr<std::unique_ptr<PublicKeyVerify>> Create(
        const RsaSsaPssPublicKey& key) const override {
      return {
          std::make_unique<test::DummyPublicKeyVerify>("a public key verify")};
    }
  };

  explicit FakeVerifyKeyManager()
      : KeyTypeManager(std::make_unique<PublicKeyVerifyFactory>()) {}

  KeyData::KeyMaterialType key_material_type() const override {
    return KeyData::ASYMMETRIC_PUBLIC;
  }

  uint32_t get_version() const override { return 0; }

  const std::string& get_key_type() const override { return key_type_; }

  absl::Status ValidateKey(const RsaSsaPssPublicKey& key) const override {
    return absl::OkStatus();
  }

  absl::Status ValidateParams(const RsaSsaPssParams& params) const {
    return absl::OkStatus();
  }

 private:
  TINK_INTERNAL_RTTI_ADD_METHODS_DERIVED(KeyTypeManagerBase);
  TINK_INTERNAL_RTTI_SET_TYPE_ID(30043);

  const std::string key_type_ = "some.verify.key.type";
};

TEST(ConfigurationImplTest, AddAsymmetricKeyManagers) {
  Configuration config;
  EXPECT_THAT(ConfigurationImpl::AddAsymmetricKeyManagers(
                  std::make_unique<FakeSignKeyManager>(),
                  std::make_unique<FakeVerifyKeyManager>(), config),
              IsOk());
}

TEST(ConfigurationImplTest, GetAsymmetricKeyManagers) {
  Configuration config;
  ASSERT_THAT(ConfigurationImpl::AddAsymmetricKeyManagers(
                  std::make_unique<FakeSignKeyManager>(),
                  std::make_unique<FakeVerifyKeyManager>(), config),
              IsOk());

  {
    std::string type_url = FakeSignKeyManager().get_key_type();
    absl::StatusOr<const KeyTypeInfoStore*> store =
        ConfigurationImpl::GetKeyTypeInfoStore(config);
    ASSERT_THAT(store, IsOk());
    absl::StatusOr<const KeyTypeInfoStore::Info*> info =
        (*store)->Get(type_url);
    ASSERT_THAT(info, IsOk());

    absl::StatusOr<const KeyManager<PublicKeySign>*> key_manager =
        (*info)->get_key_manager<PublicKeySign>(type_url);
    ASSERT_THAT(key_manager, IsOk());
    EXPECT_EQ((*key_manager)->get_key_type(), type_url);
  }
  {
    std::string type_url = FakeVerifyKeyManager().get_key_type();
    absl::StatusOr<const KeyTypeInfoStore*> store =
        ConfigurationImpl::GetKeyTypeInfoStore(config);
    ASSERT_THAT(store, IsOk());
    absl::StatusOr<const KeyTypeInfoStore::Info*> info =
        (*store)->Get(type_url);
    ASSERT_THAT(info, IsOk());

    absl::StatusOr<const KeyManager<PublicKeyVerify>*> key_manager =
        (*info)->get_key_manager<PublicKeyVerify>(type_url);
    ASSERT_THAT(key_manager, IsOk());
    EXPECT_EQ((*key_manager)->get_key_type(), type_url);
  }
}

TEST(ConfigurationImplTest, GlobalRegistryMode) {
  Registry::Reset();
  Configuration config;
  ASSERT_THAT(ConfigurationImpl::SetGlobalRegistryMode(config), IsOk());
  EXPECT_TRUE(ConfigurationImpl::IsInGlobalRegistryMode(config));

  // Check that ConfigurationImpl functions return kFailedPrecondition.
  EXPECT_THAT(ConfigurationImpl::AddPrimitiveWrapper(
                  std::make_unique<FakePrimitiveWrapper>(), config),
              StatusIs(absl::StatusCode::kFailedPrecondition));
  EXPECT_THAT(ConfigurationImpl::AddKeyTypeManager(
                  std::make_unique<FakeKeyTypeManager>(), config),
              StatusIs(absl::StatusCode::kFailedPrecondition));
  EXPECT_THAT(ConfigurationImpl::AddAsymmetricKeyManagers(
                  std::make_unique<FakeSignKeyManager>(),
                  std::make_unique<FakeVerifyKeyManager>(), config),
              StatusIs(absl::StatusCode::kFailedPrecondition));
  EXPECT_THAT((ConfigurationImpl::AddPrimitiveGetter<FakePrimitive,
                                                     TestOnlySymmetricKey>(
                  FakePrimitiveGetterFromKey(), config)),
              StatusIs(absl::StatusCode::kFailedPrecondition));
  absl::StatusOr<TestOnlyParameters> params =
      TestOnlyParameters::Create(TestOnlyParameters::Variant::kNoPrefix);
  ASSERT_THAT(params, IsOk());
  absl::StatusOr<TestOnlySymmetricKey> key = TestOnlySymmetricKey::Create(
      *params, RestrictedData(16), /*id_requirement=*/std::nullopt,
      GetPartialKeyAccess());
  ASSERT_THAT(key, IsOk());
  EXPECT_THAT(
      ConfigurationImpl::GetPrimitiveFromKey<FakePrimitive>(config, *key)
          .status(),
      StatusIs(absl::StatusCode::kFailedPrecondition));
  FakeKeyTypeManager manager;
  EXPECT_THAT(ConfigurationImpl::AddLegacyKeyManager(
                  MakeKeyManager<FakePrimitive>(&manager), config),
              StatusIs(absl::StatusCode::kFailedPrecondition));
  EXPECT_THAT(ConfigurationImpl::GetKeyTypeInfoStore(config).status(),
              StatusIs(absl::StatusCode::kFailedPrecondition));
  EXPECT_THAT(ConfigurationImpl::GetKeysetWrapperStore(config).status(),
              StatusIs(absl::StatusCode::kFailedPrecondition));
  EXPECT_THAT(ConfigurationImpl::GetSerializationRegistry(config).status(),
              StatusIs(absl::StatusCode::kFailedPrecondition));
  const Configuration& const_config = config;
  EXPECT_THAT(
      ConfigurationImpl::GetSerializationRegistry(const_config).status(),
      StatusIs(absl::StatusCode::kFailedPrecondition));

  Keyset keyset;
  [[maybe_unused]] std::string raw_key = AddAesGcmKeyToKeyset(
      keyset, /*key_id=*/13, OutputPrefixType::TINK, KeyStatusType::ENABLED);
  keyset.set_primary_key_id(13);
  absl::StatusOr<KeysetHandle> raw_handle =
      CleartextKeysetHandle::GetKeysetHandleOrError(
          keyset, InsecureSecretKeyAccess::Get());
  ASSERT_THAT(raw_handle, IsOk());
  auto handle = std::make_unique<KeysetHandle>(std::move(*raw_handle));
  EXPECT_THAT(handle->GetPrimitive<FakePrimitive>(config).status(),
              StatusIs(absl::StatusCode::kNotFound));

  ASSERT_THAT(Registry::RegisterPrimitiveWrapper(
                  std::make_unique<FakePrimitiveWrapper>()),
              IsOk());
  ASSERT_THAT(
      Registry::RegisterKeyTypeManager(std::make_unique<FakeKeyTypeManager>(),
                                       /*new_key_allowed=*/true),
      IsOk());
  EXPECT_THAT(handle->GetPrimitive<FakePrimitive>(config), IsOk());
}

TEST(ConfigurationImplTest, GlobalRegistryModeWithNonEmptyConfigFails) {
  Configuration config;
  ASSERT_THAT(ConfigurationImpl::AddPrimitiveWrapper(
                  std::make_unique<FakePrimitiveWrapper>(), config),
              IsOk());
  EXPECT_THAT(ConfigurationImpl::SetGlobalRegistryMode(config),
              StatusIs(absl::StatusCode::kFailedPrecondition));
  EXPECT_FALSE(ConfigurationImpl::IsInGlobalRegistryMode(config));
}

TEST(ConfigurationImplTest, GetSerializationRegistry) {
  Configuration config;
  absl::StatusOr<SerializationRegistry*> registry =
      ConfigurationImpl::GetSerializationRegistry(config);
  ASSERT_THAT(registry, IsOk());
  EXPECT_TRUE((*registry)->IsEmpty());

  ASSERT_THAT(RegisterTestOnlyProtoSerializationWithRegistry(**registry),
              IsOk());
  EXPECT_FALSE((*registry)->IsEmpty());

  const Configuration& const_config = config;
  absl::StatusOr<const SerializationRegistry*> const_registry =
      ConfigurationImpl::GetSerializationRegistry(const_config);
  ASSERT_THAT(const_registry, IsOk());

  absl::StatusOr<TestOnlyParameters> params =
      TestOnlyParameters::Create(TestOnlyParameters::Variant::kTink);
  ASSERT_THAT(params, IsOk());
  absl::StatusOr<std::unique_ptr<Serialization>> serialized_params =
      (*const_registry)
          ->SerializeParameters<ProtoParametersSerialization>(*params);
  ASSERT_THAT(serialized_params, IsOk());
  EXPECT_THAT((*const_registry)->ParseParameters(**serialized_params),
              IsOkAndHolds(Pointee(Eq(*params))));

  absl::StatusOr<TestOnlySymmetricKey> key = TestOnlySymmetricKey::Create(
      *params,
      RestrictedData(std::string(kTestOnlyKeySizeInBytes, 'a'),
                     InsecureSecretKeyAccess::Get()),
      /*id_requirement=*/123, GetPartialKeyAccess());
  ASSERT_THAT(key, IsOk());
  absl::StatusOr<std::unique_ptr<Serialization>> serialized_key =
      (*const_registry)
          ->SerializeKey<ProtoKeySerialization>(*key,
                                                InsecureSecretKeyAccess::Get());
  ASSERT_THAT(serialized_key, IsOk());
  EXPECT_THAT((*const_registry)
                  ->ParseKey(**serialized_key, InsecureSecretKeyAccess::Get()),
              IsOkAndHolds(Pointee(Eq(*key))));
}

TEST(ConfigurationImplTest,
     GlobalRegistryModeWithNonEmptySerializationRegistryFails) {
  Configuration config;
  absl::StatusOr<SerializationRegistry*> registry =
      ConfigurationImpl::GetSerializationRegistry(config);
  ASSERT_THAT(registry, IsOk());
  ASSERT_THAT(RegisterTestOnlyProtoSerializationWithRegistry(**registry),
              IsOk());

  EXPECT_THAT(ConfigurationImpl::SetGlobalRegistryMode(config),
              StatusIs(absl::StatusCode::kFailedPrecondition));
  EXPECT_FALSE(ConfigurationImpl::IsInGlobalRegistryMode(config));
}

TEST(ConfigurationImplTest, GlobalRegistryModeWithPrimitiveGetterFails) {
  Configuration config;
  ASSERT_THAT((ConfigurationImpl::AddPrimitiveGetter<FakePrimitive,
                                                     TestOnlySymmetricKey>(
                  FakePrimitiveGetterFromKey(), config)),
              IsOk());

  EXPECT_THAT(ConfigurationImpl::SetGlobalRegistryMode(config),
              StatusIs(absl::StatusCode::kFailedPrecondition));
  EXPECT_FALSE(ConfigurationImpl::IsInGlobalRegistryMode(config));
}

class FakeFullPrimitiveWrapper
    : public PrimitiveWrapper<FakePrimitive, FakePrimitive> {
 public:
  absl::StatusOr<std::unique_ptr<FakePrimitive>> Wrap(
      std::unique_ptr<PrimitiveSet<FakePrimitive>> primitive_set)
      const override {
    const auto* primary = primitive_set->get_primary();
    if (primary == nullptr) {
      return absl::Status(absl::StatusCode::kInvalidArgument,
                          "Primary entry is missing.");
    }
    if (primary->has_full_primitive()) {
      return std::make_unique<FakePrimitive>(
          "full:" + primary->get_full_primitive().get());
    }
    if (!primary->has_primitive()) {
      return absl::Status(absl::StatusCode::kInvalidArgument,
                          "Primary entry has no primitive.");
    }
    return std::make_unique<FakePrimitive>("raw:" +
                                           primary->get_primitive().get());
  }
};

TEST(ConfigurationImplTest, AddPrimitiveWrapperDefaultsToLegacyOnly) {
  ASSERT_THAT(RegisterTestOnlyProtoSerialization(), IsOk());

  Keyset keyset;
  AddTestOnlyKeyToKeyset(keyset, /*key_id=*/13, OutputPrefixType::TINK,
                         KeyStatusType::ENABLED);
  keyset.set_primary_key_id(13);

  auto getter = [](const TestOnlySymmetricKey& key) {
    return std::make_unique<FakePrimitive>(key.GetOutputPrefix());
  };

  Configuration config;
  ASSERT_THAT(ConfigurationImpl::AddPrimitiveWrapper(
                  std::make_unique<FakeFullPrimitiveWrapper>(), config),
              IsOk());
  ASSERT_THAT(
      (ConfigurationImpl::AddPrimitiveGetter<FakePrimitive,
                                             TestOnlySymmetricKey>(getter,
                                                                   config)),
      IsOk());
  absl::StatusOr<const KeysetWrapperStore*> store =
      ConfigurationImpl::GetKeysetWrapperStore(config);
  ASSERT_THAT(store, IsOk());
  absl::StatusOr<const KeysetWrapper<FakePrimitive>*> wrapper =
      (*store)->Get<FakePrimitive>();
  ASSERT_THAT(wrapper, IsOk());
  absl::StatusOr<std::unique_ptr<FakePrimitive>> wrapped =
      (*wrapper)->Wrap(keyset, /*annotations=*/{});
  ASSERT_THAT(wrapped, IsOk());
  EXPECT_EQ((*wrapped)->get(), "raw:");
}

TEST(ConfigurationImplTest,
     AddPrimitiveWrapperPreferFullPopulatesFullPrimitive) {
  ASSERT_THAT(RegisterTestOnlyProtoSerialization(), IsOk());

  Keyset keyset;
  AddTestOnlyKeyToKeyset(keyset, /*key_id=*/13, OutputPrefixType::TINK,
                         KeyStatusType::ENABLED);
  keyset.set_primary_key_id(13);

  auto getter = [](const TestOnlySymmetricKey& key) {
    return std::make_unique<FakePrimitive>(key.GetOutputPrefix());
  };

  Configuration config;
  ASSERT_THAT(ConfigurationImpl::AddPrimitiveWrapper(
                  std::make_unique<FakeFullPrimitiveWrapper>(), config,
                  PrimitiveMode::kPreferFull),
              IsOk());
  ASSERT_THAT(
      (ConfigurationImpl::AddPrimitiveGetter<FakePrimitive,
                                             TestOnlySymmetricKey>(getter,
                                                                   config)),
      IsOk());
  absl::StatusOr<const KeysetWrapperStore*> store =
      ConfigurationImpl::GetKeysetWrapperStore(config);
  ASSERT_THAT(store, IsOk());
  absl::StatusOr<const KeysetWrapper<FakePrimitive>*> wrapper =
      (*store)->Get<FakePrimitive>();
  ASSERT_THAT(wrapper, IsOk());
  absl::StatusOr<std::unique_ptr<FakePrimitive>> wrapped =
      (*wrapper)->Wrap(keyset, /*annotations=*/{});
  ASSERT_THAT(wrapped, IsOk());
  EXPECT_EQ((*wrapped)->get(),
            std::string("full:") + std::string("\x01\x00\x00\x00\x0d", 5));
}

TEST(ConfigurationImplFakeWrapperTest, WrapFailsWhenEntryHasNoPrimitive) {
  google::crypto::tink::KeysetInfo::KeyInfo key_info;
  key_info.set_key_id(1);
  key_info.set_output_prefix_type(OutputPrefixType::TINK);
  key_info.set_status(KeyStatusType::ENABLED);

  {
    PrimitiveSet<FakePrimitive>::Builder builder;
    builder.AddPrimaryPrimitive(std::make_unique<FakePrimitive>("p"), key_info);
    absl::StatusOr<PrimitiveSet<FakePrimitive>> built_set =
        std::move(builder).Build();
    ASSERT_THAT(built_set, IsOk());
    auto primitive_set =
        std::make_unique<PrimitiveSet<FakePrimitive>>(*std::move(built_set));
    primitive_set->get_all()[0]->ReleasePrimitive();

    EXPECT_THAT(
        FakePrimitiveWrapper().Wrap(std::move(primitive_set)).status(),
        StatusIs(absl::StatusCode::kInvalidArgument));
  }
  {
    PrimitiveSet<FakePrimitive2>::Builder builder;
    builder.AddPrimaryPrimitive(std::make_unique<FakePrimitive2>("p2"),
                                key_info);
    absl::StatusOr<PrimitiveSet<FakePrimitive2>> built_set =
        std::move(builder).Build();
    ASSERT_THAT(built_set, IsOk());
    auto primitive_set =
        std::make_unique<PrimitiveSet<FakePrimitive2>>(*std::move(built_set));
    primitive_set->get_all()[0]->ReleasePrimitive();

    EXPECT_THAT(
        FakePrimitiveWrapper2().Wrap(std::move(primitive_set)).status(),
        StatusIs(absl::StatusCode::kInvalidArgument));
  }
  {
    PrimitiveSet<FakePrimitive>::Builder builder;
    builder.AddPrimaryPrimitive(std::make_unique<FakePrimitive>("p"), key_info);
    absl::StatusOr<PrimitiveSet<FakePrimitive>> built_set =
        std::move(builder).Build();
    ASSERT_THAT(built_set, IsOk());
    auto primitive_set =
        std::make_unique<PrimitiveSet<FakePrimitive>>(*std::move(built_set));
    primitive_set->get_all()[0]->ReleasePrimitive();

    EXPECT_THAT(
        FakeFullPrimitiveWrapper().Wrap(std::move(primitive_set)).status(),
        StatusIs(absl::StatusCode::kInvalidArgument));
  }
}

absl::StatusOr<TestOnlySymmetricKey> CreateNoPrefixTestOnlySymmetricKey() {
  absl::StatusOr<TestOnlyParameters> params =
      TestOnlyParameters::Create(TestOnlyParameters::Variant::kNoPrefix);
  if (!params.ok()) {
    return params.status();
  }
  return TestOnlySymmetricKey::Create(
      *params,
      RestrictedData("0123456789abcdef", InsecureSecretKeyAccess::Get()),
      /*id_requirement=*/std::nullopt, GetPartialKeyAccess());
}

TEST(ConfigurationImplTest, TryGetPrimitiveFromKeyUnregisteredReturnsNullptr) {
  absl::StatusOr<TestOnlySymmetricKey> key =
      CreateNoPrefixTestOnlySymmetricKey();
  ASSERT_THAT(key, IsOk());

  Configuration config;
  EXPECT_THAT(
      ConfigurationImpl::TryGetPrimitiveFromKey<FakePrimitive>(config, *key),
      IsOkAndHolds(IsNull()));
}

TEST(ConfigurationImplTest, TryGetPrimitiveFromKeyRegisteredReturnsPrimitive) {
  absl::StatusOr<TestOnlySymmetricKey> key =
      CreateNoPrefixTestOnlySymmetricKey();
  ASSERT_THAT(key, IsOk());

  Configuration config;
  ASSERT_THAT((ConfigurationImpl::AddPrimitiveGetter<FakePrimitive,
                                                     TestOnlySymmetricKey>(
                  [](const TestOnlySymmetricKey&) {
                    return std::make_unique<FakePrimitive>("from key");
                  },
                  config)),
              IsOk());

  absl::StatusOr<std::unique_ptr<FakePrimitive>> primitive =
      ConfigurationImpl::TryGetPrimitiveFromKey<FakePrimitive>(config, *key);
  ASSERT_THAT(primitive, IsOkAndHolds(NotNull()));
  EXPECT_EQ((*primitive)->get(), "from key");
}

TEST(ConfigurationImplTest, TryGetPrimitiveFromKeyRejectsNullptr) {
  absl::StatusOr<TestOnlySymmetricKey> key =
      CreateNoPrefixTestOnlySymmetricKey();
  ASSERT_THAT(key, IsOk());

  Configuration config;
  ASSERT_THAT((ConfigurationImpl::AddPrimitiveGetter<FakePrimitive,
                                                     TestOnlySymmetricKey>(
                  [](const TestOnlySymmetricKey&)
                      -> absl::StatusOr<std::unique_ptr<FakePrimitive>> {
                    return nullptr;
                  },
                  config)),
              IsOk());

  EXPECT_THAT(
      ConfigurationImpl::TryGetPrimitiveFromKey<FakePrimitive>(config, *key),
      StatusIs(absl::StatusCode::kInternal, HasSubstr("nullptr")));
}

TEST(ConfigurationImplTest, GetPrimitiveFromKeyRejectsNullptr) {
  absl::StatusOr<TestOnlySymmetricKey> key =
      CreateNoPrefixTestOnlySymmetricKey();
  ASSERT_THAT(key, IsOk());

  Configuration config;
  ASSERT_THAT((ConfigurationImpl::AddPrimitiveGetter<FakePrimitive,
                                                     TestOnlySymmetricKey>(
                  [](const TestOnlySymmetricKey&)
                      -> absl::StatusOr<std::unique_ptr<FakePrimitive>> {
                    return nullptr;
                  },
                  config)),
              IsOk());

  EXPECT_THAT(
      ConfigurationImpl::GetPrimitiveFromKey<FakePrimitive>(config, *key),
      StatusIs(absl::StatusCode::kInternal, HasSubstr("nullptr")));
}

TEST(ConfigurationImplTest, TryGetPrimitiveFromKeyPropagatesNotFound) {
  absl::StatusOr<TestOnlySymmetricKey> key =
      CreateNoPrefixTestOnlySymmetricKey();
  ASSERT_THAT(key, IsOk());

  Configuration config;
  ASSERT_THAT((ConfigurationImpl::AddPrimitiveGetter<FakePrimitive,
                                                     TestOnlySymmetricKey>(
                  [](const TestOnlySymmetricKey&)
                      -> absl::StatusOr<std::unique_ptr<FakePrimitive>> {
                    return absl::NotFoundError("dependency missing");
                  },
                  config)),
              IsOk());

  EXPECT_THAT(
      ConfigurationImpl::TryGetPrimitiveFromKey<FakePrimitive>(config, *key),
      StatusIs(absl::StatusCode::kNotFound, HasSubstr("dependency missing")));
}

TEST(ConfigurationImplTest, TryGetPrimitiveFromKeyInGlobalRegistryModeFails) {
  absl::StatusOr<TestOnlySymmetricKey> key =
      CreateNoPrefixTestOnlySymmetricKey();
  ASSERT_THAT(key, IsOk());

  Configuration global_config;
  ASSERT_THAT(ConfigurationImpl::SetGlobalRegistryMode(global_config), IsOk());
  EXPECT_THAT(ConfigurationImpl::TryGetPrimitiveFromKey<FakePrimitive>(
                  global_config, *key),
              StatusIs(absl::StatusCode::kFailedPrecondition));
}

TEST(ConfigurationImplTest, WrapPropagatesNotFoundWithoutRetries) {
  ASSERT_THAT(RegisterTestOnlyProtoSerialization(), IsOk());

  absl::StatusOr<TestOnlyParameters> params =
      TestOnlyParameters::Create(TestOnlyParameters::Variant::kTink);
  ASSERT_THAT(params, IsOk());
  absl::StatusOr<TestOnlySymmetricKey> key = TestOnlySymmetricKey::Create(
      *params,
      RestrictedData("0123456789abcdef", InsecureSecretKeyAccess::Get()),
      /*id_requirement=*/13, GetPartialKeyAccess());
  ASSERT_THAT(key, IsOk());

  int getter_calls = 0;
  Configuration config;
  ASSERT_THAT(ConfigurationImpl::AddPrimitiveWrapper(
                  std::make_unique<FakeFullPrimitiveWrapper>(), config,
                  PrimitiveMode::kPreferFull),
              IsOk());
  ASSERT_THAT((ConfigurationImpl::AddPrimitiveGetter<FakePrimitive,
                                                     TestOnlySymmetricKey>(
                  [&getter_calls](const TestOnlySymmetricKey&)
                      -> absl::StatusOr<std::unique_ptr<FakePrimitive>> {
                    ++getter_calls;
                    return absl::NotFoundError("dependency missing");
                  },
                  config)),
              IsOk());

  Keyset keyset;
  AddTestOnlyKeyToKeyset(keyset, /*key_id=*/13, OutputPrefixType::TINK,
                         KeyStatusType::ENABLED);
  keyset.set_primary_key_id(13);

  absl::StatusOr<const KeysetWrapperStore*> store =
      ConfigurationImpl::GetKeysetWrapperStore(config);
  ASSERT_THAT(store, IsOk());
  absl::StatusOr<const KeysetWrapper<FakePrimitive>*> wrapper =
      (*store)->Get<FakePrimitive>();
  ASSERT_THAT(wrapper, IsOk());

  const Key* key_ptr = &*key;
  EXPECT_THAT(
      (*wrapper)->Wrap(keyset, {&key_ptr, 1}, /*annotations=*/{}),
      StatusIs(absl::StatusCode::kNotFound, HasSubstr("dependency missing")));
  EXPECT_EQ(getter_calls, 1);
}

TEST(ConfigurationImplTest, WrapRejectsNullptrFromKeyManager) {
  class NullPrimitiveFactory
      : public FakeKeyTypeManager::PrimitiveFactory<FakePrimitive> {
   public:
    absl::StatusOr<std::unique_ptr<FakePrimitive>> Create(
        const google::crypto::tink::AesGcmKey&) const override {
      return nullptr;
    }
  };

  Configuration config;
  ASSERT_THAT(ConfigurationImpl::AddPrimitiveWrapper(
                  std::make_unique<FakePrimitiveWrapper>(), config),
              IsOk());
  ASSERT_THAT(ConfigurationImpl::AddKeyTypeManager(
                  std::make_unique<FakeKeyTypeManager>(
                      std::make_unique<NullPrimitiveFactory>()),
                  config),
              IsOk());

  absl::StatusOr<const KeysetWrapperStore*> store =
      ConfigurationImpl::GetKeysetWrapperStore(config);
  ASSERT_THAT(store, IsOk());
  absl::StatusOr<const KeysetWrapper<FakePrimitive>*> wrapper =
      (*store)->Get<FakePrimitive>();
  ASSERT_THAT(wrapper, IsOk());

  Keyset keyset;
  AddAesGcmKeyToKeyset(keyset, /*key_id=*/13, OutputPrefixType::TINK,
                       KeyStatusType::ENABLED);
  keyset.set_primary_key_id(13);

  EXPECT_THAT((*wrapper)->Wrap(keyset, /*annotations=*/{}),
              StatusIs(absl::StatusCode::kInternal, HasSubstr("nullptr")));
}

TEST(ConfigurationImplTest, KeysetWrapperWrapKnownKeyWithWrongPrimitiveFails) {
  ASSERT_THAT(RegisterTestOnlyProtoSerialization(), IsOk());

  Configuration config;
  // Transforms FakePrimitive2 to FakePrimitive.
  ASSERT_THAT(ConfigurationImpl::AddPrimitiveWrapper(
                  std::make_unique<FakePrimitiveWrapper2>(), config),
              IsOk());
  // Transforms TestOnlySymmetricKey to FakePrimitive (not FakePrimitive2).
  ASSERT_THAT((ConfigurationImpl::AddPrimitiveGetter<FakePrimitive,
                                                     TestOnlySymmetricKey>(
                  FakePrimitiveGetterFromKey(), config)),
              IsOk());

  absl::StatusOr<const KeysetWrapperStore*> store =
      ConfigurationImpl::GetKeysetWrapperStore(config);
  ASSERT_THAT(store, IsOk());
  absl::StatusOr<const KeysetWrapper<FakePrimitive>*> wrapper =
      (*store)->Get<FakePrimitive>();
  ASSERT_THAT(wrapper, IsOk());

  Keyset keyset;
  AddTestOnlyKeyToKeyset(keyset, /*key_id=*/13, OutputPrefixType::TINK,
                         KeyStatusType::ENABLED);
  keyset.set_primary_key_id(13);

  EXPECT_THAT((*wrapper)->Wrap(keyset, /*annotations=*/{}).status(),
              StatusIs(absl::StatusCode::kInvalidArgument,
                       HasSubstr("not among supported primitives")));
}

TEST(ConfigurationImplTest,
     KeysetWrapperWrapPreferFullPassedKnownKeyWithWrongPrimitiveFails) {
  absl::StatusOr<TestOnlyParameters> params =
      TestOnlyParameters::Create(TestOnlyParameters::Variant::kTink);
  ASSERT_THAT(params, IsOk());
  absl::StatusOr<TestOnlySymmetricKey> key = TestOnlySymmetricKey::Create(
      *params,
      RestrictedData("0123456789abcdef", InsecureSecretKeyAccess::Get()),
      /*id_requirement=*/13, GetPartialKeyAccess());
  ASSERT_THAT(key, IsOk());

  Configuration config;
  // Transforms FakePrimitive2 to FakePrimitive.
  ASSERT_THAT(ConfigurationImpl::AddPrimitiveWrapper(
                  std::make_unique<FakePrimitiveWrapper2>(), config,
                  PrimitiveMode::kPreferFull),
              IsOk());
  // Transforms TestOnlySymmetricKey to FakePrimitive (not FakePrimitive2).
  ASSERT_THAT((ConfigurationImpl::AddPrimitiveGetter<FakePrimitive,
                                                     TestOnlySymmetricKey>(
                  FakePrimitiveGetterFromKey(), config)),
              IsOk());

  absl::StatusOr<const KeysetWrapperStore*> store =
      ConfigurationImpl::GetKeysetWrapperStore(config);
  ASSERT_THAT(store, IsOk());
  absl::StatusOr<const KeysetWrapper<FakePrimitive>*> wrapper =
      (*store)->Get<FakePrimitive>();
  ASSERT_THAT(wrapper, IsOk());

  Keyset keyset;
  KeyData key_data;
  key_data.set_type_url("unregistered");
  key_data.set_key_material_type(KeyData::SYMMETRIC);
  test::AddKeyData(key_data, /*key_id=*/13, OutputPrefixType::TINK,
                   KeyStatusType::ENABLED, &keyset);
  keyset.set_primary_key_id(13);

  const Key* key_ptr = &*key;
  EXPECT_THAT(
      (*wrapper)->Wrap(keyset, {&key_ptr, 1}, /*annotations=*/{}).status(),
      StatusIs(absl::StatusCode::kInvalidArgument,
               HasSubstr("not among supported primitives")));
}

TEST(ConfigurationImplTest,
     KeysetWrapperWrapUnknownKeyWithOtherRegisteredKeyReturnsNotFound) {
  ASSERT_THAT(RegisterTestOnlyProtoSerialization(), IsOk());

  Configuration config;
  ASSERT_THAT(ConfigurationImpl::AddPrimitiveWrapper(
                  std::make_unique<FakePrimitiveWrapper2>(), config),
              IsOk());
  ASSERT_THAT((ConfigurationImpl::AddPrimitiveGetter<FakePrimitive,
                                                     TestOnlySymmetricKey>(
                  FakePrimitiveGetterFromKey(), config)),
              IsOk());

  absl::StatusOr<const KeysetWrapperStore*> store =
      ConfigurationImpl::GetKeysetWrapperStore(config);
  ASSERT_THAT(store, IsOk());
  absl::StatusOr<const KeysetWrapper<FakePrimitive>*> wrapper =
      (*store)->Get<FakePrimitive>();
  ASSERT_THAT(wrapper, IsOk());

  // Use a parsed key type (TestOnlyPublicKey) that has no primitive getter
  // registered in `config`.
  Keyset keyset;
  google::crypto::tink::TestOnlyPublicKey public_key;
  public_key.set_version(0);
  public_key.set_key_value(
      subtle::Random::GetRandomBytes(kTestOnlyKeySizeInBytes));
  KeyData key_data;
  key_data.set_value(public_key.SerializeAsString());
  key_data.set_type_url(kTestOnlyPublicKeyTypeUrl);
  key_data.set_key_material_type(KeyData::ASYMMETRIC_PUBLIC);
  test::AddKeyData(key_data, /*key_id=*/13, OutputPrefixType::TINK,
                   KeyStatusType::ENABLED, &keyset);
  keyset.set_primary_key_id(13);

  EXPECT_THAT((*wrapper)->Wrap(keyset, /*annotations=*/{}).status(),
              StatusIs(absl::StatusCode::kNotFound));
}

}  // namespace
}  // namespace internal
}  // namespace tink
}  // namespace crypto
