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

#include "tink/internal/registry_impl.h"

#include <stdint.h>

#include <memory>
#include <sstream>
#include <string>
#include <thread>  // NOLINT(build/c++11)
#include <utility>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/status/status.h"
#include "absl/status/status_matchers.h"
#include "absl/status/statusor.h"
#include "absl/strings/string_view.h"
#include "tink/aead.h"
#include "tink/aead/aead_wrapper.h"
#include "tink/core/key_manager_impl.h"
#include "tink/core/key_type_manager.h"
#include "tink/core/private_key_manager_impl.h"
#include "tink/core/private_key_type_manager.h"
#include "tink/core/template_util.h"
#include "tink/crypto_format.h"
#include "tink/input_stream.h"
#include "tink/internal/fips_utils.h"
#include "tink/internal/monitoring_client_mocks.h"
#include "tink/internal/primitive_set.h"
#include "tink/internal/testing/test_only_key.h"
#include "tink/internal/testing/test_only_key_managers.h"
#include "tink/key_manager.h"
#include "tink/mac.h"
#include "tink/primitive_wrapper.h"
#include "tink/public_key_sign.h"
#include "tink/registry.h"
#include "tink/rtti.h"
#include "tink/subtle/random.h"
#include "tink/util/input_stream_util.h"
#include "tink/util/istream_input_stream.h"
#include "tink/util/protobuf_helper.h"
#include "tink/util/test_util.h"
#include "proto/aes_ctr_hmac_aead.pb.h"
#include "proto/aes_gcm.pb.h"
#include "proto/ecdsa.pb.h"
#include "proto/test_only_key.pb.h"
#include "proto/tink.pb.h"

namespace crypto {
namespace tink {
namespace internal {

namespace {

using ::absl_testing::IsOk;
using ::absl_testing::IsOkAndHolds;
using ::absl_testing::StatusIs;
using ::crypto::tink::test::AddLegacyKey;
using ::crypto::tink::test::AddRawKey;
using ::crypto::tink::test::AddTinkKey;
using ::crypto::tink::test::DummyAead;
using ::google::crypto::tink::AesCtrHmacAeadKey;
using ::google::crypto::tink::AesGcmKey;
using ::google::crypto::tink::AesGcmKeyFormat;
using ::google::crypto::tink::EcdsaKeyFormat;
using ::google::crypto::tink::EcdsaPrivateKey;
using ::google::crypto::tink::EcdsaPublicKey;
using ::google::crypto::tink::EcdsaSignatureEncoding;
using ::google::crypto::tink::KeyData;
using ::google::crypto::tink::Keyset;
using ::google::crypto::tink::KeysetInfo;
using ::google::crypto::tink::KeyStatusType;
using ::google::crypto::tink::KeyTemplate;
using ::google::crypto::tink::OutputPrefixType;
using ::google::crypto::tink::TestOnlyKeyFormat;
using ::google::crypto::tink::TestOnlyPrivateKey;
using ::portable_proto::MessageLite;
using ::testing::AllOf;
using ::testing::Eq;
using ::testing::HasSubstr;
using ::testing::IsNull;
using ::testing::Not;
using ::testing::NotNull;
using ::testing::SizeIs;

class RegistryTest : public ::testing::Test {
 protected:
  void SetUp() override { Registry::Reset(); }

  void TearDown() override {
    // Reset is needed here to ensure Mock objects get deleted and do not leak.
    Registry::Reset();
  }
};

class TestKeyFactory : public KeyFactory {
 public:
  explicit TestKeyFactory(const std::string& key_type) : key_type_(key_type) {}

  absl::StatusOr<std::unique_ptr<portable_proto::MessageLite>> NewKey(
      const MessageLite& key_format) const override {
    return absl::Status(absl::StatusCode::kUnknown,
                        "TestKeyFactory cannot produce a key");
  }

  absl::StatusOr<std::unique_ptr<portable_proto::MessageLite>> NewKey(
      absl::string_view serialized_key_format) const override {
    return absl::Status(absl::StatusCode::kUnknown,
                        "TestKeyFactory cannot produce a key");
  }

  absl::StatusOr<std::unique_ptr<KeyData>> NewKeyData(
      absl::string_view serialized_key_format) const override {
    auto key_data = std::make_unique<KeyData>();
    key_data->set_type_url(key_type_);
    key_data->set_value(serialized_key_format);
    return std::move(key_data);
  }

 private:
  std::string key_type_;
};

class TestAeadKeyManager : public KeyManager<Aead> {
 public:
  explicit TestAeadKeyManager(const std::string& key_type)
      : key_type_(key_type), key_factory_(key_type) {}

  absl::StatusOr<std::unique_ptr<Aead>> GetPrimitive(
      const KeyData& key) const override {
    std::unique_ptr<Aead> aead(new DummyAead(key_type_));
    return std::move(aead);
  }

  absl::StatusOr<std::unique_ptr<Aead>> GetPrimitive(
      const MessageLite& key) const override {
    return absl::Status(absl::StatusCode::kUnknown,
                        "TestKeyFactory cannot construct an aead");
  }

  uint32_t get_version() const override { return 0; }

  const std::string& get_key_type() const override { return key_type_; }

  const KeyFactory& get_key_factory() const override { return key_factory_; }

 private:
  TINK_INTERNAL_RTTI_ADD_METHODS_DERIVED(KeyManager<Aead>);
  TINK_INTERNAL_RTTI_SET_TYPE_ID(30048);

  std::string key_type_;
  TestKeyFactory key_factory_;
};

// A class for testing. We will construct objects from an aead key, so that we
// can check that a keymanager can handle multiple primitives. It is really
// insecure, as it does nothing except provide access to the key.
class AeadVariant {
 public:
  explicit AeadVariant(absl::string_view s) : s_(s) {}

  std::string get() { return s_; }

 private:
  TINK_INTERNAL_RTTI_SET_TYPE_ID(30049);

  std::string s_;
};

// Wrapper around std::string that carries a Tink RTTI type ID.
class StringPrimitive {
 public:
  explicit StringPrimitive(std::string s) : s_(std::move(s)) {}

  const std::string& get() const { return s_; }

 private:
  TINK_INTERNAL_RTTI_SET_TYPE_ID(30050);

  std::string s_;
};

class ExampleKeyTypeManager : public KeyTypeManager<AesGcmKey, AesGcmKeyFormat,
                                                    List<Aead, AeadVariant>> {
 public:
  class AeadFactory : public PrimitiveFactory<Aead> {
   public:
    absl::StatusOr<std::unique_ptr<Aead>> Create(
        const AesGcmKey& key) const override {
      // These tests check the registry, not the AEAD: a fake AEAD is enough.
      return {std::make_unique<DummyAead>(key.key_value())};
    }
  };

  class AeadVariantFactory : public PrimitiveFactory<AeadVariant> {
   public:
    absl::StatusOr<std::unique_ptr<AeadVariant>> Create(
        const AesGcmKey& key) const override {
      return std::make_unique<AeadVariant>(key.key_value());
    }
  };

  ExampleKeyTypeManager()
      : KeyTypeManager(std::make_unique<AeadFactory>(),
                       std::make_unique<AeadVariantFactory>()) {}

  google::crypto::tink::KeyData::KeyMaterialType key_material_type()
      const override {
    return google::crypto::tink::KeyData::SYMMETRIC;
  }

  uint32_t get_version() const override { return kVersion; }

  const std::string& get_key_type() const override { return kKeyType; }

  absl::Status ValidateKey(const AesGcmKey& key) const override {
    return absl::OkStatus();
  }

  absl::Status ValidateKeyFormat(
      const AesGcmKeyFormat& key_format) const override {
    return absl::OkStatus();
  }

  absl::StatusOr<AesGcmKey> CreateKey(
      const AesGcmKeyFormat& key_format) const override {
    AesGcmKey result;
    result.set_key_value(subtle::Random::GetRandomBytes(key_format.key_size()));
    return result;
  }

  absl::StatusOr<AesGcmKey> DeriveKey(
      const AesGcmKeyFormat& key_format,
      InputStream* input_stream) const override {
    // Note: in an actual key type manager we need to do more work, e.g., test
    // that the generated key is long enough.
    absl::StatusOr<std::string> randomness =
        ReadBytesFromStream(key_format.key_size(), input_stream);
    if (!randomness.status().ok()) {
      return randomness.status();
    }
    AesGcmKey key;
    key.set_key_value(randomness.value());
    return key;
  }

  MOCK_METHOD(FipsCompatibility, FipsStatus, (), (const, override));

 private:
  TINK_INTERNAL_RTTI_ADD_METHODS_DERIVED(KeyTypeManagerBase);
  TINK_INTERNAL_RTTI_SET_TYPE_ID(30051);

  static constexpr int kVersion = 0;
  const std::string kKeyType =
      "type.googleapis.com/google.crypto.tink.AesGcmKey";
};

template <typename P, typename Q = P>
class TestWrapper : public PrimitiveWrapper<P, Q> {
 public:
  TestWrapper() = default;
  absl::StatusOr<std::unique_ptr<Q>> Wrap(
      std::unique_ptr<PrimitiveSet<P>> primitive_set) const override {
    return absl::Status(absl::StatusCode::kUnimplemented,
                        "This is a test wrapper.");
  }

 private:
  using Base = PrimitiveWrapper<P, Q>;
  TINK_INTERNAL_RTTI_ADD_METHODS_DERIVED(Base);
  TINK_INTERNAL_RTTI_COMPUTE_TYPE_ID(30052, P, Q);
};

using AeadVariantWrapperBase = PrimitiveWrapper<AeadVariant, AeadVariant>;

class AeadVariantWrapper : public AeadVariantWrapperBase {
 public:
  absl::StatusOr<std::unique_ptr<AeadVariant>> Wrap(
      std::unique_ptr<PrimitiveSet<AeadVariant>> primitive_set) const override {
    const auto* primary = primitive_set->get_primary();
    if (primary == nullptr || !primary->has_primitive()) {
      return absl::Status(absl::StatusCode::kInvalidArgument,
                          "Primary entry has no primitive.");
    }
    return std::make_unique<AeadVariant>(primary->get_primitive().get());
  }

 private:
  TINK_INTERNAL_RTTI_ADD_METHODS_DERIVED(AeadVariantWrapperBase);
  TINK_INTERNAL_RTTI_SET_TYPE_ID(30053);
};

using AeadVariantToStringWrapperBase =
    PrimitiveWrapper<AeadVariant, StringPrimitive>;

class AeadVariantToStringWrapper : public AeadVariantToStringWrapperBase {
 public:
  absl::StatusOr<std::unique_ptr<StringPrimitive>> Wrap(
      std::unique_ptr<PrimitiveSet<AeadVariant>> primitive_set) const override {
    const auto* primary = primitive_set->get_primary();
    if (primary == nullptr || !primary->has_primitive()) {
      return absl::Status(absl::StatusCode::kInvalidArgument,
                          "Primary entry has no primitive.");
    }
    return std::make_unique<StringPrimitive>(primary->get_primitive().get());
  }

 private:
  TINK_INTERNAL_RTTI_ADD_METHODS_DERIVED(AeadVariantToStringWrapperBase);
  TINK_INTERNAL_RTTI_SET_TYPE_ID(30054);
};

void register_test_managers(const std::string& key_type_prefix,
                            int manager_count) {
  for (int i = 0; i < manager_count; i++) {
    std::string key_type = key_type_prefix + std::to_string(i);
    absl::Status status = Registry::RegisterKeyManager(
        std::make_unique<TestAeadKeyManager>(key_type),
        /* new_key_allowed= */ true);
    EXPECT_THAT(status, IsOk());
  }
}

void verify_test_managers(const std::string& key_type_prefix,
                          int manager_count) {
  for (int i = 0; i < manager_count; i++) {
    std::string key_type = key_type_prefix + std::to_string(i);
    auto manager_result = Registry::get_key_manager<Aead>(key_type);
    ASSERT_THAT(manager_result, IsOk());
    auto manager = manager_result.value();
    EXPECT_EQ(key_type, manager->get_key_type());
  }
}

TEST_F(RegistryTest, testRegisterKeyManagerMoreRestrictiveNewKeyAllowed) {
  std::string key_type = "some_key_type";
  KeyTemplate key_template;
  key_template.set_type_url(key_type);

  // Register the key manager with new_key_allowed == true and verify that
  // new key data can be created.
  absl::Status status = Registry::RegisterKeyManager(
      std::make_unique<TestAeadKeyManager>(key_type),
      /* new_key_allowed= */ true);
  EXPECT_THAT(status, IsOk());

  auto result_before = Registry::NewKeyData(key_template);
  EXPECT_THAT(result_before, IsOk());

  // Re-register the key manager with new_key_allowed == false and check the
  // restriction (i.e. new key data cannot be created).
  status = Registry::RegisterKeyManager(
      std::make_unique<TestAeadKeyManager>(key_type),
      /* new_key_allowed= */ false);
  EXPECT_THAT(status, IsOk());

  auto result_after = Registry::NewKeyData(key_template);
  EXPECT_THAT(result_after, StatusIs(absl::StatusCode::kInvalidArgument,
                                     AllOf(HasSubstr(key_type),
                                           HasSubstr("does not allow"))));
}

TEST_F(RegistryTest, testRegisterKeyManagerLessRestrictiveNewKeyAllowed) {
  std::string key_type = "some_key_type";
  KeyTemplate key_template;
  key_template.set_type_url(key_type);

  // Register the key manager with new_key_allowed == false.
  absl::Status status = Registry::RegisterKeyManager(
      std::make_unique<TestAeadKeyManager>(key_type),
      /* new_key_allowed= */ false);
  EXPECT_THAT(status, IsOk());

  // Verify that re-registering the key manager with new_key_allowed == true is
  // not possible and that the restriction still holds after that operation
  // (i.e. new key data cannot be created).
  status = Registry::RegisterKeyManager(
      std::make_unique<TestAeadKeyManager>(key_type),
      /* new_key_allowed= */ true);
  EXPECT_THAT(status,
              StatusIs(absl::StatusCode::kAlreadyExists,
                       AllOf(HasSubstr(key_type),
                             HasSubstr("forbidden new key operation"))));

  auto result_after = Registry::NewKeyData(key_template);
  EXPECT_THAT(result_after, StatusIs(absl::StatusCode::kInvalidArgument,
                                     AllOf(HasSubstr(key_type),
                                           HasSubstr("does not allow"))));
}

TEST_F(RegistryTest, testConcurrentRegistration) {
  std::string key_type_prefix_a = "key_type_a_";
  std::string key_type_prefix_b = "key_type_b_";
  int count_a = 42;
  int count_b = 72;

  // Register some managers.
  std::thread register_a(register_test_managers, key_type_prefix_a, count_a);
  std::thread register_b(register_test_managers, key_type_prefix_b, count_b);
  register_a.join();
  register_b.join();

  // Check that the managers were registered. Also, keep registering new
  // versions while we check.
  std::thread register_more_a(register_test_managers, key_type_prefix_a,
                              count_a);
  std::thread register_more_b(register_test_managers, key_type_prefix_b,
                              count_b);
  std::thread verify_a(verify_test_managers, key_type_prefix_a, count_a);
  std::thread verify_b(verify_test_managers, key_type_prefix_b, count_b);
  verify_a.join();
  verify_b.join();
  register_more_a.join();
  register_more_b.join();

  // Check that there are no extra managers.
  std::string key_type = key_type_prefix_a + std::to_string(count_a - 1);
  auto manager_result = Registry::get_key_manager<Aead>(key_type);
  ASSERT_THAT(manager_result, IsOk());
  EXPECT_EQ(key_type, manager_result.value()->get_key_type());

  key_type = key_type_prefix_a + std::to_string(count_a);
  manager_result = Registry::get_key_manager<Aead>(key_type);
  EXPECT_THAT(manager_result, StatusIs(absl::StatusCode::kNotFound));
}

TEST_F(RegistryTest, testBasic) {
  std::string key_type_1 = "google.crypto.tink.AesCtrHmacAeadKey";
  std::string key_type_2 = "google.crypto.tink.AesGcmKey";
  auto manager_result = Registry::get_key_manager<Aead>(key_type_1);
  EXPECT_THAT(manager_result, StatusIs(absl::StatusCode::kNotFound));

  auto status = Registry::RegisterKeyManager(
      std::make_unique<TestAeadKeyManager>(key_type_1), true);

  EXPECT_THAT(status, IsOk());

  status = Registry::RegisterKeyManager(
      std::make_unique<TestAeadKeyManager>(key_type_2), true);
  EXPECT_THAT(status, IsOk());

  manager_result = Registry::get_key_manager<Aead>(key_type_1);
  ASSERT_THAT(manager_result, IsOk());
  auto manager = manager_result.value();
  EXPECT_TRUE(manager->DoesSupport(key_type_1));
  EXPECT_FALSE(manager->DoesSupport(key_type_2));

  manager_result = Registry::get_key_manager<Aead>(key_type_2);
  ASSERT_THAT(manager_result, IsOk());
  manager = manager_result.value();
  EXPECT_TRUE(manager->DoesSupport(key_type_2));
  EXPECT_FALSE(manager->DoesSupport(key_type_1));
}

TEST_F(RegistryTest, testRegisterKeyManager) {
  std::string key_type_1 = ExampleKeyTypeManager().get_key_type();

  std::unique_ptr<TestAeadKeyManager> null_key_manager = nullptr;
  auto status = Registry::RegisterKeyManager(std::move(null_key_manager), true);
  EXPECT_THAT(status, StatusIs(absl::StatusCode::kInvalidArgument));

  // Register a key manager.
  status = Registry::RegisterKeyManager(
      std::make_unique<TestAeadKeyManager>(key_type_1), true);
  EXPECT_THAT(status, IsOk());

  // Register the same key manager again, it should work (idempotence).
  status = Registry::RegisterKeyManager(
      std::make_unique<TestAeadKeyManager>(key_type_1), true);
  EXPECT_THAT(status, IsOk());

  // Try overriding a key manager.
  ExampleKeyTypeManager key_type_manager;
  status = Registry::RegisterKeyManager(
      crypto::tink::internal::MakeKeyManager<Aead>(&key_type_manager), true);
  EXPECT_THAT(status, StatusIs(absl::StatusCode::kAlreadyExists));

  // Check the key manager is still registered.
  auto manager_result = Registry::get_key_manager<Aead>(key_type_1);
  ASSERT_THAT(manager_result, IsOk());
  auto manager = manager_result.value();
  EXPECT_TRUE(manager->DoesSupport(key_type_1));
}

// Tests that if we register a key manager once more after a call to
// get_key_manager, the key manager previously obtained with "get_key_manager()"
// remains valid.
TEST_F(RegistryTest, GetKeyManagerRemainsValid) {
  std::string key_type = ExampleKeyTypeManager().get_key_type();
  EXPECT_THAT(Registry::RegisterKeyManager(
                  std::make_unique<TestAeadKeyManager>(key_type), true),
              IsOk());

  absl::StatusOr<const KeyManager<Aead>*> key_manager =
      Registry::get_key_manager<Aead>(key_type);
  ASSERT_THAT(key_manager, IsOk());
  EXPECT_THAT(Registry::RegisterKeyManager(
                  std::make_unique<TestAeadKeyManager>(key_type), true),
              IsOk());
  EXPECT_THAT(key_manager.value()->get_key_type(), Eq(key_type));
}

TEST_F(RegistryTest, testGettingPrimitives) {
  std::string key_type_1 = "google.crypto.tink.AesCtrHmacAeadKey";
  std::string key_type_2 = "google.crypto.tink.AesGcmKey";
  AesCtrHmacAeadKey dummy_key_1;
  AesGcmKey dummy_key_2;

  // Prepare keyset.
  Keyset keyset;

  uint32_t key_id_1 = 1234543;
  AddTinkKey(key_type_1, key_id_1, dummy_key_1, KeyStatusType::ENABLED,
             KeyData::SYMMETRIC, &keyset);

  uint32_t key_id_2 = 726329;
  AddTinkKey(key_type_2, key_id_2, dummy_key_2, KeyStatusType::DISABLED,
             KeyData::SYMMETRIC, &keyset);

  uint32_t key_id_3 = 7213743;
  AddLegacyKey(key_type_2, key_id_3, dummy_key_2, KeyStatusType::ENABLED,
               KeyData::SYMMETRIC, &keyset);

  uint32_t key_id_4 = 6268492;
  AddRawKey(key_type_1, key_id_4, dummy_key_1, KeyStatusType::ENABLED,
            KeyData::SYMMETRIC, &keyset);

  uint32_t key_id_5 = 42;
  AddRawKey(key_type_2, key_id_5, dummy_key_2, KeyStatusType::ENABLED,
            KeyData::SYMMETRIC, &keyset);

  keyset.set_primary_key_id(key_id_3);

  // Register key managers.
  absl::Status status;
  status = Registry::RegisterKeyManager(
      std::make_unique<TestAeadKeyManager>(key_type_1), true);
  EXPECT_THAT(status, IsOk());
  status = Registry::RegisterKeyManager(
      std::make_unique<TestAeadKeyManager>(key_type_2), true);
  EXPECT_THAT(status, IsOk());

  // Get and use primitives.
  std::string plaintext = "some data";
  std::string aad = "aad";

  // Key #1.
  {
    auto result = Registry::GetPrimitive<Aead>(keyset.key(0).key_data());
    ASSERT_THAT(result, IsOk());
    auto aead = std::move(result.value());
    EXPECT_EQ(DummyAead(key_type_1).Encrypt(plaintext, aad).value(),
              aead->Encrypt(plaintext, aad).value());
  }

  // Key #3.
  {
    auto result = Registry::GetPrimitive<Aead>(keyset.key(2).key_data());
    ASSERT_THAT(result, IsOk());
    auto aead = std::move(result.value());
    EXPECT_EQ(DummyAead(key_type_2).Encrypt(plaintext, aad).value(),
              aead->Encrypt(plaintext, aad).value());
  }
}

TEST_F(RegistryTest, testNewKeyData) {
  std::string key_type_1 = "google.crypto.tink.AesCtrHmacAeadKey";
  std::string key_type_2 = "google.crypto.tink.AesGcmKey";
  std::string key_type_3 = "yet/another/keytype";

  // Register key managers.
  absl::Status status;
  status = Registry::RegisterKeyManager(
      std::make_unique<TestAeadKeyManager>(key_type_1),
      /*new_key_allowed=*/true);
  EXPECT_THAT(status, IsOk());
  status = Registry::RegisterKeyManager(
      std::make_unique<TestAeadKeyManager>(key_type_2),
      /*new_key_allowed=*/true);
  EXPECT_THAT(status, IsOk());
  status = Registry::RegisterKeyManager(
      std::make_unique<TestAeadKeyManager>(key_type_3),
      /*new_key_allowed=*/false);
  EXPECT_THAT(status, IsOk());

  {  // A supported key type.
    KeyTemplate key_template;
    key_template.set_type_url(key_type_1);
    key_template.set_value("test value 42");
    auto new_key_data_result = Registry::NewKeyData(key_template);
    ASSERT_THAT(new_key_data_result, IsOk());
    EXPECT_EQ(key_type_1, new_key_data_result.value()->type_url());
    EXPECT_EQ(key_template.value(), new_key_data_result.value()->value());
  }

  {  // Another supported key type.
    KeyTemplate key_template;
    key_template.set_type_url(key_type_2);
    key_template.set_value("yet another test value 42");
    auto new_key_data_result = Registry::NewKeyData(key_template);
    ASSERT_THAT(new_key_data_result, IsOk());
    EXPECT_EQ(key_type_2, new_key_data_result.value()->type_url());
    EXPECT_EQ(key_template.value(), new_key_data_result.value()->value());
  }

  {  // A key type that does not allow NewKey-operations.
    KeyTemplate key_template;
    key_template.set_type_url(key_type_3);
    key_template.set_value("some other value 72");
    auto new_key_data_result = Registry::NewKeyData(key_template);
    EXPECT_THAT(
        new_key_data_result,
        StatusIs(absl::StatusCode::kInvalidArgument,
                 AllOf(HasSubstr(key_type_3), HasSubstr("does not allow"))));
  }

  {  // A key type that is not supported.
    KeyTemplate key_template;
    std::string bad_type_url = "some key type that is not supported";
    key_template.set_type_url(bad_type_url);
    key_template.set_value("some totally other value 42");
    auto new_key_data_result = Registry::NewKeyData(key_template);
    EXPECT_THAT(new_key_data_result,
                StatusIs(absl::StatusCode::kNotFound, HasSubstr(bad_type_url)));
  }
}

TEST_F(RegistryTest, testGetPublicKeyData) {
  // Setup the registry.
  auto private_key_type_manager =
      std::make_unique<TestOnlyPrivateKeyTypeManager>();
  auto public_key_type_manager =
      std::make_unique<TestOnlyPublicKeyTypeManager>();

  auto status = Registry::RegisterKeyManager(
      internal::MakePrivateKeyManager<PublicKeySign>(
          private_key_type_manager.get(), public_key_type_manager.get()),
      true);
  ASSERT_THAT(status, IsOk());
  ExampleKeyTypeManager key_type_manager;
  status = Registry::RegisterKeyManager(
      crypto::tink::internal::MakeKeyManager<Aead>(&key_type_manager), true);
  ASSERT_THAT(status, IsOk());

  // Create a test private key.
  TestOnlyKeyFormat key_format;
  key_format.set_key_size(kTestOnlyKeySizeInBytes);
  absl::StatusOr<TestOnlyPrivateKey> private_key =
      TestOnlyPrivateKeyTypeManager().CreateKey(key_format);
  ASSERT_THAT(private_key, IsOk());

  // Extract public key data and check.
  auto public_key_data_result =
      Registry::GetPublicKeyData(TestOnlyPrivateKeyTypeManager().get_key_type(),
                                 private_key->SerializeAsString());
  ASSERT_THAT(public_key_data_result, IsOk());
  auto public_key_data = std::move(public_key_data_result.value());
  EXPECT_EQ(TestOnlyPublicKeyTypeManager().get_key_type(),
            public_key_data->type_url());
  EXPECT_EQ(KeyData::ASYMMETRIC_PUBLIC, public_key_data->key_material_type());
  EXPECT_EQ(private_key->public_key().SerializeAsString(),
            public_key_data->value());

  // Try with a wrong key type.
  auto wrong_key_type_result = Registry::GetPublicKeyData(
      ExampleKeyTypeManager().get_key_type(), private_key->SerializeAsString());
  EXPECT_THAT(wrong_key_type_result,
              StatusIs(absl::StatusCode::kInvalidArgument,
                       HasSubstr("PrivateKeyFactory")));

  // Try with a bad serialized key.
  auto bad_key_result =
      Registry::GetPublicKeyData(TestOnlyPrivateKeyTypeManager().get_key_type(),
                                 "some bad serialized key");
  EXPECT_THAT(bad_key_result, StatusIs(absl::StatusCode::kInvalidArgument,
                                       HasSubstr("Could not parse")));
}

// Tests that if we register the same type of wrapper twice, the second call
// succeeds.
TEST_F(RegistryTest, RegisterWrapperTwice) {
  EXPECT_THAT(Registry::RegisterPrimitiveWrapper(
                  std::make_unique<AeadVariantWrapper>()),
              IsOk());
  EXPECT_THAT(Registry::RegisterPrimitiveWrapper(
                  std::make_unique<AeadVariantWrapper>()),
              IsOk());
}

// Tests that if we register the same type of wrapper twice, the second call
// succeeds.
TEST_F(RegistryTest, RegisterTransformingWrapperTwice) {
  EXPECT_THAT(Registry::RegisterPrimitiveWrapper(
                  std::make_unique<AeadVariantToStringWrapper>()),
              IsOk());
  EXPECT_THAT(Registry::RegisterPrimitiveWrapper(
                  std::make_unique<AeadVariantToStringWrapper>()),
              IsOk());
}

// Test that if we register a second wrapper, wrapping to the same type as a
// previous wrapper it will fail.
TEST_F(RegistryTest, RegisterTransformingWrapperTwiceMixing) {
  EXPECT_THAT(Registry::RegisterPrimitiveWrapper(
                  std::make_unique<AeadVariantToStringWrapper>()),
              IsOk());
  // We cannot register a different wrapper creating a StringPrimitive.
  EXPECT_THAT(Registry::RegisterPrimitiveWrapper(
                  std::make_unique<TestWrapper<StringPrimitive>>()),
              Not(IsOk()));
  // But one creating an Aead.
  EXPECT_THAT(Registry::RegisterPrimitiveWrapper(
                  std::make_unique<TestWrapper<AeadVariant>>()),
              IsOk());
}

// Test that if we register a second wrapper, wrapping to the same type as a
// previous wrapper it will fail (order swapped).
TEST_F(RegistryTest, RegisterTransformingWrapperTwiceMixingBackwards) {
  EXPECT_THAT(Registry::RegisterPrimitiveWrapper(
                  std::make_unique<TestWrapper<StringPrimitive>>()),
              IsOk());
  // We cannot register another wrapper producing strings.
  EXPECT_THAT(Registry::RegisterPrimitiveWrapper(
                  std::make_unique<AeadVariantToStringWrapper>()),
              Not(IsOk()));
}

// Tests that if we register different wrappers for the same primitive twice,
// the second call fails.
TEST_F(RegistryTest, RegisterDifferentWrappers) {
  EXPECT_THAT(Registry::RegisterPrimitiveWrapper(
                  std::make_unique<AeadVariantWrapper>()),
              IsOk());
  absl::Status result = Registry::RegisterPrimitiveWrapper(
      std::make_unique<TestWrapper<AeadVariant>>());
  EXPECT_THAT(result, StatusIs(absl::StatusCode::kAlreadyExists));
}

// Tests that if we register different wrappers for different primitives, this
// returns ok.
TEST_F(RegistryTest, RegisterDifferentWrappersDifferentPrimitives) {
  EXPECT_THAT(
      Registry::RegisterPrimitiveWrapper(std::make_unique<TestWrapper<Aead>>()),
      IsOk());
  EXPECT_THAT(
      Registry::RegisterPrimitiveWrapper(std::make_unique<TestWrapper<Mac>>()),
      IsOk());
}

// Tests that if we do not register a wrapper, then calls to Wrap
// fail with "No wrapper registered" -- even if there is a wrapper for a
// different primitive registered.
TEST_F(RegistryTest, NoWrapperRegistered) {
  EXPECT_THAT(
      Registry::RegisterPrimitiveWrapper(std::make_unique<TestWrapper<Mac>>()),
      IsOk());

  absl::StatusOr<std::unique_ptr<Aead>> result =
      Registry::Wrap<Aead>(std::make_unique<PrimitiveSet<Aead>>());
  EXPECT_THAT(result, StatusIs(absl::StatusCode::kNotFound,
                               HasSubstr("No wrapper registered")));
}

// Tests that if the wrapper fails, the error of the wrapped is forwarded
// in GetWrappedPrimitive.
TEST_F(RegistryTest, WrapperFails) {
  EXPECT_THAT(
      Registry::RegisterPrimitiveWrapper(std::make_unique<TestWrapper<Aead>>()),
      IsOk());

  absl::StatusOr<std::unique_ptr<Aead>> result =
      Registry::Wrap<Aead>(std::make_unique<PrimitiveSet<Aead>>());
  EXPECT_THAT(result, StatusIs(absl::StatusCode::kUnimplemented,
                               HasSubstr("This is a test wrapper")));
}

// Tests that wrapping works as expected in the usual case.
TEST_F(RegistryTest, UsualWrappingTest) {
  KeysetInfo keyset_info;

  keyset_info.add_key_info();
  keyset_info.mutable_key_info(0)->set_output_prefix_type(
      OutputPrefixType::TINK);
  keyset_info.mutable_key_info(0)->set_key_id(1234543);
  keyset_info.mutable_key_info(0)->set_status(KeyStatusType::ENABLED);
  keyset_info.add_key_info();
  keyset_info.mutable_key_info(1)->set_output_prefix_type(
      OutputPrefixType::LEGACY);
  keyset_info.mutable_key_info(1)->set_key_id(726329);
  keyset_info.mutable_key_info(1)->set_status(KeyStatusType::ENABLED);
  keyset_info.add_key_info();
  keyset_info.mutable_key_info(2)->set_output_prefix_type(
      OutputPrefixType::TINK);
  keyset_info.mutable_key_info(2)->set_key_id(7213743);
  keyset_info.mutable_key_info(2)->set_status(KeyStatusType::ENABLED);

  PrimitiveSet<AeadVariant>::Builder primitive_set_builder;
  primitive_set_builder.AddPrimitive(std::make_unique<AeadVariant>("aead0"),
                                     keyset_info.key_info(0));
  primitive_set_builder.AddPrimitive(std::make_unique<AeadVariant>("aead1"),
                                     keyset_info.key_info(1));
  primitive_set_builder.AddPrimaryPrimitive(
      std::make_unique<AeadVariant>("primary_aead"), keyset_info.key_info(2));
  absl::StatusOr<PrimitiveSet<AeadVariant>> primitive_set =
      std::move(primitive_set_builder).Build();
  ASSERT_THAT(primitive_set, IsOk());

  EXPECT_THAT(Registry::RegisterPrimitiveWrapper(
                  std::make_unique<AeadVariantWrapper>()),
              IsOk());

  absl::StatusOr<std::unique_ptr<AeadVariant>> aead_variant =
      Registry::Wrap<AeadVariant>(std::make_unique<PrimitiveSet<AeadVariant>>(
          *std::move(primitive_set)));
  ASSERT_THAT(aead_variant, IsOk());
  // `AeadVariantWrapper` returns the primary primitive.
  EXPECT_EQ((*aead_variant)->get(), "primary_aead");
}

class TestMockAead : public Aead {
 public:
  MOCK_METHOD(absl::StatusOr<std::string>, Encrypt,
              (absl::string_view plaintext, absl::string_view associated_data),
              (const, override));
  MOCK_METHOD(absl::StatusOr<std::string>, Decrypt,
              (absl::string_view ciphertext, absl::string_view associated_data),
              (const, override));
};

TEST_F(RegistryTest, UsualWrappingWithFullPrimitivesTest) {
  KeysetInfo keyset_info;

  keyset_info.add_key_info();
  keyset_info.mutable_key_info(0)->set_output_prefix_type(
      OutputPrefixType::TINK);
  keyset_info.mutable_key_info(0)->set_key_id(1234543);
  keyset_info.mutable_key_info(0)->set_status(KeyStatusType::ENABLED);
  keyset_info.add_key_info();
  keyset_info.mutable_key_info(1)->set_output_prefix_type(
      OutputPrefixType::LEGACY);
  keyset_info.mutable_key_info(1)->set_key_id(726329);
  keyset_info.mutable_key_info(1)->set_status(KeyStatusType::ENABLED);
  keyset_info.add_key_info();
  keyset_info.mutable_key_info(2)->set_output_prefix_type(
      OutputPrefixType::TINK);
  keyset_info.mutable_key_info(2)->set_key_id(7213743);
  keyset_info.mutable_key_info(2)->set_status(KeyStatusType::ENABLED);

  absl::StatusOr<std::string> prefix_0 =
      CryptoFormat::GetOutputPrefix(keyset_info.key_info(0));
  ASSERT_THAT(prefix_0, IsOk());
  absl::StatusOr<std::string> prefix_1 =
      CryptoFormat::GetOutputPrefix(keyset_info.key_info(1));
  ASSERT_THAT(prefix_1, IsOk());
  absl::StatusOr<std::string> prefix_2 =
      CryptoFormat::GetOutputPrefix(keyset_info.key_info(2));
  ASSERT_THAT(prefix_2, IsOk());

  PrimitiveSet<Aead>::Builder primitive_set_builder;
  primitive_set_builder.AddPrimitive(
      std::make_unique<testing::StrictMock<TestMockAead>>(),
      std::make_unique<DummyAead>("aead0", *prefix_0), keyset_info.key_info(0));
  primitive_set_builder.AddPrimitive(
      std::make_unique<testing::StrictMock<TestMockAead>>(),
      std::make_unique<DummyAead>("aead1", *prefix_1), keyset_info.key_info(1));
  primitive_set_builder.AddPrimaryPrimitive(
      std::make_unique<testing::StrictMock<TestMockAead>>(),
      std::make_unique<DummyAead>("primary_aead", *prefix_2),
      keyset_info.key_info(2));
  absl::StatusOr<PrimitiveSet<Aead>> primitive_set =
      std::move(primitive_set_builder).Build();
  ASSERT_THAT(primitive_set, IsOk());

  ASSERT_THAT(
      Registry::RegisterPrimitiveWrapper(std::make_unique<AeadWrapper>()),
      IsOk());

  absl::StatusOr<std::unique_ptr<Aead>> aead = Registry::Wrap<Aead>(
      std::make_unique<PrimitiveSet<Aead>>(*std::move(primitive_set)));
  ASSERT_THAT(aead, IsOk());
  std::string plaintext = "some_plaintext";
  std::string aad = "some_aad";

  absl::StatusOr<std::string> ciphertext = (*aead)->Encrypt(plaintext, aad);
  ASSERT_THAT(ciphertext, IsOk());
  EXPECT_THAT(*ciphertext, testing::StartsWith(*prefix_2));
  EXPECT_PRED_FORMAT2(testing::IsSubstring, "primary_aead", *ciphertext);

  absl::StatusOr<std::string> decrypted = (*aead)->Decrypt(*ciphertext, aad);
  ASSERT_THAT(decrypted, IsOk());
  EXPECT_EQ(*decrypted, plaintext);

  absl::StatusOr<std::string> non_primary_ciphertext =
      DummyAead("aead0", *prefix_0).Encrypt(plaintext, aad);
  ASSERT_THAT(non_primary_ciphertext, IsOk());
  absl::StatusOr<std::string> non_primary_decrypted =
      (*aead)->Decrypt(*non_primary_ciphertext, aad);
  ASSERT_THAT(non_primary_decrypted, IsOk());
  EXPECT_EQ(*non_primary_decrypted, plaintext);

  EXPECT_THAT((*aead)->Decrypt("some bad ciphertext", aad),
              StatusIs(absl::StatusCode::kInvalidArgument,
                       HasSubstr("decryption failed")));
}

std::string AddAesGcmKey(uint32_t key_id, OutputPrefixType output_prefix_type,
                         KeyStatusType key_status_type,
                         Keyset& modified_keyset) {
  AesGcmKey key;
  key.set_version(0);
  key.set_key_value(subtle::Random::GetRandomBytes(16));
  KeyData key_data;
  key_data.set_value(key.SerializeAsString());
  key_data.set_type_url("type.googleapis.com/google.crypto.tink.AesGcmKey");
  test::AddKeyData(key_data, key_id, output_prefix_type, key_status_type,
                   &modified_keyset);
  return std::string(key.key_value());
}

// Tests that wrapping of a keyset works in the usual case.
TEST_F(RegistryTest, KeysetWrappingTest) {
  if (!IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Not supported when BoringSSL is not built in FIPS-mode.";
  }

  Keyset keyset;
  std::string raw_key =
      AddAesGcmKey(13, OutputPrefixType::TINK, KeyStatusType::ENABLED, keyset);
  keyset.set_primary_key_id(13);

  auto fips_key_manager = std::make_unique<ExampleKeyTypeManager>();

  ON_CALL(*fips_key_manager, FipsStatus())
      .WillByDefault(testing::Return(FipsCompatibility::kRequiresBoringCrypto));

  ASSERT_THAT(
      Registry::RegisterKeyTypeManager(std::move(fips_key_manager), true),
      IsOk());
  ASSERT_THAT(Registry::RegisterPrimitiveWrapper(
                  std::make_unique<AeadVariantWrapper>()),
              IsOk());

  absl::StatusOr<std::unique_ptr<AeadVariant>> aead_variant =
      RegistryImpl::GlobalInstance().WrapKeyset<AeadVariant>(
          keyset, /*annotations=*/{});
  ASSERT_THAT(aead_variant, IsOk());
  EXPECT_THAT(aead_variant.value()->get(), Eq(raw_key));
}

// Tests that wrapping of a keyset works.
TEST_F(RegistryTest, TransformingKeysetWrappingTest) {
  if (IsFipsModeEnabled()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode";
  }

  Keyset keyset;
  std::string raw_key =
      AddAesGcmKey(13, OutputPrefixType::TINK, KeyStatusType::ENABLED, keyset);
  keyset.set_primary_key_id(13);

  ASSERT_THAT(Registry::RegisterKeyTypeManager(
                  std::make_unique<ExampleKeyTypeManager>(), true),
              IsOk());
  ASSERT_THAT(Registry::RegisterPrimitiveWrapper(
                  std::make_unique<AeadVariantToStringWrapper>()),
              IsOk());

  absl::StatusOr<std::unique_ptr<StringPrimitive>> string_primitive =
      RegistryImpl::GlobalInstance().WrapKeyset<StringPrimitive>(
          keyset, /*annotations=*/{});
  ASSERT_THAT(string_primitive, IsOk());
  EXPECT_THAT(string_primitive.value()->get(), Eq(raw_key));
}

// Tests that when we ask the registry to wrap a PrimitiveSet<Aead> into an
// Aead, but the wrapper is in fact from something else into Aead, we give a
// correct error message.
TEST_F(RegistryTest, TransformingPrimitiveWrapperCustomKeyManager) {
  if (IsFipsModeEnabled()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode";
  }

  ASSERT_THAT(Registry::RegisterKeyTypeManager(
                  std::make_unique<ExampleKeyTypeManager>(), true),
              IsOk());
  // Register a transforming wrapper taking StringPrimitive and making Aeads.
  ASSERT_THAT(Registry::RegisterPrimitiveWrapper(
                  std::make_unique<TestWrapper<StringPrimitive, Aead>>()),
              IsOk());

  KeysetInfo keyset_info;
  keyset_info.add_key_info();
  keyset_info.mutable_key_info(0)->set_output_prefix_type(
      OutputPrefixType::TINK);
  keyset_info.mutable_key_info(0)->set_key_id(1234543);
  keyset_info.mutable_key_info(0)->set_status(KeyStatusType::ENABLED);
  keyset_info.set_primary_key_id(1234543);

  PrimitiveSet<Aead>::Builder primitive_set_builder;
  primitive_set_builder.AddPrimitive(std::make_unique<DummyAead>("aead0"),
                                     keyset_info.key_info(0));
  absl::StatusOr<PrimitiveSet<Aead>> primitive_set =
      std::move(primitive_set_builder).Build();
  ASSERT_THAT(primitive_set, IsOk());

  EXPECT_THAT(Registry::Wrap<Aead>(std::make_unique<PrimitiveSet<Aead>>(
                                       *std::move(primitive_set)))
                  .status(),
              StatusIs(absl::StatusCode::kFailedPrecondition,
                       HasSubstr("custom key manager")));
}

// Tests that the error message in GetKeyManager contains the type_id.name() of
// the primitive for which the key manager was actually registered.
TEST_F(RegistryTest, GetKeyManagerErrorMessage) {
  ExampleKeyTypeManager key_type_manager;
  EXPECT_THAT(
      Registry::RegisterKeyManager(
          crypto::tink::internal::MakeKeyManager<Aead>(&key_type_manager),
          true),
      IsOk());
  auto result =
      Registry::get_key_manager<Mac>(ExampleKeyTypeManager().get_key_type());
  EXPECT_THAT(result,
              StatusIs(absl::StatusCode::kInvalidArgument,
                       AllOf(HasSubstr(ExampleKeyTypeManager().get_key_type()),
                             // Note: The C++ standard does not
                             // guarantee the next line.  If some
                             // toolchain update fails it, one can
                             // delete it.
                             HasSubstr(GetStaticTypeIndex<Aead>().name()))));
}

TEST_F(RegistryTest, RegisterKeyTypeManager) {
  if (IsFipsModeEnabled()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode";
  }

  EXPECT_THAT(Registry::RegisterKeyTypeManager(
                  std::make_unique<ExampleKeyTypeManager>(), true),
              IsOk());
}

TEST_F(RegistryTest, RegisterFipsKeyTypeManager) {
  if (!IsFipsModeEnabled() || !IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Only supported in FIPS-mode with BoringCrypto available.";
  }

  auto fips_key_manager = std::make_unique<ExampleKeyTypeManager>();

  ON_CALL(*fips_key_manager, FipsStatus())
      .WillByDefault(testing::Return(FipsCompatibility::kRequiresBoringCrypto));

  EXPECT_THAT(
      Registry::RegisterKeyTypeManager(std::move(fips_key_manager), true),
      IsOk());
}

TEST_F(RegistryTest, RegisterFipsKeyTypeManagerNoBoringCrypto) {
  if (!IsFipsModeEnabled() || IsFipsEnabledInSsl()) {
    GTEST_SKIP()
        << "Only supported in FIPS-mode with BoringCrypto not available.";
  }

  auto fips_key_manager = std::make_unique<ExampleKeyTypeManager>();

  ON_CALL(*fips_key_manager, FipsStatus())
      .WillByDefault(testing::Return(FipsCompatibility::kNotFips));

  EXPECT_THAT(
      Registry::RegisterKeyTypeManager(std::move(fips_key_manager), true),
      StatusIs(absl::StatusCode::kInternal));
}

TEST_F(RegistryTest, KeyTypeManagerGetFirstKeyManager) {
  if (IsFipsModeEnabled()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode";
  }

  EXPECT_THAT(Registry::RegisterKeyTypeManager(
                  std::make_unique<ExampleKeyTypeManager>(), true),
              IsOk());
  AesGcmKeyFormat format;
  format.set_key_size(16);
  AesGcmKey key = ExampleKeyTypeManager().CreateKey(format).value();
  auto aead = Registry::get_key_manager<Aead>(
                  "type.googleapis.com/google.crypto.tink.AesGcmKey")
                  .value()
                  ->GetPrimitive(key)
                  .value();
  std::string encryption = aead->Encrypt("TESTMESSAGE", "").value();
  std::string decryption = aead->Decrypt(encryption, "").value();
  EXPECT_THAT(decryption, Eq("TESTMESSAGE"));
}

TEST_F(RegistryTest, KeyTypeManagerGetSecondKeyManager) {
  if (IsFipsModeEnabled()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode";
  }

  EXPECT_THAT(Registry::RegisterKeyTypeManager(
                  std::make_unique<ExampleKeyTypeManager>(), true),
              IsOk());
  AesGcmKeyFormat format;
  format.set_key_size(16);
  AesGcmKey key = ExampleKeyTypeManager().CreateKey(format).value();
  auto aead_variant = Registry::get_key_manager<AeadVariant>(
                          "type.googleapis.com/google.crypto.tink.AesGcmKey")
                          .value()
                          ->GetPrimitive(key)
                          .value();
  EXPECT_THAT(aead_variant->get(), Eq(key.key_value()));
}

TEST_F(RegistryTest, KeyTypeManagerNotSupportedPrimitive) {
  if (IsFipsModeEnabled()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode";
  }

  EXPECT_THAT(Registry::RegisterKeyTypeManager(
                  std::make_unique<ExampleKeyTypeManager>(), true),
              IsOk());
  EXPECT_THAT(Registry::get_key_manager<Mac>(
                  "type.googleapis.com/google.crypto.tink.AesGcmKey")
                  .status(),
              StatusIs(absl::StatusCode::kInvalidArgument,
                       HasSubstr("not among supported primitives")));
}

// Tests that if we register a key manager once more after a call to
// get_key_manager, the key manager previously obtained with "get_key_manager()"
// remains valid.
TEST_F(RegistryTest, GetKeyManagerRemainsValidForKeyTypeManagers) {
  if (IsFipsModeEnabled()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode";
  }

  EXPECT_THAT(Registry::RegisterKeyTypeManager(
                  std::make_unique<ExampleKeyTypeManager>(), true),
              IsOk());

  absl::StatusOr<const KeyManager<Aead>*> key_manager =
      Registry::get_key_manager<Aead>(ExampleKeyTypeManager().get_key_type());
  ASSERT_THAT(key_manager, IsOk());
  EXPECT_THAT(Registry::RegisterKeyTypeManager(
                  std::make_unique<ExampleKeyTypeManager>(), true),
              IsOk());
  EXPECT_THAT(key_manager.value()->get_key_type(),
              Eq(ExampleKeyTypeManager().get_key_type()));
}

TEST_F(RegistryTest, KeyTypeManagerNewKey) {
  if (IsFipsModeEnabled()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode";
  }

  EXPECT_THAT(Registry::RegisterKeyTypeManager(
                  std::make_unique<ExampleKeyTypeManager>(), true),
              IsOk());

  AesGcmKeyFormat format;
  format.set_key_size(32);
  KeyTemplate key_template;
  key_template.set_type_url("type.googleapis.com/google.crypto.tink.AesGcmKey");
  key_template.set_value(format.SerializeAsString());

  KeyData key_data = *Registry::NewKeyData(key_template).value();
  EXPECT_THAT(key_data.type_url(),
              Eq("type.googleapis.com/google.crypto.tink.AesGcmKey"));
  EXPECT_THAT(key_data.key_material_type(),
              Eq(google::crypto::tink::KeyData::SYMMETRIC));
  AesGcmKey key;
  ASSERT_TRUE(key.ParseFromString(key_data.value()));
  EXPECT_THAT(key.key_value(), SizeIs(32));
}

TEST_F(RegistryTest, KeyTypeManagerNewKeyInvalidSize) {
  if (IsFipsModeEnabled()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode";
  }

  EXPECT_THAT(Registry::RegisterKeyTypeManager(
                  std::make_unique<ExampleKeyTypeManager>(), true),
              IsOk());

  AesGcmKeyFormat format;
  format.set_key_size(33);
  KeyTemplate key_template;
  key_template.set_type_url("type.googleapis.com/google.crypto.tink.AesGcmKey");
  key_template.set_value(format.SerializeAsString());

  EXPECT_THAT(Registry::NewKeyData(key_template), IsOk());
}

TEST_F(RegistryTest, KeyTypeManagerDeriveKey) {
  if (IsFipsModeEnabled()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode";
  }

  EXPECT_THAT(Registry::RegisterKeyTypeManager(
                  std::make_unique<ExampleKeyTypeManager>(), true),
              IsOk());

  AesGcmKeyFormat format;
  format.set_key_size(32);
  KeyTemplate key_template;
  key_template.set_type_url("type.googleapis.com/google.crypto.tink.AesGcmKey");
  key_template.set_value(format.SerializeAsString());

  crypto::tink::util::IstreamInputStream input_stream{
      std::make_unique<std::stringstream>(
          "0123456789012345678901234567890123456789")};

  auto key_data_or =
      RegistryImpl::GlobalInstance().DeriveKey(key_template, &input_stream);
  ASSERT_THAT(key_data_or, IsOk());
  EXPECT_THAT(key_data_or.value().type_url(), Eq(key_template.type_url()));
  AesGcmKey key;
  EXPECT_TRUE(key.ParseFromString(key_data_or.value().value()));
  // 32 byte prefix of above string.
  EXPECT_THAT(key.key_value(), Eq("01234567890123456789012345678901"));
}

// The same, but we register the key manager twice. This should catch some of
// the possible lifetime issues.
TEST_F(RegistryTest, KeyTypeManagerDeriveKeyRegisterTwice) {
  if (IsFipsModeEnabled()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode";
  }

  EXPECT_THAT(Registry::RegisterKeyTypeManager(
                  std::make_unique<ExampleKeyTypeManager>(), true),
              IsOk());
  EXPECT_THAT(Registry::RegisterKeyTypeManager(
                  std::make_unique<ExampleKeyTypeManager>(), true),
              IsOk());

  AesGcmKeyFormat format;
  format.set_key_size(32);
  KeyTemplate key_template;
  key_template.set_type_url("type.googleapis.com/google.crypto.tink.AesGcmKey");
  key_template.set_value(format.SerializeAsString());

  crypto::tink::util::IstreamInputStream input_stream{
      std::make_unique<std::stringstream>(
          "0123456789012345678901234567890123456789")};

  auto key_data_or =
      RegistryImpl::GlobalInstance().DeriveKey(key_template, &input_stream);
  ASSERT_THAT(key_data_or, IsOk());
  EXPECT_THAT(key_data_or.value().type_url(), Eq(key_template.type_url()));
  AesGcmKey key;
  EXPECT_TRUE(key.ParseFromString(key_data_or.value().value()));
  // 32 byte prefix of above string.
  EXPECT_THAT(key.key_value(), Eq("01234567890123456789012345678901"));
}

// Tests that if we register a KeyManager instead of a KeyTypeManager, DeriveKey
// fails properly.
TEST_F(RegistryTest, KeyManagerDeriveKeyFail) {
  std::string key_type = "type.googleapis.com/google.crypto.tink.AesGcmKey";
  ASSERT_THAT(Registry::RegisterKeyManager(
                  std::make_unique<TestAeadKeyManager>(key_type),
                  /* new_key_allowed= */ true),
              IsOk());

  KeyTemplate key_template;
  key_template.set_type_url("type.googleapis.com/google.crypto.tink.AesGcmKey");

  EXPECT_THAT(
      RegistryImpl::GlobalInstance().DeriveKey(key_template, nullptr).status(),
      StatusIs(absl::StatusCode::kInvalidArgument, HasSubstr("cannot derive")));
}

TEST_F(RegistryTest, KeyManagerDeriveNotRegistered) {
  KeyTemplate key_template;
  key_template.set_type_url("some_inexistent_keytype");

  EXPECT_THAT(
      RegistryImpl::GlobalInstance().DeriveKey(key_template, nullptr).status(),
      StatusIs(absl::StatusCode::kNotFound, HasSubstr("No manager")));
}

TEST_F(RegistryTest, RegisterKeyTypeManagerTwiceMoreRestrictive) {
  if (IsFipsModeEnabled()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode";
  }

  EXPECT_THAT(Registry::RegisterKeyTypeManager(
                  std::make_unique<ExampleKeyTypeManager>(), true),
              IsOk());
  EXPECT_THAT(Registry::RegisterKeyTypeManager(
                  std::make_unique<ExampleKeyTypeManager>(), false),
              IsOk());
}

TEST_F(RegistryTest, RegisterKeyTypeManagerTwice) {
  if (IsFipsModeEnabled()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode";
  }

  EXPECT_THAT(Registry::RegisterKeyTypeManager(
                  std::make_unique<ExampleKeyTypeManager>(), true),
              IsOk());
  EXPECT_THAT(Registry::RegisterKeyTypeManager(
                  std::make_unique<ExampleKeyTypeManager>(), true),
              IsOk());
  EXPECT_THAT(Registry::RegisterKeyTypeManager(
                  std::make_unique<ExampleKeyTypeManager>(), false),
              IsOk());
  EXPECT_THAT(Registry::RegisterKeyTypeManager(
                  std::make_unique<ExampleKeyTypeManager>(), false),
              IsOk());
}

TEST_F(RegistryTest, RegisterKeyTypeManagerLessRestrictive) {
  if (IsFipsModeEnabled()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode";
  }

  EXPECT_THAT(Registry::RegisterKeyTypeManager(
                  std::make_unique<ExampleKeyTypeManager>(), false),
              IsOk());
  EXPECT_THAT(Registry::RegisterKeyTypeManager(
                  std::make_unique<ExampleKeyTypeManager>(), true),
              StatusIs(absl::StatusCode::kAlreadyExists));
}

TEST_F(RegistryTest, RegisterKeyTypeManagerBeforeKeyManager) {
  if (IsFipsModeEnabled()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode";
  }

  EXPECT_THAT(Registry::RegisterKeyTypeManager(
                  std::make_unique<ExampleKeyTypeManager>(), true),
              IsOk());
  EXPECT_THAT(Registry::RegisterKeyManager(
                  std::make_unique<TestAeadKeyManager>(
                      "type.googleapis.com/google.crypto.tink.AesGcmKey"),
                  true),
              StatusIs(absl::StatusCode::kAlreadyExists));
}

TEST_F(RegistryTest, RegisterKeyTypeManagerAfterKeyManager) {
  if (IsFipsModeEnabled()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode";
  }

  EXPECT_THAT(Registry::RegisterKeyManager(
                  std::make_unique<TestAeadKeyManager>(
                      "type.googleapis.com/google.crypto.tink.AesGcmKey"),
                  true),
              IsOk());
  EXPECT_THAT(Registry::RegisterKeyTypeManager(
                  std::make_unique<ExampleKeyTypeManager>(), true),
              StatusIs(absl::StatusCode::kAlreadyExists));
}

}  // namespace

// NOTE: These are outside of the anonymous namespace to allow compiling with
// MSVC.
class PrivatePrimitiveA {
 private:
  TINK_INTERNAL_RTTI_SET_TYPE_ID(30055);
};
class PrivatePrimitiveB {
 private:
  TINK_INTERNAL_RTTI_SET_TYPE_ID(30056);
};

namespace {

class TestPrivateKeyTypeManager
    : public PrivateKeyTypeManager<EcdsaPrivateKey, EcdsaKeyFormat,
                                   EcdsaPublicKey,
                                   List<PrivatePrimitiveA, PrivatePrimitiveB>> {
 public:
  class PrivatePrimitiveAFactory : public PrimitiveFactory<PrivatePrimitiveA> {
   public:
    absl::StatusOr<std::unique_ptr<PrivatePrimitiveA>> Create(
        const EcdsaPrivateKey& key) const override {
      return absl::Status(absl::StatusCode::kUnimplemented, "Not implemented");
    }
  };
  class PrivatePrimitiveBFactory : public PrimitiveFactory<PrivatePrimitiveB> {
   public:
    absl::StatusOr<std::unique_ptr<PrivatePrimitiveB>> Create(
        const EcdsaPrivateKey& key) const override {
      return absl::Status(absl::StatusCode::kUnimplemented, "Not implemented");
    }
  };

  TestPrivateKeyTypeManager()
      : PrivateKeyTypeManager(std::make_unique<PrivatePrimitiveAFactory>(),
                              std::make_unique<PrivatePrimitiveBFactory>()) {}

  google::crypto::tink::KeyData::KeyMaterialType key_material_type()
      const override {
    return google::crypto::tink::KeyData::ASYMMETRIC_PRIVATE;
  }

  uint32_t get_version() const override { return 0; }
  absl::Status ValidateKey(const EcdsaPrivateKey& key) const override {
    return absl::OkStatus();
  }
  absl::Status ValidateKeyFormat(const EcdsaKeyFormat& key) const override {
    return absl::OkStatus();
  }

  const std::string& get_key_type() const override { return kKeyType; }

  absl::StatusOr<EcdsaPrivateKey> CreateKey(
      const EcdsaKeyFormat& key_format) const override {
    EcdsaPublicKey public_key;
    *public_key.mutable_params() = key_format.params();
    EcdsaPrivateKey result;
    *result.mutable_public_key() = public_key;
    return result;
  }

  absl::StatusOr<EcdsaPublicKey> GetPublicKey(
      const EcdsaPrivateKey& private_key) const override {
    return private_key.public_key();
  }

  MOCK_METHOD(FipsCompatibility, FipsStatus, (), (const, override));

 private:
  TINK_INTERNAL_RTTI_ADD_METHODS_DERIVED(KeyTypeManagerBase);
  TINK_INTERNAL_RTTI_SET_TYPE_ID(30059);

  const std::string kKeyType =
      "type.googleapis.com/google.crypto.tink.EcdsaPrivateKey";
};

}  // namespace

// NOTE: These are outside of the anonymous namespace to allow compiling with
// MSVC.
class PublicPrimitiveA {
 private:
  TINK_INTERNAL_RTTI_SET_TYPE_ID(30057);
};
class PublicPrimitiveB {
 private:
  TINK_INTERNAL_RTTI_SET_TYPE_ID(30058);
};

namespace {

class TestPublicKeyTypeManager
    : public KeyTypeManager<EcdsaPublicKey, void,
                            List<PublicPrimitiveA, PublicPrimitiveB>> {
 public:
  class PublicPrimitiveAFactory : public PrimitiveFactory<PublicPrimitiveA> {
   public:
    absl::StatusOr<std::unique_ptr<PublicPrimitiveA>> Create(
        const EcdsaPublicKey& key) const override {
      return absl::Status(absl::StatusCode::kUnimplemented, "Not implemented");
    }
  };
  class PublicPrimitiveBFactory : public PrimitiveFactory<PublicPrimitiveB> {
   public:
    absl::StatusOr<std::unique_ptr<PublicPrimitiveB>> Create(
        const EcdsaPublicKey& key) const override {
      return absl::Status(absl::StatusCode::kUnimplemented, "Not implemented");
    }
  };

  TestPublicKeyTypeManager()
      : KeyTypeManager(std::make_unique<PublicPrimitiveAFactory>(),
                       std::make_unique<PublicPrimitiveBFactory>()) {}

  google::crypto::tink::KeyData::KeyMaterialType key_material_type()
      const override {
    return google::crypto::tink::KeyData::ASYMMETRIC_PRIVATE;
  }

  uint32_t get_version() const override { return 0; }
  absl::Status ValidateKey(const EcdsaPublicKey& key) const override {
    return absl::OkStatus();
  }

  const std::string& get_key_type() const override { return kKeyType; }

  MOCK_METHOD(FipsCompatibility, FipsStatus, (), (const, override));

 private:
  TINK_INTERNAL_RTTI_ADD_METHODS_DERIVED(KeyTypeManagerBase);
  TINK_INTERNAL_RTTI_SET_TYPE_ID(30060);

  const std::string kKeyType =
      "type.googleapis.com/google.crypto.tink.EcdsaPublicKey";
};

std::unique_ptr<TestPrivateKeyTypeManager>
CreateTestPrivateKeyManagerFipsCompatible() {
  auto private_key_manager = std::make_unique<TestPrivateKeyTypeManager>();
  ON_CALL(*private_key_manager, FipsStatus())
      .WillByDefault(testing::Return(FipsCompatibility::kRequiresBoringCrypto));
  return private_key_manager;
}

std::unique_ptr<TestPublicKeyTypeManager>
CreateTestPublicKeyManagerFipsCompatible() {
  auto public_key_manager = std::make_unique<TestPublicKeyTypeManager>();
  ON_CALL(*public_key_manager, FipsStatus())
      .WillByDefault(testing::Return(FipsCompatibility::kRequiresBoringCrypto));
  return public_key_manager;
}

TEST_F(RegistryTest, RegisterAsymmetricKeyManagers) {
  if (IsFipsModeEnabled() && !IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Not supported if FIPS-mode is used and BoringCrypto is "
                    "not available";
  }

  absl::Status status = Registry::RegisterAsymmetricKeyManagers(
      CreateTestPrivateKeyManagerFipsCompatible(),
      CreateTestPublicKeyManagerFipsCompatible(), true);
  ASSERT_THAT(status, IsOk());
}

TEST_F(RegistryTest, AsymmetricMoreRestrictiveNewKey) {
  if (IsFipsModeEnabled() && !IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Not supported if FIPS-mode is used and BoringCrypto is "
                    "not available";
  }

  ASSERT_THAT(Registry::RegisterAsymmetricKeyManagers(
                  CreateTestPrivateKeyManagerFipsCompatible(),
                  CreateTestPublicKeyManagerFipsCompatible(), true),
              IsOk());

  absl::Status status = Registry::RegisterAsymmetricKeyManagers(
      CreateTestPrivateKeyManagerFipsCompatible(),
      CreateTestPublicKeyManagerFipsCompatible(), false);
  ASSERT_THAT(status, IsOk());
}

TEST_F(RegistryTest, AsymmetricSameNewKey) {
  if (IsFipsModeEnabled() && !IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Not supported if FIPS-mode is used and BoringCrypto is "
                    "not available";
  }

  ASSERT_THAT(Registry::RegisterAsymmetricKeyManagers(
                  CreateTestPrivateKeyManagerFipsCompatible(),
                  CreateTestPublicKeyManagerFipsCompatible(), true),
              IsOk());
  absl::Status status = Registry::RegisterAsymmetricKeyManagers(
      CreateTestPrivateKeyManagerFipsCompatible(),
      CreateTestPublicKeyManagerFipsCompatible(), true);
  ASSERT_THAT(status, IsOk());

  ASSERT_THAT(Registry::RegisterAsymmetricKeyManagers(
                  CreateTestPrivateKeyManagerFipsCompatible(),
                  CreateTestPublicKeyManagerFipsCompatible(), false),
              IsOk());
  status = Registry::RegisterAsymmetricKeyManagers(
      CreateTestPrivateKeyManagerFipsCompatible(),
      CreateTestPublicKeyManagerFipsCompatible(), false);
  ASSERT_THAT(status, IsOk());
}

TEST_F(RegistryTest, AsymmetricLessRestrictiveGivesError) {
  if (IsFipsModeEnabled() && !IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Not supported if FIPS-mode is used and BoringCrypto is "
                    "not available";
  }

  absl::Status status = Registry::RegisterAsymmetricKeyManagers(
      CreateTestPrivateKeyManagerFipsCompatible(),
      CreateTestPublicKeyManagerFipsCompatible(), false);
  ASSERT_THAT(status, IsOk());
  EXPECT_THAT(Registry::RegisterAsymmetricKeyManagers(
                  CreateTestPrivateKeyManagerFipsCompatible(),
                  CreateTestPublicKeyManagerFipsCompatible(), true),
              StatusIs(absl::StatusCode::kAlreadyExists,
                       HasSubstr("forbidden new key operation")));
}

// Tests that if we register asymmetric key managers once more after a call to
// get_key_manager, the key manager previously obtained with "get_key_manager()"
// remains valid.

TEST_F(RegistryTest, RegisterAsymmetricKeyManagersGetKeyManagerStaysValid) {
  if (IsFipsModeEnabled() && !IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Not supported if FIPS-mode is used and BoringCrypto is "
                    "not available";
  }

  ASSERT_THAT(Registry::RegisterAsymmetricKeyManagers(
                  CreateTestPrivateKeyManagerFipsCompatible(),
                  CreateTestPublicKeyManagerFipsCompatible(), true),
              IsOk());

  absl::StatusOr<const KeyManager<PrivatePrimitiveA>*> private_key_manager =
      Registry::get_key_manager<PrivatePrimitiveA>(
          TestPrivateKeyTypeManager().get_key_type());
  absl::StatusOr<const KeyManager<PublicPrimitiveA>*> public_key_manager =
      Registry::get_key_manager<PublicPrimitiveA>(
          TestPublicKeyTypeManager().get_key_type());

  ASSERT_THAT(Registry::RegisterAsymmetricKeyManagers(
                  CreateTestPrivateKeyManagerFipsCompatible(),
                  CreateTestPublicKeyManagerFipsCompatible(), true),
              IsOk());

  EXPECT_THAT(private_key_manager.value()->get_key_type(),
              Eq(TestPrivateKeyTypeManager().get_key_type()));
  EXPECT_THAT(public_key_manager.value()->get_key_type(),
              Eq(TestPublicKeyTypeManager().get_key_type()));
}

TEST_F(RegistryTest, AsymmetricPrivateRegisterAlone) {
  if (IsFipsModeEnabled() && !IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Not supported if FIPS-mode is used and BoringCrypto is "
                    "not available";
  }

  ASSERT_THAT(Registry::RegisterKeyTypeManager(
                  CreateTestPrivateKeyManagerFipsCompatible(), true),
              IsOk());
  ASSERT_THAT(Registry::RegisterKeyTypeManager(
                  CreateTestPublicKeyManagerFipsCompatible(), true),
              IsOk());
  // Registering the same as asymmetric key managers must fail, because doing so
  // would mean we invalidate key managers previously obtained with
  // get_key_manager().
  ASSERT_THAT(Registry::RegisterAsymmetricKeyManagers(
                  CreateTestPrivateKeyManagerFipsCompatible(),
                  CreateTestPublicKeyManagerFipsCompatible(), true),
              Not(IsOk()));
  ASSERT_THAT(Registry::RegisterKeyTypeManager(
                  CreateTestPrivateKeyManagerFipsCompatible(), true),
              IsOk());
  ASSERT_THAT(Registry::RegisterKeyTypeManager(
                  CreateTestPublicKeyManagerFipsCompatible(), true),
              IsOk());
}

TEST_F(RegistryTest, AsymmetricGetPrimitiveA) {
  if (IsFipsModeEnabled() && !IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Not supported if FIPS-mode is used and BoringCrypto is "
                    "not available";
  }

  ASSERT_THAT(Registry::RegisterAsymmetricKeyManagers(
                  CreateTestPrivateKeyManagerFipsCompatible(),
                  CreateTestPublicKeyManagerFipsCompatible(), true),
              IsOk());
  absl::StatusOr<const KeyManager<PrivatePrimitiveA>*> km =
      Registry::get_key_manager<PrivatePrimitiveA>(
          TestPrivateKeyTypeManager().get_key_type());
  ASSERT_THAT(km, IsOk());
  EXPECT_THAT(km.value()->get_key_type(),
              Eq(TestPrivateKeyTypeManager().get_key_type()));
}

TEST_F(RegistryTest, AsymmetricGetPrimitiveB) {
  if (IsFipsModeEnabled() && !IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Not supported if FIPS-mode is used and BoringCrypto is "
                    "not available";
  }

  ASSERT_THAT(Registry::RegisterAsymmetricKeyManagers(
                  CreateTestPrivateKeyManagerFipsCompatible(),
                  CreateTestPublicKeyManagerFipsCompatible(), true),
              IsOk());
  absl::StatusOr<const KeyManager<PrivatePrimitiveB>*> km =
      Registry::get_key_manager<PrivatePrimitiveB>(
          TestPrivateKeyTypeManager().get_key_type());
  ASSERT_THAT(km, IsOk());
  EXPECT_THAT(km.value()->get_key_type(),
              Eq(TestPrivateKeyTypeManager().get_key_type()));
}

TEST_F(RegistryTest, AsymmetricGetPublicPrimitiveA) {
  if (IsFipsModeEnabled() && !IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Not supported if FIPS-mode is used and BoringCrypto is "
                    "not available";
  }

  ASSERT_THAT(Registry::RegisterAsymmetricKeyManagers(
                  CreateTestPrivateKeyManagerFipsCompatible(),
                  CreateTestPublicKeyManagerFipsCompatible(), true),
              IsOk());
  absl::StatusOr<const KeyManager<PublicPrimitiveA>*> km =
      Registry::get_key_manager<PublicPrimitiveA>(
          TestPublicKeyTypeManager().get_key_type());
  ASSERT_THAT(km, IsOk());
  EXPECT_THAT(km.value()->get_key_type(),
              Eq(TestPublicKeyTypeManager().get_key_type()));
}

TEST_F(RegistryTest, AsymmetricGetPublicPrimitiveB) {
  if (IsFipsModeEnabled() && !IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Not supported if FIPS-mode is used and BoringCrypto is "
                    "not available";
  }

  ASSERT_THAT(Registry::RegisterAsymmetricKeyManagers(
                  CreateTestPrivateKeyManagerFipsCompatible(),
                  CreateTestPublicKeyManagerFipsCompatible(), true),
              IsOk());
  absl::StatusOr<const KeyManager<PublicPrimitiveB>*> km =
      Registry::get_key_manager<PublicPrimitiveB>(
          TestPublicKeyTypeManager().get_key_type());
  ASSERT_THAT(km, IsOk());
  EXPECT_THAT(km.value()->get_key_type(),
              Eq(TestPublicKeyTypeManager().get_key_type()));
}

TEST_F(RegistryTest, AsymmetricGetWrongPrimitiveError) {
  if (IsFipsModeEnabled() && !IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Not supported if FIPS-mode is used and BoringCrypto is "
                    "not available";
  }

  ASSERT_THAT(Registry::RegisterAsymmetricKeyManagers(
                  CreateTestPrivateKeyManagerFipsCompatible(),
                  CreateTestPublicKeyManagerFipsCompatible(), true),
              IsOk());
  absl::StatusOr<const KeyManager<PublicPrimitiveA>*> km =
      Registry::get_key_manager<PublicPrimitiveA>(
          TestPrivateKeyTypeManager().get_key_type());
  EXPECT_THAT(km.status(),
              StatusIs(absl::StatusCode::kInvalidArgument,
                       HasSubstr("not among supported primitives")));
}

class PrivateKeyManagerImplTest : public testing::Test {
  void SetUp() override { Registry::Reset(); }

  void TearDown() override {
    // Reset is needed here to ensure Mock objects get deleted and do not leak.
    Registry::Reset();
  }
};

TEST_F(PrivateKeyManagerImplTest, AsymmetricFactoryNewKeyFromMessage) {
  if (IsFipsModeEnabled() && !IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Not supported if FIPS-mode is used and BoringCrypto is "
                    "not available";
  }

  ASSERT_THAT(Registry::RegisterAsymmetricKeyManagers(
                  CreateTestPrivateKeyManagerFipsCompatible(),
                  CreateTestPublicKeyManagerFipsCompatible(), true),
              IsOk());

  EcdsaKeyFormat key_format;
  key_format.mutable_params()->set_encoding(EcdsaSignatureEncoding::DER);
  KeyTemplate key_template;
  key_template.set_type_url(TestPrivateKeyTypeManager().get_key_type());
  key_template.set_value(key_format.SerializeAsString());
  key_template.set_output_prefix_type(OutputPrefixType::TINK);
  std::unique_ptr<KeyData> key_data =
      Registry::NewKeyData(key_template).value();
  EXPECT_THAT(key_data->type_url(),
              Eq(TestPrivateKeyTypeManager().get_key_type()));
  EcdsaPrivateKey private_key;
  ASSERT_TRUE(private_key.ParseFromString(key_data->value()));
  EXPECT_THAT(private_key.public_key().params().encoding(),
              Eq(EcdsaSignatureEncoding::DER));
}

TEST_F(PrivateKeyManagerImplTest, AsymmetricNewKeyDisallowed) {
  if (IsFipsModeEnabled() && !IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Not supported if FIPS-mode is used and BoringCrypto is "
                    "not available";
  }

  ASSERT_THAT(Registry::RegisterAsymmetricKeyManagers(
                  CreateTestPrivateKeyManagerFipsCompatible(),
                  CreateTestPublicKeyManagerFipsCompatible(), true),
              IsOk());
  ASSERT_THAT(Registry::RegisterAsymmetricKeyManagers(
                  CreateTestPrivateKeyManagerFipsCompatible(),
                  CreateTestPublicKeyManagerFipsCompatible(), false),
              IsOk());

  KeyTemplate key_template;
  key_template.set_type_url(TestPrivateKeyTypeManager().get_key_type());
  EXPECT_THAT(
      Registry::NewKeyData(key_template).status(),
      StatusIs(absl::StatusCode::kInvalidArgument, HasSubstr("not allow")));
}

TEST_F(RegistryTest, AsymmetricGetPublicKeyData) {
  if (IsFipsModeEnabled() && !IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Not supported if FIPS-mode is used and BoringCrypto is "
                    "not available";
  }

  absl::Status status = Registry::RegisterAsymmetricKeyManagers(
      CreateTestPrivateKeyManagerFipsCompatible(),
      CreateTestPublicKeyManagerFipsCompatible(), true);
  EcdsaPrivateKey private_key;
  private_key.mutable_public_key()->mutable_params()->set_encoding(
      EcdsaSignatureEncoding::DER);

  std::unique_ptr<KeyData> key_data =
      Registry::GetPublicKeyData(TestPrivateKeyTypeManager().get_key_type(),
                                 private_key.SerializeAsString())
          .value();
  ASSERT_THAT(key_data->type_url(),
              Eq(TestPublicKeyTypeManager().get_key_type()));
  EcdsaPublicKey public_key;
  ASSERT_TRUE(public_key.ParseFromString(key_data->value()));
  EXPECT_THAT(public_key.params().encoding(), Eq(EcdsaSignatureEncoding::DER));
}

class TestPrivateKeyTypeManager2 : public TestPrivateKeyTypeManager {
 private:
  TINK_INTERNAL_RTTI_ADD_METHODS_DERIVED(TestPrivateKeyTypeManager);
  TINK_INTERNAL_RTTI_SET_TYPE_ID(30061);
};
class TestPublicKeyTypeManager2 : public TestPublicKeyTypeManager {
 private:
  TINK_INTERNAL_RTTI_ADD_METHODS_DERIVED(TestPublicKeyTypeManager);
  TINK_INTERNAL_RTTI_SET_TYPE_ID(30062);
};

TEST_F(RegistryTest, RegisterAssymmetricReregistrationWithWrongClasses) {
  if (IsFipsModeEnabled()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode";
  }

  ASSERT_THAT(Registry::RegisterAsymmetricKeyManagers(
                  std::make_unique<TestPrivateKeyTypeManager>(),
                  std::make_unique<TestPublicKeyTypeManager>(), true),
              IsOk());
  EXPECT_THAT(Registry::RegisterAsymmetricKeyManagers(
                  std::make_unique<TestPrivateKeyTypeManager2>(),
                  std::make_unique<TestPublicKeyTypeManager>(), true),
              StatusIs(absl::StatusCode::kAlreadyExists,
                       HasSubstr("already registered")));
  EXPECT_THAT(Registry::RegisterAsymmetricKeyManagers(
                  std::make_unique<TestPrivateKeyTypeManager>(),
                  std::make_unique<TestPublicKeyTypeManager2>(), true),
              StatusIs(absl::StatusCode::kAlreadyExists,
                       HasSubstr("already registered")));
  EXPECT_THAT(Registry::RegisterAsymmetricKeyManagers(
                  std::make_unique<TestPrivateKeyTypeManager2>(),
                  std::make_unique<TestPublicKeyTypeManager2>(), true),
              StatusIs(absl::StatusCode::kAlreadyExists,
                       HasSubstr("already registered")));
  EXPECT_THAT(Registry::RegisterKeyTypeManager(
                  std::make_unique<TestPrivateKeyTypeManager2>(), true),
              StatusIs(absl::StatusCode::kAlreadyExists,
                       HasSubstr("already registered")));
  EXPECT_THAT(Registry::RegisterKeyTypeManager(
                  std::make_unique<TestPublicKeyTypeManager2>(), true),
              StatusIs(absl::StatusCode::kAlreadyExists,
                       HasSubstr("already registered")));
}

class TestPublicKeyTypeManagerWithDifferentKeyType
    : public TestPublicKeyTypeManager {
  const std::string& get_key_type() const override { return kKeyType; }

 private:
  TINK_INTERNAL_RTTI_ADD_METHODS_DERIVED(TestPublicKeyTypeManager);
  TINK_INTERNAL_RTTI_SET_TYPE_ID(30063);

  const std::string kKeyType = "bla";
};

TEST_F(RegistryTest, RegisterAssymmetricReregistrationWithNewKeyType) {
  if (IsFipsModeEnabled()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode";
  }

  ASSERT_THAT(Registry::RegisterAsymmetricKeyManagers(
                  std::make_unique<TestPrivateKeyTypeManager>(),
                  std::make_unique<TestPublicKeyTypeManager>(), true),
              IsOk());
  EXPECT_THAT(
      Registry::RegisterAsymmetricKeyManagers(
          std::make_unique<TestPrivateKeyTypeManager>(),
          std::make_unique<TestPublicKeyTypeManagerWithDifferentKeyType>(),
          true),
      StatusIs(absl::StatusCode::kInvalidArgument,
               HasSubstr("impossible to register")));
}

// The DelegatingKeyTypeManager calls the registry
class DelegatingKeyTypeManager
    : public PrivateKeyTypeManager<EcdsaPrivateKey, EcdsaKeyFormat,
                                   EcdsaPublicKey, List<>> {
 public:
  DelegatingKeyTypeManager() : PrivateKeyTypeManager() {}

  void set_registry(RegistryImpl* registry) { registry_ = registry; }

  google::crypto::tink::KeyData::KeyMaterialType key_material_type()
      const override {
    return google::crypto::tink::KeyData::SYMMETRIC;
  }

  uint32_t get_version() const override { return kVersion; }

  const std::string& get_key_type() const override { return kKeyType; }

  absl::Status ValidateKey(const EcdsaPrivateKey& key) const override {
    return absl::OkStatus();
  }

  absl::Status ValidateKeyFormat(
      const EcdsaKeyFormat& key_format) const override {
    return absl::OkStatus();
  }

  absl::StatusOr<EcdsaPrivateKey> CreateKey(
      const EcdsaKeyFormat& key_format) const override {
    AesGcmKeyFormat format;
    KeyTemplate key_template;
    key_template.set_type_url(
        "type.googleapis.com/google.crypto.tink.AesGcmKey");
    key_template.set_value(format.SerializeAsString());
    auto result = registry_->NewKeyData(key_template);
    if (!result.ok()) return result.status();
    // Return a string we can check for.
    return absl::Status(absl::StatusCode::kDeadlineExceeded,
                        "CreateKey worked");
  }

  absl::StatusOr<EcdsaPrivateKey> DeriveKey(
      const EcdsaKeyFormat& key_format,
      InputStream* input_stream) const override {
    AesGcmKeyFormat format;
    KeyTemplate key_template;
    key_template.set_type_url(
        "type.googleapis.com/google.crypto.tink.AesGcmKey");
    key_template.set_value(format.SerializeAsString());

    auto result = registry_->DeriveKey(key_template, input_stream);
    if (!result.ok()) return result.status();
    // Return a string we can check for.
    return absl::Status(absl::StatusCode::kDeadlineExceeded,
                        "DeriveKey worked");
  }

  absl::StatusOr<EcdsaPublicKey> GetPublicKey(
      const EcdsaPrivateKey& private_key) const override {
    AesGcmKeyFormat format;
    KeyTemplate key_template;
    key_template.set_type_url(
        "type.googleapis.com/google.crypto.tink.AesGcmKey");
    key_template.set_value(format.SerializeAsString());
    auto result = registry_->NewKeyData(key_template);
    if (!result.ok()) return result.status();
    // Return a string we can check for.
    return absl::Status(absl::StatusCode::kDeadlineExceeded,
                        "GetPublicKey worked");
  }

 private:
  TINK_INTERNAL_RTTI_ADD_METHODS_DERIVED(KeyTypeManagerBase);
  TINK_INTERNAL_RTTI_SET_TYPE_ID(30064);

  RegistryImpl* registry_;

  static constexpr int kVersion = 0;
  const std::string kKeyType =
      "type.googleapis.com/google.crypto.tink.EcdsaPrivateKey";
};

class RegistryImplTest : public ::testing::Test {
 protected:
  void TearDown() override {
    // Calling RestrictToFipsIfEmpty() may call SetFipsRestricted(), which
    // set a global variable to true. We have to reset that after the test.
    UnSetFipsRestricted();
  }
};

// Check that we can call the registry again from within NewKeyData
TEST_F(RegistryImplTest, CanDelegateCreateKey) {
  if (IsFipsModeEnabled()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode";
  }

  RegistryImpl registry_impl;
  auto delegating_key_manager = std::make_unique<DelegatingKeyTypeManager>();
  delegating_key_manager->set_registry(&registry_impl);
  auto status =
      registry_impl
          .RegisterKeyTypeManager<EcdsaPrivateKey, EcdsaKeyFormat, List<>>(
              std::move(delegating_key_manager), true);
  EXPECT_THAT(status, IsOk());
  status = registry_impl.RegisterKeyTypeManager<AesGcmKey, AesGcmKeyFormat,
                                                List<Aead, AeadVariant>>(
      std::make_unique<ExampleKeyTypeManager>(), true);
  EXPECT_THAT(status, IsOk());

  EcdsaKeyFormat format;
  KeyTemplate key_template;
  key_template.set_type_url(
      "type.googleapis.com/google.crypto.tink.EcdsaPrivateKey");
  key_template.set_value(format.SerializeAsString());
  EXPECT_THAT(registry_impl.NewKeyData(key_template).status(),
              StatusIs(absl::StatusCode::kDeadlineExceeded,
                       HasSubstr("CreateKey worked")));
}

// Check that we can call the registry again from within NewKeyData
TEST_F(RegistryImplTest, CanDelegateDeriveKey) {
  if (IsFipsModeEnabled()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode";
  }

  RegistryImpl registry_impl;
  auto delegating_key_manager = std::make_unique<DelegatingKeyTypeManager>();
  delegating_key_manager->set_registry(&registry_impl);
  auto status =
      registry_impl
          .RegisterKeyTypeManager<EcdsaPrivateKey, EcdsaKeyFormat, List<>>(
              std::move(delegating_key_manager), true);
  EXPECT_THAT(status, IsOk());
  status = registry_impl.RegisterKeyTypeManager<AesGcmKey, AesGcmKeyFormat,
                                                List<Aead, AeadVariant>>(
      std::make_unique<ExampleKeyTypeManager>(), true);
  EXPECT_THAT(status, IsOk());

  EcdsaKeyFormat format;
  KeyTemplate key_template;
  key_template.set_type_url(
      "type.googleapis.com/google.crypto.tink.EcdsaPrivateKey");
  key_template.set_value(format.SerializeAsString());
  EXPECT_THAT(registry_impl.DeriveKey(key_template, nullptr).status(),
              StatusIs(absl::StatusCode::kDeadlineExceeded,
                       HasSubstr("DeriveKey worked")));
}

TEST_F(RegistryImplTest, CanDelegateGetPublicKey) {
  if (IsFipsModeEnabled()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode";
  }

  RegistryImpl registry_impl;
  auto delegating_key_manager = std::make_unique<DelegatingKeyTypeManager>();
  delegating_key_manager->set_registry(&registry_impl);
  auto status = registry_impl.RegisterAsymmetricKeyManagers(
      delegating_key_manager.release(),
      std::make_unique<TestPublicKeyTypeManager>().release(), true);
  EXPECT_THAT(status, IsOk());
  status = registry_impl.RegisterKeyTypeManager<AesGcmKey, AesGcmKeyFormat,
                                                List<Aead, AeadVariant>>(
      std::make_unique<ExampleKeyTypeManager>(), true);
  EXPECT_THAT(status, IsOk());

  EcdsaPrivateKey private_key;
  private_key.mutable_public_key()->mutable_params()->set_encoding(
      EcdsaSignatureEncoding::DER);

  EXPECT_THAT(registry_impl
                  .GetPublicKeyData(DelegatingKeyTypeManager().get_key_type(),
                                    private_key.SerializeAsString())
                  .status(),
              StatusIs(absl::StatusCode::kDeadlineExceeded,
                       HasSubstr("GetPublicKey worked")));
}

TEST_F(RegistryImplTest, FipsRestrictionSucceedsOnEmptyRegistry) {
  RegistryImpl registry_impl;
  EXPECT_THAT(registry_impl.RestrictToFipsIfEmpty(), IsOk());
}

TEST_F(RegistryImplTest, FipsRestrictionSucceedsWhenSettingMultipleTimes) {
  RegistryImpl registry_impl;
  EXPECT_THAT(registry_impl.RestrictToFipsIfEmpty(), IsOk());
  EXPECT_THAT(registry_impl.RestrictToFipsIfEmpty(), IsOk());
  EXPECT_THAT(registry_impl.RestrictToFipsIfEmpty(), IsOk());
}

TEST_F(RegistryImplTest, FipsRestrictionSucceedsIfBuildInFipsMode) {
  if (!IsFipsModeEnabled()) {
    GTEST_SKIP() << "Not supported when Tink is not built in FIPS mode.";
  }
  RegistryImpl registry_impl;
  EXPECT_THAT(registry_impl.RestrictToFipsIfEmpty(), IsOk());
}

TEST_F(RegistryImplTest, FipsFailsIfNotEmpty) {
  if (IsFipsModeEnabled()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode";
  }

  auto fips_key_manager = std::make_unique<ExampleKeyTypeManager>();
  ON_CALL(*fips_key_manager, FipsStatus())
      .WillByDefault(testing::Return(FipsCompatibility::kRequiresBoringCrypto));

  RegistryImpl registry_impl;
  auto status = registry_impl.RegisterKeyTypeManager<AesGcmKey, AesGcmKeyFormat,
                                                     List<Aead, AeadVariant>>(
      std::move(fips_key_manager), true);
  EXPECT_THAT(status, IsOk());
  EXPECT_THAT(registry_impl.RestrictToFipsIfEmpty(),
              StatusIs(absl::StatusCode::kInternal));
}

TEST_F(RegistryImplTest, CanRegisterOnlyOneMonitoringFactory) {
  auto monitoring_client_factory =
      std::make_unique<internal::MockMonitoringClientFactory>();

  RegistryImpl registry_impl;
  EXPECT_THAT(registry_impl.RegisterMonitoringClientFactory(
                  std::move(monitoring_client_factory)),
              IsOk());
  ASSERT_THAT(registry_impl.GetMonitoringClientFactory(), Not(IsNull()));
  auto another_monitoring_client_factory =
      std::make_unique<internal::MockMonitoringClientFactory>();
  EXPECT_THAT(registry_impl.RegisterMonitoringClientFactory(
                  std::move(another_monitoring_client_factory)),
              StatusIs(absl::StatusCode::kAlreadyExists));
}

TEST_F(RegistryImplTest, CannotRegisterNullFactory) {
  RegistryImpl registry_impl;
  EXPECT_THAT(registry_impl.RegisterMonitoringClientFactory(nullptr),
              StatusIs(absl::StatusCode::kInvalidArgument));
  auto monitoring_client_factory =
      std::make_unique<internal::MockMonitoringClientFactory>();
  EXPECT_THAT(registry_impl.RegisterMonitoringClientFactory(
                  std::move(monitoring_client_factory)),
              IsOk());
  ASSERT_THAT(registry_impl.GetMonitoringClientFactory(), Not(IsNull()));
  EXPECT_THAT(registry_impl.RegisterMonitoringClientFactory(nullptr),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST_F(RegistryImplTest, WrappersFailWhenEntryHasNoPrimitive) {
  google::crypto::tink::KeysetInfo::KeyInfo key_info;
  key_info.set_key_id(1);
  key_info.set_output_prefix_type(google::crypto::tink::OutputPrefixType::TINK);
  key_info.set_status(google::crypto::tink::KeyStatusType::ENABLED);

  {
    PrimitiveSet<AeadVariant>::Builder builder;
    builder.AddPrimaryPrimitive(std::make_unique<AeadVariant>("a"), key_info);
    absl::StatusOr<PrimitiveSet<AeadVariant>> built_set =
        std::move(builder).Build();
    ASSERT_THAT(built_set, IsOk());
    auto primitive_set =
        std::make_unique<PrimitiveSet<AeadVariant>>(*std::move(built_set));
    primitive_set->get_all()[0]->ReleasePrimitive();

    EXPECT_THAT(AeadVariantWrapper().Wrap(std::move(primitive_set)).status(),
                StatusIs(absl::StatusCode::kInvalidArgument));
  }
  {
    PrimitiveSet<AeadVariant>::Builder builder;
    builder.AddPrimaryPrimitive(std::make_unique<AeadVariant>("a"), key_info);
    absl::StatusOr<PrimitiveSet<AeadVariant>> built_set =
        std::move(builder).Build();
    ASSERT_THAT(built_set, IsOk());
    auto primitive_set =
        std::make_unique<PrimitiveSet<AeadVariant>>(*std::move(built_set));
    primitive_set->get_all()[0]->ReleasePrimitive();

    EXPECT_THAT(
        AeadVariantToStringWrapper().Wrap(std::move(primitive_set)).status(),
        StatusIs(absl::StatusCode::kInvalidArgument));
  }
}

TEST_F(RegistryImplTest, TryGetPrimitiveUnregisteredReturnsNullptr) {
  RegistryImpl registry_impl;
  KeyData key_data;
  key_data.set_type_url("unregistered.type.url");
  EXPECT_THAT(registry_impl.TryGetPrimitive<Aead>(key_data),
              IsOkAndHolds(IsNull()));

  ASSERT_THAT(
      registry_impl.RegisterKeyManager(new TestAeadKeyManager("test.aead.type"),
                                       /*new_key_allowed=*/true),
      IsOk());
  EXPECT_THAT(registry_impl.TryGetPrimitive<Aead>(key_data),
              IsOkAndHolds(IsNull()));
}

TEST_F(RegistryImplTest, TryGetPrimitiveRegisteredReturnsPrimitive) {
  RegistryImpl registry_impl;
  ASSERT_THAT(
      registry_impl.RegisterKeyManager(new TestAeadKeyManager("test.aead.type"),
                                       /*new_key_allowed=*/true),
      IsOk());

  KeyData key_data;
  key_data.set_type_url("test.aead.type");
  absl::StatusOr<std::unique_ptr<Aead>> aead =
      registry_impl.TryGetPrimitive<Aead>(key_data);
  ASSERT_THAT(aead, IsOkAndHolds(NotNull()));
  EXPECT_THAT((*aead)->Encrypt("plaintext", "ad"), IsOk());
}

TEST_F(RegistryImplTest, TryGetPrimitivePropagatesManagerNotFound) {
  class NotFoundAeadKeyManager : public TestAeadKeyManager {
   public:
    explicit NotFoundAeadKeyManager(const std::string& key_type)
        : TestAeadKeyManager(key_type) {}

    absl::StatusOr<std::unique_ptr<Aead>> GetPrimitive(
        const KeyData&) const override {
      return absl::NotFoundError("manager not found");
    }
  };

  RegistryImpl registry_impl;
  ASSERT_THAT(registry_impl.RegisterKeyManager(
                  new NotFoundAeadKeyManager("notfound.aead.type"),
                  /*new_key_allowed=*/true),
              IsOk());

  KeyData key_data;
  key_data.set_type_url("notfound.aead.type");
  EXPECT_THAT(
      registry_impl.TryGetPrimitive<Aead>(key_data),
      StatusIs(absl::StatusCode::kNotFound, HasSubstr("manager not found")));
}

TEST_F(RegistryImplTest, TryGetPrimitiveRejectsNullptr) {
  class NullAeadKeyManager : public TestAeadKeyManager {
   public:
    explicit NullAeadKeyManager(const std::string& key_type)
        : TestAeadKeyManager(key_type) {}

    absl::StatusOr<std::unique_ptr<Aead>> GetPrimitive(
        const KeyData&) const override {
      return nullptr;
    }
  };

  RegistryImpl registry_impl;
  ASSERT_THAT(
      registry_impl.RegisterKeyManager(new NullAeadKeyManager("null.aead.type"),
                                       /*new_key_allowed=*/true),
      IsOk());

  KeyData key_data;
  key_data.set_type_url("null.aead.type");
  EXPECT_THAT(registry_impl.TryGetPrimitive<Aead>(key_data),
              StatusIs(absl::StatusCode::kInternal, HasSubstr("nullptr")));
}

TEST_F(RegistryImplTest, TryGetPrimitiveWrongPrimitiveReturnsInvalidArgument) {
  RegistryImpl registry_impl;
  ASSERT_THAT(
      registry_impl.RegisterKeyManager(new TestAeadKeyManager("test.aead.type"),
                                       /*new_key_allowed=*/true),
      IsOk());

  KeyData key_data;
  key_data.set_type_url("test.aead.type");
  EXPECT_THAT(registry_impl.TryGetPrimitive<Mac>(key_data),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

}  // namespace
}  // namespace internal
}  // namespace tink
}  // namespace crypto
