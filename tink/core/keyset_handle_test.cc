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

#include "tink/keyset_handle.h"

#include <cstdint>
#include <memory>
#include <optional>
#include <ostream>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/container/flat_hash_map.h"
#include "absl/log/absl_check.h"
#include "absl/status/status.h"
#include "absl/status/status_matchers.h"
#include "absl/status/statusor.h"
#include "absl/strings/str_cat.h"
#include "absl/strings/string_view.h"
#include "absl/types/optional.h"
#include "tink/aead.h"
#include "tink/aead/aead_wrapper.h"
#include "tink/annotations.h"
#include "tink/binary_keyset_reader.h"
#include "tink/binary_keyset_writer.h"
#include "tink/cleartext_keyset_handle.h"
#include "tink/config/global_registry.h"
#include "tink/configuration.h"
#include "tink/core/key_type_manager.h"
#include "tink/core/template_util.h"
#include "tink/input_stream.h"
#include "tink/insecure_secret_key_access.h"
#include "tink/internal/configuration_impl.h"
#include "tink/internal/fips_utils.h"
#include "tink/internal/key_gen_configuration_impl.h"
#include "tink/internal/key_parser.h"
#include "tink/internal/key_serializer.h"
#include "tink/internal/legacy_annotations.h"
#include "tink/internal/legacy_proto_key.h"
#include "tink/internal/legacy_proto_parameters.h"
#include "tink/internal/mutable_serialization_registry.h"
#include "tink/internal/parameters_parser.h"
#include "tink/internal/primitive_mode.h"
#include "tink/internal/primitive_set.h"
#include "tink/internal/proto_key_serialization.h"
#include "tink/internal/proto_parameters_serialization.h"
#include "tink/internal/serialization_registry.h"
#include "tink/internal/testing/test_only_key.h"
#include "tink/internal/testing/test_only_key_managers.h"
#include "tink/internal/testing/test_only_private_key.h"
#include "tink/internal/testing/test_only_public_key.h"
#include "tink/key.h"
#include "tink/key_gen_configuration.h"
#include "tink/key_status.h"
#include "tink/keyset_reader.h"
#include "tink/parameters.h"
#include "tink/partial_key_access.h"
#include "tink/primitive_wrapper.h"
#include "tink/private_key.h"
#include "tink/registry.h"
#include "tink/restricted_data.h"
#include "tink/rtti.h"
#include "tink/secret_key_access_token.h"
#include "tink/util/test_keyset_handle.h"
#include "tink/util/test_util.h"
#include "proto/test_only_key.pb.h"
#include "proto/tink.pb.h"
#include "proto/tink.tinkpb.h"

namespace crypto {
namespace tink {

using ::absl_testing::IsOk;
using ::absl_testing::IsOkAndHolds;
using ::absl_testing::StatusIs;
using ::crypto::tink::TestKeysetHandle;
using ::crypto::tink::internal::CreateTestOnlyKey;
using ::crypto::tink::internal::kTestOnlyKeySizeInBytes;
using ::crypto::tink::internal::kTestOnlyKeyTypeUrl;
using ::crypto::tink::internal::kTestOnlyLegacyKeyTypeUrl;
using ::crypto::tink::internal::kTestOnlyPrivateKeyTypeUrl;
using ::crypto::tink::internal::kTestOnlyPublicKeyTypeUrl;
using ::crypto::tink::internal::NewTestOnlyAead;
using ::crypto::tink::internal::TestOnlyKeyTemplate;
using ::crypto::tink::internal::TestOnlyKeyTypeManager;
using ::crypto::tink::internal::TestOnlyParameters;
using ::crypto::tink::internal::TestOnlyPrivateKeyTypeManager;
using ::crypto::tink::internal::TestOnlyPublicKeyTypeManager;
using ::crypto::tink::internal::TestOnlySymmetricKey;
using ::crypto::tink::test::AddKeyData;
using ::crypto::tink::test::AddLegacyKey;
using ::crypto::tink::test::AddRawKey;
using ::crypto::tink::test::AddTinkKey;
using ::crypto::tink::test::DummyAead;
using ::google::crypto::tink::EncryptedKeyset;
using ::google::crypto::tink::KeyData;
using ::google::crypto::tink::Keyset;
using ::google::crypto::tink::KeyStatusType;
using ::google::crypto::tink::KeyTemplate;
using ::google::crypto::tink::OutputPrefixType;
using ::google::crypto::tink::TestOnlyKey;
using ::google::crypto::tink::TestOnlyKeyFormat;
using ::google::crypto::tink::TestOnlyLegacyKey;
using ::google::crypto::tink::TestOnlyPrivateKey;
using ::testing::_;
using ::testing::ElementsAre;
using ::testing::Eq;
using ::testing::HasSubstr;
using ::testing::IsFalse;
using ::testing::IsTrue;
using ::testing::Not;
using ::testing::NotNull;
using ::testing::SizeIs;
using ::testing::StartsWith;
using ::testing::TestParamInfo;
using ::testing::Values;

namespace {

class KeysetHandleTest : public ::testing::Test {
 protected:
  // Registers only the proto serialization of the test-only keys, so they are
  // parsed into key classes, and no global key managers.
  void SetUp() override {
    Registry::Reset();
    internal::MutableSerializationRegistry::GlobalInstance().Reset();
    ASSERT_THAT(internal::RegisterTestOnlyProtoSerialization(), IsOk());

    internal::UnSetFipsRestricted();
  }

  template <typename T>
  absl::StatusOr<std::unique_ptr<KeysetHandle>> AddAnnotations(
      std::unique_ptr<KeysetHandle> handle, T annotations) {
    KeysetHandleBuilder builder(*std::move(handle));
    builder.AddAnnotations(std::make_unique<T>(std::move(annotations)));
    auto new_handle = builder.Build(KeyGenConfiguration{});
    if (!new_handle.ok()) {
      return new_handle.status();
    }
    return std::make_unique<KeysetHandle>(*std::move(new_handle));
  }
};

using KeysetHandleDeathTest = KeysetHandleTest;

// Tests of the key class paths: key creators, primitive getters and
// `PrivateKey::GetPublicKey()`. Same setup as `KeysetHandleTest`, which holds
// the tests that do not depend on the path.
using KeysetHandleKeyClassTest = KeysetHandleTest;

class KeysetHandleKeyClassPrefixTest
    : public KeysetHandleKeyClassTest,
      public testing::WithParamInterface<TestOnlyParameters::Variant> {};

INSTANTIATE_TEST_SUITE_P(KeysetHandleKeyClassPrefixTestSuite,
                         KeysetHandleKeyClassPrefixTest,
                         Values(TestOnlyParameters::Variant::kTink,
                                TestOnlyParameters::Variant::kNoPrefix));

// Tests of the key manager paths: registers the test-only key managers and the
// AEAD wrapper in the global registry, and no proto serialization, so test-only
// keys are parsed into `LegacyProtoKey`s.
class KeysetHandleLegacyTest : public ::testing::Test {
 protected:
  void SetUp() override {
    Registry::Reset();
    internal::MutableSerializationRegistry::GlobalInstance().Reset();
    ASSERT_THAT(Registry::RegisterKeyTypeManager(
                    std::make_unique<TestOnlyKeyTypeManager>(),
                    /*new_key_allowed=*/true),
                IsOk());
    ASSERT_THAT(Registry::RegisterAsymmetricKeyManagers(
                    std::make_unique<TestOnlyPrivateKeyTypeManager>(),
                    std::make_unique<TestOnlyPublicKeyTypeManager>(),
                    /*new_key_allowed=*/true),
                IsOk());
    ASSERT_THAT(
        Registry::RegisterPrimitiveWrapper(std::make_unique<AeadWrapper>()),
        IsOk());

    internal::UnSetFipsRestricted();
  }
};

// Matches a pointer to a `KeysetHandle` whose keys are all `LegacyProtoKey`s,
// so that operations on it go through key managers.
MATCHER(HasOnlyLegacyProtoKeys, "") {
  if (arg == nullptr) {
    *result_listener << "is null";
    return false;
  }
  for (int i = 0; i < arg->size(); ++i) {
    if (DynamicCast<const internal::LegacyProtoKey*>(
            (*arg)[i].GetKey().get()) == nullptr) {
      *result_listener << "key " << i << " is not a LegacyProtoKey";
      return false;
    }
  }
  return true;
}

// Fake AEAD key type manager for testing.
class FakeAeadKeyManager
    : public KeyTypeManager<TestOnlyKey, TestOnlyKeyFormat, List<Aead>> {
 public:
  class AeadFactory : public PrimitiveFactory<Aead> {
   public:
    explicit AeadFactory(absl::string_view key_type) : key_type_(key_type) {}

    absl::StatusOr<std::unique_ptr<Aead>> Create(
        const TestOnlyKey& key) const override {
      return {std::make_unique<DummyAead>(key_type_)};
    }

   private:
    const std::string key_type_;
  };

  explicit FakeAeadKeyManager(absl::string_view key_type)
      : KeyTypeManager(std::make_unique<AeadFactory>(key_type)),
        key_type_(key_type) {}

  google::crypto::tink::KeyData::KeyMaterialType key_material_type()
      const override {
    return google::crypto::tink::KeyData::SYMMETRIC;
  }

  uint32_t get_version() const override { return 0; }

  const std::string& get_key_type() const override { return key_type_; }

  absl::Status ValidateKey(const TestOnlyKey& key) const override {
    return absl::OkStatus();
  }

  absl::Status ValidateKeyFormat(
      const TestOnlyKeyFormat& key_format) const override {
    return absl::OkStatus();
  }

  absl::StatusOr<TestOnlyKey> CreateKey(
      const TestOnlyKeyFormat& key_format) const override {
    return TestOnlyKey();
  }

  absl::StatusOr<TestOnlyKey> DeriveKey(
      const TestOnlyKeyFormat& key_format,
      InputStream* input_stream) const override {
    return TestOnlyKey();
  }

 private:
  TINK_INTERNAL_RTTI_ADD_METHODS_DERIVED(internal::KeyTypeManagerBase);
  TINK_INTERNAL_RTTI_SET_TYPE_ID(30073);

  const std::string key_type_;
};

// Fake AEAD key type manager whose keys are `TestOnlyLegacyKey`s. The legacy
// key manager API requires the type URL of a key type to match its key proto,
// so its type URL is `kTestOnlyLegacyKeyTypeUrl`. Unlike the other test-only
// keys, its keys have no proto serialization, so they are parsed into
// `LegacyProtoKey`s.
class FakeLegacyAeadKeyManager
    : public KeyTypeManager<TestOnlyLegacyKey, TestOnlyKeyFormat, List<Aead>> {
 public:
  class AeadFactory : public PrimitiveFactory<Aead> {
   public:
    absl::StatusOr<std::unique_ptr<Aead>> Create(
        const TestOnlyLegacyKey& key) const override {
      return {std::make_unique<DummyAead>("fake legacy aead")};
    }
  };

  FakeLegacyAeadKeyManager()
      : KeyTypeManager(std::make_unique<AeadFactory>()) {}

  google::crypto::tink::KeyData::KeyMaterialType key_material_type()
      const override {
    return google::crypto::tink::KeyData::SYMMETRIC;
  }

  uint32_t get_version() const override { return 0; }

  const std::string& get_key_type() const override { return key_type_; }

  absl::Status ValidateKey(const TestOnlyLegacyKey& key) const override {
    return absl::OkStatus();
  }

  absl::Status ValidateKeyFormat(
      const TestOnlyKeyFormat& key_format) const override {
    return absl::OkStatus();
  }

  absl::StatusOr<TestOnlyLegacyKey> CreateKey(
      const TestOnlyKeyFormat& key_format) const override {
    return TestOnlyLegacyKey();
  }

 private:
  TINK_INTERNAL_RTTI_ADD_METHODS_DERIVED(internal::KeyTypeManagerBase);
  TINK_INTERNAL_RTTI_SET_TYPE_ID(30074);

  const std::string key_type_ = std::string(kTestOnlyLegacyKeyTypeUrl);
};

using MockAeadPrimitiveWrapperBase = PrimitiveWrapper<Aead, Aead>;

class MockAeadPrimitiveWrapper : public MockAeadPrimitiveWrapperBase {
 public:
  MOCK_METHOD(absl::StatusOr<std::unique_ptr<Aead>>, Wrap,
              (std::unique_ptr<internal::PrimitiveSet<Aead>> primitive_set),
              (const, override));

 private:
  TINK_INTERNAL_RTTI_ADD_METHODS_DERIVED(MockAeadPrimitiveWrapperBase);
  TINK_INTERNAL_RTTI_SET_TYPE_ID(30075);
};

class FakeAnnotations : public Annotations {
 public:
  FakeAnnotations() = default;
  explicit FakeAnnotations(int32_t value) : value_(value) {}
  FakeAnnotations(const FakeAnnotations&) = default;
  FakeAnnotations(FakeAnnotations&&) = default;
  FakeAnnotations& operator=(const FakeAnnotations&) = default;
  FakeAnnotations& operator=(FakeAnnotations&&) = default;

  FakeAnnotations* Clone() const override {
    return new FakeAnnotations(value_);
  }

  int32_t value() const { return value_; }

 private:
  TINK_INTERNAL_RTTI_SET_TYPE_ID(30076);

  int32_t value_ = 0;
};

class OtherFakeAnnotations : public Annotations {
 public:
  OtherFakeAnnotations() = default;
  explicit OtherFakeAnnotations(int32_t value) : value_(value) {}
  OtherFakeAnnotations(const OtherFakeAnnotations&) = default;
  OtherFakeAnnotations(OtherFakeAnnotations&&) = default;
  OtherFakeAnnotations& operator=(const OtherFakeAnnotations&) = default;
  OtherFakeAnnotations& operator=(OtherFakeAnnotations&&) = default;

  OtherFakeAnnotations* Clone() const override {
    return new OtherFakeAnnotations(value_);
  }

  int32_t value() const { return value_; }

 private:
  TINK_INTERNAL_RTTI_SET_TYPE_ID(30077);

  int32_t value_;
};

// Generates a keyset for testing.
Keyset GetTestKeyset() {
  Keyset keyset;
  Keyset::Key key;
  AddTinkKey("some_key_type", 42, key, KeyStatusType::ENABLED,
             KeyData::SYMMETRIC, &keyset);
  AddRawKey("some_other_key_type", 711, key, KeyStatusType::ENABLED,
            KeyData::SYMMETRIC, &keyset);
  keyset.set_primary_key_id(42);
  return keyset;
}

// Generates a public keyset for testing.
Keyset GetPublicTestKeyset() {
  Keyset keyset;
  Keyset::Key key;
  AddTinkKey("some_key_type", 42, key, KeyStatusType::ENABLED,
             KeyData::ASYMMETRIC_PUBLIC, &keyset);
  AddRawKey("some_other_key_type", 711, key, KeyStatusType::ENABLED,
            KeyData::REMOTE, &keyset);
  keyset.set_primary_key_id(42);
  return keyset;
}

// Creates a `TestOnlySymmetricKey` without ID requirement with key bytes
// `key_bytes`.
absl::StatusOr<TestOnlySymmetricKey> CreateNoPrefixTestOnlyKey(
    const RestrictedData& key_bytes) {
  absl::StatusOr<TestOnlyParameters> parameters =
      TestOnlyParameters::Create(TestOnlyParameters::Variant::kNoPrefix);
  if (!parameters.ok()) {
    return parameters.status();
  }
  return TestOnlySymmetricKey::Create(*parameters, key_bytes,
                                      /*id_requirement=*/std::nullopt,
                                      GetPartialKeyAccess());
}

// Returns a new random test-only symmetric key proto.
TestOnlyKey NewTestOnlySymmetricKeyProto() {
  TestOnlyKeyFormat key_format;
  key_format.set_key_size(kTestOnlyKeySizeInBytes);
  absl::StatusOr<TestOnlyKey> key =
      TestOnlyKeyTypeManager().CreateKey(key_format);
  ABSL_CHECK_OK(key);
  return *key;
}

// Returns a new random test-only private key proto.
TestOnlyPrivateKey NewTestOnlyPrivateKeyProto() {
  TestOnlyKeyFormat key_format;
  key_format.set_key_size(kTestOnlyKeySizeInBytes);
  absl::StatusOr<TestOnlyPrivateKey> key =
      TestOnlyPrivateKeyTypeManager().CreateKey(key_format);
  ABSL_CHECK_OK(key);
  return *key;
}

// Key generation configuration with the symmetric test-only key type.
const KeyGenConfiguration& TestKeyGenConfig() {
  static const KeyGenConfiguration* instance = [] {
    static KeyGenConfiguration* config = new KeyGenConfiguration();
    ABSL_CHECK_OK(internal::KeyGenConfigurationImpl::AddKeyTypeManager(
        std::make_unique<TestOnlyKeyTypeManager>(), *config));

    return config;
  }();
  return *instance;
}

void CompareKeyMetadata(const Keyset::Key& expected,
                        const Keyset::Key& actual) {
  EXPECT_EQ(expected.status(), actual.status());
  EXPECT_EQ(expected.key_id(), actual.key_id());
  EXPECT_EQ(expected.output_prefix_type(), actual.output_prefix_type());
}

// Returns a keyset with multiple test-only private keys.
Keyset CreateTestOnlyPrivateMultiKeyset() {
  Keyset keyset;
  AddTinkKey(std::string(kTestOnlyPrivateKeyTypeUrl), /*key_id=*/623628,
             NewTestOnlyPrivateKeyProto(), KeyStatusType::ENABLED,
             KeyData::ASYMMETRIC_PRIVATE, &keyset);
  AddLegacyKey(std::string(kTestOnlyPrivateKeyTypeUrl), /*key_id=*/36285,
               NewTestOnlyPrivateKeyProto(), KeyStatusType::DISABLED,
               KeyData::ASYMMETRIC_PRIVATE, &keyset);
  AddRawKey(std::string(kTestOnlyPrivateKeyTypeUrl), /*key_id=*/42,
            NewTestOnlyPrivateKeyProto(), KeyStatusType::ENABLED,
            KeyData::ASYMMETRIC_PRIVATE, &keyset);
  keyset.set_primary_key_id(42);
  return keyset;
}

// Tests that do not depend on whether keys are parsed into key classes or
// `LegacyProtoKey`s.

TEST_F(KeysetHandleTest, DefaultCtor) {
  KeysetHandle keyset_handle;
  EXPECT_THAT(keyset_handle.size(), Eq(0));
  EXPECT_THAT(keyset_handle.Validate(), Not(IsOk()));
  Configuration config;
  ASSERT_THAT(internal::ConfigurationImpl::AddPrimitiveWrapper(
                  std::make_unique<AeadWrapper>(), config),
              IsOk());
  EXPECT_THAT(keyset_handle.GetPrimitive<crypto::tink::Aead>(config),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST_F(KeysetHandleTest, CopyCtorAndAssignment) {
  absl::StatusOr<std::unique_ptr<KeysetHandle>> keyset_handle =
      KeysetHandle::ReadNoSecret(GetPublicTestKeyset().SerializeAsString());
  ASSERT_THAT(keyset_handle, IsOk());
  ASSERT_THAT(*keyset_handle, NotNull());
  keyset_handle = AddAnnotations(std::move(*keyset_handle), FakeAnnotations(1));
  ASSERT_THAT(keyset_handle, IsOk());
  ASSERT_THAT((*keyset_handle)->Validate(), IsOk());
  auto fake_annotations = (*keyset_handle)->GetAnnotations<FakeAnnotations>();
  ASSERT_THAT(fake_annotations, IsOk());
  EXPECT_EQ(fake_annotations->value(), 1);
  EXPECT_THAT((*keyset_handle)->GetAnnotations<OtherFakeAnnotations>(),
              StatusIs(absl::StatusCode::kNotFound));
  EXPECT_THAT((*keyset_handle)->size(), Eq(2));
  EXPECT_THAT((*keyset_handle)->GetPrimary().GetId(), Eq(42));
  KeysetHandle keyset_handle_copy = **keyset_handle;
  EXPECT_THAT(keyset_handle_copy.Validate(), IsOk());
  EXPECT_EQ(keyset_handle_copy.size(), (*keyset_handle)->size());
  EXPECT_THAT(keyset_handle_copy.GetPrimary().GetId(),
              Eq((*keyset_handle)->GetPrimary().GetId()));
  auto fake_annotations2 = keyset_handle_copy.GetAnnotations<FakeAnnotations>();
  ASSERT_THAT(fake_annotations2, IsOk());
  EXPECT_EQ(fake_annotations2->value(), 1);
  KeysetHandle keyset_handle_copy2;
  EXPECT_THAT(keyset_handle_copy2.Validate(), Not(IsOk()));
  EXPECT_THAT(keyset_handle_copy2.size(), Eq(0));
  EXPECT_THAT(keyset_handle_copy2.GetAnnotations<FakeAnnotations>(),
              StatusIs(absl::StatusCode::kNotFound));
  keyset_handle_copy2 = keyset_handle_copy;
  EXPECT_THAT(keyset_handle_copy2.Validate(), IsOk());
  EXPECT_EQ(keyset_handle_copy2.size(), (*keyset_handle)->size());
  EXPECT_THAT(keyset_handle_copy2.GetPrimary().GetId(),
              Eq((*keyset_handle)->GetPrimary().GetId()));
  auto fake_annotations3 =
      keyset_handle_copy2.GetAnnotations<FakeAnnotations>();
  ASSERT_THAT(fake_annotations3, IsOk());
  EXPECT_EQ(fake_annotations3->value(), 1);
}

TEST_F(KeysetHandleTest, SelfAssignmentPreservesAnnotations) {
  absl::StatusOr<std::unique_ptr<KeysetHandle>> keyset_handle =
      KeysetHandle::ReadNoSecret(GetPublicTestKeyset().SerializeAsString());
  ASSERT_THAT(keyset_handle, IsOk());
  ASSERT_THAT(*keyset_handle, NotNull());
  keyset_handle = AddAnnotations(std::move(*keyset_handle), FakeAnnotations(1));
  ASSERT_THAT(keyset_handle, IsOk());
  ASSERT_THAT(*keyset_handle, NotNull());

  KeysetHandle& self_ref = **keyset_handle;
  **keyset_handle = self_ref;
  EXPECT_THAT((*keyset_handle)->Validate(), IsOk());
  EXPECT_EQ((*keyset_handle)->size(), 2);
  EXPECT_THAT((*keyset_handle)->GetPrimary().GetId(), Eq(42));
  absl::StatusOr<const FakeAnnotations&> fake_annotations =
      (*keyset_handle)->GetAnnotations<FakeAnnotations>();
  ASSERT_THAT(fake_annotations, IsOk());
  EXPECT_EQ(fake_annotations->value(), 1);
}

TEST_F(KeysetHandleTest, MoveCtorAndAssignment) {
  absl::StatusOr<std::unique_ptr<KeysetHandle>> keyset_handle =
      KeysetHandle::ReadNoSecret(GetPublicTestKeyset().SerializeAsString());
  ASSERT_THAT(keyset_handle, IsOk());
  ASSERT_THAT(*keyset_handle, NotNull());
  keyset_handle = AddAnnotations(std::move(*keyset_handle), FakeAnnotations(1));
  ASSERT_THAT(keyset_handle, IsOk());
  ASSERT_THAT(*keyset_handle, NotNull());
  ASSERT_THAT((*keyset_handle)->Validate(), IsOk());
  EXPECT_THAT((*keyset_handle)->size(), Eq(2));
  EXPECT_THAT((*keyset_handle)->GetPrimary().GetId(), Eq(42));
  auto fake_annotations = (*keyset_handle)->GetAnnotations<FakeAnnotations>();
  ASSERT_THAT(fake_annotations, IsOk());
  EXPECT_EQ(fake_annotations->value(), 1);
  KeysetHandle keyset_handle_moved = std::move(**keyset_handle);
  // Moved out handle becomes empty
  EXPECT_THAT((*keyset_handle)->Validate(), Not(IsOk()));
  EXPECT_THAT((*keyset_handle)->size(), Eq(0));
  // Moved to handle is valid and contains expected values
  EXPECT_THAT(keyset_handle_moved.Validate(), IsOk());
  EXPECT_THAT(keyset_handle_moved.size(), Eq(2));
  auto fake_annotations2 =
      keyset_handle_moved.GetAnnotations<FakeAnnotations>();
  ASSERT_THAT(fake_annotations2, IsOk());
  EXPECT_EQ(fake_annotations2->value(), 1);
  EXPECT_THAT(keyset_handle_moved.GetPrimary().GetId(), Eq(42));
  KeysetHandle keyset_handle_moved2;
  EXPECT_THAT(keyset_handle_moved2.Validate(), Not(IsOk()));
  EXPECT_THAT(keyset_handle_moved2.size(), Eq(0));
  EXPECT_THAT(keyset_handle_moved2.GetAnnotations<FakeAnnotations>(),
              StatusIs(absl::StatusCode::kNotFound));
  keyset_handle_moved2 = std::move(keyset_handle_moved);
  // Moved out handle becomes empty
  EXPECT_THAT(keyset_handle_moved.Validate(), Not(IsOk()));
  EXPECT_THAT(keyset_handle_moved.size(), Eq(0));
  // Moved to handle is valid and contains expected values
  EXPECT_THAT(keyset_handle_moved2.Validate(), IsOk());
  EXPECT_THAT(keyset_handle_moved2.size(), Eq(2));
  EXPECT_THAT(keyset_handle_moved2.GetPrimary().GetId(), Eq(42));
  auto fake_annotations3 =
      keyset_handle_moved2.GetAnnotations<FakeAnnotations>();
  ASSERT_THAT(fake_annotations3, IsOk());
  EXPECT_EQ(fake_annotations3->value(), 1);
}

// Compile time check: ensures that the KeysetHandle can be copied.
TEST_F(KeysetHandleTest, Copiable) {
  auto handle_result =
      KeysetHandle::GenerateNew(TestOnlyKeyTemplate(), TestKeyGenConfig());
  ASSERT_THAT(handle_result, IsOk());
  std::unique_ptr<KeysetHandle> handle = std::move(handle_result.value());
  KeysetHandle handle_copy = *handle;
}

TEST_F(KeysetHandleTest, MultipleAnnotations) {
  absl::StatusOr<std::unique_ptr<KeysetHandle>> keyset_handle =
      KeysetHandle::ReadNoSecret(GetPublicTestKeyset().SerializeAsString());
  ASSERT_THAT(keyset_handle, IsOk());
  ASSERT_THAT(*keyset_handle, NotNull());

  KeysetHandleBuilder builder(*std::move(*keyset_handle));
  builder.AddAnnotations(std::make_unique<FakeAnnotations>(1));
  builder.AddAnnotations(std::make_unique<OtherFakeAnnotations>(2));
  absl::StatusOr<KeysetHandle> new_handle =
      builder.Build(KeyGenConfiguration{});
  ASSERT_THAT(new_handle, IsOk());

  auto fake_annotations = new_handle->GetAnnotations<FakeAnnotations>();
  ASSERT_THAT(fake_annotations, IsOk());
  EXPECT_EQ(fake_annotations->value(), 1);
  auto other_fake_annotations =
      new_handle->GetAnnotations<OtherFakeAnnotations>();
  ASSERT_THAT(other_fake_annotations, IsOk());
  EXPECT_EQ(other_fake_annotations->value(), 2);

  KeysetHandle keyset_handle_copy = *new_handle;

  auto fake_annotations2 = keyset_handle_copy.GetAnnotations<FakeAnnotations>();
  ASSERT_THAT(fake_annotations2, IsOk());
  EXPECT_EQ(fake_annotations2->value(), 1);
  auto other_fake_annotations2 =
      keyset_handle_copy.GetAnnotations<OtherFakeAnnotations>();
  ASSERT_THAT(other_fake_annotations2, IsOk());
  EXPECT_EQ(other_fake_annotations2->value(), 2);
}

TEST_F(KeysetHandleTest, ReadEncryptedKeysetBinary) {
  Keyset keyset;
  Keyset::Key key;
  AddTinkKey("some_key_type", 42, key, KeyStatusType::ENABLED,
             KeyData::SYMMETRIC, &keyset);
  AddRawKey("some_other_key_type", 711, key, KeyStatusType::ENABLED,
            KeyData::SYMMETRIC, &keyset);
  keyset.set_primary_key_id(42);

  {  // Good encrypted keyset.
    DummyAead aead("dummy aead 42");
    std::string keyset_ciphertext =
        aead.Encrypt(keyset.SerializeAsString(), /* associated_data= */ "")
            .value();
    EncryptedKeyset encrypted_keyset;
    encrypted_keyset.set_encrypted_keyset(keyset_ciphertext);
    auto reader = std::move(
        BinaryKeysetReader::New(encrypted_keyset.SerializeAsString()).value());
    auto result = KeysetHandle::Read(std::move(reader), aead);
    EXPECT_THAT(result, IsOk());
    auto handle = std::move(result.value());
    EXPECT_EQ(keyset.SerializeAsString(),
              TestKeysetHandle::GetKeyset(*handle).SerializeAsString());
  }

  {  // AEAD does not match the ciphertext
    DummyAead aead("dummy aead 42");
    std::string keyset_ciphertext =
        aead.Encrypt(keyset.SerializeAsString(), /* associated_data= */ "")
            .value();
    EncryptedKeyset encrypted_keyset;
    encrypted_keyset.set_encrypted_keyset(keyset_ciphertext);
    auto reader = std::move(
        BinaryKeysetReader::New(encrypted_keyset.SerializeAsString()).value());
    DummyAead wrong_aead("wrong aead");
    auto result = KeysetHandle::Read(std::move(reader), wrong_aead);
    EXPECT_THAT(result, StatusIs(absl::StatusCode::kInvalidArgument));
  }

  {  // Ciphertext does not contain actual keyset.
    DummyAead aead("dummy aead 42");
    std::string keyset_ciphertext =
        aead.Encrypt("not a serialized keyset", /* associated_data= */ "")
            .value();
    EncryptedKeyset encrypted_keyset;
    encrypted_keyset.set_encrypted_keyset(keyset_ciphertext);
    auto reader = std::move(
        BinaryKeysetReader::New(encrypted_keyset.SerializeAsString()).value());
    auto result = KeysetHandle::Read(std::move(reader), aead);
    EXPECT_THAT(result, StatusIs(absl::StatusCode::kInvalidArgument));
  }

  {  // Wrong ciphertext of encrypted keyset.
    DummyAead aead("dummy aead 42");
    std::string keyset_ciphertext = "totally wrong ciphertext";
    EncryptedKeyset encrypted_keyset;
    encrypted_keyset.set_encrypted_keyset(keyset_ciphertext);
    auto reader = std::move(
        BinaryKeysetReader::New(encrypted_keyset.SerializeAsString()).value());
    auto result = KeysetHandle::Read(std::move(reader), aead);
    EXPECT_THAT(result, StatusIs(absl::StatusCode::kInvalidArgument));
  }
}

// Check that the generated keyset handle correctly propagates annotations.
TEST_F(KeysetHandleTest, ReadEncryptedWithAnnotations) {
  const absl::flat_hash_map<std::string, std::string> kAnnotations = {
      {"key1", "value1"}, {"key2", "value2"}};
  Keyset keyset = GetTestKeyset();
  DummyAead aead("dummy aead 42");
  std::string keyset_ciphertext =
      *aead.Encrypt(keyset.SerializeAsString(), /*associated_data=*/"");
  EncryptedKeyset encrypted_keyset;
  encrypted_keyset.set_encrypted_keyset(keyset_ciphertext);
  absl::StatusOr<std::unique_ptr<KeysetReader>> reader =
      BinaryKeysetReader::New(encrypted_keyset.SerializeAsString());
  absl::StatusOr<std::unique_ptr<KeysetHandle>> keyset_handle =
      KeysetHandle::Read(*std::move(reader), aead, kAnnotations);
  ASSERT_THAT(keyset_handle, IsOk());

  // In order to validate annotations are set correctly, we need access to the
  // generated primitive set, which is populated by KeysetWrapperImpl and passed
  // to the primitive wrapper. We thus register a mock primitive wrapper for
  // Aead so that we can copy the annotations and later check them.
  auto primitive_wrapper = std::make_unique<MockAeadPrimitiveWrapper>();
  absl::flat_hash_map<std::string, std::string> generated_annotations;
  EXPECT_CALL(*primitive_wrapper, Wrap(_))
      .WillOnce(
          [&generated_annotations](
              std::unique_ptr<internal::PrimitiveSet<Aead>>
                  generated_primitive_set) {
            generated_annotations = generated_primitive_set->get_annotations();
            std::unique_ptr<Aead> aead = std::make_unique<DummyAead>("");
            return aead;
          });
  Registry::Reset();
  ASSERT_THAT(Registry::RegisterPrimitiveWrapper(std::move(primitive_wrapper)),
              IsOk());
  ASSERT_THAT(Registry::RegisterKeyTypeManager(
                  std::make_unique<FakeAeadKeyManager>("some_key_type"),
                  /*new_key_allowed=*/true),
              IsOk());
  ASSERT_THAT(Registry::RegisterKeyTypeManager(
                  std::make_unique<FakeAeadKeyManager>("some_other_key_type"),
                  /*new_key_allowed=*/true),
              IsOk());

  ASSERT_THAT((*keyset_handle)
                  ->GetPrimitive<crypto::tink::Aead>(ConfigGlobalRegistry()),
              IsOk());
  EXPECT_EQ(generated_annotations, kAnnotations);
  // This is needed to cleanup mocks.
  Registry::Reset();
}

TEST_F(KeysetHandleTest, ReadEncryptedKeysetWithAssociatedDataGoodKeyset) {
  Keyset keyset;
  Keyset::Key key;
  AddTinkKey("some_key_type", 42, key, KeyStatusType::ENABLED,
             KeyData::SYMMETRIC, &keyset);
  AddRawKey("some_other_key_type", 711, key, KeyStatusType::ENABLED,
            KeyData::SYMMETRIC, &keyset);
  keyset.set_primary_key_id(42);

  DummyAead aead("dummy aead 42");
  std::string keyset_ciphertext =
      aead.Encrypt(keyset.SerializeAsString(), "aad").value();
  EncryptedKeyset encrypted_keyset;
  encrypted_keyset.set_encrypted_keyset(keyset_ciphertext);
  std::unique_ptr<KeysetReader> reader = std::move(
      BinaryKeysetReader::New(encrypted_keyset.SerializeAsString()).value());
  absl::StatusOr<std::unique_ptr<KeysetHandle>> result =
      KeysetHandle::ReadWithAssociatedData(std::move(reader), aead, "aad");
  ASSERT_THAT(result, IsOk());
  auto handle = std::move(result.value());
  EXPECT_EQ(keyset.SerializeAsString(),
            TestKeysetHandle::GetKeyset(*handle).SerializeAsString());
}

// Check that the generated keyset handle correctly propagates annotations.
TEST_F(KeysetHandleTest, ReadEncryptedWithAssociatedDataAndAnnotations) {
  const absl::flat_hash_map<std::string, std::string> kAnnotations = {
      {"key1", "value1"}, {"key2", "value2"}};
  constexpr absl::string_view kAssociatedData = "some associated data";
  Keyset keyset = GetTestKeyset();
  DummyAead aead("dummy aead 42");
  std::string keyset_ciphertext =
      *aead.Encrypt(keyset.SerializeAsString(), kAssociatedData);
  EncryptedKeyset encrypted_keyset;
  encrypted_keyset.set_encrypted_keyset(keyset_ciphertext);
  absl::StatusOr<std::unique_ptr<KeysetReader>> reader =
      BinaryKeysetReader::New(encrypted_keyset.SerializeAsString());
  absl::StatusOr<std::unique_ptr<KeysetHandle>> keyset_handle =
      KeysetHandle::ReadWithAssociatedData(*std::move(reader), aead,
                                           kAssociatedData, kAnnotations);
  ASSERT_THAT(keyset_handle, IsOk());

  auto primitive_wrapper = std::make_unique<MockAeadPrimitiveWrapper>();
  absl::flat_hash_map<std::string, std::string> generated_annotations;
  EXPECT_CALL(*primitive_wrapper, Wrap(_))
      .WillOnce(
          [&generated_annotations](
              std::unique_ptr<internal::PrimitiveSet<Aead>>
                  generated_primitive_set) {
            generated_annotations = generated_primitive_set->get_annotations();
            std::unique_ptr<Aead> aead = std::make_unique<DummyAead>("");
            return aead;
          });
  Registry::Reset();
  ASSERT_THAT(Registry::RegisterPrimitiveWrapper(std::move(primitive_wrapper)),
              IsOk());
  ASSERT_THAT(Registry::RegisterKeyTypeManager(
                  std::make_unique<FakeAeadKeyManager>("some_key_type"),
                  /*new_key_allowed=*/true),
              IsOk());
  ASSERT_THAT(Registry::RegisterKeyTypeManager(
                  std::make_unique<FakeAeadKeyManager>("some_other_key_type"),
                  /*new_key_allowed=*/true),
              IsOk());

  ASSERT_THAT((*keyset_handle)
                  ->GetPrimitive<crypto::tink::Aead>(ConfigGlobalRegistry()),
              IsOk());
  EXPECT_EQ(generated_annotations, kAnnotations);
  // This is needed to cleanup mocks.
  Registry::Reset();
}

TEST_F(KeysetHandleTest, ReadWithAssociatedDataWithNoAnnotations) {
  Keyset keyset;
  Keyset::Key key;
  AddTinkKey("some_key_type", 42, key, KeyStatusType::ENABLED,
             KeyData::SYMMETRIC, &keyset);
  AddRawKey("some_other_key_type", 711, key, KeyStatusType::ENABLED,
            KeyData::SYMMETRIC, &keyset);
  keyset.set_primary_key_id(42);

  DummyAead aead("dummy aead 42");
  std::string keyset_ciphertext =
      aead.Encrypt(keyset.SerializeAsString(), "aad").value();
  EncryptedKeyset encrypted_keyset;
  encrypted_keyset.set_encrypted_keyset(keyset_ciphertext);
  std::unique_ptr<KeysetReader> reader = std::move(
      BinaryKeysetReader::New(encrypted_keyset.SerializeAsString()).value());
  absl::StatusOr<std::unique_ptr<KeysetHandle>> result =
      KeysetHandle::ReadWithAssociatedData(std::move(reader), aead, "aad");
  ASSERT_THAT(result, IsOk());
  EXPECT_THAT((*result)->GetAnnotations<internal::LegacyAnnotations>(),
              StatusIs(absl::StatusCode::kNotFound));
}

TEST_F(KeysetHandleTest, ReadEncryptedKeysetWithAssociatedDataWrongAad) {
  Keyset keyset;
  Keyset::Key key;
  AddTinkKey("some_key_type", 42, key, KeyStatusType::ENABLED,
             KeyData::SYMMETRIC, &keyset);
  AddRawKey("some_other_key_type", 711, key, KeyStatusType::ENABLED,
            KeyData::SYMMETRIC, &keyset);
  keyset.set_primary_key_id(42);
  DummyAead aead("dummy aead 42");
  std::string keyset_ciphertext =
      aead.Encrypt(keyset.SerializeAsString(), "aad").value();
  EncryptedKeyset encrypted_keyset;
  encrypted_keyset.set_encrypted_keyset(keyset_ciphertext);
  auto reader = std::move(
      BinaryKeysetReader::New(encrypted_keyset.SerializeAsString()).value());
  auto result = KeysetHandle::ReadWithAssociatedData(std::move(reader), aead,
                                                     "different");
  EXPECT_THAT(result, StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST_F(KeysetHandleTest, ReadEncryptedKeysetWithAssociatedDataEmptyAad) {
  Keyset keyset;
  Keyset::Key key;
  AddTinkKey("some_key_type", 42, key, KeyStatusType::ENABLED,
             KeyData::SYMMETRIC, &keyset);
  AddRawKey("some_other_key_type", 711, key, KeyStatusType::ENABLED,
            KeyData::SYMMETRIC, &keyset);
  keyset.set_primary_key_id(42);
  DummyAead aead("dummy aead 42");
  std::string keyset_ciphertext =
      aead.Encrypt(keyset.SerializeAsString(), "aad").value();
  EncryptedKeyset encrypted_keyset;
  encrypted_keyset.set_encrypted_keyset(keyset_ciphertext);
  auto reader = std::move(
      BinaryKeysetReader::New(encrypted_keyset.SerializeAsString()).value());
  auto result = KeysetHandle::Read(std::move(reader), aead);
  EXPECT_THAT(result, StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST_F(KeysetHandleTest, WriteEncryptedKeysetWithAssociatedData) {
  // Prepare a valid keyset handle
  Keyset keyset;
  Keyset::Key key;
  AddTinkKey("some_key_type", 42, key, KeyStatusType::ENABLED,
             KeyData::SYMMETRIC, &keyset);
  AddRawKey("some_other_key_type", 711, key, KeyStatusType::ENABLED,
            KeyData::SYMMETRIC, &keyset);
  keyset.set_primary_key_id(42);
  auto reader =
      std::move(BinaryKeysetReader::New(keyset.SerializeAsString()).value());
  auto keyset_handle =
      std::move(CleartextKeysetHandle::Read(std::move(reader),
                                            InsecureSecretKeyAccess::Get())
                    .value());

  // Prepare a keyset writer.
  DummyAead aead("dummy aead 42");
  std::stringbuf buffer;
  auto destination_stream = std::make_unique<std::ostream>(&buffer);
  auto writer =
      std::move(BinaryKeysetWriter::New(std::move(destination_stream)).value());

  // Write the keyset handle and check the result.
  auto status =
      keyset_handle->WriteWithAssociatedData(writer.get(), aead, "aad");
  EXPECT_THAT(status, IsOk());
  auto reader_result = BinaryKeysetReader::New(buffer.str());
  EXPECT_THAT(reader_result, IsOk());
  auto read_encrypted_result = reader_result.value()->ReadEncrypted();
  EXPECT_THAT(read_encrypted_result, IsOk());
  auto encrypted_keyset = std::move(read_encrypted_result.value());
  auto decrypt_result =
      aead.Decrypt(encrypted_keyset->encrypted_keyset(), "aad");
  EXPECT_THAT(decrypt_result.status(), IsOk());
  auto decrypted = decrypt_result.value();
  EXPECT_EQ(decrypted, keyset.SerializeAsString());

  // Try writing to a null-writer.
  status = keyset_handle->Write(nullptr, aead);
  EXPECT_THAT(status, StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST_F(KeysetHandleTest, ReadNoSecret) {
  Keyset keyset;
  Keyset::Key key;
  AddTinkKey("some_key_type", 42, key, KeyStatusType::ENABLED,
             KeyData::ASYMMETRIC_PUBLIC, &keyset);
  AddRawKey("some_other_key_type", 711, key, KeyStatusType::ENABLED,
            KeyData::REMOTE, &keyset);
  keyset.set_primary_key_id(42);
  auto handle_result = KeysetHandle::ReadNoSecret(keyset.SerializeAsString());
  ASSERT_THAT(handle_result, IsOk());
  std::unique_ptr<KeysetHandle>& keyset_handle = handle_result.value();

  absl::StatusOr<Keyset> result = CleartextKeysetHandle::GetKeysetOrError(
      *keyset_handle, InsecureSecretKeyAccess::Get());
  ASSERT_THAT(result, IsOk());
  // We check that result equals keyset. For lack of a better method we do this
  // by hand.
  EXPECT_EQ(result->primary_key_id(), keyset.primary_key_id());
  ASSERT_EQ(result->key_size(), keyset.key_size());
  ASSERT_EQ(result->key(0).key_id(), keyset.key(0).key_id());
  ASSERT_EQ(result->key(1).key_id(), keyset.key(1).key_id());
}

TEST_F(KeysetHandleTest, ReadNoSecretWithAnnotations) {
  const absl::flat_hash_map<std::string, std::string> kAnnotations = {
      {"key1", "value1"}, {"key2", "value2"}};
  Keyset keyset = GetPublicTestKeyset();
  absl::StatusOr<std::unique_ptr<KeysetHandle>> keyset_handle =
      KeysetHandle::ReadNoSecret(keyset.SerializeAsString(), kAnnotations);
  ASSERT_THAT(keyset_handle, IsOk());
  auto primitive_wrapper = std::make_unique<MockAeadPrimitiveWrapper>();
  absl::flat_hash_map<std::string, std::string> generated_annotations;
  EXPECT_CALL(*primitive_wrapper, Wrap(_))
      .WillOnce(
          [&generated_annotations](
              std::unique_ptr<internal::PrimitiveSet<Aead>>
                  generated_primitive_set) {
            generated_annotations = generated_primitive_set->get_annotations();
            std::unique_ptr<Aead> aead = std::make_unique<DummyAead>("");
            return aead;
          });
  Registry::Reset();
  ASSERT_THAT(Registry::RegisterPrimitiveWrapper(std::move(primitive_wrapper)),
              IsOk());
  ASSERT_THAT(Registry::RegisterKeyTypeManager(
                  std::make_unique<FakeAeadKeyManager>("some_key_type"),
                  /*new_key_allowed=*/true),
              IsOk());
  ASSERT_THAT(Registry::RegisterKeyTypeManager(
                  std::make_unique<FakeAeadKeyManager>("some_other_key_type"),
                  /*new_key_allowed=*/true),
              IsOk());

  ASSERT_THAT((*keyset_handle)
                  ->GetPrimitive<crypto::tink::Aead>(ConfigGlobalRegistry()),
              IsOk());
  EXPECT_EQ(generated_annotations, kAnnotations);
  // This is needed to cleanup mocks.
  Registry::Reset();
}

TEST_F(KeysetHandleTest, ReadNoSecretWithNoAnnotations) {
  Keyset keyset = GetPublicTestKeyset();
  absl::StatusOr<std::unique_ptr<KeysetHandle>> keyset_handle =
      KeysetHandle::ReadNoSecret(keyset.SerializeAsString());
  ASSERT_THAT(keyset_handle, IsOk());
  EXPECT_THAT((*keyset_handle)->GetAnnotations<internal::LegacyAnnotations>(),
              StatusIs(absl::StatusCode::kNotFound));
}

TEST_F(KeysetHandleTest, ReadNoSecretFailForTypeUnknown) {
  Keyset keyset;
  Keyset::Key key;
  AddTinkKey("some_key_type", 42, key, KeyStatusType::ENABLED,
             KeyData::UNKNOWN_KEYMATERIAL, &keyset);
  keyset.set_primary_key_id(42);
  auto result = KeysetHandle::ReadNoSecret(keyset.SerializeAsString());
  EXPECT_THAT(result.status(), StatusIs(absl::StatusCode::kFailedPrecondition));
}

TEST_F(KeysetHandleTest, ReadNoSecretFailForTypeSymmetric) {
  Keyset keyset;
  Keyset::Key key;
  AddTinkKey("some_key_type", 42, key, KeyStatusType::ENABLED,
             KeyData::SYMMETRIC, &keyset);
  keyset.set_primary_key_id(42);
  auto result = KeysetHandle::ReadNoSecret(keyset.SerializeAsString());
  EXPECT_THAT(result.status(), StatusIs(absl::StatusCode::kFailedPrecondition));
}

TEST_F(KeysetHandleTest, ReadNoSecretFailForTypeAssymmetricPrivate) {
  Keyset keyset;
  Keyset::Key key;
  AddTinkKey("some_key_type", 42, key, KeyStatusType::ENABLED,
             KeyData::ASYMMETRIC_PRIVATE, &keyset);
  keyset.set_primary_key_id(42);
  auto result = KeysetHandle::ReadNoSecret(keyset.SerializeAsString());
  EXPECT_THAT(result.status(), StatusIs(absl::StatusCode::kFailedPrecondition));
}

TEST_F(KeysetHandleTest, ReadNoSecretFailForHidden) {
  Keyset keyset;
  Keyset::Key key;
  AddTinkKey("some_key_type", 42, key, KeyStatusType::ENABLED,
             KeyData::ASYMMETRIC_PUBLIC, &keyset);
  for (int i = 0; i < 10; ++i) {
    AddTinkKey(absl::StrCat("more key type", i), i, key, KeyStatusType::ENABLED,
               KeyData::ASYMMETRIC_PUBLIC, &keyset);
  }
  AddRawKey("some_other_key_type", 10, key, KeyStatusType::ENABLED,
            KeyData::ASYMMETRIC_PRIVATE, &keyset);
  for (int i = 0; i < 10; ++i) {
    AddRawKey(absl::StrCat("more key type", i + 100), i + 100, key,
              KeyStatusType::ENABLED, KeyData::ASYMMETRIC_PUBLIC, &keyset);
  }

  keyset.set_primary_key_id(42);
  auto result = KeysetHandle::ReadNoSecret(keyset.SerializeAsString());
  EXPECT_THAT(result.status(), StatusIs(absl::StatusCode::kFailedPrecondition));
}

TEST_F(KeysetHandleTest, ReadNoSecretFailForInvalidString) {
  auto result = KeysetHandle::ReadNoSecret("bad serialized keyset");
  EXPECT_THAT(result, StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST_F(KeysetHandleTest, WriteNoSecret) {
  Keyset keyset;
  Keyset::Key key;
  AddTinkKey("some_key_type", 42, key, KeyStatusType::ENABLED,
             KeyData::ASYMMETRIC_PUBLIC, &keyset);
  AddRawKey("some_other_key_type", 711, key, KeyStatusType::ENABLED,
            KeyData::REMOTE, &keyset);
  keyset.set_primary_key_id(42);

  auto handle = TestKeysetHandle::GetKeysetHandle(keyset);

  std::stringbuf buffer;
  auto destination_stream = std::make_unique<std::ostream>(&buffer);
  auto writer =
      test::DummyKeysetWriter::New(std::move(destination_stream)).value();
  auto result = handle->WriteNoSecret(writer.get());
  EXPECT_THAT(result, IsOk());
}

TEST_F(KeysetHandleTest, WriteNoSecretFailForTypeUnknown) {
  Keyset keyset;
  Keyset::Key key;
  AddTinkKey("some_key_type", 42, key, KeyStatusType::ENABLED,
             KeyData::UNKNOWN_KEYMATERIAL, &keyset);
  keyset.set_primary_key_id(42);

  auto handle = TestKeysetHandle::GetKeysetHandle(keyset);

  std::stringbuf buffer;
  auto destination_stream = std::make_unique<std::ostream>(&buffer);
  auto writer =
      test::DummyKeysetWriter::New(std::move(destination_stream)).value();
  auto result = handle->WriteNoSecret(writer.get());
  EXPECT_THAT(result, Not(IsOk()));
}

TEST_F(KeysetHandleTest, WriteNoSecretFailForTypeSymmetric) {
  Keyset keyset;
  Keyset::Key key;
  AddTinkKey("some_key_type", 42, key, KeyStatusType::ENABLED,
             KeyData::SYMMETRIC, &keyset);
  keyset.set_primary_key_id(42);

  auto handle = TestKeysetHandle::GetKeysetHandle(keyset);

  std::stringbuf buffer;
  auto destination_stream = std::make_unique<std::ostream>(&buffer);
  auto writer =
      test::DummyKeysetWriter::New(std::move(destination_stream)).value();
  auto result = handle->WriteNoSecret(writer.get());
  EXPECT_THAT(result, Not(IsOk()));
}

TEST_F(KeysetHandleTest, WriteNoSecretFailForTypeAssymmetricPrivate) {
  Keyset keyset;
  Keyset::Key key;
  AddTinkKey("some_key_type", 42, key, KeyStatusType::ENABLED,
             KeyData::ASYMMETRIC_PRIVATE, &keyset);
  keyset.set_primary_key_id(42);

  auto handle = TestKeysetHandle::GetKeysetHandle(keyset);

  std::stringbuf buffer;
  auto destination_stream = std::make_unique<std::ostream>(&buffer);
  auto writer =
      test::DummyKeysetWriter::New(std::move(destination_stream)).value();
  auto result = handle->WriteNoSecret(writer.get());
  EXPECT_THAT(result, Not(IsOk()));
}

TEST_F(KeysetHandleTest, WriteNoSecretFailForHidden) {
  Keyset keyset;
  Keyset::Key key;
  AddTinkKey("some_key_type", 42, key, KeyStatusType::ENABLED,
             KeyData::ASYMMETRIC_PUBLIC, &keyset);
  for (int i = 0; i < 10; ++i) {
    AddTinkKey(absl::StrCat("more key type", i), i, key, KeyStatusType::ENABLED,
               KeyData::ASYMMETRIC_PUBLIC, &keyset);
  }
  AddRawKey("some_other_key_type", 10, key, KeyStatusType::ENABLED,
            KeyData::ASYMMETRIC_PRIVATE, &keyset);
  for (int i = 0; i < 10; ++i) {
    AddRawKey(absl::StrCat("more key type", i + 100), i + 100, key,
              KeyStatusType::ENABLED, KeyData::ASYMMETRIC_PUBLIC, &keyset);
  }

  keyset.set_primary_key_id(42);

  auto handle = TestKeysetHandle::GetKeysetHandle(keyset);

  std::stringbuf buffer;
  auto destination_stream = std::make_unique<std::ostream>(&buffer);
  auto writer =
      test::DummyKeysetWriter::New(std::move(destination_stream)).value();
  auto result = handle->WriteNoSecret(writer.get());
  EXPECT_THAT(result, Not(IsOk()));
}

TEST_F(KeysetHandleTest, GetKeysetInfo) {
  Keyset keyset;
  Keyset::Key key;
  AddTinkKey("some_key_type", 42, key, KeyStatusType::ENABLED,
             KeyData::ASYMMETRIC_PUBLIC, &keyset);
  for (int i = 0; i < 10; ++i) {
    AddTinkKey(absl::StrCat("more key type", i), i, key, KeyStatusType::ENABLED,
               KeyData::ASYMMETRIC_PUBLIC, &keyset);
  }
  AddRawKey("some_other_key_type", 10, key, KeyStatusType::ENABLED,
            KeyData::ASYMMETRIC_PRIVATE, &keyset);
  for (int i = 0; i < 10; ++i) {
    AddRawKey(absl::StrCat("more key type", i + 100), i + 100, key,
              KeyStatusType::ENABLED, KeyData::ASYMMETRIC_PUBLIC, &keyset);
  }
  keyset.set_primary_key_id(42);

  auto handle = TestKeysetHandle::GetKeysetHandle(keyset);
  auto keyset_info = LegacyGetKeysetInfo(*handle);

  EXPECT_EQ(keyset.primary_key_id(), keyset_info.primary_key_id());
  for (int i = 0; i < keyset.key_size(); ++i) {
    auto key_info = keyset_info.key_info(i);
    auto key = keyset.key(i);
    EXPECT_EQ(key.key_data().type_url(), key_info.type_url());
    EXPECT_EQ(key.status(), key_info.status());
    EXPECT_EQ(key.key_id(), key_info.key_id());
    EXPECT_EQ(key.output_prefix_type(), key_info.output_prefix_type());
  }
}

TEST_F(KeysetHandleTest, GetEntryFromSingleKeyKeyset) {
  Keyset keyset;
  Keyset::Key key;
  AddTinkKey("first_key_type", 11, key, KeyStatusType::ENABLED,
             KeyData::SYMMETRIC, &keyset);
  keyset.set_primary_key_id(11);
  std::unique_ptr<KeysetHandle> handle =
      TestKeysetHandle::GetKeysetHandle(keyset);
  ASSERT_THAT(handle->Validate(), IsOk());
  ASSERT_THAT(*handle, SizeIs(1));

  ASSERT_THAT(handle->ValidateAt(0), IsOk());
  KeysetHandle::Entry entry = (*handle)[0];

  EXPECT_THAT(entry.GetId(), Eq(11));
  EXPECT_THAT(entry.GetStatus(), Eq(KeyStatus::kEnabled));
  EXPECT_THAT(entry.IsPrimary(), IsTrue());
  EXPECT_THAT(entry.GetKey()->GetIdRequirement(), Eq(11));
  EXPECT_THAT(entry.GetKey()->GetParameters().HasIdRequirement(), IsTrue());
}

TEST_F(KeysetHandleTest, GetEntryFromMultipleKeyKeyset) {
  Keyset keyset;
  Keyset::Key key;
  AddRawKey("first_key_type", 11, key, KeyStatusType::DISABLED,
            KeyData::SYMMETRIC, &keyset);
  AddTinkKey("second_key_type", 22, key, KeyStatusType::ENABLED,
             KeyData::SYMMETRIC, &keyset);
  AddRawKey("third_key_type", 33, key, KeyStatusType::DESTROYED,
            KeyData::SYMMETRIC, &keyset);
  keyset.set_primary_key_id(22);

  std::unique_ptr<KeysetHandle> handle =
      TestKeysetHandle::GetKeysetHandle(keyset);
  ASSERT_THAT(handle->Validate(), IsOk());
  ASSERT_THAT(*handle, SizeIs(3));

  ASSERT_THAT(handle->ValidateAt(0), IsOk());
  KeysetHandle::Entry entry0 = (*handle)[0];
  EXPECT_THAT(entry0.GetId(), Eq(11));
  EXPECT_THAT(entry0.GetStatus(), Eq(KeyStatus::kDisabled));
  EXPECT_THAT(entry0.IsPrimary(), IsFalse());
  EXPECT_THAT(entry0.GetKey()->GetIdRequirement(), Eq(std::nullopt));
  EXPECT_THAT(entry0.GetKey()->GetParameters().HasIdRequirement(), IsFalse());

  ASSERT_THAT(handle->ValidateAt(1), IsOk());
  KeysetHandle::Entry entry1 = (*handle)[1];
  EXPECT_THAT(entry1.GetId(), Eq(22));
  EXPECT_THAT(entry1.GetStatus(), Eq(KeyStatus::kEnabled));
  EXPECT_THAT(entry1.IsPrimary(), IsTrue());
  EXPECT_THAT(entry1.GetKey()->GetIdRequirement(), Eq(22));
  EXPECT_THAT(entry1.GetKey()->GetParameters().HasIdRequirement(), IsTrue());

  ASSERT_THAT(handle->ValidateAt(2), IsOk());
  KeysetHandle::Entry entry2 = (*handle)[2];
  EXPECT_THAT(entry2.GetId(), Eq(33));
  EXPECT_THAT(entry2.GetStatus(), Eq(KeyStatus::kDestroyed));
  EXPECT_THAT(entry2.IsPrimary(), IsFalse());
  EXPECT_THAT(entry2.GetKey()->GetIdRequirement(), Eq(std::nullopt));
  EXPECT_THAT(entry2.GetKey()->GetParameters().HasIdRequirement(), IsFalse());
}

TEST_F(KeysetHandleTest, IdenticalEntriesAreEqual) {
  RestrictedData key_bytes(kTestOnlyKeySizeInBytes);
  absl::StatusOr<TestOnlySymmetricKey> key =
      CreateNoPrefixTestOnlyKey(key_bytes);
  ASSERT_THAT(key, IsOk());

  KeysetHandleBuilder::Entry builder_entry =
      KeysetHandleBuilder::Entry::CreateFromCopyableKey(
          *key, KeyStatus::kEnabled, /*is_primary=*/true);
  builder_entry.SetFixedId(123);
  absl::StatusOr<KeysetHandle> handle =
      KeysetHandleBuilder().AddEntry(std::move(builder_entry)).Build();
  ASSERT_THAT(handle.status(), IsOk());
  ASSERT_THAT(handle->Validate(), IsOk());

  KeysetHandleBuilder::Entry other_builder_entry =
      KeysetHandleBuilder::Entry::CreateFromCopyableKey(
          *key, KeyStatus::kEnabled, /*is_primary=*/true);
  other_builder_entry.SetFixedId(123);
  absl::StatusOr<KeysetHandle> other_handle =
      KeysetHandleBuilder().AddEntry(std::move(other_builder_entry)).Build();
  ASSERT_THAT(other_handle.status(), IsOk());
  ASSERT_THAT(other_handle->Validate(), IsOk());

  EXPECT_THAT((*handle)[0] == (*other_handle)[0], IsTrue());
  EXPECT_THAT((*handle)[0] != (*other_handle)[0], IsFalse());
}

TEST_F(KeysetHandleTest, EntriesWithDifferentKeysAreNotEqual) {
  RestrictedData key_bytes(kTestOnlyKeySizeInBytes);
  absl::StatusOr<TestOnlySymmetricKey> key =
      CreateNoPrefixTestOnlyKey(key_bytes);
  ASSERT_THAT(key, IsOk());

  RestrictedData other_key_bytes(kTestOnlyKeySizeInBytes);
  absl::StatusOr<TestOnlySymmetricKey> other_key =
      CreateNoPrefixTestOnlyKey(other_key_bytes);
  ASSERT_THAT(other_key, IsOk());

  KeysetHandleBuilder::Entry builder_entry =
      KeysetHandleBuilder::Entry::CreateFromCopyableKey(
          *key, KeyStatus::kEnabled, /*is_primary=*/true);
  builder_entry.SetFixedId(123);
  absl::StatusOr<KeysetHandle> handle =
      KeysetHandleBuilder().AddEntry(std::move(builder_entry)).Build();
  ASSERT_THAT(handle.status(), IsOk());
  ASSERT_THAT(handle->Validate(), IsOk());

  KeysetHandleBuilder::Entry other_builder_entry =
      KeysetHandleBuilder::Entry::CreateFromCopyableKey(
          *other_key, KeyStatus::kEnabled, /*is_primary=*/true);
  other_builder_entry.SetFixedId(123);
  absl::StatusOr<KeysetHandle> other_handle =
      KeysetHandleBuilder().AddEntry(std::move(other_builder_entry)).Build();
  ASSERT_THAT(other_handle.status(), IsOk());
  ASSERT_THAT(other_handle->Validate(), IsOk());

  EXPECT_THAT((*handle)[0] != (*other_handle)[0], IsTrue());
  EXPECT_THAT((*handle)[0] == (*other_handle)[0], IsFalse());
}

TEST_F(KeysetHandleTest, EntriesWithDifferentIdsAreNotEqual) {
  RestrictedData key_bytes(kTestOnlyKeySizeInBytes);
  absl::StatusOr<TestOnlySymmetricKey> key =
      CreateNoPrefixTestOnlyKey(key_bytes);
  ASSERT_THAT(key, IsOk());

  KeysetHandleBuilder::Entry builder_entry =
      KeysetHandleBuilder::Entry::CreateFromCopyableKey(
          *key, KeyStatus::kEnabled, /*is_primary=*/true);
  builder_entry.SetFixedId(123);
  absl::StatusOr<KeysetHandle> handle =
      KeysetHandleBuilder().AddEntry(std::move(builder_entry)).Build();
  ASSERT_THAT(handle.status(), IsOk());
  ASSERT_THAT(handle->Validate(), IsOk());

  KeysetHandleBuilder::Entry other_builder_entry =
      KeysetHandleBuilder::Entry::CreateFromCopyableKey(
          *key, KeyStatus::kEnabled, /*is_primary=*/true);
  other_builder_entry.SetFixedId(456);
  absl::StatusOr<KeysetHandle> other_handle =
      KeysetHandleBuilder().AddEntry(std::move(other_builder_entry)).Build();
  ASSERT_THAT(other_handle.status(), IsOk());
  ASSERT_THAT(other_handle->Validate(), IsOk());

  EXPECT_THAT((*handle)[0] != (*other_handle)[0], IsTrue());
  EXPECT_THAT((*handle)[0] == (*other_handle)[0], IsFalse());
}

TEST_F(KeysetHandleTest, EntriesWithDifferentStatusesAreNotEqual) {
  RestrictedData key_bytes(kTestOnlyKeySizeInBytes);
  absl::StatusOr<TestOnlySymmetricKey> key =
      CreateNoPrefixTestOnlyKey(key_bytes);
  ASSERT_THAT(key, IsOk());

  KeysetHandleBuilder::Entry primary_builder_entry =
      KeysetHandleBuilder::Entry::CreateFromCopyableKey(
          *key, KeyStatus::kEnabled, /*is_primary=*/true);
  primary_builder_entry.SetFixedId(123);
  KeysetHandleBuilder::Entry builder_entry =
      KeysetHandleBuilder::Entry::CreateFromCopyableKey(
          *key, KeyStatus::kEnabled, /*is_primary=*/false);
  builder_entry.SetFixedId(456);
  absl::StatusOr<KeysetHandle> handle =
      KeysetHandleBuilder()
          .AddEntry(std::move(primary_builder_entry))
          .AddEntry(std::move(builder_entry))
          .Build();
  ASSERT_THAT(handle.status(), IsOk());
  ASSERT_THAT(handle->Validate(), IsOk());

  KeysetHandleBuilder::Entry other_primary_builder_entry =
      KeysetHandleBuilder::Entry::CreateFromCopyableKey(
          *key, KeyStatus::kEnabled, /*is_primary=*/true);
  other_primary_builder_entry.SetFixedId(123);
  // Primary keys must be enabled, so we need to compare non-primary keys.
  KeysetHandleBuilder::Entry other_builder_entry =
      KeysetHandleBuilder::Entry::CreateFromCopyableKey(
          *key, KeyStatus::kDisabled, /*is_primary=*/false);
  other_builder_entry.SetFixedId(456);
  absl::StatusOr<KeysetHandle> other_handle =
      KeysetHandleBuilder()
          .AddEntry(std::move(other_primary_builder_entry))
          .AddEntry(std::move(other_builder_entry))
          .Build();
  ASSERT_THAT(other_handle.status(), IsOk());
  ASSERT_THAT(other_handle->Validate(), IsOk());

  EXPECT_THAT((*handle)[1] != (*other_handle)[1], IsTrue());
  EXPECT_THAT((*handle)[1] == (*other_handle)[1], IsFalse());
}

TEST_F(KeysetHandleTest, PrimaryAndNonPrimaryEntriesAreNotEqual) {
  RestrictedData key_bytes(kTestOnlyKeySizeInBytes);
  absl::StatusOr<TestOnlySymmetricKey> key =
      CreateNoPrefixTestOnlyKey(key_bytes);
  ASSERT_THAT(key, IsOk());

  KeysetHandleBuilder::Entry builder_entry =
      KeysetHandleBuilder::Entry::CreateFromCopyableKey(
          *key, KeyStatus::kEnabled, /*is_primary=*/true);
  builder_entry.SetFixedId(123);
  absl::StatusOr<KeysetHandle> handle =
      KeysetHandleBuilder().AddEntry(std::move(builder_entry)).Build();
  ASSERT_THAT(handle.status(), IsOk());
  ASSERT_THAT(handle->Validate(), IsOk());
  ASSERT_THAT((*handle)[0].IsPrimary(), IsTrue());

  KeysetHandleBuilder::Entry other_builder_entry =
      KeysetHandleBuilder::Entry::CreateFromCopyableKey(
          *key, KeyStatus::kEnabled, /*is_primary=*/false);
  other_builder_entry.SetFixedId(123);
  // Need primary entry for the keyset to build.
  KeysetHandleBuilder::Entry primary_builder_entry =
      KeysetHandleBuilder::Entry::CreateFromCopyableKey(
          *key, KeyStatus::kEnabled, /*is_primary=*/true);
  primary_builder_entry.SetFixedId(456);
  absl::StatusOr<KeysetHandle> other_handle =
      KeysetHandleBuilder()
          .AddEntry(std::move(primary_builder_entry))
          .AddEntry(std::move(other_builder_entry))
          .Build();
  ASSERT_THAT(other_handle.status(), IsOk());
  ASSERT_THAT(other_handle->Validate(), IsOk());
  ASSERT_THAT((*other_handle)[1].IsPrimary(), IsFalse());

  EXPECT_THAT((*handle)[0] != (*other_handle)[1], IsTrue());
  EXPECT_THAT((*handle)[0] == (*other_handle)[1], IsFalse());
}

TEST_F(KeysetHandleDeathTest, EntryWithIndexOutOfBoundsCrashes) {
  Keyset keyset;
  Keyset::Key key;
  AddTinkKey("first_key_type", 11, key, KeyStatusType::ENABLED,
             KeyData::SYMMETRIC, &keyset);
  keyset.set_primary_key_id(11);
  std::unique_ptr<KeysetHandle> handle =
      TestKeysetHandle::GetKeysetHandle(keyset);
  ASSERT_THAT(handle->Validate(), IsOk());
  ASSERT_THAT(*handle, SizeIs(1));

  EXPECT_DEATH_IF_SUPPORTED((*handle)[-1],
                            "Invalid index -1 for keyset of size 1");
  EXPECT_DEATH_IF_SUPPORTED((*handle)[1],
                            "Invalid index 1 for keyset of size 1");
}

TEST_F(KeysetHandleDeathTest, EntryWithUnknownStatusFails) {
  Keyset keyset;
  Keyset::Key key;
  AddTinkKey("first_key_type", 11, key, KeyStatusType::UNKNOWN_STATUS,
             KeyData::SYMMETRIC, &keyset);
  keyset.set_primary_key_id(11);
  std::unique_ptr<KeysetHandle> handle =
      TestKeysetHandle::GetKeysetHandle(keyset);
  ASSERT_THAT(*handle, SizeIs(1));

  EXPECT_THAT(handle->Validate(), StatusIs(absl::StatusCode::kInvalidArgument));
  EXPECT_THAT(handle->ValidateAt(0),
              StatusIs(absl::StatusCode::kInvalidArgument));
  EXPECT_DEATH_IF_SUPPORTED((*handle)[0], "Invalid key status type.");
}

TEST_F(KeysetHandleDeathTest, EntryWithUnprintableTypeUrlFails) {
  Keyset keyset;
  Keyset::Key key;
  AddRawKey("invalid key type url with spaces", 11, key, KeyStatusType::ENABLED,
            KeyData::SYMMETRIC, &keyset);
  keyset.set_primary_key_id(11);

  std::unique_ptr<KeysetHandle> handle =
      TestKeysetHandle::GetKeysetHandle(keyset);
  ASSERT_THAT(*handle, SizeIs(1));

  EXPECT_THAT(handle->Validate(),
              StatusIs(absl::StatusCode::kFailedPrecondition));
  EXPECT_THAT(handle->ValidateAt(0),
              StatusIs(absl::StatusCode::kFailedPrecondition));
  EXPECT_DEATH_IF_SUPPORTED((*handle)[0],
                            "Non-printable ASCII character in type URL.");
}

TEST_F(KeysetHandleTest, GetPrimary) {
  Keyset keyset;
  Keyset::Key key;
  AddTinkKey("first_key_type", 11, key, KeyStatusType::ENABLED,
             KeyData::SYMMETRIC, &keyset);
  AddTinkKey("first_key_type", 22, key, KeyStatusType::ENABLED,
             KeyData::SYMMETRIC, &keyset);
  AddTinkKey("first_key_type", 33, key, KeyStatusType::ENABLED,
             KeyData::SYMMETRIC, &keyset);
  keyset.set_primary_key_id(33);
  std::unique_ptr<KeysetHandle> handle =
      TestKeysetHandle::GetKeysetHandle(keyset);
  ASSERT_THAT(handle->Validate(), IsOk());
  ASSERT_THAT(*handle, SizeIs(3));

  absl::StatusOr<KeysetHandle::Entry> primary = handle->GetPrimary();
  ASSERT_THAT(primary, IsOk());

  EXPECT_THAT(primary->GetId(), Eq(33));
  EXPECT_THAT(primary->GetStatus(), Eq(KeyStatus::kEnabled));
  EXPECT_THAT(primary->IsPrimary(), IsTrue());
}

TEST_F(KeysetHandleDeathTest, NonexistentPrimaryFails) {
  Keyset keyset;
  Keyset::Key key;
  AddTinkKey("first_key_type", 11, key, KeyStatusType::ENABLED,
             KeyData::SYMMETRIC, &keyset);
  std::unique_ptr<KeysetHandle> handle =
      TestKeysetHandle::GetKeysetHandle(keyset);
  ASSERT_THAT(*handle, SizeIs(1));

  EXPECT_THAT(handle->Validate(),
              StatusIs(absl::StatusCode::kFailedPrecondition));
  EXPECT_DEATH_IF_SUPPORTED(handle->GetPrimary(), "Keyset has no primary");
}

TEST_F(KeysetHandleDeathTest, MultiplePrimariesFail) {
  Keyset keyset;
  Keyset::Key key;
  AddTinkKey("first_key_type", 11, key, KeyStatusType::ENABLED,
             KeyData::SYMMETRIC, &keyset);
  AddTinkKey("second_key_type", 11, key, KeyStatusType::ENABLED,
             KeyData::SYMMETRIC, &keyset);
  // Multiple primaries since two distinct keys share the same key id.
  keyset.set_primary_key_id(11);
  std::unique_ptr<KeysetHandle> handle =
      TestKeysetHandle::GetKeysetHandle(keyset);
  ASSERT_THAT(*handle, SizeIs(2));

  EXPECT_THAT(handle->Validate(),
              StatusIs(absl::StatusCode::kFailedPrecondition));
  EXPECT_DEATH_IF_SUPPORTED(handle->GetPrimary(),
                            "Keyset has more than one primary");
}

TEST_F(KeysetHandleDeathTest, GetDisabledPrimaryFails) {
  Keyset keyset;
  Keyset::Key key;
  AddTinkKey("first_key_type", 11, key, KeyStatusType::DISABLED,
             KeyData::SYMMETRIC, &keyset);
  keyset.set_primary_key_id(11);
  std::unique_ptr<KeysetHandle> handle =
      TestKeysetHandle::GetKeysetHandle(keyset);
  ASSERT_THAT(*handle, SizeIs(1));

  EXPECT_THAT(handle->Validate(),
              StatusIs(absl::StatusCode::kFailedPrecondition));
  EXPECT_DEATH_IF_SUPPORTED(handle->GetPrimary(),
                            "Keyset has primary that is not enabled");
}

// Tests of the key class path.

TEST_P(KeysetHandleKeyClassPrefixTest, GenerateNewFromParametersWorks) {
  TestOnlyParameters::Variant variant = GetParam();

  absl::StatusOr<TestOnlyParameters> params =
      TestOnlyParameters::Create(variant);

  KeyGenConfiguration config;
  ASSERT_THAT(
      internal::KeyGenConfigurationImpl::AddKeyCreator<TestOnlyParameters>(
          CreateTestOnlyKey, config),
      IsOk());
  absl::StatusOr<std::unique_ptr<KeysetHandle>> handle =
      KeysetHandle::GenerateNewFromParameters(*params, config);
  ASSERT_THAT(handle.status(), IsOk());
  EXPECT_THAT((*handle)->GetPrimary().GetKey()->GetParameters(), Eq(*params));
}

TEST_F(KeysetHandleKeyClassTest,
       GenerateNewFromParametersEmptyKeyGenConfigFails) {
  absl::StatusOr<TestOnlyParameters> params =
      TestOnlyParameters::Create(TestOnlyParameters::Variant::kNoPrefix);

  KeyGenConfiguration config;
  EXPECT_THAT(KeysetHandle::GenerateNewFromParameters<TestOnlyParameters>(
                  *params, config)
                  .status(),
              StatusIs(absl::StatusCode::kNotFound));
}

TEST_F(KeysetHandleKeyClassTest, GenerateNewFromAbstractParametersWorks) {
  absl::StatusOr<TestOnlyParameters> params =
      TestOnlyParameters::Create(TestOnlyParameters::Variant::kTink);
  ASSERT_THAT(params.status(), IsOk());

  KeyGenConfiguration config;
  ASSERT_THAT(
      internal::KeyGenConfigurationImpl::AddKeyCreator<TestOnlyParameters>(
          CreateTestOnlyKey, config),
      IsOk());

  // Upcast to abstract Parameters class
  const Parameters& abstract_params = *params;

  absl::StatusOr<std::unique_ptr<KeysetHandle>> handle =
      KeysetHandle::GenerateNewFromParameters(abstract_params, config);
  ASSERT_THAT(handle.status(), IsOk());
  EXPECT_THAT((*handle)->GetPrimary().GetKey()->GetParameters(), Eq(*params));
}

TEST_F(KeysetHandleKeyClassTest, GenerateNewFromParametersWithAnnotations) {
  const absl::flat_hash_map<std::string, std::string> kAnnotations = {
      {"key1", "value1"}, {"key2", "value2"}};

  absl::StatusOr<TestOnlyParameters> params =
      TestOnlyParameters::Create(TestOnlyParameters::Variant::kNoPrefix);

  KeyGenConfiguration config;
  ASSERT_THAT(
      internal::KeyGenConfigurationImpl::AddKeyCreator<TestOnlyParameters>(
          CreateTestOnlyKey, config),
      IsOk());
  absl::StatusOr<std::unique_ptr<KeysetHandle>> handle =
      KeysetHandle::GenerateNewFromParameters(*params, config, kAnnotations);
  ASSERT_THAT(handle, IsOk());

  auto primitive_wrapper = std::make_unique<MockAeadPrimitiveWrapper>();
  absl::flat_hash_map<std::string, std::string> generated_annotations;
  EXPECT_CALL(*primitive_wrapper, Wrap(_))
      .WillOnce(
          [&generated_annotations](
              std::unique_ptr<internal::PrimitiveSet<Aead>>
                  generated_primitive_set) {
            generated_annotations = generated_primitive_set->get_annotations();
            std::unique_ptr<Aead> aead = std::make_unique<DummyAead>("");
            return aead;
          });

  // TODO (b/352504713): Remove this once `GetPrimitive` is no longer dependent
  // on the global registry / key managers.
  Registry::Reset();
  ASSERT_THAT(Registry::RegisterPrimitiveWrapper(std::move(primitive_wrapper)),
              IsOk());
  ASSERT_THAT(Registry::RegisterKeyTypeManager(
                  std::make_unique<FakeAeadKeyManager>(kTestOnlyKeyTypeUrl),
                  /*new_key_allowed=*/true),
              IsOk());

  EXPECT_THAT(
      (*handle)->GetPrimitive<crypto::tink::Aead>(ConfigGlobalRegistry()),
      IsOk());
  EXPECT_EQ(generated_annotations, kAnnotations);

  // This is needed to cleanup mocks.
  Registry::Reset();
}

TEST_F(KeysetHandleKeyClassTest, GenerateNewFromParametersWithNoAnnotations) {
  absl::StatusOr<TestOnlyParameters> params =
      TestOnlyParameters::Create(TestOnlyParameters::Variant::kNoPrefix);
  ASSERT_THAT(params, IsOk());

  KeyGenConfiguration config;
  ASSERT_THAT(
      internal::KeyGenConfigurationImpl::AddKeyCreator<TestOnlyParameters>(
          CreateTestOnlyKey, config),
      IsOk());
  absl::StatusOr<std::unique_ptr<KeysetHandle>> handle =
      KeysetHandle::GenerateNewFromParameters(*params, config);
  ASSERT_THAT(handle, IsOk());
  EXPECT_THAT((*handle)->GetAnnotations<internal::LegacyAnnotations>(),
              StatusIs(absl::StatusCode::kNotFound));
}

TEST_F(KeysetHandleKeyClassTest,
       GenerateNewFromParametersWithGlobalRegistryConfigFails) {
  absl::StatusOr<TestOnlyParameters> params =
      TestOnlyParameters::Create(TestOnlyParameters::Variant::kNoPrefix);

  EXPECT_THAT(KeysetHandle::GenerateNewFromParameters<TestOnlyParameters>(
                  *params, KeyGenConfigGlobalRegistry())
                  .status(),
              StatusIs(absl::StatusCode::kNotFound));
}

class KeysetHandleGenerateNewKeyTemplatePrefixTest
    : public KeysetHandleKeyClassTest,
      public testing::WithParamInterface<OutputPrefixType> {};

INSTANTIATE_TEST_SUITE_P(KeysetHandleGenerateNewKeyTemplatePrefixTestSuite,
                         KeysetHandleGenerateNewKeyTemplatePrefixTest,
                         Values(OutputPrefixType::TINK, OutputPrefixType::RAW,
                                OutputPrefixType::LEGACY,
                                OutputPrefixType::CRUNCHY),
                         [](const TestParamInfo<OutputPrefixType>& info) {
                           return OutputPrefixType_Name(info.param);
                         });

TEST_P(KeysetHandleGenerateNewKeyTemplatePrefixTest,
       GenerateNewFromKeyTemplateUsesKeyCreatorAndConfigSerialization) {
  // Clear the global serialization registry so parsing and serialization must
  // come from `config`.
  internal::MutableSerializationRegistry::GlobalInstance().Reset();

  KeyGenConfiguration config;
  absl::StatusOr<internal::SerializationRegistry*> registry =
      internal::KeyGenConfigurationImpl::GetSerializationRegistry(config);
  ASSERT_THAT(registry, IsOk());
  ASSERT_THAT(
      internal::RegisterTestOnlyProtoSerializationWithRegistry(**registry),
      IsOk());
  ASSERT_THAT(
      internal::KeyGenConfigurationImpl::AddKeyCreator<TestOnlyParameters>(
          CreateTestOnlyKey, config),
      IsOk());

  OutputPrefixType output_prefix_type = GetParam();
  absl::StatusOr<std::unique_ptr<KeysetHandle>> handle =
      KeysetHandle::GenerateNew(TestOnlyKeyTemplate(output_prefix_type),
                                config);
  ASSERT_THAT(handle, IsOk());
  ASSERT_THAT((*handle)->Validate(), IsOk());

  const Keyset& keyset = TestKeysetHandle::GetKeyset(**handle);
  ASSERT_THAT(keyset.key(), SizeIs(1));
  const Keyset::Key& proto_key = keyset.key(0);
  EXPECT_THAT(proto_key.status(), Eq(KeyStatusType::ENABLED));
  EXPECT_THAT(proto_key.key_id(), Not(Eq(0)));
  EXPECT_THAT(proto_key.key_id(), Eq(keyset.primary_key_id()));
  EXPECT_THAT(proto_key.output_prefix_type(), Eq(output_prefix_type));
  EXPECT_THAT(proto_key.key_data().type_url(), Eq(kTestOnlyKeyTypeUrl));
  EXPECT_THAT(proto_key.key_data().key_material_type(), Eq(KeyData::SYMMETRIC));
  TestOnlyKey parsed_key;
  ASSERT_TRUE(parsed_key.ParseFromString(proto_key.key_data().value()));
  EXPECT_THAT(parsed_key.key_value(), SizeIs(kTestOnlyKeySizeInBytes));
}

TEST_F(KeysetHandleKeyClassTest,
       GenerateNewFromKeyTemplateFallsBackToKeyTypeManagerWhenNoKeyCreator) {
  internal::MutableSerializationRegistry::GlobalInstance().Reset();

  KeyGenConfiguration config;
  absl::StatusOr<internal::SerializationRegistry*> registry =
      internal::KeyGenConfigurationImpl::GetSerializationRegistry(config);
  ASSERT_THAT(registry, IsOk());
  ASSERT_THAT(
      internal::RegisterTestOnlyProtoSerializationWithRegistry(**registry),
      IsOk());
  ASSERT_THAT(internal::KeyGenConfigurationImpl::AddKeyTypeManager(
                  std::make_unique<TestOnlyKeyTypeManager>(), config),
              IsOk());

  absl::StatusOr<std::unique_ptr<KeysetHandle>> handle =
      KeysetHandle::GenerateNew(TestOnlyKeyTemplate(), config);
  ASSERT_THAT(handle, IsOk());
  const Keyset& keyset = TestKeysetHandle::GetKeyset(**handle);
  ASSERT_THAT(keyset.key(), SizeIs(1));
  EXPECT_THAT(keyset.key(0).key_data().type_url(), Eq(kTestOnlyKeyTypeUrl));
  EXPECT_THAT(keyset.key(0).output_prefix_type(), Eq(OutputPrefixType::TINK));
}

TEST_F(KeysetHandleKeyClassTest,
       GenerateNewFromKeyTemplatePropagatesParametersParseError) {
  internal::ParametersParserImpl<internal::ProtoParametersSerialization,
                                 TestOnlyParameters>
      failing_parser(kTestOnlyKeyTypeUrl,
                     [](const internal::ProtoParametersSerialization&)
                         -> absl::StatusOr<TestOnlyParameters> {
                       return absl::Status(absl::StatusCode::kInternal,
                                           "config parameters parser failure");
                     });
  KeyGenConfiguration config;
  absl::StatusOr<internal::SerializationRegistry*> registry =
      internal::KeyGenConfigurationImpl::GetSerializationRegistry(config);
  ASSERT_THAT(registry, IsOk());
  ASSERT_THAT((*registry)->RegisterParametersParser(&failing_parser), IsOk());
  ASSERT_THAT(internal::KeyGenConfigurationImpl::AddKeyTypeManager(
                  std::make_unique<TestOnlyKeyTypeManager>(), config),
              IsOk());

  EXPECT_THAT(KeysetHandle::GenerateNew(TestOnlyKeyTemplate(), config),
              StatusIs(absl::StatusCode::kInternal,
                       "config parameters parser failure"));
}

TEST_F(KeysetHandleKeyClassTest,
       GenerateNewFromKeyTemplatePropagatesKeyCreatorError) {
  KeyGenConfiguration config;
  absl::StatusOr<internal::SerializationRegistry*> registry =
      internal::KeyGenConfigurationImpl::GetSerializationRegistry(config);
  ASSERT_THAT(registry, IsOk());
  ASSERT_THAT(
      internal::RegisterTestOnlyProtoSerializationWithRegistry(**registry),
      IsOk());
  ASSERT_THAT(
      internal::KeyGenConfigurationImpl::AddKeyCreator<TestOnlyParameters>(
          [](const TestOnlyParameters&,
             absl::optional<int>) -> absl::StatusOr<std::unique_ptr<Key>> {
            return absl::Status(absl::StatusCode::kInternal,
                                "key creator failure");
          },
          config),
      IsOk());
  ASSERT_THAT(internal::KeyGenConfigurationImpl::AddKeyTypeManager(
                  std::make_unique<TestOnlyKeyTypeManager>(), config),
              IsOk());

  EXPECT_THAT(KeysetHandle::GenerateNew(TestOnlyKeyTemplate(), config),
              StatusIs(absl::StatusCode::kInternal, "key creator failure"));
}

TEST_F(KeysetHandleKeyClassTest,
       GenerateNewFromKeyTemplatePropagatesParametersParseNotFound) {
  internal::ParametersParserImpl<internal::ProtoParametersSerialization,
                                 TestOnlyParameters>
      failing_parser(
          kTestOnlyKeyTypeUrl,
          [](const internal::ProtoParametersSerialization&)
              -> absl::StatusOr<TestOnlyParameters> {
            return absl::NotFoundError("config parameters parser not found");
          });
  KeyGenConfiguration config;
  absl::StatusOr<internal::SerializationRegistry*> registry =
      internal::KeyGenConfigurationImpl::GetSerializationRegistry(config);
  ASSERT_THAT(registry, IsOk());
  ASSERT_THAT((*registry)->RegisterParametersParser(&failing_parser), IsOk());
  ASSERT_THAT(internal::KeyGenConfigurationImpl::AddKeyTypeManager(
                  std::make_unique<TestOnlyKeyTypeManager>(), config),
              IsOk());

  EXPECT_THAT(KeysetHandle::GenerateNew(TestOnlyKeyTemplate(), config),
              StatusIs(absl::StatusCode::kNotFound,
                       "config parameters parser not found"));
}

TEST_F(KeysetHandleKeyClassTest,
       GenerateNewFromKeyTemplatePropagatesKeyCreatorUnimplemented) {
  KeyGenConfiguration config;
  absl::StatusOr<internal::SerializationRegistry*> registry =
      internal::KeyGenConfigurationImpl::GetSerializationRegistry(config);
  ASSERT_THAT(registry, IsOk());
  ASSERT_THAT(
      internal::RegisterTestOnlyProtoSerializationWithRegistry(**registry),
      IsOk());
  ASSERT_THAT(
      internal::KeyGenConfigurationImpl::AddKeyCreator<TestOnlyParameters>(
          [](const TestOnlyParameters&,
             absl::optional<int>) -> absl::StatusOr<std::unique_ptr<Key>> {
            return absl::UnimplementedError("key creator unimplemented");
          },
          config),
      IsOk());
  ASSERT_THAT(internal::KeyGenConfigurationImpl::AddKeyTypeManager(
                  std::make_unique<TestOnlyKeyTypeManager>(), config),
              IsOk());

  EXPECT_THAT(
      KeysetHandle::GenerateNew(TestOnlyKeyTemplate(), config),
      StatusIs(absl::StatusCode::kUnimplemented, "key creator unimplemented"));
}

TEST_P(KeysetHandleKeyClassPrefixTest,
       GetPrimitiveWithBespokeConfigUsingPrimitiveGettersSucceeds) {
  TestOnlyParameters::Variant variant = GetParam();
  absl::StatusOr<TestOnlyParameters> params =
      TestOnlyParameters::Create(variant);
  ASSERT_THAT(params, IsOk());

  KeyGenConfiguration key_gen_config;
  ASSERT_THAT(
      internal::KeyGenConfigurationImpl::AddKeyCreator<TestOnlyParameters>(
          CreateTestOnlyKey, key_gen_config),
      IsOk());
  absl::StatusOr<std::unique_ptr<KeysetHandle>> handle =
      KeysetHandle::GenerateNewFromParameters(*params, key_gen_config);
  ASSERT_THAT(handle, IsOk());
  ASSERT_THAT((*handle)->Validate(), IsOk());
  EXPECT_THAT((*handle)->GetPrimary().GetKey()->GetParameters(), Eq(*params));

  Configuration config;
  ASSERT_THAT((internal::ConfigurationImpl::AddPrimitiveGetter<
                  Aead, TestOnlySymmetricKey>(NewTestOnlyAead, config)),
              IsOk());
  ASSERT_THAT(internal::ConfigurationImpl::AddPrimitiveWrapper(
                  std::make_unique<AeadWrapper>(), config),
              IsOk());

  absl::StatusOr<std::unique_ptr<Aead>> aead =
      (*handle)->GetPrimitive<Aead>(config);
  ASSERT_THAT(aead, IsOk());

  // Check that encrypt/decrypt works.
  const std::string plaintext = "plaintext";
  const std::string aad = "aad";
  absl::StatusOr<std::string> encryption = (*aead)->Encrypt(plaintext, aad);
  ASSERT_THAT(encryption, IsOk());
  absl::StatusOr<std::string> decryption = (*aead)->Decrypt(*encryption, aad);
  ASSERT_THAT(decryption, IsOk());
  EXPECT_EQ(*decryption, plaintext);
}

TEST_F(KeysetHandleKeyClassTest,
       GetPrimitiveWithBespokeConfigUsingMultipleKeysPrimitiveGettersSucceeds) {
  absl::StatusOr<TestOnlyParameters> params =
      TestOnlyParameters::Create(TestOnlyParameters::Variant::kNoPrefix);
  ASSERT_THAT(params, IsOk());

  KeyGenConfiguration key_gen_config;
  ASSERT_THAT(
      internal::KeyGenConfigurationImpl::AddKeyCreator<TestOnlyParameters>(
          CreateTestOnlyKey, key_gen_config),
      IsOk());

  KeysetHandleBuilder::Entry entry0 =
      KeysetHandleBuilder::Entry::CreateFromCopyableParams(*params,
                                                           KeyStatus::kEnabled,
                                                           /*is_primary=*/true);

  KeysetHandleBuilder::Entry entry1 =
      KeysetHandleBuilder::Entry::CreateFromCopyableParams(
          *params, KeyStatus::kEnabled, /*is_primary=*/false);

  absl::StatusOr<KeysetHandle> handle = KeysetHandleBuilder()
                                            .AddEntry(std::move(entry0))
                                            .AddEntry(std::move(entry1))
                                            .Build(key_gen_config);
  ASSERT_THAT(handle, IsOk());
  ASSERT_THAT(*handle, SizeIs(2));

  ASSERT_THAT(handle->Validate(), IsOk());
  EXPECT_THAT(handle->GetPrimary().GetKey()->GetParameters(), Eq(*params));

  KeysetHandle::Entry expected_entry1 = (*handle)[1];
  EXPECT_THAT(expected_entry1.IsPrimary(), IsFalse());
  EXPECT_THAT(expected_entry1.GetKey()->GetParameters(), Eq(*params));

  Configuration config;
  ASSERT_THAT((internal::ConfigurationImpl::AddPrimitiveGetter<
                  Aead, TestOnlySymmetricKey>(NewTestOnlyAead, config)),
              IsOk());
  ASSERT_THAT(internal::ConfigurationImpl::AddPrimitiveWrapper(
                  std::make_unique<AeadWrapper>(), config),
              IsOk());

  absl::StatusOr<std::unique_ptr<Aead>> aead =
      handle->GetPrimitive<Aead>(config);
  ASSERT_THAT(aead, IsOk());

  // Check that encrypt/decrypt works.
  const std::string plaintext = "plaintext";
  const std::string aad = "aad";
  absl::StatusOr<std::string> encryption = (*aead)->Encrypt(plaintext, aad);
  ASSERT_THAT(encryption, IsOk());
  absl::StatusOr<std::string> decryption = (*aead)->Decrypt(*encryption, aad);
  ASSERT_THAT(decryption, IsOk());
  EXPECT_EQ(*decryption, plaintext);
}

TEST_F(KeysetHandleKeyClassTest,
       GetPrimitiveWithBespokeConfigMultipleKeysMixedPrimitiveGettersSucceeds) {
  absl::StatusOr<TestOnlyParameters> test_only_params =
      TestOnlyParameters::Create(TestOnlyParameters::Variant::kNoPrefix);
  ASSERT_THAT(test_only_params, IsOk());

  KeyTemplate fake_key_template = TestOnlyKeyTemplate(OutputPrefixType::RAW);
  fake_key_template.set_type_url(kTestOnlyLegacyKeyTypeUrl);
  absl::StatusOr<internal::ProtoParametersSerialization> fake_serialization =
      internal::ProtoParametersSerialization::Create(fake_key_template);
  ASSERT_THAT(fake_serialization, IsOk());
  internal::LegacyProtoParameters fake_params(*fake_serialization);

  KeyGenConfiguration key_gen_config;
  ASSERT_THAT(
      internal::KeyGenConfigurationImpl::AddKeyCreator<TestOnlyParameters>(
          CreateTestOnlyKey, key_gen_config),
      IsOk());
  ASSERT_THAT(internal::KeyGenConfigurationImpl::AddKeyTypeManager(
                  std::make_unique<FakeLegacyAeadKeyManager>(), key_gen_config),
              IsOk());

  KeysetHandleBuilder::Entry entry0 =
      KeysetHandleBuilder::Entry::CreateFromCopyableParams(*test_only_params,
                                                           KeyStatus::kEnabled,
                                                           /*is_primary=*/true);

  KeysetHandleBuilder::Entry entry1 =
      KeysetHandleBuilder::Entry::CreateFromCopyableParams(
          fake_params, KeyStatus::kEnabled, /*is_primary=*/false);

  absl::StatusOr<KeysetHandle> handle = KeysetHandleBuilder()
                                            .AddEntry(std::move(entry0))
                                            .AddEntry(std::move(entry1))
                                            .Build(key_gen_config);
  ASSERT_THAT(handle, IsOk());
  ASSERT_THAT(*handle, SizeIs(2));

  ASSERT_THAT(handle->Validate(), IsOk());
  EXPECT_THAT(handle->GetPrimary().GetKey()->GetParameters(),
              Eq(*test_only_params));

  KeysetHandle::Entry expected_entry1 = (*handle)[1];
  EXPECT_THAT(expected_entry1.IsPrimary(), IsFalse());
  const internal::LegacyProtoKey* legacy_key =
      DynamicCast<const internal::LegacyProtoKey*>(
          expected_entry1.GetKey().get());
  ASSERT_THAT(legacy_key, NotNull());
  EXPECT_THAT(legacy_key->GetParameters().HasIdRequirement(), IsFalse());
  EXPECT_THAT(DynamicCast<const internal::UnusableLegacyProtoParameters*>(
                  &legacy_key->GetParameters()),
              NotNull());
  absl::StatusOr<const internal::ProtoKeySerialization&> legacy_serialization =
      legacy_key->Serialization(InsecureSecretKeyAccess::Get());
  ASSERT_THAT(legacy_serialization, IsOk());
  EXPECT_THAT(legacy_serialization->TypeUrl(), Eq(kTestOnlyLegacyKeyTypeUrl));

  Configuration config;
  ASSERT_THAT((internal::ConfigurationImpl::AddPrimitiveGetter<
                  Aead, TestOnlySymmetricKey>(NewTestOnlyAead, config)),
              IsOk());
  ASSERT_THAT(internal::ConfigurationImpl::AddKeyTypeManager(
                  std::make_unique<FakeLegacyAeadKeyManager>(), config),
              IsOk());
  ASSERT_THAT(internal::ConfigurationImpl::AddPrimitiveWrapper(
                  std::make_unique<AeadWrapper>(), config),
              IsOk());

  absl::StatusOr<std::unique_ptr<Aead>> aead =
      handle->GetPrimitive<Aead>(config);
  ASSERT_THAT(aead, IsOk());

  // Check that encrypt/decrypt works.
  const std::string plaintext = "plaintext";
  const std::string aad = "aad";
  absl::StatusOr<std::string> encryption = (*aead)->Encrypt(plaintext, aad);
  ASSERT_THAT(encryption, IsOk());
  absl::StatusOr<std::string> decryption = (*aead)->Decrypt(*encryption, aad);
  ASSERT_THAT(decryption, IsOk());
  EXPECT_EQ(*decryption, plaintext);
}

TEST_F(KeysetHandleKeyClassTest,
       GetPrimitiveWithBespokeConfigNoPrimitiveGetterFails) {
  absl::StatusOr<TestOnlyParameters> params =
      TestOnlyParameters::Create(TestOnlyParameters::Variant::kNoPrefix);

  KeyGenConfiguration key_gen_config;
  ASSERT_THAT(
      internal::KeyGenConfigurationImpl::AddKeyCreator<TestOnlyParameters>(
          CreateTestOnlyKey, key_gen_config),
      IsOk());
  absl::StatusOr<std::unique_ptr<KeysetHandle>> handle =
      KeysetHandle::GenerateNewFromParameters(*params, key_gen_config);
  ASSERT_THAT(handle, IsOk());
  EXPECT_THAT((*handle)->GetPrimary().GetKey()->GetParameters(), Eq(*params));

  Configuration config;
  ASSERT_THAT(internal::ConfigurationImpl::AddPrimitiveWrapper(
                  std::make_unique<AeadWrapper>(), config),
              IsOk());

  EXPECT_THAT((*handle)->GetPrimitive<Aead>(config).status(),
              StatusIs(absl::StatusCode::kNotFound));
}

class KeysetHandleKeyClassAllPrefixesTest
    : public KeysetHandleKeyClassTest,
      public testing::WithParamInterface<TestOnlyParameters::Variant> {};

INSTANTIATE_TEST_SUITE_P(KeysetHandleKeyClassAllPrefixesTestSuite,
                         KeysetHandleKeyClassAllPrefixesTest,
                         Values(TestOnlyParameters::Variant::kTink,
                                TestOnlyParameters::Variant::kCrunchy,
                                TestOnlyParameters::Variant::kLegacy,
                                TestOnlyParameters::Variant::kNoPrefix));

// If the primitive wrapper is offered full primitives, `GetPrimitive` creates
// them directly from the `Key` objects of the keyset entries, whatever their
// output prefix type, instead of deserializing the keys from their proto
// serialization.
TEST_P(KeysetHandleKeyClassAllPrefixesTest,
       GetPrimitiveWithBespokeConfigPassesEntryKeysToPrimitiveGetter) {
  KeyGenConfiguration key_gen_config;
  ASSERT_THAT(
      internal::KeyGenConfigurationImpl::AddKeyCreator<TestOnlyParameters>(
          CreateTestOnlyKey, key_gen_config),
      IsOk());
  absl::StatusOr<TestOnlyParameters> params =
      TestOnlyParameters::Create(GetParam());
  ASSERT_THAT(params, IsOk());
  absl::StatusOr<std::unique_ptr<KeysetHandle>> handle =
      KeysetHandle::GenerateNewFromParameters(*params, key_gen_config);
  ASSERT_THAT(handle, IsOk());
  const auto* entry_key = DynamicCast<const TestOnlySymmetricKey*>(
      (*handle)->GetPrimary().GetKey().get());
  ASSERT_THAT(entry_key, NotNull());
  std::vector<const Key*> received_keys;
  Configuration config;
  ASSERT_THAT(
      (internal::ConfigurationImpl::AddPrimitiveGetter<Aead,
                                                       TestOnlySymmetricKey>(
          [&received_keys](const TestOnlySymmetricKey& key)
              -> absl::StatusOr<std::unique_ptr<Aead>> {
            received_keys.push_back(&key);
            return NewTestOnlyAead(key);
          },
          config)),
      IsOk());
  ASSERT_THAT(internal::ConfigurationImpl::AddPrimitiveWrapper(
                  std::make_unique<AeadWrapper>(), config,
                  internal::PrimitiveMode::kPreferFull),
              IsOk());

  absl::StatusOr<std::unique_ptr<Aead>> aead =
      (*handle)->GetPrimitive<Aead>(config);

  ASSERT_THAT(aead, IsOk());
  // The getter is called exactly once, with the entry's own `Key` object.
  EXPECT_THAT(received_keys, ElementsAre(entry_key));
  // The full primitive applies the output prefix of the key.
  absl::StatusOr<std::string> ciphertext = (*aead)->Encrypt("plaintext", "");
  ASSERT_THAT(ciphertext, IsOk());
  EXPECT_THAT(*ciphertext,
              StartsWith(std::string(entry_key->GetOutputPrefix())));
  EXPECT_THAT((*aead)->Decrypt(*ciphertext, ""), IsOkAndHolds("plaintext"));
}

// The `Key` objects of the entries are used as they are, without deserializing
// the keys from their proto serialization, so `GetPrimitive` needs no proto
// serialization of the key type to be registered.
TEST_F(KeysetHandleKeyClassTest,
       GetPrimitiveWithBespokeConfigDoesNotNeedProtoSerialization) {
  absl::StatusOr<TestOnlyParameters> params =
      TestOnlyParameters::Create(TestOnlyParameters::Variant::kTink);
  ASSERT_THAT(params, IsOk());
  KeyGenConfiguration key_gen_config;
  ASSERT_THAT(
      internal::KeyGenConfigurationImpl::AddKeyCreator<TestOnlyParameters>(
          CreateTestOnlyKey, key_gen_config),
      IsOk());
  absl::StatusOr<std::unique_ptr<KeysetHandle>> handle =
      KeysetHandle::GenerateNewFromParameters(*params, key_gen_config);
  ASSERT_THAT(handle, IsOk());
  // From now on, test-only keys can no longer be deserialized from proto.
  internal::MutableSerializationRegistry::GlobalInstance().Reset();
  Configuration config;
  ASSERT_THAT((internal::ConfigurationImpl::AddPrimitiveGetter<
                  Aead, TestOnlySymmetricKey>(NewTestOnlyAead, config)),
              IsOk());
  ASSERT_THAT(internal::ConfigurationImpl::AddPrimitiveWrapper(
                  std::make_unique<AeadWrapper>(), config,
                  internal::PrimitiveMode::kPreferFull),
              IsOk());

  absl::StatusOr<std::unique_ptr<Aead>> aead =
      (*handle)->GetPrimitive<Aead>(config);

  ASSERT_THAT(aead, IsOk());
  absl::StatusOr<std::string> ciphertext = (*aead)->Encrypt("plaintext", "");
  ASSERT_THAT(ciphertext, IsOk());
  EXPECT_THAT((*aead)->Decrypt(*ciphertext, ""), IsOkAndHolds("plaintext"));
}

TEST_F(KeysetHandleKeyClassTest,
       GetPrimitiveWithBespokeConfigSkipsNonEnabledKeysAndAlignsEntries) {
  absl::StatusOr<TestOnlyParameters> tink_params =
      TestOnlyParameters::Create(TestOnlyParameters::Variant::kTink);
  ASSERT_THAT(tink_params, IsOk());
  absl::StatusOr<TestOnlyParameters> crunchy_params =
      TestOnlyParameters::Create(TestOnlyParameters::Variant::kCrunchy);
  ASSERT_THAT(crunchy_params, IsOk());
  absl::StatusOr<TestOnlyParameters> legacy_params =
      TestOnlyParameters::Create(TestOnlyParameters::Variant::kLegacy);
  ASSERT_THAT(legacy_params, IsOk());
  absl::StatusOr<TestOnlySymmetricKey> disabled_key =
      TestOnlySymmetricKey::Create(
          *tink_params,
          RestrictedData("disabled_key_000", InsecureSecretKeyAccess::Get()),
          /*id_requirement=*/111, GetPartialKeyAccess());
  ASSERT_THAT(disabled_key, IsOk());
  absl::StatusOr<TestOnlySymmetricKey> enabled_primary_key =
      TestOnlySymmetricKey::Create(
          *tink_params,
          RestrictedData("enabled_key_1111", InsecureSecretKeyAccess::Get()),
          /*id_requirement=*/222, GetPartialKeyAccess());
  ASSERT_THAT(enabled_primary_key, IsOk());
  absl::StatusOr<TestOnlySymmetricKey> destroyed_key =
      TestOnlySymmetricKey::Create(
          *crunchy_params,
          RestrictedData("destroyed_key_22", InsecureSecretKeyAccess::Get()),
          /*id_requirement=*/333, GetPartialKeyAccess());
  ASSERT_THAT(destroyed_key, IsOk());
  absl::StatusOr<TestOnlySymmetricKey> enabled_secondary_key =
      TestOnlySymmetricKey::Create(
          *legacy_params,
          RestrictedData("enabled_key_3333", InsecureSecretKeyAccess::Get()),
          /*id_requirement=*/444, GetPartialKeyAccess());
  ASSERT_THAT(enabled_secondary_key, IsOk());
  absl::StatusOr<KeysetHandle> handle =
      KeysetHandleBuilder()
          .AddEntry(KeysetHandleBuilder::Entry::CreateFromCopyableKey(
              *disabled_key, KeyStatus::kDisabled, /*is_primary=*/false))
          .AddEntry(KeysetHandleBuilder::Entry::CreateFromCopyableKey(
              *enabled_primary_key, KeyStatus::kEnabled, /*is_primary=*/true))
          .AddEntry(KeysetHandleBuilder::Entry::CreateFromCopyableKey(
              *destroyed_key, KeyStatus::kDestroyed, /*is_primary=*/false))
          .AddEntry(KeysetHandleBuilder::Entry::CreateFromCopyableKey(
              *enabled_secondary_key, KeyStatus::kEnabled,
              /*is_primary=*/false))
          .Build();
  ASSERT_THAT(handle, IsOk());
  std::vector<const Key*> received_keys;
  Configuration config;
  ASSERT_THAT(
      (internal::ConfigurationImpl::AddPrimitiveGetter<Aead,
                                                       TestOnlySymmetricKey>(
          [&received_keys](const TestOnlySymmetricKey& key)
              -> absl::StatusOr<std::unique_ptr<Aead>> {
            received_keys.push_back(&key);
            return NewTestOnlyAead(key);
          },
          config)),
      IsOk());
  ASSERT_THAT(internal::ConfigurationImpl::AddPrimitiveWrapper(
                  std::make_unique<AeadWrapper>(), config,
                  internal::PrimitiveMode::kPreferFull),
              IsOk());

  absl::StatusOr<std::unique_ptr<Aead>> aead =
      handle->GetPrimitive<Aead>(config);

  ASSERT_THAT(aead, IsOk());
  EXPECT_THAT(received_keys, ElementsAre((*handle)[1].GetKey().get(),
                                         (*handle)[3].GetKey().get()));
}

TEST_F(KeysetHandleKeyClassTest,
       GetPrimitiveWithBespokeConfigPropagatesNonNotFoundPrimitiveGetterError) {
  absl::StatusOr<TestOnlyParameters> params =
      TestOnlyParameters::Create(TestOnlyParameters::Variant::kTink);
  ASSERT_THAT(params, IsOk());
  KeyGenConfiguration key_gen_config;
  ASSERT_THAT(
      internal::KeyGenConfigurationImpl::AddKeyCreator<TestOnlyParameters>(
          CreateTestOnlyKey, key_gen_config),
      IsOk());
  absl::StatusOr<std::unique_ptr<KeysetHandle>> handle =
      KeysetHandle::GenerateNewFromParameters(*params, key_gen_config);
  ASSERT_THAT(handle, IsOk());
  Configuration config;
  ASSERT_THAT(
      (internal::ConfigurationImpl::AddPrimitiveGetter<Aead,
                                                       TestOnlySymmetricKey>(
          [](const TestOnlySymmetricKey&)
              -> absl::StatusOr<std::unique_ptr<Aead>> {
            return absl::InvalidArgumentError("primitive getter failure");
          },
          config)),
      IsOk());
  // Register legacy key type manager to verify non-kNotFound errors do not fall
  // back to the legacy path.
  ASSERT_THAT(internal::ConfigurationImpl::AddKeyTypeManager(
                  std::make_unique<TestOnlyKeyTypeManager>(), config),
              IsOk());
  ASSERT_THAT(internal::ConfigurationImpl::AddPrimitiveWrapper(
                  std::make_unique<AeadWrapper>(), config,
                  internal::PrimitiveMode::kPreferFull),
              IsOk());

  absl::StatusOr<std::unique_ptr<Aead>> aead =
      (*handle)->GetPrimitive<Aead>(config);

  EXPECT_THAT(aead, StatusIs(absl::StatusCode::kInvalidArgument,
                             HasSubstr("primitive getter failure")));
}

TEST_F(KeysetHandleKeyClassTest,
       GetPublicKeysetHandleWithBespokeConfigNoKeyManagersSucceeds) {
  // Test-only private keys have a registered proto serialization, so they are
  // parsed into `PrivateKey` objects, which need no key managers.
  Keyset keyset = CreateTestOnlyPrivateMultiKeyset();
  std::unique_ptr<KeysetHandle> handle =
      TestKeysetHandle::GetKeysetHandle(keyset);

  KeyGenConfiguration config;
  absl::StatusOr<std::unique_ptr<KeysetHandle>> public_handle =
      handle->GetPublicKeysetHandle(config);
  ASSERT_THAT(public_handle, IsOk());

  const Keyset& public_keyset = TestKeysetHandle::GetKeyset(**public_handle);
  EXPECT_EQ(keyset.primary_key_id(), public_keyset.primary_key_id());
  EXPECT_EQ(keyset.key_size(), public_keyset.key_size());
  for (int i = 0; i < keyset.key_size(); i++) {
    CompareKeyMetadata(keyset.key(i), public_keyset.key(i));
    EXPECT_EQ(KeyData::ASYMMETRIC_PUBLIC,
              public_keyset.key(i).key_data().key_material_type());
  }
}

TEST_F(KeysetHandleKeyClassTest,
       GetPublicKeysetHandleUsesConfigSerializationRegistry) {
  Keyset keyset = CreateTestOnlyPrivateMultiKeyset();
  absl::StatusOr<KeysetHandle> handle =
      KeysetHandleBuilder(*TestKeysetHandle::GetKeysetHandle(keyset)).Build();
  ASSERT_THAT(handle, IsOk());

  // Clear the global serialization registry so serialization must come from
  // `config`.
  internal::MutableSerializationRegistry::GlobalInstance().Reset();

  KeyGenConfiguration empty_config;
  EXPECT_THAT(handle->GetPublicKeysetHandle(empty_config).status(),
              StatusIs(absl::StatusCode::kInvalidArgument));

  KeyGenConfiguration config;
  absl::StatusOr<internal::SerializationRegistry*> registry =
      internal::KeyGenConfigurationImpl::GetSerializationRegistry(config);
  ASSERT_THAT(registry, IsOk());
  ASSERT_THAT(
      internal::RegisterTestOnlyProtoSerializationWithRegistry(**registry),
      IsOk());

  absl::StatusOr<std::unique_ptr<KeysetHandle>> public_handle =
      handle->GetPublicKeysetHandle(config);
  ASSERT_THAT(public_handle, IsOk());

  const Keyset& public_keyset = TestKeysetHandle::GetKeyset(**public_handle);
  EXPECT_EQ(keyset.primary_key_id(), public_keyset.primary_key_id());
  ASSERT_EQ(keyset.key_size(), public_keyset.key_size());
  for (int i = 0; i < keyset.key_size(); i++) {
    CompareKeyMetadata(keyset.key(i), public_keyset.key(i));
    EXPECT_EQ(KeyData::ASYMMETRIC_PUBLIC,
              public_keyset.key(i).key_data().key_material_type());
  }
}

TEST_F(KeysetHandleKeyClassTest,
       GetPublicKeysetHandleWithGlobalRegistryConfig) {
  Keyset keyset = CreateTestOnlyPrivateMultiKeyset();
  std::unique_ptr<KeysetHandle> handle =
      TestKeysetHandle::GetKeysetHandle(keyset);

  absl::StatusOr<std::unique_ptr<KeysetHandle>> public_handle =
      handle->GetPublicKeysetHandle(KeyGenConfigGlobalRegistry());
  ASSERT_THAT(public_handle, IsOk());

  const Keyset& public_keyset = TestKeysetHandle::GetKeyset(**public_handle);
  EXPECT_EQ(keyset.primary_key_id(), public_keyset.primary_key_id());
  ASSERT_EQ(keyset.key_size(), public_keyset.key_size());
  for (int i = 0; i < keyset.key_size(); i++) {
    CompareKeyMetadata(keyset.key(i), public_keyset.key(i));
    EXPECT_EQ(KeyData::ASYMMETRIC_PUBLIC,
              public_keyset.key(i).key_data().key_material_type());
  }
}

TEST_F(KeysetHandleKeyClassTest,
       GetPublicKeysetHandlePropagatesConfigSerializationError) {
  Keyset keyset = CreateTestOnlyPrivateMultiKeyset();
  absl::StatusOr<KeysetHandle> handle =
      KeysetHandleBuilder(*TestKeysetHandle::GetKeysetHandle(keyset)).Build();
  ASSERT_THAT(handle, IsOk());

  internal::KeySerializerImpl<internal::TestOnlyPublicKey,
                              internal::ProtoKeySerialization>
      failing_serializer(
          +[](const internal::TestOnlyPublicKey&,
              absl::optional<SecretKeyAccessToken>)
              -> absl::StatusOr<internal::ProtoKeySerialization> {
            return absl::Status(absl::StatusCode::kInternal,
                                "config public key serializer failure");
          });
  KeyGenConfiguration config;
  absl::StatusOr<internal::SerializationRegistry*> registry =
      internal::KeyGenConfigurationImpl::GetSerializationRegistry(config);
  ASSERT_THAT(registry, IsOk());
  ASSERT_THAT((*registry)->RegisterKeySerializer(&failing_serializer), IsOk());

  EXPECT_THAT(handle->GetPublicKeysetHandle(config).status(),
              StatusIs(absl::StatusCode::kInternal,
                       "config public key serializer failure"));
}

TEST_F(KeysetHandleKeyClassTest,
       GetPublicKeysetHandlePropagatesConfigSerializationNotFound) {
  Keyset keyset = CreateTestOnlyPrivateMultiKeyset();
  absl::StatusOr<KeysetHandle> handle =
      KeysetHandleBuilder(*TestKeysetHandle::GetKeysetHandle(keyset)).Build();
  ASSERT_THAT(handle, IsOk());

  internal::KeySerializerImpl<internal::TestOnlyPublicKey,
                              internal::ProtoKeySerialization>
      failing_serializer(
          +[](const internal::TestOnlyPublicKey&,
              absl::optional<SecretKeyAccessToken>)
              -> absl::StatusOr<internal::ProtoKeySerialization> {
            return absl::NotFoundError(
                "config public key serializer not found");
          });
  KeyGenConfiguration config;
  absl::StatusOr<internal::SerializationRegistry*> registry =
      internal::KeyGenConfigurationImpl::GetSerializationRegistry(config);
  ASSERT_THAT(registry, IsOk());
  ASSERT_THAT((*registry)->RegisterKeySerializer(&failing_serializer), IsOk());

  EXPECT_THAT(handle->GetPublicKeysetHandle(config).status(),
              StatusIs(absl::StatusCode::kNotFound,
                       "config public key serializer not found"));
}

TEST_F(KeysetHandleKeyClassTest,
       GetPublicKeysetHandlePropagatesGlobalSerializationNotFound) {
  Keyset keyset = CreateTestOnlyPrivateMultiKeyset();
  absl::StatusOr<KeysetHandle> handle =
      KeysetHandleBuilder(*TestKeysetHandle::GetKeysetHandle(keyset)).Build();
  ASSERT_THAT(handle, IsOk());

  internal::MutableSerializationRegistry::GlobalInstance().Reset();
  internal::KeySerializerImpl<internal::TestOnlyPublicKey,
                              internal::ProtoKeySerialization>
      failing_serializer(
          +[](const internal::TestOnlyPublicKey&,
              absl::optional<SecretKeyAccessToken>)
              -> absl::StatusOr<internal::ProtoKeySerialization> {
            return absl::NotFoundError(
                "global public key serializer not found");
          });
  ASSERT_THAT(internal::MutableSerializationRegistry::GlobalInstance()
                  .RegisterKeySerializer(&failing_serializer),
              IsOk());

  KeyGenConfiguration config;
  absl::Status status = handle->GetPublicKeysetHandle(config).status();
  internal::MutableSerializationRegistry::GlobalInstance().Reset();
  EXPECT_THAT(status, StatusIs(absl::StatusCode::kNotFound,
                               "global public key serializer not found"));
}

// A `PrivateKey` whose public key is a `LegacyProtoKey` (with no registered
// key serializer), exercising the legacy fallback in `GetPublicKeysetHandle`.
class FakePrivateKeyWithLegacyPublicKey final : public PrivateKey {
 public:
  explicit FakePrivateKeyWithLegacyPublicKey(
      internal::LegacyProtoKey public_key)
      : public_key_(std::move(public_key)) {}

  const Key& GetPublicKey() const override { return public_key_; }

  const Parameters& GetParameters() const override {
    return public_key_.GetParameters();
  }

  absl::optional<int32_t> GetIdRequirement() const override {
    return public_key_.GetIdRequirement();
  }

  bool operator==(const Key& other) const override {
    const FakePrivateKeyWithLegacyPublicKey* that =
        DynamicCast<const FakePrivateKeyWithLegacyPublicKey*>(&other);
    if (that == nullptr) {
      return false;
    }
    return public_key_ == that->public_key_;
  }

  std::unique_ptr<Key> Clone() const override {
    return std::make_unique<FakePrivateKeyWithLegacyPublicKey>(*this);
  }

 private:
  TINK_INTERNAL_RTTI_ADD_METHODS_DERIVED(PrivateKey);
  TINK_INTERNAL_RTTI_SET_TYPE_ID(30080);

  internal::LegacyProtoKey public_key_;
};

TEST_F(KeysetHandleKeyClassTest,
       GetPublicKeysetHandleFallsBackToLegacyPublicKeySerialization) {
  constexpr absl::string_view kPrivateTypeUrl = "some.fake.private.key.type";
  constexpr absl::string_view kPublicTypeUrl = "some.legacy.public.key.type";
  constexpr absl::string_view kPublicKeyBytes = "legacy_public_key_bytes";

  absl::StatusOr<internal::ProtoKeySerialization> public_serialization =
      internal::ProtoKeySerialization::Create(
          kPublicTypeUrl,
          RestrictedData(kPublicKeyBytes, InsecureSecretKeyAccess::Get()),
          google::crypto::tink::internal::KeyDataTP::KeyMaterialTypeTP::
              kAsymmetricPublic,
          google::crypto::tink::internal::OutputPrefixTypeTP::kTink,
          /*id_requirement=*/123);
  ASSERT_THAT(public_serialization, IsOk());
  absl::StatusOr<internal::LegacyProtoKey> legacy_public_key =
      internal::LegacyProtoKey::Create(*public_serialization,
                                       InsecureSecretKeyAccess::Get());
  ASSERT_THAT(legacy_public_key, IsOk());

  auto parse_private_key =
      [legacy_public_key = *legacy_public_key](
          const internal::ProtoKeySerialization&,
          absl::optional<SecretKeyAccessToken>)
      -> absl::StatusOr<FakePrivateKeyWithLegacyPublicKey> {
    return FakePrivateKeyWithLegacyPublicKey(legacy_public_key);
  };
  internal::KeyParserImpl<internal::ProtoKeySerialization,
                          FakePrivateKeyWithLegacyPublicKey>
      private_key_parser(kPrivateTypeUrl, parse_private_key);

  Keyset keyset;
  KeyData key_data;
  key_data.set_type_url(std::string(kPrivateTypeUrl));
  key_data.set_value("private_key_bytes");
  key_data.set_key_material_type(KeyData::ASYMMETRIC_PRIVATE);
  AddKeyData(key_data, /*key_id=*/123, OutputPrefixType::TINK,
             KeyStatusType::ENABLED, &keyset);
  keyset.set_primary_key_id(123);

  ASSERT_THAT(internal::MutableSerializationRegistry::GlobalInstance()
                  .RegisterKeyParser(&private_key_parser),
              IsOk());
  std::unique_ptr<KeysetHandle> handle =
      TestKeysetHandle::GetKeysetHandle(keyset);
  absl::StatusOr<std::unique_ptr<KeysetHandle>> public_handle =
      handle->GetPublicKeysetHandle(KeyGenConfiguration{});
  // Reset before `private_key_parser` goes out of scope.
  internal::MutableSerializationRegistry::GlobalInstance().Reset();

  ASSERT_THAT(public_handle, IsOk());
  ASSERT_THAT(**public_handle, SizeIs(1));
  EXPECT_THAT((**public_handle)[0].GetId(), Eq(123));
  EXPECT_THAT((**public_handle)[0].GetStatus(), Eq(KeyStatus::kEnabled));
  EXPECT_THAT((**public_handle)[0].IsPrimary(), IsTrue());
  EXPECT_EQ(*(**public_handle)[0].GetKey(), *legacy_public_key);

  const Keyset& public_keyset = TestKeysetHandle::GetKeyset(**public_handle);
  ASSERT_EQ(public_keyset.key_size(), 1);
  EXPECT_EQ(public_keyset.primary_key_id(), 123);
  EXPECT_EQ(public_keyset.key(0).key_id(), 123);
  EXPECT_EQ(public_keyset.key(0).status(), KeyStatusType::ENABLED);
  EXPECT_EQ(public_keyset.key(0).output_prefix_type(), OutputPrefixType::TINK);
  EXPECT_EQ(public_keyset.key(0).key_data().type_url(), kPublicTypeUrl);
  EXPECT_EQ(public_keyset.key(0).key_data().value(), kPublicKeyBytes);
  EXPECT_EQ(public_keyset.key(0).key_data().key_material_type(),
            KeyData::ASYMMETRIC_PUBLIC);
}

absl::Status RegisterTestOnlyProtoSerializationInConfig(
    KeyGenConfiguration& config) {
  absl::StatusOr<internal::SerializationRegistry*> registry =
      internal::KeyGenConfigurationImpl::GetSerializationRegistry(config);
  if (!registry.ok()) {
    return registry.status();
  }
  return internal::RegisterTestOnlyProtoSerializationWithRegistry(**registry);
}

TEST_F(KeysetHandleKeyClassTest,
       GetPublicKeysetHandleReparsesLegacyProtoKeyWithConfigRegistry) {
  internal::MutableSerializationRegistry::GlobalInstance().Reset();

  TestOnlyPrivateKey private_key_proto = NewTestOnlyPrivateKeyProto();
  Keyset keyset;
  AddTinkKey(std::string(kTestOnlyPrivateKeyTypeUrl), /*key_id=*/42,
             private_key_proto, KeyStatusType::ENABLED,
             KeyData::ASYMMETRIC_PRIVATE, &keyset);
  keyset.set_primary_key_id(42);
  std::unique_ptr<KeysetHandle> handle =
      TestKeysetHandle::GetKeysetHandle(keyset);
  ASSERT_THAT(handle, HasOnlyLegacyProtoKeys());

  KeyGenConfiguration config;
  ASSERT_THAT(RegisterTestOnlyProtoSerializationInConfig(config), IsOk());

  absl::StatusOr<std::unique_ptr<KeysetHandle>> public_handle =
      handle->GetPublicKeysetHandle(config);
  ASSERT_THAT(public_handle, IsOk());

  ASSERT_THAT(**public_handle, SizeIs(1));
  const KeysetHandle::Entry& entry = (**public_handle)[0];
  EXPECT_THAT(entry.GetId(), Eq(42));
  EXPECT_THAT(entry.GetStatus(), Eq(KeyStatus::kEnabled));
  EXPECT_THAT(entry.IsPrimary(), IsTrue());
  const internal::TestOnlyPublicKey* public_key =
      DynamicCast<const internal::TestOnlyPublicKey*>(entry.GetKey().get());
  ASSERT_THAT(public_key, NotNull());
  EXPECT_THAT(public_key->GetPublicKeyBytes(GetPartialKeyAccess()),
              Eq(private_key_proto.public_key().key_value()));

  const Keyset& public_keyset = TestKeysetHandle::GetKeyset(**public_handle);
  ASSERT_THAT(public_keyset.key(), SizeIs(1));
  EXPECT_THAT(public_keyset.primary_key_id(), Eq(42));
  CompareKeyMetadata(keyset.key(0), public_keyset.key(0));
  EXPECT_THAT(public_keyset.key(0).key_data().type_url(),
              Eq(kTestOnlyPublicKeyTypeUrl));
  EXPECT_THAT(public_keyset.key(0).key_data().key_material_type(),
              Eq(KeyData::ASYMMETRIC_PUBLIC));
  EXPECT_THAT(public_keyset.key(0).key_data().value(),
              Eq(private_key_proto.public_key().SerializeAsString()));
}

TEST_F(KeysetHandleKeyClassTest,
       GetPublicKeysetHandleNonPrivateParsedKeyWithNonGlobalConfigFails) {
  Keyset keyset;
  AddTinkKey(std::string(kTestOnlyKeyTypeUrl), /*key_id=*/42,
             NewTestOnlySymmetricKeyProto(), KeyStatusType::ENABLED,
             KeyData::SYMMETRIC, &keyset);
  keyset.set_primary_key_id(42);
  std::unique_ptr<KeysetHandle> handle =
      TestKeysetHandle::GetKeysetHandle(keyset);
  ASSERT_THAT(
      DynamicCast<const TestOnlySymmetricKey*>((*handle)[0].GetKey().get()),
      NotNull());

  EXPECT_THAT(handle->GetPublicKeysetHandle(KeyGenConfiguration{}).status(),
              StatusIs(absl::StatusCode::kInvalidArgument,
                       HasSubstr("ASYMMETRIC_PRIVATE")));
}

TEST_F(KeysetHandleKeyClassTest,
       GetPublicKeysetHandleAsymmetricPrivateParsedAsNonPrivateKeyFails) {
  Keyset keyset;
  AddTinkKey(std::string(kTestOnlyKeyTypeUrl), /*key_id=*/42,
             NewTestOnlySymmetricKeyProto(), KeyStatusType::ENABLED,
             KeyData::ASYMMETRIC_PRIVATE, &keyset);
  keyset.set_primary_key_id(42);
  std::unique_ptr<KeysetHandle> handle =
      TestKeysetHandle::GetKeysetHandle(keyset);
  ASSERT_THAT(
      DynamicCast<const TestOnlySymmetricKey*>((*handle)[0].GetKey().get()),
      NotNull());

  EXPECT_THAT(handle->GetPublicKeysetHandle(KeyGenConfiguration{}).status(),
              StatusIs(absl::StatusCode::kInvalidArgument,
                       HasSubstr("Key is not a PrivateKey.")));
}

TEST_F(KeysetHandleKeyClassTest,
       GetPublicKeysetHandleLegacySymmetricKeyReturnsInvalidArgument) {
  internal::MutableSerializationRegistry::GlobalInstance().Reset();

  Keyset keyset;
  AddTinkKey(std::string(kTestOnlyKeyTypeUrl), /*key_id=*/42,
             NewTestOnlySymmetricKeyProto(), KeyStatusType::ENABLED,
             KeyData::SYMMETRIC, &keyset);
  keyset.set_primary_key_id(42);
  std::unique_ptr<KeysetHandle> handle =
      TestKeysetHandle::GetKeysetHandle(keyset);
  ASSERT_THAT(handle, HasOnlyLegacyProtoKeys());

  EXPECT_THAT(handle->GetPublicKeysetHandle(KeyGenConfiguration{}).status(),
              StatusIs(absl::StatusCode::kInvalidArgument,
                       HasSubstr("ASYMMETRIC_PRIVATE")));
}

TEST_F(KeysetHandleKeyClassTest,
       GetPublicKeysetHandlePropagatesConfigKeyParseError) {
  internal::MutableSerializationRegistry::GlobalInstance().Reset();

  Keyset keyset = CreateTestOnlyPrivateMultiKeyset();
  std::unique_ptr<KeysetHandle> handle =
      TestKeysetHandle::GetKeysetHandle(keyset);
  ASSERT_THAT(handle, HasOnlyLegacyProtoKeys());

  internal::KeyParserImpl<internal::ProtoKeySerialization,
                          internal::TestOnlyPrivateKey>
      failing_parser(
          kTestOnlyPrivateKeyTypeUrl,
          +[](const internal::ProtoKeySerialization&,
              absl::optional<SecretKeyAccessToken>)
              -> absl::StatusOr<internal::TestOnlyPrivateKey> {
            return absl::Status(absl::StatusCode::kInternal,
                                "config key parser failure");
          });
  KeyGenConfiguration config;
  absl::StatusOr<internal::SerializationRegistry*> registry =
      internal::KeyGenConfigurationImpl::GetSerializationRegistry(config);
  ASSERT_THAT(registry, IsOk());
  ASSERT_THAT((*registry)->RegisterKeyParser(&failing_parser), IsOk());

  EXPECT_THAT(
      handle->GetPublicKeysetHandle(config).status(),
      StatusIs(absl::StatusCode::kInternal, "config key parser failure"));
}

TEST_F(KeysetHandleKeyClassTest,
       GetPublicKeysetHandleRejectsNonPrivateKeyFromConfigParser) {
  internal::MutableSerializationRegistry::GlobalInstance().Reset();

  Keyset keyset;
  AddTinkKey(std::string(kTestOnlyKeyTypeUrl), /*key_id=*/42,
             NewTestOnlySymmetricKeyProto(), KeyStatusType::ENABLED,
             KeyData::ASYMMETRIC_PRIVATE, &keyset);
  keyset.set_primary_key_id(42);
  std::unique_ptr<KeysetHandle> handle =
      TestKeysetHandle::GetKeysetHandle(keyset);
  ASSERT_THAT(handle, HasOnlyLegacyProtoKeys());

  KeyGenConfiguration config;
  ASSERT_THAT(RegisterTestOnlyProtoSerializationInConfig(config), IsOk());

  EXPECT_THAT(handle->GetPublicKeysetHandle(config).status(),
              StatusIs(absl::StatusCode::kInvalidArgument,
                       HasSubstr("Key is not a PrivateKey.")));
}

TEST_F(KeysetHandleKeyClassTest,
       GetPublicKeysetHandleDoesNotFallBackToGlobalRegistryForLegacyProtoKey) {
  internal::MutableSerializationRegistry::GlobalInstance().Reset();

  // Populate `entries_` with `LegacyProtoKey`s while the global registry is
  // empty (as happens when a keyset is read before global registration).
  Keyset keyset = CreateTestOnlyPrivateMultiKeyset();
  absl::StatusOr<KeysetHandle> handle =
      KeysetHandleBuilder(*TestKeysetHandle::GetKeysetHandle(keyset)).Build();
  ASSERT_THAT(handle, IsOk());
  ASSERT_THAT(&*handle, HasOnlyLegacyProtoKeys());

  // Register the parser globally after handle construction, but keep `config`
  // empty so reparsing does not bypass `config` via the global registry.
  ASSERT_THAT(internal::RegisterTestOnlyProtoSerialization(), IsOk());

  EXPECT_THAT(handle->GetPublicKeysetHandle(KeyGenConfiguration{}).status(),
              StatusIs(absl::StatusCode::kNotFound));
}

// Tests of the legacy path, through key managers.

TEST_F(KeysetHandleLegacyTest, GenerateNew) {
  const google::crypto::tink::KeyTemplate templates[] = {
      TestOnlyKeyTemplate(OutputPrefixType::TINK),
      TestOnlyKeyTemplate(OutputPrefixType::RAW),
      TestOnlyKeyTemplate(OutputPrefixType::LEGACY),
      TestOnlyKeyTemplate(OutputPrefixType::CRUNCHY),
  };
  for (const KeyTemplate& templ : templates) {
    EXPECT_THAT(KeysetHandle::GenerateNew(templ, TestKeyGenConfig()).status(),
                IsOk());
    EXPECT_THAT(KeysetHandle::GenerateNew(templ, TestKeyGenConfig()).status(),
                IsOk());
  }
}

TEST_F(KeysetHandleLegacyTest, GenerateNewWithBespokeConfig) {
  KeyGenConfiguration config;
  EXPECT_THAT(KeysetHandle::GenerateNew(TestOnlyKeyTemplate(), config).status(),
              StatusIs(absl::StatusCode::kNotFound));

  ASSERT_THAT(internal::KeyGenConfigurationImpl::AddKeyTypeManager(
                  std::make_unique<TestOnlyKeyTypeManager>(), config),
              IsOk());
  EXPECT_THAT(KeysetHandle::GenerateNew(TestOnlyKeyTemplate(), config),
              IsOkAndHolds(HasOnlyLegacyProtoKeys()));
}

TEST_F(KeysetHandleLegacyTest, GenerateNewUsesConfigSerializationRegistry) {
  KeyGenConfiguration config;
  ASSERT_THAT(internal::KeyGenConfigurationImpl::AddKeyTypeManager(
                  std::make_unique<TestOnlyKeyTypeManager>(), config),
              IsOk());
  absl::StatusOr<internal::SerializationRegistry*> registry =
      internal::KeyGenConfigurationImpl::GetSerializationRegistry(config);
  ASSERT_THAT(registry, IsOk());
  ASSERT_THAT(
      internal::RegisterTestOnlyProtoSerializationWithRegistry(**registry),
      IsOk());

  absl::StatusOr<std::unique_ptr<KeysetHandle>> handle =
      KeysetHandle::GenerateNew(TestOnlyKeyTemplate(), config);
  ASSERT_THAT(handle, IsOk());
  EXPECT_THAT(DynamicCast<const TestOnlySymmetricKey*>(
                  (*handle)->GetPrimary().GetKey().get()),
              NotNull());
}

TEST_F(KeysetHandleLegacyTest, GenerateNewPropagatesConfigKeyParserError) {
  ASSERT_THAT(internal::RegisterTestOnlyProtoSerialization(), IsOk());

  internal::KeyParserImpl<internal::ProtoKeySerialization, TestOnlySymmetricKey>
      failing_parser(
          kTestOnlyKeyTypeUrl,
          +[](const internal::ProtoKeySerialization&,
              absl::optional<SecretKeyAccessToken>)
              -> absl::StatusOr<TestOnlySymmetricKey> {
            return absl::Status(absl::StatusCode::kInternal,
                                "config key parser failure");
          });
  KeyGenConfiguration config;
  ASSERT_THAT(internal::KeyGenConfigurationImpl::AddKeyTypeManager(
                  std::make_unique<TestOnlyKeyTypeManager>(), config),
              IsOk());
  absl::StatusOr<internal::SerializationRegistry*> registry =
      internal::KeyGenConfigurationImpl::GetSerializationRegistry(config);
  ASSERT_THAT(registry, IsOk());
  ASSERT_THAT((*registry)->RegisterKeyParser(&failing_parser), IsOk());

  EXPECT_THAT(
      KeysetHandle::GenerateNew(TestOnlyKeyTemplate(), config),
      StatusIs(absl::StatusCode::kInternal, "config key parser failure"));
}

TEST_F(KeysetHandleLegacyTest, GenerateNewPropagatesConfigKeyParserNotFound) {
  ASSERT_THAT(internal::RegisterTestOnlyProtoSerialization(), IsOk());

  internal::KeyParserImpl<internal::ProtoKeySerialization, TestOnlySymmetricKey>
      failing_parser(
          kTestOnlyKeyTypeUrl,
          +[](const internal::ProtoKeySerialization&,
              absl::optional<SecretKeyAccessToken>)
              -> absl::StatusOr<TestOnlySymmetricKey> {
            return absl::NotFoundError("config key parser not found");
          });
  KeyGenConfiguration config;
  ASSERT_THAT(internal::KeyGenConfigurationImpl::AddKeyTypeManager(
                  std::make_unique<TestOnlyKeyTypeManager>(), config),
              IsOk());
  absl::StatusOr<internal::SerializationRegistry*> registry =
      internal::KeyGenConfigurationImpl::GetSerializationRegistry(config);
  ASSERT_THAT(registry, IsOk());
  ASSERT_THAT((*registry)->RegisterKeyParser(&failing_parser), IsOk());

  EXPECT_THAT(
      KeysetHandle::GenerateNew(TestOnlyKeyTemplate(), config),
      StatusIs(absl::StatusCode::kNotFound, "config key parser not found"));
}

TEST_F(KeysetHandleLegacyTest, GenerateNewWithGlobalRegistryConfig) {
  EXPECT_THAT(KeysetHandle::GenerateNew(TestOnlyKeyTemplate(),
                                        KeyGenConfigGlobalRegistry()),
              IsOkAndHolds(HasOnlyLegacyProtoKeys()));
}

TEST_F(KeysetHandleLegacyTest, GenerateNewWithAnnotations) {
  const absl::flat_hash_map<std::string, std::string> kAnnotations = {
      {"key1", "value1"}, {"key2", "value2"}};

  // `handle` depends on the global registry.
  absl::StatusOr<std::unique_ptr<KeysetHandle>> handle =
      KeysetHandle::GenerateNew(TestOnlyKeyTemplate(),
                                KeyGenConfigGlobalRegistry(), kAnnotations);
  ASSERT_THAT(handle, IsOk());

  // `config_handle` uses a config that depends on the global registry.
  absl::StatusOr<std::unique_ptr<KeysetHandle>> config_handle =
      KeysetHandle::GenerateNew(TestOnlyKeyTemplate(),
                                KeyGenConfigGlobalRegistry(), kAnnotations);
  ASSERT_THAT(config_handle, IsOk());

  for (KeysetHandle h : {**handle, **config_handle}) {
    auto primitive_wrapper = std::make_unique<MockAeadPrimitiveWrapper>();
    absl::flat_hash_map<std::string, std::string> generated_annotations;
    EXPECT_CALL(*primitive_wrapper, Wrap(_))
        .WillOnce(
            [&generated_annotations](
                std::unique_ptr<internal::PrimitiveSet<Aead>>
                  generated_primitive_set) {
              generated_annotations =
                  generated_primitive_set->get_annotations();
              std::unique_ptr<Aead> aead = std::make_unique<DummyAead>("");
              return aead;
            });

    Registry::Reset();
    ASSERT_THAT(
        Registry::RegisterPrimitiveWrapper(std::move(primitive_wrapper)),
        IsOk());
    ASSERT_THAT(Registry::RegisterKeyTypeManager(
                    std::make_unique<FakeAeadKeyManager>(kTestOnlyKeyTypeUrl),
                    /*new_key_allowed=*/true),
                IsOk());

    EXPECT_THAT(h.GetPrimitive<crypto::tink::Aead>(ConfigGlobalRegistry()),
                IsOk());
    EXPECT_EQ(generated_annotations, kAnnotations);

    // This is needed to cleanup mocks.
    Registry::Reset();
  }
}

TEST_F(KeysetHandleLegacyTest, GenerateNewWithNoAnnotations) {
  absl::StatusOr<std::unique_ptr<KeysetHandle>> handle =
      KeysetHandle::GenerateNew(TestOnlyKeyTemplate(),
                                KeyGenConfigGlobalRegistry());
  ASSERT_THAT(handle, IsOk());
  EXPECT_THAT((*handle)->GetAnnotations<internal::LegacyAnnotations>(),
              StatusIs(absl::StatusCode::kNotFound));
}

TEST_F(KeysetHandleLegacyTest, GenerateNewInvalidKeyTemplateFails) {
  KeyTemplate templ;
  templ.set_type_url("type.googleapis.com/some.unknown.KeyType");
  templ.set_output_prefix_type(OutputPrefixType::TINK);

  auto handle_result = KeysetHandle::GenerateNew(templ, TestKeyGenConfig());
  EXPECT_THAT(handle_result, StatusIs(absl::StatusCode::kNotFound));
}

TEST_F(KeysetHandleLegacyTest, GenerateNewWithUnknownPrefixFails) {
  KeyTemplate key_template = TestOnlyKeyTemplate();
  key_template.set_output_prefix_type(OutputPrefixType::UNKNOWN_PREFIX);
  absl::StatusOr<std::unique_ptr<KeysetHandle>> handle =
      KeysetHandle::GenerateNew(key_template, TestKeyGenConfig());
  EXPECT_THAT(handle, StatusIs(absl::StatusCode::kInvalidArgument,
                               HasSubstr("key template has UNKNOWN prefix")));
}

TEST_F(KeysetHandleLegacyTest, GenerateNewWithIdRequirementFails) {
  KeyTemplate key_template = TestOnlyKeyTemplate();
  key_template.set_output_prefix_type(OutputPrefixType::WITH_ID_REQUIREMENT);
  absl::StatusOr<std::unique_ptr<KeysetHandle>> handle =
      KeysetHandle::GenerateNew(key_template, TestKeyGenConfig());
  EXPECT_THAT(
      handle,
      StatusIs(absl::StatusCode::kInvalidArgument,
               HasSubstr("key template has WITH_ID_REQUIREMENT prefix")));
}

TEST_F(KeysetHandleLegacyTest, GetPrimitive) {
  Keyset keyset;
  KeyData key_data_0 = *Registry::NewKeyData(TestOnlyKeyTemplate()).value();
  AddKeyData(key_data_0, /*key_id=*/0,
             google::crypto::tink::OutputPrefixType::TINK,
             KeyStatusType::ENABLED, &keyset);
  KeyData key_data_1 = *Registry::NewKeyData(TestOnlyKeyTemplate()).value();
  AddKeyData(key_data_1, /*key_id=*/1,
             google::crypto::tink::OutputPrefixType::TINK,
             KeyStatusType::ENABLED, &keyset);
  KeyData key_data_2 = *Registry::NewKeyData(TestOnlyKeyTemplate()).value();
  AddKeyData(key_data_2, /*key_id=*/2,
             google::crypto::tink::OutputPrefixType::RAW,
             KeyStatusType::ENABLED, &keyset);
  keyset.set_primary_key_id(1);
  std::unique_ptr<KeysetHandle> keyset_handle =
      TestKeysetHandle::GetKeysetHandle(keyset);

  // Check that encryption with the primary can be decrypted with key_data_1.
  auto aead_result =
      keyset_handle->GetPrimitive<crypto::tink::Aead>(ConfigGlobalRegistry());
  ASSERT_THAT(aead_result, IsOk());
  std::unique_ptr<Aead> aead = std::move(aead_result.value());

  std::string plaintext = "plaintext";
  std::string aad = "aad";
  std::string encryption = aead->Encrypt(plaintext, aad).value();
  EXPECT_EQ(aead->Decrypt(encryption, aad).value(), plaintext);

  std::unique_ptr<Aead> raw_aead =
      Registry::GetPrimitive<Aead>(key_data_2).value();
  EXPECT_THAT(raw_aead->Decrypt(encryption, aad), Not(IsOk()));

  std::string raw_encryption = raw_aead->Encrypt(plaintext, aad).value();
  EXPECT_EQ(aead->Decrypt(raw_encryption, aad).value(), plaintext);
}

TEST_F(KeysetHandleLegacyTest, GetPrimitiveWithBespokeConfigSucceeds) {
  KeyGenConfiguration key_gen_config;
  ASSERT_THAT(internal::KeyGenConfigurationImpl::AddKeyTypeManager(
                  std::make_unique<TestOnlyKeyTypeManager>(), key_gen_config),
              IsOk());
  absl::StatusOr<std::unique_ptr<KeysetHandle>> handle =
      KeysetHandle::GenerateNew(TestOnlyKeyTemplate(), key_gen_config);
  ASSERT_THAT(handle, IsOkAndHolds(HasOnlyLegacyProtoKeys()));

  Configuration config;
  ASSERT_THAT(internal::ConfigurationImpl::AddKeyTypeManager(
                  std::make_unique<TestOnlyKeyTypeManager>(), config),
              IsOk());
  ASSERT_THAT(internal::ConfigurationImpl::AddPrimitiveWrapper(
                  std::make_unique<AeadWrapper>(), config),
              IsOk());

  EXPECT_THAT((*handle)->GetPrimitive<Aead>(config).status(), IsOk());
}

TEST_F(KeysetHandleLegacyTest, GetPrimitiveWithBespokeConfigFailsIfEmpty) {
  KeyGenConfiguration key_gen_config;
  ASSERT_THAT(internal::KeyGenConfigurationImpl::AddKeyTypeManager(
                  std::make_unique<TestOnlyKeyTypeManager>(), key_gen_config),
              IsOk());
  absl::StatusOr<std::unique_ptr<KeysetHandle>> handle =
      KeysetHandle::GenerateNew(TestOnlyKeyTemplate(), key_gen_config);
  ASSERT_THAT(handle, IsOk());

  Configuration config;
  EXPECT_THAT((*handle)->GetPrimitive<Aead>(config).status(),
              StatusIs(absl::StatusCode::kNotFound));
}

TEST_F(KeysetHandleLegacyTest, GetPrimitiveWithGlobalRegistryConfig) {
  absl::StatusOr<std::unique_ptr<KeysetHandle>> handle =
      KeysetHandle::GenerateNew(TestOnlyKeyTemplate(),
                                KeyGenConfigGlobalRegistry());
  ASSERT_THAT(handle, IsOkAndHolds(HasOnlyLegacyProtoKeys()));

  EXPECT_THAT((*handle)->GetPrimitive<Aead>(ConfigGlobalRegistry()), IsOk());
}

// TODO(b/265865177): Modernize existing GetPublicKeysetHandle tests.
TEST_F(KeysetHandleLegacyTest, GetPublicKeysetHandle) {
  {  // A keyset with a single key.
    Keyset keyset;
    AddTinkKey(std::string(kTestOnlyPrivateKeyTypeUrl), /*key_id=*/623628,
               NewTestOnlyPrivateKeyProto(), KeyStatusType::ENABLED,
               KeyData::ASYMMETRIC_PRIVATE, &keyset);
    keyset.set_primary_key_id(623628);
    std::unique_ptr<KeysetHandle> handle =
        TestKeysetHandle::GetKeysetHandle(keyset);
    auto public_handle_result =
        handle->GetPublicKeysetHandle(KeyGenConfigGlobalRegistry());
    ASSERT_THAT(public_handle_result, IsOk());
    auto public_keyset =
        TestKeysetHandle::GetKeyset(*(public_handle_result.value()));
    EXPECT_EQ(keyset.primary_key_id(), public_keyset.primary_key_id());
    EXPECT_EQ(keyset.key_size(), public_keyset.key_size());
    CompareKeyMetadata(keyset.key(0), public_keyset.key(0));
    EXPECT_EQ(KeyData::ASYMMETRIC_PUBLIC,
              public_keyset.key(0).key_data().key_material_type());
  }
}

TEST_F(KeysetHandleLegacyTest, GetPublicKeysetHandleErrors) {
  {  // A keyset with a single key.
    auto handle_result =
        KeysetHandle::GenerateNew(TestOnlyKeyTemplate(), TestKeyGenConfig());
    ASSERT_THAT(handle_result, IsOk());
    auto handle = std::move(handle_result.value());
    auto public_handle_result =
        handle->GetPublicKeysetHandle(TestKeyGenConfig());
    ASSERT_THAT(public_handle_result, Not(IsOk()));
    EXPECT_PRED_FORMAT2(testing::IsSubstring, "ASYMMETRIC_PRIVATE",
                        std::string(public_handle_result.status().message()));
  }
  {  // A keyset with multiple keys.
    Keyset keyset;

    AddTinkKey(std::string(kTestOnlyPrivateKeyTypeUrl), /*key_id=*/623628,
               NewTestOnlyPrivateKeyProto(), KeyStatusType::ENABLED,
               KeyData::ASYMMETRIC_PRIVATE, &keyset);
    AddLegacyKey(std::string(kTestOnlyKeyTypeUrl),
                 /* key_id= */ 42, NewTestOnlySymmetricKeyProto(),
                 KeyStatusType::ENABLED,
                 KeyData::ASYMMETRIC_PRIVATE,  // Intentionally wrong setting.
                 &keyset);
    keyset.set_primary_key_id(42);
    auto handle = TestKeysetHandle::GetKeysetHandle(keyset);
    auto public_handle_result =
        handle->GetPublicKeysetHandle(KeyGenConfigGlobalRegistry());
    ASSERT_THAT(public_handle_result, Not(IsOk()));
    EXPECT_PRED_FORMAT2(testing::IsSubstring, "PrivateKeyFactory",
                        std::string(public_handle_result.status().message()));
  }
}

TEST_F(KeysetHandleLegacyTest,
       GetPublicKeysetHandleWithBespokeConfigEmptySerializationRegistryFails) {
  // Without proto serialization registered globally or in `config`, test-only
  // private keys remain `LegacyProtoKey`s and cannot be parsed into
  // `PrivateKey`s.
  Keyset keyset = CreateTestOnlyPrivateMultiKeyset();
  std::unique_ptr<KeysetHandle> handle =
      TestKeysetHandle::GetKeysetHandle(keyset);

  KeyGenConfiguration config;
  EXPECT_THAT(handle->GetPublicKeysetHandle(config).status(),
              StatusIs(absl::StatusCode::kNotFound));
}

TEST_F(KeysetHandleLegacyTest, GetPublicKeysetHandleWithBespokeConfigFails) {
  KeyGenConfiguration config;
  ASSERT_THAT(internal::KeyGenConfigurationImpl::AddKeyTypeManager(
                  std::make_unique<TestOnlyKeyTypeManager>(), config),
              IsOk());
  absl::StatusOr<std::unique_ptr<KeysetHandle>> handle =
      KeysetHandle::GenerateNew(TestOnlyKeyTemplate(), config);
  ASSERT_THAT(handle, IsOk());
  EXPECT_THAT((*handle)->GetPublicKeysetHandle(config).status(),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST_F(KeysetHandleLegacyTest,
       GetPublicKeysetHandleWithGlobalRegistryConfigSucceeds) {
  Keyset keyset = CreateTestOnlyPrivateMultiKeyset();
  std::unique_ptr<KeysetHandle> handle =
      TestKeysetHandle::GetKeysetHandle(keyset);
  ASSERT_THAT(handle, HasOnlyLegacyProtoKeys());

  absl::StatusOr<std::unique_ptr<KeysetHandle>> public_handle =
      handle->GetPublicKeysetHandle(KeyGenConfigGlobalRegistry());
  ASSERT_THAT(public_handle, IsOkAndHolds(HasOnlyLegacyProtoKeys()));

  const Keyset& public_keyset = TestKeysetHandle::GetKeyset(**public_handle);
  EXPECT_EQ(keyset.primary_key_id(), public_keyset.primary_key_id());
  EXPECT_EQ(keyset.key_size(), public_keyset.key_size());
  for (int i = 0; i < keyset.key_size(); i++) {
    CompareKeyMetadata(keyset.key(i), public_keyset.key(i));
    EXPECT_EQ(KeyData::ASYMMETRIC_PUBLIC,
              public_keyset.key(i).key_data().key_material_type());
  }
}

TEST_F(KeysetHandleLegacyTest,
       GetPublicKeysetHandleWithGlobalRegistryConfigFails) {
  absl::StatusOr<std::unique_ptr<KeysetHandle>> handle =
      KeysetHandle::GenerateNew(TestOnlyKeyTemplate(),
                                KeyGenConfigGlobalRegistry());
  ASSERT_THAT(handle, IsOk());
  EXPECT_THAT(
      (*handle)->GetPublicKeysetHandle(KeyGenConfigGlobalRegistry()).status(),
      StatusIs(absl::StatusCode::kInvalidArgument));
}

}  // namespace
}  // namespace tink
}  // namespace crypto
