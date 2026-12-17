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

#include "tink/hybrid/internal/config_2026.h"

#include <functional>
#include <memory>
#include <string>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/status/status.h"
#include "absl/status/status_macros.h"
#include "absl/status/status_matchers.h"
#include "absl/status/statusor.h"
#include "tink/configuration.h"
#include "tink/hybrid/ecies_parameters.h"
#include "tink/hybrid/hpke_parameters.h"
#include "tink/hybrid/hybrid_key_templates.h"
#include "tink/hybrid/hybrid_private_key.h"
#include "tink/hybrid/internal/key_gen_config_2026.h"
#include "tink/hybrid/internal/testing/ecies_aead_hkdf_test_vectors.h"
#include "tink/hybrid/internal/testing/hpke_test_vectors.h"
#include "tink/hybrid/internal/testing/hybrid_test_vectors.h"
#include "tink/hybrid_decrypt.h"
#include "tink/hybrid_encrypt.h"
#include "tink/insecure_secret_key_access.h"
#include "tink/internal/configuration_impl.h"
#include "tink/internal/key_gen_configuration_impl.h"
#include "tink/internal/keyset_wrapper_store.h"
#include "tink/internal/mutable_serialization_registry.h"
#include "tink/internal/proto_key_serialization.h"
#include "tink/internal/proto_parameters_serialization.h"
#include "tink/internal/serialization.h"
#include "tink/internal/serialization_registry.h"
#include "tink/internal/testing/scoped_fips_restriction.h"
#include "tink/key.h"
#include "tink/key_gen_configuration.h"
#include "tink/key_status.h"
#include "tink/keyset_handle.h"
#include "tink/parameters.h"
#include "tink/subtle/common_enums.h"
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
using ::testing::Pointee;
using ::testing::StartsWith;
using ::testing::TestWithParam;
using ::testing::Values;

TEST(Hybrid2026Test, GenerateNewFromHpkeParameters) {
  KeyGenConfiguration key_gen_config;
  ASSERT_THAT(AddHybridKeyGen2026(key_gen_config), IsOk());

  absl::StatusOr<HpkeParameters> params =
      HpkeParameters::Builder()
          .SetKemId(HpkeParameters::KemId::kDhkemX25519HkdfSha256)
          .SetKdfId(HpkeParameters::KdfId::kHkdfSha256)
          .SetAeadId(HpkeParameters::AeadId::kAesGcm256)
          .SetVariant(HpkeParameters::Variant::kTink)
          .Build();
  ASSERT_THAT(params, IsOk());

  absl::StatusOr<std::unique_ptr<KeysetHandle>> handle =
      KeysetHandle::GenerateNewFromParameters(*params, key_gen_config);
  ASSERT_THAT(handle, IsOk());
  absl::StatusOr<std::unique_ptr<KeysetHandle>> public_handle =
      (*handle)->GetPublicKeysetHandle(key_gen_config);
  ASSERT_THAT(public_handle, IsOk());

  Configuration config;
  ASSERT_THAT(AddHybrid2026(config), IsOk());

  absl::StatusOr<std::unique_ptr<HybridEncrypt>> encrypt =
      (*public_handle)->GetPrimitive<HybridEncrypt>(config);
  ASSERT_THAT(encrypt, IsOk());
  absl::StatusOr<std::unique_ptr<HybridDecrypt>> decrypt =
      (*handle)->GetPrimitive<HybridDecrypt>(config);
  ASSERT_THAT(decrypt, IsOk());

  std::string plaintext = "plaintext";
  absl::StatusOr<std::string> ciphertext = (*encrypt)->Encrypt(plaintext, "ad");
  ASSERT_THAT(ciphertext, IsOk());
  EXPECT_THAT((*decrypt)->Decrypt(*ciphertext, "ad"), IsOkAndHolds(plaintext));
}

TEST(Hybrid2026Test, GenerateNewFromEciesParameters) {
  KeyGenConfiguration key_gen_config;
  ASSERT_THAT(AddHybridKeyGen2026(key_gen_config), IsOk());

  absl::StatusOr<EciesParameters> params =
      EciesParameters::Builder()
          .SetCurveType(EciesParameters::CurveType::kNistP256)
          .SetHashType(EciesParameters::HashType::kSha256)
          .SetNistCurvePointFormat(EciesParameters::PointFormat::kUncompressed)
          .SetDemId(EciesParameters::DemId::kAes128GcmRaw)
          .SetVariant(EciesParameters::Variant::kTink)
          .Build();
  ASSERT_THAT(params, IsOk());

  absl::StatusOr<std::unique_ptr<KeysetHandle>> handle =
      KeysetHandle::GenerateNewFromParameters(*params, key_gen_config);
  ASSERT_THAT(handle, IsOk());
  absl::StatusOr<std::unique_ptr<KeysetHandle>> public_handle =
      (*handle)->GetPublicKeysetHandle(key_gen_config);
  ASSERT_THAT(public_handle, IsOk());

  Configuration config;
  ASSERT_THAT(AddHybrid2026(config), IsOk());

  absl::StatusOr<std::unique_ptr<HybridEncrypt>> encrypt =
      (*public_handle)->GetPrimitive<HybridEncrypt>(config);
  ASSERT_THAT(encrypt, IsOk());
  absl::StatusOr<std::unique_ptr<HybridDecrypt>> decrypt =
      (*handle)->GetPrimitive<HybridDecrypt>(config);
  ASSERT_THAT(decrypt, IsOk());

  std::string plaintext = "plaintext";
  absl::StatusOr<std::string> ciphertext = (*encrypt)->Encrypt(plaintext, "ad");
  ASSERT_THAT(ciphertext, IsOk());
  EXPECT_THAT((*decrypt)->Decrypt(*ciphertext, "ad"), IsOkAndHolds(plaintext));
}

TEST(Hybrid2026Test, PrimitiveWrappers) {
  Configuration config;
  ASSERT_THAT(AddHybrid2026(config), IsOk());
  absl::StatusOr<const KeysetWrapperStore*> store =
      ConfigurationImpl::GetKeysetWrapperStore(config);
  ASSERT_THAT(store, IsOk());

  EXPECT_THAT((*store)->Get<HybridEncrypt>(), IsOk());
  EXPECT_THAT((*store)->Get<HybridDecrypt>(), IsOk());
}

using Hybrid2026KeyTypesTest = TestWithParam<KeyTemplate>;

INSTANTIATE_TEST_SUITE_P(
    Hybrid2026KeyTypesTestSuite, Hybrid2026KeyTypesTest,
    Values(HybridKeyTemplates::EciesP256HkdfHmacSha256Aes128Gcm(),
           HybridKeyTemplates::HpkeP256HkdfSha256Aes128Gcm(),
           HybridKeyTemplates::HpkeP384HkdfSha384Aes256Gcm(),
           HybridKeyTemplates::HpkeX25519HkdfSha256Aes128Gcm()));

TEST_P(Hybrid2026KeyTypesTest, GetPrimitive) {
  KeyGenConfiguration key_gen_config;
  ASSERT_THAT(AddHybridKeyGen2026(key_gen_config), IsOk());
  Configuration config;
  ASSERT_THAT(AddHybrid2026(config), IsOk());

  absl::StatusOr<std::unique_ptr<KeysetHandle>> handle =
      KeysetHandle::GenerateNew(GetParam(), key_gen_config);
  ASSERT_THAT(handle, IsOk());
  absl::StatusOr<std::unique_ptr<KeysetHandle>> public_handle =
      (*handle)->GetPublicKeysetHandle(key_gen_config);
  ASSERT_THAT(public_handle, IsOk());

  absl::StatusOr<std::unique_ptr<HybridEncrypt>> encrypt =
      (*public_handle)->GetPrimitive<HybridEncrypt>(config);
  ASSERT_THAT(encrypt, IsOk());
  absl::StatusOr<std::unique_ptr<HybridDecrypt>> decrypt =
      (*handle)->GetPrimitive<HybridDecrypt>(config);
  ASSERT_THAT(decrypt, IsOk());

  std::string plaintext = "plaintext";
  absl::StatusOr<std::string> ciphertext = (*encrypt)->Encrypt(plaintext, "ad");
  ASSERT_THAT(ciphertext, IsOk());
  EXPECT_THAT((*decrypt)->Decrypt(*ciphertext, "ad"), IsOkAndHolds(plaintext));
}

using HybridTestVectorTest = testing::TestWithParam<internal::HybridTestVector>;

TEST_P(HybridTestVectorTest, DecryptWorks) {
  const HybridTestVector& param = GetParam();
  Configuration config;
  ASSERT_THAT(AddHybrid2026(config), IsOk());
  KeyGenConfiguration key_gen_config;
  ASSERT_THAT(AddHybridKeyGen2026(key_gen_config), IsOk());

  absl::StatusOr<KeysetHandle> handle =
      KeysetHandleBuilder()
          .AddEntry(KeysetHandleBuilder::Entry::CreateFromKey(
              param.hybrid_private_key, KeyStatus::kEnabled,
              /*is_primary=*/true))
          .Build();
  ASSERT_THAT(handle, IsOk());

  absl::StatusOr<std::unique_ptr<HybridDecrypt>> decrypter =
      handle->GetPrimitive<HybridDecrypt>(config);
  ASSERT_THAT(decrypter, IsOk());
  EXPECT_THAT((*decrypter)->Decrypt(param.ciphertext, param.context_info),
              IsOkAndHolds(Eq(param.plaintext)));
}

TEST_P(HybridTestVectorTest, EncryptWorks) {
  const HybridTestVector& param = GetParam();
  Configuration config;
  ASSERT_THAT(AddHybrid2026(config), IsOk());
  KeyGenConfiguration key_gen_config;
  ASSERT_THAT(AddHybridKeyGen2026(key_gen_config), IsOk());

  absl::StatusOr<KeysetHandle> handle =
      KeysetHandleBuilder()
          .AddEntry(KeysetHandleBuilder::Entry::CreateFromKey(
              param.hybrid_private_key, KeyStatus::kEnabled,
              /*is_primary=*/true))
          .Build();
  ASSERT_THAT(handle, IsOk());
  absl::StatusOr<std::unique_ptr<KeysetHandle>> public_handle =
      handle->GetPublicKeysetHandle(key_gen_config);
  ASSERT_THAT(public_handle, IsOk());

  absl::StatusOr<std::unique_ptr<HybridDecrypt>> decrypter =
      handle->GetPrimitive<HybridDecrypt>(config);
  ASSERT_THAT(decrypter, IsOk());
  absl::StatusOr<std::unique_ptr<HybridEncrypt>> encrypter =
      (*public_handle)->GetPrimitive<HybridEncrypt>(config);
  ASSERT_THAT(encrypter, IsOk());

  absl::StatusOr<std::string> ciphertext =
      (*encrypter)->Encrypt(param.plaintext, param.context_info);
  ASSERT_THAT(ciphertext, IsOk());
  EXPECT_THAT((*decrypter)->Decrypt(*ciphertext, param.context_info),
              IsOkAndHolds(Eq(param.plaintext)));
}

INSTANTIATE_TEST_SUITE_P(HpkeTestVectorTest, HybridTestVectorTest,
                         testing::ValuesIn(internal::CreateHpkeTestVectors()));
INSTANTIATE_TEST_SUITE_P(EciesTestVectorTest, HybridTestVectorTest,
                         testing::ValuesIn(internal::CreateEciesTestVectors()));

absl::StatusOr<std::unique_ptr<Key>> RoundTripKey(
    const SerializationRegistry& registry, const Key& key) {
  ABSL_ASSIGN_OR_RETURN(std::unique_ptr<Serialization> serialized_key,
                        registry.SerializeKey<ProtoKeySerialization>(
                            key, InsecureSecretKeyAccess::Get()));
  return registry.ParseKey(*serialized_key, InsecureSecretKeyAccess::Get());
}

struct NamedHybridKey {
  std::string test_name;
  const HybridPrivateKey* private_key;
};

using Hybrid2026KeysTest = TestWithParam<NamedHybridKey>;

INSTANTIATE_TEST_SUITE_P(
    Hybrid2026KeysTestSuite, Hybrid2026KeysTest,
    Values(
        NamedHybridKey{
            "Hpke",
            GetHpkeTestVector(HpkeParameters::KemId::kDhkemP256HkdfSha256,
                              HpkeParameters::KdfId::kHkdfSha256,
                              HpkeParameters::AeadId::kAesGcm128,
                              HpkeParameters::Variant::kTink)
                .hybrid_private_key.get()},
        NamedHybridKey{
            "Ecies", GetEciesPrivateKey(subtle::EllipticCurveType::NIST_P256)}),
    [](const testing::TestParamInfo<NamedHybridKey>& info) {
      return info.param.test_name;
    });

TEST_P(Hybrid2026KeysTest, SerializationRegistry) {
  Configuration config;
  ASSERT_THAT(AddHybrid2026(config), IsOk());
  absl::StatusOr<SerializationRegistry*> registry =
      ConfigurationImpl::GetSerializationRegistry(config);
  ASSERT_THAT(registry, IsOk());

  KeyGenConfiguration key_gen_config;
  ASSERT_THAT(AddHybridKeyGen2026(key_gen_config), IsOk());
  absl::StatusOr<SerializationRegistry*> key_gen_registry =
      KeyGenConfigurationImpl::GetSerializationRegistry(key_gen_config);
  ASSERT_THAT(key_gen_registry, IsOk());

  const HybridPrivateKey& private_key = *GetParam().private_key;
  struct NamedRegistry {
    const char* name;
    const SerializationRegistry* registry;
  };
  for (const NamedRegistry& entry :
       {NamedRegistry{"Configuration", *registry},
        NamedRegistry{"KeyGenConfiguration", *key_gen_registry}}) {
    SCOPED_TRACE(entry.name);
    const SerializationRegistry* serialization_registry = entry.registry;
    absl::StatusOr<std::unique_ptr<Serialization>> serialized_params =
        serialization_registry
            ->SerializeParameters<ProtoParametersSerialization>(
                private_key.GetParameters());
    ASSERT_THAT(serialized_params, IsOk());
    EXPECT_THAT(
        serialization_registry->ParseParameters(**serialized_params),
        IsOkAndHolds(Pointee(Eq(std::cref(private_key.GetParameters())))));

    EXPECT_THAT(RoundTripKey(*serialization_registry, private_key),
                IsOkAndHolds(Pointee(Eq(std::cref(private_key)))));
    EXPECT_THAT(
        RoundTripKey(*serialization_registry, private_key.GetPublicKey()),
        IsOkAndHolds(Pointee(Eq(std::cref(private_key.GetPublicKey())))));
  }
}

TEST_P(Hybrid2026KeysTest, CreateKey) {
  KeyGenConfiguration key_gen_config;
  ASSERT_THAT(AddHybridKeyGen2026(key_gen_config), IsOk());

  const HybridPrivateKey& expected_key = *GetParam().private_key;
  absl::StatusOr<std::unique_ptr<Key>> key = KeyGenConfigurationImpl::CreateKey(
      expected_key.GetParameters(), expected_key.GetIdRequirement(),
      key_gen_config);
  ASSERT_THAT(key, IsOk());
  EXPECT_THAT((*key)->GetParameters(),
              Eq(std::cref(expected_key.GetParameters())));
  EXPECT_EQ((*key)->GetIdRequirement(), expected_key.GetIdRequirement());
}

absl::StatusOr<std::unique_ptr<Key>> RoundTripGlobalKey(const Key& key) {
  ABSL_ASSIGN_OR_RETURN(std::unique_ptr<ProtoKeySerialization> serialized_key,
                        MutableSerializationRegistry::GlobalInstance()
                            .SerializeKey<ProtoKeySerialization>(
                                key, InsecureSecretKeyAccess::Get()));
  return MutableSerializationRegistry::GlobalInstance().ParseKey(
      *serialized_key, InsecureSecretKeyAccess::Get());
}

TEST_P(Hybrid2026KeysTest, GlobalSerializationRegistry) {
  MutableSerializationRegistry::GlobalInstance().Reset();
  Configuration config;
  ASSERT_THAT(AddHybrid2026(config), IsOk());

  const HybridPrivateKey& private_key = *GetParam().private_key;
  EXPECT_THAT(RoundTripGlobalKey(private_key),
              IsOkAndHolds(Pointee(Eq(std::cref(private_key)))));
  EXPECT_THAT(RoundTripGlobalKey(private_key.GetPublicKey()),
              IsOkAndHolds(Pointee(Eq(std::cref(private_key.GetPublicKey())))));
}

TEST_P(Hybrid2026KeysTest, GetPrimitiveWrongKeyTypeReturnsInvalidArgument) {
  Configuration config;
  ASSERT_THAT(AddHybrid2026(config), IsOk());

  const HybridPrivateKey& private_key = *GetParam().private_key;
  absl::StatusOr<KeysetHandle> private_handle =
      KeysetHandleBuilder()
          .AddEntry(KeysetHandleBuilder::Entry::CreateFromKey(
              private_key.Clone(), KeyStatus::kEnabled, /*is_primary=*/true))
          .Build();
  ASSERT_THAT(private_handle, IsOk());
  EXPECT_THAT(private_handle->GetPrimitive<HybridEncrypt>(config),
              StatusIs(absl::StatusCode::kInvalidArgument));

  absl::StatusOr<KeysetHandle> public_handle =
      KeysetHandleBuilder()
          .AddEntry(KeysetHandleBuilder::Entry::CreateFromKey(
              private_key.GetPublicKey().Clone(), KeyStatus::kEnabled,
              /*is_primary=*/true))
          .Build();
  ASSERT_THAT(public_handle, IsOk());
  EXPECT_THAT(public_handle->GetPrimitive<HybridDecrypt>(config),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST_P(Hybrid2026KeysTest, GetPrimitiveFailsInFipsMode) {
  Configuration config;
  ASSERT_THAT(AddHybrid2026(config), IsOk());

  const HybridPrivateKey& private_key = *GetParam().private_key;
  absl::StatusOr<KeysetHandle> private_handle =
      KeysetHandleBuilder()
          .AddEntry(KeysetHandleBuilder::Entry::CreateFromKey(
              private_key.Clone(), KeyStatus::kEnabled, /*is_primary=*/true))
          .Build();
  ASSERT_THAT(private_handle, IsOk());

  absl::StatusOr<KeysetHandle> public_handle =
      KeysetHandleBuilder()
          .AddEntry(KeysetHandleBuilder::Entry::CreateFromKey(
              private_key.GetPublicKey().Clone(), KeyStatus::kEnabled,
              /*is_primary=*/true))
          .Build();
  ASSERT_THAT(public_handle, IsOk());

  ScopedFipsRestriction fips_restriction;
  EXPECT_THAT(private_handle->GetPrimitive<HybridDecrypt>(config),
              StatusIs(absl::StatusCode::kInternal));
  EXPECT_THAT(public_handle->GetPrimitive<HybridEncrypt>(config),
              StatusIs(absl::StatusCode::kInternal));
}

TEST(Hybrid2026Test, AddHybrid2026SucceedsInFipsMode) {
  ScopedFipsRestriction fips_restriction;
  Configuration config;
  EXPECT_THAT(AddHybrid2026(config), IsOk());
}

using Ecies2026PrimitiveGetterTest =
    testing::TestWithParam<internal::HybridTestVector>;

INSTANTIATE_TEST_SUITE_P(Ecies2026PrimitiveGetterTestSuite,
                         Ecies2026PrimitiveGetterTest,
                         testing::ValuesIn(internal::CreateEciesTestVectors()));

TEST_P(Ecies2026PrimitiveGetterTest, GetPrimitiveFromKey) {
  const HybridTestVector& param = GetParam();
  Configuration config;
  ASSERT_THAT(AddHybrid2026(config), IsOk());

  absl::StatusOr<std::unique_ptr<HybridDecrypt>> decrypter =
      ConfigurationImpl::GetPrimitiveFromKey<HybridDecrypt>(
          config, *param.hybrid_private_key);
  ASSERT_THAT(decrypter, IsOk());
  EXPECT_THAT((*decrypter)->Decrypt(param.ciphertext, param.context_info),
              IsOkAndHolds(Eq(param.plaintext)));

  absl::StatusOr<std::unique_ptr<HybridEncrypt>> encrypter =
      ConfigurationImpl::GetPrimitiveFromKey<HybridEncrypt>(
          config, param.hybrid_private_key->GetPublicKey());
  ASSERT_THAT(encrypter, IsOk());
  absl::StatusOr<std::string> ciphertext =
      (*encrypter)->Encrypt(param.plaintext, param.context_info);
  ASSERT_THAT(ciphertext, IsOk());
  EXPECT_THAT(*ciphertext,
              StartsWith(param.hybrid_private_key->GetOutputPrefix()));
  EXPECT_THAT((*decrypter)->Decrypt(*ciphertext, param.context_info),
              IsOkAndHolds(Eq(param.plaintext)));
}

}  // namespace
}  // namespace internal
}  // namespace tink
}  // namespace crypto
