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

#include "tink/signature/internal/config_2026.h"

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
#include "tink/insecure_secret_key_access.h"
#include "tink/internal/configuration_impl.h"
#include "tink/internal/fips_utils.h"
#include "tink/internal/key_gen_configuration_impl.h"
#include "tink/internal/keyset_wrapper_store.h"
#include "tink/internal/mutable_serialization_registry.h"
#include "tink/internal/primitive_mode.h"
#include "tink/internal/proto_key_serialization.h"
#include "tink/internal/proto_parameters_serialization.h"
#include "tink/internal/serialization.h"
#include "tink/internal/serialization_registry.h"
#include "tink/internal/testing/scoped_fips_restriction.h"
#include "tink/key.h"
#include "tink/key_gen_configuration.h"
#include "tink/key_status.h"
#include "tink/keyset_handle.h"
#include "tink/public_key_sign.h"
#include "tink/public_key_verify.h"
#include "tink/signature/chunked_prehash.h"
#include "tink/signature/composite_ml_dsa_parameters.h"
#include "tink/signature/ecdsa_parameters.h"
#include "tink/signature/ed25519_parameters.h"
#include "tink/signature/internal/key_gen_config_2026.h"
#include "tink/signature/internal/ml_dsa_key_creator.h"
#include "tink/signature/internal/testing/composite_ml_dsa_test_vectors.h"
#include "tink/signature/internal/testing/ecdsa_test_vectors.h"
#include "tink/signature/internal/testing/ed25519_test_vectors.h"
#include "tink/signature/internal/testing/ml_dsa_test_vectors.h"
#include "tink/signature/internal/testing/rsa_ssa_pkcs1_test_vectors.h"
#include "tink/signature/internal/testing/rsa_ssa_pss_test_vectors.h"
#include "tink/signature/internal/testing/signature_test_vector.h"
#include "tink/signature/internal/testing/slh_dsa_test_vectors.h"
#include "tink/signature/ml_dsa_parameters.h"
#include "tink/signature/ml_dsa_private_key.h"
#include "tink/signature/prehash.h"
#include "tink/signature/rsa_ssa_pkcs1_parameters.h"
#include "tink/signature/rsa_ssa_pss_parameters.h"
#include "tink/signature/sign_prehash.h"
#include "tink/signature/signature_private_key.h"
#include "tink/signature/slh_dsa_parameters.h"
#include "proto/tink.pb.h"

namespace crypto {
namespace tink {
namespace internal {
namespace {

using ::absl_testing::IsOk;
using ::absl_testing::IsOkAndHolds;
using ::absl_testing::StatusIs;
using ::testing::Eq;
using ::testing::Not;
using ::testing::Pointee;
using ::testing::StartsWith;

TEST(Signature2026Test, PrimitiveWrappers) {
  Configuration config;
  ASSERT_THAT(AddSignature2026(config), IsOk());
  absl::StatusOr<const KeysetWrapperStore*> store =
      ConfigurationImpl::GetKeysetWrapperStore(config);
  ASSERT_THAT(store, IsOk());

  EXPECT_THAT((*store)->Get<PublicKeySign>(), IsOk());
  EXPECT_THAT((*store)->GetPrimitiveMode<PublicKeySign>(),
              IsOkAndHolds(PrimitiveMode::kPreferFull));
  EXPECT_THAT((*store)->Get<PublicKeyVerify>(), IsOk());
  EXPECT_THAT((*store)->GetPrimitiveMode<PublicKeyVerify>(),
              IsOkAndHolds(PrimitiveMode::kPreferFull));
  EXPECT_THAT((*store)->Get<Prehash>(), IsOk());
  EXPECT_THAT((*store)->GetPrimitiveMode<Prehash>(),
              IsOkAndHolds(PrimitiveMode::kPreferFull));
  EXPECT_THAT((*store)->Get<SignPrehash>(), IsOk());
  EXPECT_THAT((*store)->GetPrimitiveMode<SignPrehash>(),
              IsOkAndHolds(PrimitiveMode::kPreferFull));
  EXPECT_THAT((*store)->Get<ChunkedPrehash>(), IsOk());
  EXPECT_THAT((*store)->GetPrimitiveMode<ChunkedPrehash>(),
              IsOkAndHolds(PrimitiveMode::kPreferFull));
}

TEST(SignatureConfig2026Test, MlDsaPrehashPrimitiveCreatorWorks) {
  Configuration config;
  ASSERT_THAT(AddSignature2026(config), IsOk());

  const SignatureTestVector& test_vector =
      GetMlDsaTestVector(MlDsaParameters::Instance::kMlDsa65,
                         MlDsaParameters::Variant::kTink);

  absl::StatusOr<KeysetHandle> handle =
      KeysetHandleBuilder()
          .AddEntry(KeysetHandleBuilder::Entry::CreateFromKey(
              test_vector.signature_private_key->GetPublicKey().Clone(),
              KeyStatus::kEnabled,
              /*is_primary=*/true))
          .Build();
  ASSERT_THAT(handle, IsOk());

  absl::StatusOr<std::unique_ptr<Prehash>> prehash =
      handle->GetPrimitive<Prehash>(config);
  ASSERT_THAT(prehash, IsOk());

  absl::StatusOr<std::string> prehash_value =
      (*prehash)->Compute(test_vector.message);
  ASSERT_THAT(prehash_value, IsOk());
  ASSERT_TRUE(test_vector.prehash.has_value());
  EXPECT_THAT(*prehash_value, Eq(*test_vector.prehash));
}

TEST(SignatureConfig2026Test, MlDsaSignPrehashPrimitiveCreatorWorks) {
  Configuration config;
  ASSERT_THAT(AddSignature2026(config), IsOk());

  const SignatureTestVector& test_vector =
      GetMlDsaTestVector(MlDsaParameters::Instance::kMlDsa65,
                         MlDsaParameters::Variant::kNoPrefixWithPrehashId);
  ASSERT_TRUE(test_vector.prehash.has_value());

  absl::StatusOr<KeysetHandle> handle =
      KeysetHandleBuilder()
          .AddEntry(KeysetHandleBuilder::Entry::CreateFromKey(
              test_vector.signature_private_key, KeyStatus::kEnabled,
              /*is_primary=*/true))
          .Build();
  ASSERT_THAT(handle, IsOk());

  absl::StatusOr<std::unique_ptr<SignPrehash>> sign_prehash =
      handle->GetPrimitive<SignPrehash>(config);
  ASSERT_THAT(sign_prehash, IsOk());

  absl::StatusOr<std::string> signature =
      (*sign_prehash)->Sign(*test_vector.prehash);
  ASSERT_THAT(signature, IsOk());
}

TEST(SignatureConfig2026Test, MlDsaChunkedPrehashPrimitiveCreatorWorks) {
  Configuration config;
  ASSERT_THAT(AddSignature2026(config), IsOk());

  const SignatureTestVector& test_vector = GetMlDsaTestVector(
      MlDsaParameters::Instance::kMlDsa65, MlDsaParameters::Variant::kTink);

  absl::StatusOr<KeysetHandle> handle =
      KeysetHandleBuilder()
          .AddEntry(KeysetHandleBuilder::Entry::CreateFromKey(
              test_vector.signature_private_key->GetPublicKey().Clone(),
              KeyStatus::kEnabled,
              /*is_primary=*/true))
          .Build();
  ASSERT_THAT(handle, IsOk());

  absl::StatusOr<std::unique_ptr<ChunkedPrehash>> chunked_prehash =
      handle->GetPrimitive<ChunkedPrehash>(config);
  ASSERT_THAT(chunked_prehash, IsOk());

  absl::StatusOr<std::unique_ptr<ChunkedPrehashComputation>> computation =
      (*chunked_prehash)->CreateComputation();
  ASSERT_THAT(computation, IsOk());
  EXPECT_THAT((*computation)->Update(test_vector.message.substr(0, 5)), IsOk());
  EXPECT_THAT((*computation)->Update(test_vector.message.substr(5)), IsOk());

  // Same prehash as in MlDsaPrehashPrimitiveCreatorWorks.
  ASSERT_TRUE(test_vector.prehash.has_value());
  EXPECT_THAT((*computation)->GetPrehash(), IsOkAndHolds(*test_vector.prehash));
}

TEST(SignatureConfig2026Test, MlDsaChunkedPrehashSignVerifyWorks) {
  Configuration config;
  ASSERT_THAT(AddSignature2026(config), IsOk());

  absl::StatusOr<MlDsaParameters> parameters =
      MlDsaParameters::Create(MlDsaParameters::Instance::kMlDsa65,
                              MlDsaParameters::Variant::kNoPrefixWithPrehashId);
  ASSERT_THAT(parameters, IsOk());

  absl::StatusOr<std::unique_ptr<MlDsaPrivateKey>> private_key =
      CreateMlDsaKey(*parameters, /*id_requirement=*/0x02030405);
  ASSERT_THAT(private_key, IsOk());

  absl::StatusOr<KeysetHandle> private_handle =
      KeysetHandleBuilder()
          .AddEntry(KeysetHandleBuilder::Entry::CreateFromCopyableKey(
              **private_key, KeyStatus::kEnabled,
              /*is_primary=*/true))
          .Build();
  ASSERT_THAT(private_handle, IsOk());

  absl::StatusOr<KeysetHandle> public_handle =
      KeysetHandleBuilder()
          .AddEntry(KeysetHandleBuilder::Entry::CreateFromCopyableKey(
              (*private_key)->GetPublicKey(), KeyStatus::kEnabled,
              /*is_primary=*/true))
          .Build();
  ASSERT_THAT(public_handle, IsOk());

  absl::StatusOr<std::unique_ptr<ChunkedPrehash>> chunked_prehash =
      public_handle->GetPrimitive<ChunkedPrehash>(config);
  ASSERT_THAT(chunked_prehash, IsOk());
  absl::StatusOr<std::unique_ptr<SignPrehash>> sign_prehash =
      private_handle->GetPrimitive<SignPrehash>(config);
  ASSERT_THAT(sign_prehash, IsOk());
  absl::StatusOr<std::unique_ptr<PublicKeyVerify>> verify =
      public_handle->GetPrimitive<PublicKeyVerify>(config);
  ASSERT_THAT(verify, IsOk());

  absl::StatusOr<std::unique_ptr<ChunkedPrehashComputation>> computation =
      (*chunked_prehash)->CreateComputation();
  ASSERT_THAT(computation, IsOk());
  EXPECT_THAT((*computation)->Update("message "), IsOk());
  EXPECT_THAT((*computation)->Update("in chunks"), IsOk());
  absl::StatusOr<std::string> prehash = (*computation)->GetPrehash();
  ASSERT_THAT(prehash, IsOk());

  absl::StatusOr<std::string> signature = (*sign_prehash)->Sign(*prehash);
  ASSERT_THAT(signature, IsOk());
  EXPECT_THAT((*verify)->Verify(*signature, "message in chunks"), IsOk());
}

TEST(SignatureConfig2026Test,
     MultipleEntriesKeysetHandleSignVerifyWithSlhDsaPrimaryWorks) {
  KeyGenConfiguration key_gen_config;
  ASSERT_THAT(AddSignatureKeyGen2026(key_gen_config), IsOk());
  Configuration config;
  ASSERT_THAT(AddSignature2026(config), IsOk());

  const SignatureTestVector& slh_test_vector =
      GetSlhDsaTestVector(SlhDsaParameters::HashType::kSha2,
                          SlhDsaParameters::SignatureType::kSmallSignature,
                          SlhDsaParameters::Variant::kTink);
  const SignatureTestVector& ml_test_vector = GetMlDsaTestVector(
      MlDsaParameters::Instance::kMlDsa65, MlDsaParameters::Variant::kTink);

  absl::StatusOr<KeysetHandle> handle =
      KeysetHandleBuilder()
          .AddEntry(KeysetHandleBuilder::Entry::CreateFromKey(
              slh_test_vector.signature_private_key, KeyStatus::kEnabled,
              /*is_primary=*/true))
          .AddEntry(KeysetHandleBuilder::Entry::CreateFromKey(
              ml_test_vector.signature_private_key, KeyStatus::kEnabled,
              /*is_primary=*/false))
          .Build();
  ASSERT_THAT(handle, IsOk());

  absl::StatusOr<std::unique_ptr<KeysetHandle>> public_handle =
      handle->GetPublicKeysetHandle(key_gen_config);
  ASSERT_THAT(public_handle, IsOk());

  absl::StatusOr<std::unique_ptr<PublicKeySign>> sign =
      handle->GetPrimitive<PublicKeySign>(config);
  ASSERT_THAT(sign, IsOk());
  absl::StatusOr<std::unique_ptr<PublicKeyVerify>> verify =
      (*public_handle)->GetPrimitive<PublicKeyVerify>(config);
  ASSERT_THAT(verify, IsOk());

  std::string data = "data";
  absl::StatusOr<std::string> signature = (*sign)->Sign(data);
  ASSERT_THAT(signature, IsOk());
  EXPECT_THAT((*verify)->Verify(*signature, data), IsOk());
}

TEST(SignatureConfig2026Test,
     MultipleEntriesKeysetHandleSignVerifyWithMlDsaPrimaryWorks) {
  KeyGenConfiguration key_gen_config;
  ASSERT_THAT(AddSignatureKeyGen2026(key_gen_config), IsOk());
  Configuration config;
  ASSERT_THAT(AddSignature2026(config), IsOk());

  const SignatureTestVector& slh_test_vector =
      GetSlhDsaTestVector(SlhDsaParameters::HashType::kSha2,
                          SlhDsaParameters::SignatureType::kSmallSignature,
                          SlhDsaParameters::Variant::kTink);
  const SignatureTestVector& ml_test_vector = GetMlDsaTestVector(
      MlDsaParameters::Instance::kMlDsa65, MlDsaParameters::Variant::kTink);

  absl::StatusOr<KeysetHandle> handle =
      KeysetHandleBuilder()
          .AddEntry(KeysetHandleBuilder::Entry::CreateFromKey(
              slh_test_vector.signature_private_key, KeyStatus::kEnabled,
              /*is_primary=*/false))
          .AddEntry(KeysetHandleBuilder::Entry::CreateFromKey(
              ml_test_vector.signature_private_key, KeyStatus::kEnabled,
              /*is_primary=*/true))
          .Build();
  ASSERT_THAT(handle, IsOk());

  absl::StatusOr<std::unique_ptr<KeysetHandle>> public_handle =
      handle->GetPublicKeysetHandle(key_gen_config);
  ASSERT_THAT(public_handle, IsOk());

  absl::StatusOr<std::unique_ptr<PublicKeySign>> sign =
      handle->GetPrimitive<PublicKeySign>(config);
  ASSERT_THAT(sign, IsOk());
  absl::StatusOr<std::unique_ptr<PublicKeyVerify>> verify =
      (*public_handle)->GetPrimitive<PublicKeyVerify>(config);
  ASSERT_THAT(verify, IsOk());

  std::string data = "data";
  absl::StatusOr<std::string> signature = (*sign)->Sign(data);
  ASSERT_THAT(signature, IsOk());
  EXPECT_THAT((*verify)->Verify(*signature, data), IsOk());
}

using DeterministicSignatureTests =
    testing::TestWithParam<internal::SignatureTestVector>;

// If computing the signature is deterministic, we compute and compare.
TEST_P(DeterministicSignatureTests, ComputeSignatureInTestVector) {
  const internal::SignatureTestVector& param = GetParam();
  Configuration config;
  ASSERT_THAT(AddSignature2026(config), IsOk());

  absl::StatusOr<KeysetHandle> handle =
      KeysetHandleBuilder()
          .AddEntry(KeysetHandleBuilder::Entry::CreateFromKey(
              param.signature_private_key, KeyStatus::kEnabled,
              /*is_primary=*/true))
          .Build();
  ASSERT_THAT(handle, IsOk());
  absl::StatusOr<std::unique_ptr<PublicKeySign>> signer =
      handle->GetPrimitive<PublicKeySign>(config);
  ASSERT_THAT(signer, IsOk());
  absl::StatusOr<std::string> signature = (*signer)->Sign(param.message);
  ASSERT_THAT(signature, IsOk());
  EXPECT_THAT(*signature, Eq(param.signature));

  absl::StatusOr<std::unique_ptr<PublicKeySign>> full_signer =
      ConfigurationImpl::GetPrimitiveFromKey<PublicKeySign>(
          config, *param.signature_private_key);
  ASSERT_THAT(full_signer, IsOk());
  EXPECT_THAT((*full_signer)->Sign(param.message),
              IsOkAndHolds(Eq(param.signature)));
}

TEST_P(DeterministicSignatureTests, VerifySignatureInTestVector) {
  const internal::SignatureTestVector& param = GetParam();
  Configuration config;
  ASSERT_THAT(AddSignature2026(config), IsOk());
  KeyGenConfiguration key_gen_config;
  ASSERT_THAT(AddSignatureKeyGen2026(key_gen_config), IsOk());

  absl::StatusOr<KeysetHandle> handle =
      KeysetHandleBuilder()
          .AddEntry(KeysetHandleBuilder::Entry::CreateFromKey(
              param.signature_private_key, KeyStatus::kEnabled,
              /*is_primary=*/true))
          .Build();
  ASSERT_THAT(handle, IsOk());
  absl::StatusOr<std::unique_ptr<KeysetHandle>> public_handle =
      handle->GetPublicKeysetHandle(key_gen_config);
  ASSERT_THAT(public_handle, IsOk());
  absl::StatusOr<std::unique_ptr<PublicKeyVerify>> verifier =
      (*public_handle)->GetPrimitive<PublicKeyVerify>(config);
  ASSERT_THAT(verifier, IsOk());
  EXPECT_THAT((*verifier)->Verify(param.signature, param.message), IsOk());
  EXPECT_THAT((*verifier)->Verify(param.signature, "wrong_message"),
              Not(IsOk()));

  absl::StatusOr<std::unique_ptr<PublicKeyVerify>> full_verifier =
      ConfigurationImpl::GetPrimitiveFromKey<PublicKeyVerify>(
          config, param.signature_private_key->GetPublicKey());
  ASSERT_THAT(full_verifier, IsOk());
  EXPECT_THAT((*full_verifier)->Verify(param.signature, param.message), IsOk());
  EXPECT_THAT((*full_verifier)->Verify(param.signature, "wrong_message"),
              Not(IsOk()));
}

// Tests that the config allows correct use with randomized signatures.
using RandomizedSignaturesTest =
    testing::TestWithParam<internal::SignatureTestVector>;

// If computing the signature is randomized, we compute and verify.
TEST_P(RandomizedSignaturesTest, ComputeSignatureInTestVector) {
  const internal::SignatureTestVector& param = GetParam();
  Configuration config;
  ASSERT_THAT(AddSignature2026(config), IsOk());
  KeyGenConfiguration key_gen_config;
  ASSERT_THAT(AddSignatureKeyGen2026(key_gen_config), IsOk());

  absl::StatusOr<KeysetHandle> handle =
      KeysetHandleBuilder()
          .AddEntry(KeysetHandleBuilder::Entry::CreateFromKey(
              param.signature_private_key, KeyStatus::kEnabled,
              /*is_primary=*/true))
          .Build();
  ASSERT_THAT(handle, IsOk());
  absl::StatusOr<std::unique_ptr<PublicKeySign>> signer =
      handle->GetPrimitive<PublicKeySign>(config);
  ASSERT_THAT(signer, IsOk());
  absl::StatusOr<std::string> signature = (*signer)->Sign(param.message);
  ASSERT_THAT(signature, IsOk());
  EXPECT_THAT(*signature,
              StartsWith(param.signature_private_key->GetOutputPrefix()));

  absl::StatusOr<std::unique_ptr<KeysetHandle>> public_handle =
      handle->GetPublicKeysetHandle(key_gen_config);
  ASSERT_THAT(public_handle, IsOk());
  absl::StatusOr<std::unique_ptr<PublicKeyVerify>> verifier =
      (*public_handle)->GetPrimitive<PublicKeyVerify>(config);
  ASSERT_THAT(verifier, IsOk());
  EXPECT_THAT((*verifier)->Verify(*signature, param.message), IsOk());

  absl::StatusOr<std::unique_ptr<PublicKeySign>> full_signer =
      ConfigurationImpl::GetPrimitiveFromKey<PublicKeySign>(
          config, *param.signature_private_key);
  ASSERT_THAT(full_signer, IsOk());
  absl::StatusOr<std::string> full_signature =
      (*full_signer)->Sign(param.message);
  ASSERT_THAT(full_signature, IsOk());
  EXPECT_THAT(*full_signature,
              StartsWith(param.signature_private_key->GetOutputPrefix()));

  absl::StatusOr<std::unique_ptr<PublicKeyVerify>> full_verifier =
      ConfigurationImpl::GetPrimitiveFromKey<PublicKeyVerify>(
          config, param.signature_private_key->GetPublicKey());
  ASSERT_THAT(full_verifier, IsOk());
  EXPECT_THAT((*full_verifier)->Verify(*full_signature, param.message), IsOk());
  EXPECT_THAT((*verifier)->Verify(*full_signature, param.message), IsOk());
}

TEST_P(RandomizedSignaturesTest, VerifySignatureInTestVector) {
  const internal::SignatureTestVector& param = GetParam();
  Configuration config;
  ASSERT_THAT(AddSignature2026(config), IsOk());
  KeyGenConfiguration key_gen_config;
  ASSERT_THAT(AddSignatureKeyGen2026(key_gen_config), IsOk());

  absl::StatusOr<KeysetHandle> handle =
      KeysetHandleBuilder()
          .AddEntry(KeysetHandleBuilder::Entry::CreateFromKey(
              param.signature_private_key, KeyStatus::kEnabled,
              /*is_primary=*/true))
          .Build();
  ASSERT_THAT(handle, IsOk());
  absl::StatusOr<std::unique_ptr<KeysetHandle>> public_handle =
      handle->GetPublicKeysetHandle(key_gen_config);
  ASSERT_THAT(public_handle, IsOk());
  absl::StatusOr<std::unique_ptr<PublicKeyVerify>> verifier =
      (*public_handle)->GetPrimitive<PublicKeyVerify>(config);
  ASSERT_THAT(verifier, IsOk());
  EXPECT_THAT((*verifier)->Verify(param.signature, param.message), IsOk());

  absl::StatusOr<std::unique_ptr<PublicKeyVerify>> full_verifier =
      ConfigurationImpl::GetPrimitiveFromKey<PublicKeyVerify>(
          config, param.signature_private_key->GetPublicKey());
  ASSERT_THAT(full_verifier, IsOk());
  EXPECT_THAT((*full_verifier)->Verify(param.signature, param.message), IsOk());
}

TEST_P(RandomizedSignaturesTest, VerifyWrongMessageInTestVectorFails) {
  const internal::SignatureTestVector test_vector = GetParam();

  KeyGenConfiguration key_gen_config;
  ASSERT_THAT(AddSignatureKeyGen2026(key_gen_config), IsOk());
  Configuration config;
  ASSERT_THAT(AddSignature2026(config), IsOk());

  absl::StatusOr<KeysetHandle> handle =
      KeysetHandleBuilder()
          .AddEntry(KeysetHandleBuilder::Entry::CreateFromKey(
              test_vector.signature_private_key, KeyStatus::kEnabled,
              /*is_primary=*/true))
          .Build(key_gen_config);
  ASSERT_THAT(handle, IsOk());

  absl::StatusOr<std::unique_ptr<KeysetHandle>> public_handle =
      handle->GetPublicKeysetHandle(key_gen_config);
  ASSERT_THAT(public_handle, IsOk());

  absl::StatusOr<std::unique_ptr<PublicKeySign>> signer =
      handle->GetPrimitive<PublicKeySign>(config);
  ASSERT_THAT(signer, IsOk());
  absl::StatusOr<std::unique_ptr<PublicKeyVerify>> verifier =
      (*public_handle)->GetPrimitive<PublicKeyVerify>(config);
  ASSERT_THAT(verifier, IsOk());

  // Sign the message.
  absl::StatusOr<std::string> signature = (*signer)->Sign(test_vector.message);
  ASSERT_THAT(signature, IsOk());

  EXPECT_THAT((*verifier)->Verify(*signature, "wrong_message"), Not(IsOk()));
}

INSTANTIATE_TEST_SUITE_P(
    RsaSsaPkcs1Test, DeterministicSignatureTests,
    testing::ValuesIn(internal::CreateRsaSsaPkcs1TestVectors()));

INSTANTIATE_TEST_SUITE_P(
    Ed25519Test, DeterministicSignatureTests,
    testing::ValuesIn(internal::CreateEd25519TestVectors()));

INSTANTIATE_TEST_SUITE_P(
    RsaSsaPssTest, RandomizedSignaturesTest,
    testing::ValuesIn(internal::CreateRsaSsaPssTestVectors()));

INSTANTIATE_TEST_SUITE_P(EcdsaTest, RandomizedSignaturesTest,
                         testing::ValuesIn(internal::CreateEcdsaTestVectors()));

INSTANTIATE_TEST_SUITE_P(
    SlhDsaTest, RandomizedSignaturesTest,
    testing::ValuesIn(internal::CreateSlhDsaTestVectors()));

INSTANTIATE_TEST_SUITE_P(MlDsaTest, RandomizedSignaturesTest,
                         testing::ValuesIn(internal::CreateMlDsaTestVectors()));

INSTANTIATE_TEST_SUITE_P(
    CompositeMlDsaTest, RandomizedSignaturesTest,
    testing::ValuesIn(internal::CreateCompositeMlDsaTestVectors()));

absl::StatusOr<std::unique_ptr<Key>> RoundTripKey(
    const SerializationRegistry& registry, const Key& key) {
  ABSL_ASSIGN_OR_RETURN(std::unique_ptr<Serialization> serialized_key,
                        registry.SerializeKey<ProtoKeySerialization>(
                            key, InsecureSecretKeyAccess::Get()));
  return registry.ParseKey(*serialized_key, InsecureSecretKeyAccess::Get());
}

absl::StatusOr<std::unique_ptr<Key>> RoundTripGlobalKey(const Key& key) {
  ABSL_ASSIGN_OR_RETURN(std::unique_ptr<ProtoKeySerialization> serialized_key,
                        MutableSerializationRegistry::GlobalInstance()
                            .SerializeKey<ProtoKeySerialization>(
                                key, InsecureSecretKeyAccess::Get()));
  return MutableSerializationRegistry::GlobalInstance().ParseKey(
      *serialized_key, InsecureSecretKeyAccess::Get());
}

struct NamedSignatureTestVector {
  std::string test_name;
  internal::SignatureTestVector test_vector;
};

using Signature2026KeysTest =
    testing::TestWithParam<NamedSignatureTestVector>;

TEST_P(Signature2026KeysTest, SerializationRegistry) {
  Configuration config;
  ASSERT_THAT(AddSignature2026(config), IsOk());
  absl::StatusOr<SerializationRegistry*> registry =
      ConfigurationImpl::GetSerializationRegistry(config);
  ASSERT_THAT(registry, IsOk());

  KeyGenConfiguration key_gen_config;
  ASSERT_THAT(AddSignatureKeyGen2026(key_gen_config), IsOk());
  absl::StatusOr<SerializationRegistry*> key_gen_registry =
      KeyGenConfigurationImpl::GetSerializationRegistry(key_gen_config);
  ASSERT_THAT(key_gen_registry, IsOk());

  struct NamedRegistry {
    std::string name;
    const SerializationRegistry* registry;
  };
  const SignaturePrivateKey& private_key =
      *GetParam().test_vector.signature_private_key;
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

TEST_P(Signature2026KeysTest, GlobalSerializationRegistry) {
  MutableSerializationRegistry::GlobalInstance().Reset();
  Configuration config;
  ASSERT_THAT(AddSignature2026(config), IsOk());

  const SignaturePrivateKey& private_key =
      *GetParam().test_vector.signature_private_key;
  EXPECT_THAT(RoundTripGlobalKey(private_key),
              IsOkAndHolds(Pointee(Eq(std::cref(private_key)))));
  EXPECT_THAT(
      RoundTripGlobalKey(private_key.GetPublicKey()),
      IsOkAndHolds(Pointee(Eq(std::cref(private_key.GetPublicKey())))));
}

INSTANTIATE_TEST_SUITE_P(
    Signature2026KeysTestSuite, Signature2026KeysTest,
    testing::Values(
        NamedSignatureTestVector{"RsaSsaPkcs1",
                                 internal::GetRsaSsaPkcs1TestVector(
                                     /*modulus_size_in_bits=*/2048,
                                     RsaSsaPkcs1Parameters::HashType::kSha512,
                                     RsaSsaPkcs1Parameters::Variant::kTink)},
        NamedSignatureTestVector{
            "Ed25519",
            internal::GetEd25519TestVector(Ed25519Parameters::Variant::kTink)},
        NamedSignatureTestVector{"RsaSsaPss",
                                 internal::GetRsaSsaPssTestVector(
                                     /*modulus_size_in_bits=*/2048,
                                     RsaSsaPssParameters::HashType::kSha512,
                                     RsaSsaPssParameters::Variant::kTink)},
        NamedSignatureTestVector{
            "Ecdsa", internal::GetEcdsaTestVector(
                         EcdsaParameters::CurveType::kNistP256,
                         EcdsaParameters::HashType::kSha256,
                         EcdsaParameters::SignatureEncoding::kIeeeP1363,
                         EcdsaParameters::Variant::kTink)},
        NamedSignatureTestVector{
            "SlhDsa", internal::GetSlhDsaTestVector(
                          SlhDsaParameters::HashType::kSha2,
                          SlhDsaParameters::SignatureType::kSmallSignature,
                          SlhDsaParameters::Variant::kTink)},
        NamedSignatureTestVector{
            "MlDsa",
            internal::GetMlDsaTestVector(MlDsaParameters::Instance::kMlDsa65,
                                         MlDsaParameters::Variant::kTink)},
        NamedSignatureTestVector{
            "CompositeMlDsa", internal::CreateMlDsa65Ed2551TestVector(
                                  CompositeMlDsaParameters::Variant::kTink)}),
    [](const testing::TestParamInfo<NamedSignatureTestVector>& info) {
      return info.param.test_name;
    });

TEST_P(Signature2026KeysTest, CreateKey) {
  KeyGenConfiguration key_gen_config;
  ASSERT_THAT(AddSignatureKeyGen2026(key_gen_config), IsOk());

  const SignaturePrivateKey& expected_key =
      *GetParam().test_vector.signature_private_key;
  absl::StatusOr<std::unique_ptr<Key>> key =
      KeyGenConfigurationImpl::CreateKey(expected_key.GetParameters(),
                                         expected_key.GetIdRequirement(),
                                         key_gen_config);
  ASSERT_THAT(key, IsOk());
  EXPECT_THAT((*key)->GetParameters(),
              Eq(std::cref(expected_key.GetParameters())));
  EXPECT_EQ((*key)->GetIdRequirement(), expected_key.GetIdRequirement());
}

TEST_P(Signature2026KeysTest, GetPrimitiveWrongKeyTypeReturnsInvalidArgument) {
  Configuration config;
  ASSERT_THAT(AddSignature2026(config), IsOk());

  const std::shared_ptr<SignaturePrivateKey>& private_key =
      GetParam().test_vector.signature_private_key;
  absl::StatusOr<KeysetHandle> private_handle =
      KeysetHandleBuilder()
          .AddEntry(KeysetHandleBuilder::Entry::CreateFromKey(
              private_key, KeyStatus::kEnabled, /*is_primary=*/true))
          .Build();
  ASSERT_THAT(private_handle, IsOk());
  EXPECT_THAT(private_handle->GetPrimitive<PublicKeyVerify>(config),
              StatusIs(absl::StatusCode::kInvalidArgument));

  absl::StatusOr<KeysetHandle> public_handle =
      KeysetHandleBuilder()
          .AddEntry(KeysetHandleBuilder::Entry::CreateFromKey(
              private_key->GetPublicKey().Clone(), KeyStatus::kEnabled,
              /*is_primary=*/true))
          .Build();
  ASSERT_THAT(public_handle, IsOk());
  EXPECT_THAT(public_handle->GetPrimitive<PublicKeySign>(config),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

using MlDsaPrehashTest = testing::TestWithParam<internal::SignatureTestVector>;

TEST_P(MlDsaPrehashTest, GetPrimitiveFromKeyWorks) {
  const SignatureTestVector& test_vector = GetParam();
  Configuration config;
  ASSERT_THAT(AddSignature2026(config), IsOk());
  ASSERT_TRUE(test_vector.prehash.has_value());

  absl::StatusOr<std::unique_ptr<Prehash>> prehasher =
      ConfigurationImpl::GetPrimitiveFromKey<Prehash>(
          config, test_vector.signature_private_key->GetPublicKey());
  ASSERT_THAT(prehasher, IsOk());
  EXPECT_THAT((*prehasher)->Compute(test_vector.message),
              IsOkAndHolds(Eq(*test_vector.prehash)));

  absl::StatusOr<std::unique_ptr<ChunkedPrehash>> chunked_prehasher =
      ConfigurationImpl::GetPrimitiveFromKey<ChunkedPrehash>(
          config, test_vector.signature_private_key->GetPublicKey());
  ASSERT_THAT(chunked_prehasher, IsOk());
  absl::StatusOr<std::unique_ptr<ChunkedPrehashComputation>> computation =
      (*chunked_prehasher)->CreateComputation();
  ASSERT_THAT(computation, IsOk());
  EXPECT_THAT((*computation)->Update(test_vector.message), IsOk());
  EXPECT_THAT((*computation)->GetPrehash(),
              IsOkAndHolds(Eq(*test_vector.prehash)));

  absl::StatusOr<std::unique_ptr<SignPrehash>> prehash_signer =
      ConfigurationImpl::GetPrimitiveFromKey<SignPrehash>(
          config, *test_vector.signature_private_key);
  ASSERT_THAT(prehash_signer, IsOk());
  absl::StatusOr<std::string> signature =
      (*prehash_signer)->Sign(*test_vector.prehash);
  ASSERT_THAT(signature, IsOk());

  absl::StatusOr<std::unique_ptr<PublicKeyVerify>> verifier =
      ConfigurationImpl::GetPrimitiveFromKey<PublicKeyVerify>(
          config, test_vector.signature_private_key->GetPublicKey());
  ASSERT_THAT(verifier, IsOk());
  EXPECT_THAT((*verifier)->Verify(*signature, test_vector.message), IsOk());
}

INSTANTIATE_TEST_SUITE_P(MlDsaPrehashTestSuite, MlDsaPrehashTest,
                         testing::ValuesIn(internal::CreateMlDsaTestVectors()));

TEST(SignatureConfig2026Test,
     GetFipsPrimitiveFromKeyWithFipsRestrictionSucceedsWithBoringCrypto) {
  if (!IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Requires BoringCrypto";
  }
  Configuration config;
  ASSERT_THAT(AddSignature2026(config), IsOk());
  const SignatureTestVector& ecdsa_tv = GetEcdsaTestVector(
      EcdsaParameters::CurveType::kNistP256, EcdsaParameters::HashType::kSha256,
      EcdsaParameters::SignatureEncoding::kIeeeP1363,
      EcdsaParameters::Variant::kTink);
  const SignatureTestVector& ed25519_tv =
      GetEd25519TestVector(Ed25519Parameters::Variant::kTink);

  ScopedFipsRestriction fips_restriction;
  EXPECT_THAT(ConfigurationImpl::GetPrimitiveFromKey<PublicKeySign>(
                  config, *ecdsa_tv.signature_private_key),
              IsOk());
  EXPECT_THAT(ConfigurationImpl::GetPrimitiveFromKey<PublicKeyVerify>(
                  config, ecdsa_tv.signature_private_key->GetPublicKey()),
              IsOk());
  EXPECT_THAT(ConfigurationImpl::GetPrimitiveFromKey<PublicKeySign>(
                  config, *ed25519_tv.signature_private_key),
              StatusIs(absl::StatusCode::kInternal));
  EXPECT_THAT(ConfigurationImpl::GetPrimitiveFromKey<PublicKeyVerify>(
                  config, ed25519_tv.signature_private_key->GetPublicKey()),
              StatusIs(absl::StatusCode::kInternal));
}

TEST(SignatureConfig2026Test,
     GetEcdsaPrimitiveFromKeyWithFipsRestrictionFailsWithoutBoringCrypto) {
  if (IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Only applies when BoringCrypto is not enabled";
  }
  Configuration config;
  ASSERT_THAT(AddSignature2026(config), IsOk());
  const SignatureTestVector& ecdsa_tv = GetEcdsaTestVector(
      EcdsaParameters::CurveType::kNistP256, EcdsaParameters::HashType::kSha256,
      EcdsaParameters::SignatureEncoding::kIeeeP1363,
      EcdsaParameters::Variant::kTink);

  ScopedFipsRestriction fips_restriction;
  EXPECT_THAT(ConfigurationImpl::GetPrimitiveFromKey<PublicKeySign>(
                  config, *ecdsa_tv.signature_private_key),
              StatusIs(absl::StatusCode::kInternal));
  EXPECT_THAT(ConfigurationImpl::GetPrimitiveFromKey<PublicKeyVerify>(
                  config, ecdsa_tv.signature_private_key->GetPublicKey()),
              StatusIs(absl::StatusCode::kInternal));
}
}  // namespace
}  // namespace internal
}  // namespace tink
}  // namespace crypto
