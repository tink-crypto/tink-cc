// Copyright 2018 Google LLC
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

#include "tink/signature/rsa_ssa_pss_sign_key_manager.h"

#include <memory>
#include <string>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/container/flat_hash_set.h"
#include "absl/log/absl_check.h"
#include "absl/status/status.h"
#include "absl/status/status_macros.h"
#include "absl/status/status_matchers.h"
#include "absl/status/statusor.h"
#include "absl/strings/str_cat.h"
#include "openssl/bn.h"
#include "openssl/rsa.h"
#include "tink/configuration.h"
#include "tink/insecure_secret_key_access.h"
#include "tink/internal/bn_util.h"
#include "tink/internal/configuration_impl.h"
#include "tink/internal/key_gen_configuration_impl.h"
#include "tink/internal/serialization_registry.h"
#include "tink/internal/ssl_unique_ptr.h"
#include "tink/key_gen_configuration.h"
#include "tink/key_status.h"
#include "tink/keyset_handle.h"
#include "tink/partial_key_access.h"
#include "tink/public_key_sign.h"
#include "tink/public_key_verify.h"
#include "tink/rtti.h"
#include "tink/signature/internal/rsa_ssa_pss_proto_serialization_impl.h"
#include "tink/signature/internal/rsa_ssa_pss_verify_boringssl.h"
#include "tink/signature/internal/testing/rsa_ssa_pss_test_vectors.h"
#include "tink/signature/internal/testing/signature_test_vector.h"
#include "tink/signature/public_key_sign_wrapper.h"
#include "tink/signature/public_key_verify_wrapper.h"
#include "tink/signature/rsa_ssa_pss_parameters.h"
#include "tink/signature/rsa_ssa_pss_private_key.h"
#include "tink/signature/rsa_ssa_pss_proto_serialization.h"
#include "tink/signature/rsa_ssa_pss_public_key.h"
#include "tink/signature/rsa_ssa_pss_verify_key_manager.h"
#include "proto/common.pb.h"
#include "proto/rsa_ssa_pss.pb.h"
#include "proto/tink.pb.h"

namespace crypto {
namespace tink {
namespace {

using ::absl_testing::IsOk;
using ::absl_testing::StatusIs;
using ::google::crypto::tink::HashType;
using ::google::crypto::tink::KeyData;
using ::google::crypto::tink::RsaSsaPssKeyFormat;
using RsaSsaPssPrivateKeyProto = ::google::crypto::tink::RsaSsaPssPrivateKey;
using RsaSsaPssPublicKeyProto = ::google::crypto::tink::RsaSsaPssPublicKey;
using ::testing::Eq;
using ::testing::Gt;
using ::testing::Not;
using ::testing::NotNull;
using ::testing::SizeIs;

TEST(RsaSsaPssSignKeyManagerTest, Basic) {
  EXPECT_THAT(RsaSsaPssSignKeyManager().get_version(), Eq(0));
  EXPECT_THAT(RsaSsaPssSignKeyManager().key_material_type(),
              Eq(KeyData::ASYMMETRIC_PRIVATE));
  EXPECT_THAT(RsaSsaPssSignKeyManager().get_key_type(),
              Eq("type.googleapis.com/google.crypto.tink.RsaSsaPssPrivateKey"));
}

RsaSsaPssKeyFormat CreateKeyFormat(HashType sig_hash, HashType mgf1_hash,
                                   int salt_length, int modulus_size_in_bits,
                                   int public_exponent) {
  RsaSsaPssKeyFormat key_format;
  auto params = key_format.mutable_params();
  params->set_sig_hash(sig_hash);
  params->set_mgf1_hash(mgf1_hash);
  params->set_salt_length(salt_length);
  key_format.set_modulus_size_in_bits(modulus_size_in_bits);

  internal::SslUniquePtr<BIGNUM> e(BN_new());
  BN_set_word(e.get(), public_exponent);
  absl::StatusOr<std::string> e_str =
      internal::BignumToString(e.get(), BN_num_bytes(e.get()));
  ABSL_CHECK_OK(e_str);
  key_format.set_public_exponent(*e_str);

  return key_format;
}

RsaSsaPssKeyFormat ValidKeyFormat() {
  return CreateKeyFormat(HashType::SHA256, HashType::SHA256, 32, 3072, RSA_F4);
}

TEST(RsaSsaPssSignKeyManagerTest, ValidateKeyFormat) {
  EXPECT_THAT(RsaSsaPssSignKeyManager().ValidateKeyFormat(ValidKeyFormat()),
              IsOk());
}

TEST(RsaSsaPssSignKeyManagerTest, ValidateKeyFormatSha512Allowed) {
  RsaSsaPssKeyFormat key_format = ValidKeyFormat();
  key_format.mutable_params()->set_sig_hash(HashType::SHA512);
  key_format.mutable_params()->set_mgf1_hash(HashType::SHA512);
  EXPECT_THAT(RsaSsaPssSignKeyManager().ValidateKeyFormat(ValidKeyFormat()),
              IsOk());
}

TEST(RsaSsaPssSignKeyManagerTest, ValidateKeyFormatSha1Disallowed) {
  RsaSsaPssKeyFormat key_format = ValidKeyFormat();
  key_format.mutable_params()->set_sig_hash(HashType::SHA1);
  EXPECT_THAT(RsaSsaPssSignKeyManager().ValidateKeyFormat(key_format),
              Not(IsOk()));
}

TEST(RsaSsaPssSignKeyManagerTest, ValidateKeyFormatSmallModulusDisallowed) {
  RsaSsaPssKeyFormat key_format = ValidKeyFormat();
  key_format.set_modulus_size_in_bits(512);
  EXPECT_THAT(RsaSsaPssSignKeyManager().ValidateKeyFormat(key_format),
              Not(IsOk()));
}

TEST(RsaSsaPssSignKeyManagerTest, ValidateKeyFormatHashMismatchDisallowed) {
  RsaSsaPssKeyFormat key_format = ValidKeyFormat();
  key_format.mutable_params()->set_sig_hash(HashType::SHA512);
  key_format.mutable_params()->set_mgf1_hash(HashType::SHA256);
  EXPECT_THAT(RsaSsaPssSignKeyManager().ValidateKeyFormat(key_format),
              Not(IsOk()));
}

TEST(RsaSsaPssSignKeyManagerTest, ValidateKeyFormatHashMismatchDisallowed2) {
  RsaSsaPssKeyFormat key_format = ValidKeyFormat();
  key_format.mutable_params()->set_sig_hash(HashType::SHA256);
  key_format.mutable_params()->set_mgf1_hash(HashType::SHA512);
  EXPECT_THAT(RsaSsaPssSignKeyManager().ValidateKeyFormat(key_format),
              Not(IsOk()));
}

TEST(RsaSsaPssSignKeyManagerTest, ValidateKeyFormatUnkownHashDisallowed) {
  RsaSsaPssKeyFormat key_format = ValidKeyFormat();
  key_format.mutable_params()->set_sig_hash(HashType::UNKNOWN_HASH);
  key_format.mutable_params()->set_mgf1_hash(HashType::UNKNOWN_HASH);
  EXPECT_THAT(RsaSsaPssSignKeyManager().ValidateKeyFormat(key_format),
              Not(IsOk()));
}

// Runs several sanity checks, checking if a given private key fits a format.
void CheckNewKey(const RsaSsaPssPrivateKeyProto& private_key,
                 const RsaSsaPssKeyFormat& key_format) {
  RsaSsaPssPublicKeyProto public_key = private_key.public_key();

  EXPECT_THAT(private_key.version(), Eq(0));
  EXPECT_THAT(private_key.version(), Eq(public_key.version()));
  EXPECT_THAT(public_key.n().length(), Gt(0));
  EXPECT_THAT(public_key.e().length(), Gt(0));
  EXPECT_THAT(public_key.params().sig_hash(),
              Eq(key_format.params().sig_hash()));
  EXPECT_THAT(public_key.params().mgf1_hash(),
              Eq(key_format.params().mgf1_hash()));
  EXPECT_THAT(public_key.params().salt_length(),
              Eq(key_format.params().salt_length()));

  EXPECT_THAT(key_format.public_exponent(), Eq(public_key.e()));

  absl::StatusOr<internal::SslUniquePtr<BIGNUM>> n =
      internal::StringToBignum(public_key.n());
  ASSERT_THAT(n, IsOk());
  absl::StatusOr<internal::SslUniquePtr<BIGNUM>> d =
      internal::StringToBignum(private_key.d());
  ASSERT_THAT(d, IsOk());
  absl::StatusOr<internal::SslUniquePtr<BIGNUM>> p =
      internal::StringToBignum(private_key.p());
  ASSERT_THAT(p, IsOk());
  absl::StatusOr<internal::SslUniquePtr<BIGNUM>> q =
      internal::StringToBignum(private_key.q());
  ASSERT_THAT(q, IsOk());
  absl::StatusOr<internal::SslUniquePtr<BIGNUM>> dp =
      internal::StringToBignum(private_key.dp());
  ASSERT_THAT(dp, IsOk());
  absl::StatusOr<internal::SslUniquePtr<BIGNUM>> dq =
      internal::StringToBignum(private_key.dq());
  ASSERT_THAT(dq, IsOk());

  internal::SslUniquePtr<BN_CTX> ctx(BN_CTX_new());

  // Check n = p * q.
  auto n_calc = internal::SslUniquePtr<BIGNUM>(BN_new());
  EXPECT_TRUE(BN_mul(n_calc.get(), p->get(), q->get(), ctx.get()));
  EXPECT_EQ(BN_cmp(n_calc.get(), n->get()), 0);

  // Check n size >= modulus_size_in_bits bit.
  EXPECT_GE(BN_num_bits(n->get()), key_format.modulus_size_in_bits());

  // dp = d mod (p - 1)
  auto pm1 = internal::SslUniquePtr<BIGNUM>(BN_dup(p->get()));
  EXPECT_TRUE(BN_sub_word(pm1.get(), 1));
  auto dp_calc = internal::SslUniquePtr<BIGNUM>(BN_new());
  EXPECT_TRUE(BN_mod(dp_calc.get(), d->get(), pm1.get(), ctx.get()));
  EXPECT_EQ(BN_cmp(dp_calc.get(), dp->get()), 0);

  // dq = d mod (q - 1)
  auto qm1 = internal::SslUniquePtr<BIGNUM>(BN_dup(q->get()));
  EXPECT_TRUE(BN_sub_word(qm1.get(), 1));
  auto dq_calc = internal::SslUniquePtr<BIGNUM>(BN_new());
  EXPECT_TRUE(BN_mod(dq_calc.get(), d->get(), qm1.get(), ctx.get()));
  EXPECT_EQ(BN_cmp(dq_calc.get(), dq->get()), 0);
}

TEST(RsaSsaPssSignKeyManagerTest, CreateKey) {
  RsaSsaPssKeyFormat key_format = ValidKeyFormat();
  absl::StatusOr<RsaSsaPssPrivateKeyProto> private_key_or =
      RsaSsaPssSignKeyManager().CreateKey(key_format);
  ASSERT_THAT(private_key_or, IsOk());
  CheckNewKey(private_key_or.value(), key_format);
}

TEST(RsaSsaPssSignKeyManagerTest, CreateKeySmallKey) {
  RsaSsaPssKeyFormat key_format =
      CreateKeyFormat(HashType::SHA256, HashType::SHA256, 32, 3072, RSA_F4);

  absl::StatusOr<RsaSsaPssPrivateKeyProto> private_key_or =
      RsaSsaPssSignKeyManager().CreateKey(key_format);
  ASSERT_THAT(private_key_or, IsOk());
  CheckNewKey(private_key_or.value(), key_format);
}

TEST(RsaSsaPssSignKeyManagerTest, CreateKeyLargeKey) {
  RsaSsaPssKeyFormat key_format =
      CreateKeyFormat(HashType::SHA512, HashType::SHA512, 64, 4096, RSA_F4);

  absl::StatusOr<RsaSsaPssPrivateKeyProto> private_key_or =
      RsaSsaPssSignKeyManager().CreateKey(key_format);
  ASSERT_THAT(private_key_or, IsOk());
  CheckNewKey(private_key_or.value(), key_format);
}

TEST(RsaSsaPssSignKeyManagerTest, CreateKeyValid) {
  absl::StatusOr<RsaSsaPssPrivateKeyProto> key_or =
      RsaSsaPssSignKeyManager().CreateKey(ValidKeyFormat());
  ASSERT_THAT(key_or, IsOk());
  EXPECT_THAT(RsaSsaPssSignKeyManager().ValidateKey(key_or.value()), IsOk());
}

// Check that in a bunch of CreateKey calls all generated primes are distinct.
TEST(RsaSsaPssSignKeyManagerTest, CreateKeyAlwaysNewRsaPair) {
  absl::flat_hash_set<std::string> keys;
  // This test takes about a second per key.
  int num_generated_keys = 5;
  for (int i = 0; i < num_generated_keys; ++i) {
    absl::StatusOr<RsaSsaPssPrivateKeyProto> key_or =
        RsaSsaPssSignKeyManager().CreateKey(ValidKeyFormat());
    ASSERT_THAT(key_or, IsOk());
    keys.insert(key_or.value().p());
    keys.insert(key_or.value().q());
  }
  EXPECT_THAT(keys, SizeIs(2 * num_generated_keys));
}

HashType ToProtoHashType(RsaSsaPssParameters::HashType hash_type) {
  switch (hash_type) {
    case RsaSsaPssParameters::HashType::kSha256:
      return HashType::SHA256;
    case RsaSsaPssParameters::HashType::kSha384:
      return HashType::SHA384;
    case RsaSsaPssParameters::HashType::kSha512:
      return HashType::SHA512;
    default:
      return HashType::UNKNOWN_HASH;
  }
}

RsaSsaPssPrivateKeyProto ToRsaSsaPssPrivateKeyProto(
    const internal::SignatureTestVector& test_vector) {
  const RsaSsaPssPrivateKey* private_key_ptr =
      DynamicCast<const RsaSsaPssPrivateKey*>(
          test_vector.signature_private_key.get());
  ABSL_CHECK(private_key_ptr != nullptr);
  const RsaSsaPssPrivateKey& private_key = *private_key_ptr;
  const RsaSsaPssPublicKey& public_key = private_key.GetPublicKey();
  RsaSsaPssPrivateKeyProto proto;
  proto.set_version(0);
  proto.set_d(std::string(private_key.GetPrivateExponentData().GetSecret(
      InsecureSecretKeyAccess::Get())));
  proto.set_p(std::string(private_key.GetPrimePData(GetPartialKeyAccess())
                              .GetSecret(InsecureSecretKeyAccess::Get())));
  proto.set_q(std::string(private_key.GetPrimeQData(GetPartialKeyAccess())
                              .GetSecret(InsecureSecretKeyAccess::Get())));
  proto.set_dp(std::string(private_key.GetPrimeExponentPData().GetSecret(
      InsecureSecretKeyAccess::Get())));
  proto.set_dq(std::string(private_key.GetPrimeExponentQData().GetSecret(
      InsecureSecretKeyAccess::Get())));
  proto.set_crt(std::string(private_key.GetCrtCoefficientData().GetSecret(
      InsecureSecretKeyAccess::Get())));
  RsaSsaPssPublicKeyProto* public_proto = proto.mutable_public_key();
  public_proto->set_version(0);
  public_proto->set_n(
      std::string(public_key.GetModulus(GetPartialKeyAccess()).GetValue()));
  public_proto->set_e(
      std::string(public_key.GetParameters().GetPublicExponent().GetValue()));
  public_proto->mutable_params()->set_sig_hash(
      ToProtoHashType(public_key.GetParameters().GetSigHashType()));
  public_proto->mutable_params()->set_mgf1_hash(
      ToProtoHashType(public_key.GetParameters().GetMgf1HashType()));
  public_proto->mutable_params()->set_salt_length(
      public_key.GetParameters().GetSaltLengthInBytes());
  return proto;
}

TEST(RsaSsaPssSignKeyManagerTest, GetPublicKey) {
  RsaSsaPssPrivateKeyProto key =
      ToRsaSsaPssPrivateKeyProto(internal::Create3072BitTestVector());
  absl::StatusOr<RsaSsaPssPublicKeyProto> public_key_or =
      RsaSsaPssSignKeyManager().GetPublicKey(key);
  ASSERT_THAT(public_key_or, IsOk());
  EXPECT_THAT(public_key_or.value().version(), Eq(key.public_key().version()));
  EXPECT_THAT(public_key_or.value().n(), Eq(key.public_key().n()));
  EXPECT_THAT(public_key_or.value().e(), Eq(key.public_key().e()));
}

TEST(RsaSsaPssSignKeyManagerTest, Create) {
  const internal::SignatureTestVector& test_vector =
      internal::Create3072BitTestVector();
  RsaSsaPssPrivateKeyProto key = ToRsaSsaPssPrivateKeyProto(test_vector);

  absl::StatusOr<std::unique_ptr<PublicKeySign>> signer_or =
      RsaSsaPssSignKeyManager().GetPrimitive<PublicKeySign>(key);
  ASSERT_THAT(signer_or, IsOk());

  const auto* private_key = DynamicCast<const RsaSsaPssPrivateKey*>(
      test_vector.signature_private_key.get());
  ASSERT_THAT(private_key, NotNull());
  absl::StatusOr<std::unique_ptr<PublicKeyVerify>> direct_verifier_or =
      internal::NewRsaSsaPssVerifyBoringSsl(private_key->GetPublicKey());

  ASSERT_THAT(direct_verifier_or, IsOk());

  std::string message = "Some message";
  absl::StatusOr<std::string> signature = (*signer_or)->Sign(message);
  ASSERT_THAT(signature, IsOk());
  EXPECT_THAT((*direct_verifier_or)->Verify(*signature, message), IsOk());
}

TEST(RsaSsaPssSignKeyManagerTest, CreateWrongKey) {
  RsaSsaPssPrivateKeyProto key =
      ToRsaSsaPssPrivateKeyProto(internal::Create3072BitTestVector());
  absl::StatusOr<std::unique_ptr<PublicKeySign>> signer_or =
      RsaSsaPssSignKeyManager().GetPrimitive<PublicKeySign>(key);
  ASSERT_THAT(signer_or, IsOk());

  const internal::SignatureTestVector& second_test_vector =
      internal::CreateWycheproof3072BitTestVector();
  const auto* second_private_key = DynamicCast<const RsaSsaPssPrivateKey*>(
      second_test_vector.signature_private_key.get());
  ASSERT_THAT(second_private_key, NotNull());
  absl::StatusOr<std::unique_ptr<PublicKeyVerify>> direct_verifier_or =
      internal::NewRsaSsaPssVerifyBoringSsl(
          second_private_key->GetPublicKey());

  ASSERT_THAT(direct_verifier_or, IsOk());

  std::string message = "Some message";
  absl::StatusOr<std::string> signature = (*signer_or)->Sign(message);
  ASSERT_THAT(signature, IsOk());
  EXPECT_THAT((*direct_verifier_or)->Verify(*signature, message), Not(IsOk()));
}

// Adds to `config` only what the test vector tests below need.
absl::Status AddRsaSsaPss(Configuration& config) {
  absl::Status status = internal::ConfigurationImpl::AddPrimitiveWrapper(
      std::make_unique<PublicKeySignWrapper>(), config);
  if (!status.ok()) {
    return status;
  }
  status = internal::ConfigurationImpl::AddPrimitiveWrapper(
      std::make_unique<PublicKeyVerifyWrapper>(), config);
  if (!status.ok()) {
    return status;
  }
  status = internal::ConfigurationImpl::AddAsymmetricKeyManagers(
      std::make_unique<RsaSsaPssSignKeyManager>(),
      std::make_unique<RsaSsaPssVerifyKeyManager>(), config);
  if (!status.ok()) {
    return status;
  }
  return RegisterRsaSsaPssProtoSerialization();
}

// Adds to `config` only what the test vector tests below need.
absl::Status AddRsaSsaPssKeyGen(KeyGenConfiguration& config) {
  ABSL_ASSIGN_OR_RETURN(
      internal::SerializationRegistry * serialization_registry,
      internal::KeyGenConfigurationImpl::GetSerializationRegistry(config));
  ABSL_RETURN_IF_ERROR(
      internal::RegisterRsaSsaPssProtoSerializationWithRegistry(
          *serialization_registry));
  return RegisterRsaSsaPssProtoSerialization();
}

using RsaSsaPssSignKeyManagerTestVectorTest =
    testing::TestWithParam<internal::SignatureTestVector>;

// RsaSsaPss is probabilistic -- we can only verify the signature in the test
// vector.
TEST_P(RsaSsaPssSignKeyManagerTestVectorTest, VerifySignatureInTestVector) {
  Configuration config;
  ASSERT_THAT(AddRsaSsaPss(config), IsOk());
  KeyGenConfiguration key_gen_config;
  ASSERT_THAT(AddRsaSsaPssKeyGen(key_gen_config), IsOk());
  const internal::SignatureTestVector& param = GetParam();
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
}

TEST_P(RsaSsaPssSignKeyManagerTestVectorTest,
       VerifySignatureInTestVectorFailsOnWrongMessage) {
  Configuration config;
  ASSERT_THAT(AddRsaSsaPss(config), IsOk());
  KeyGenConfiguration key_gen_config;
  ASSERT_THAT(AddRsaSsaPssKeyGen(key_gen_config), IsOk());
  const internal::SignatureTestVector& param = GetParam();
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
  EXPECT_THAT(
      (*verifier)->Verify(param.signature, absl::StrCat(param.message, "x")),
      Not(IsOk()));
}

TEST_P(RsaSsaPssSignKeyManagerTestVectorTest, VerifyFreshSignature) {
  Configuration config;
  ASSERT_THAT(AddRsaSsaPss(config), IsOk());
  KeyGenConfiguration key_gen_config;
  ASSERT_THAT(AddRsaSsaPssKeyGen(key_gen_config), IsOk());
  const internal::SignatureTestVector& param = GetParam();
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

  absl::StatusOr<std::unique_ptr<KeysetHandle>> public_handle =
      handle->GetPublicKeysetHandle(key_gen_config);
  ASSERT_THAT(public_handle, IsOk());
  absl::StatusOr<std::unique_ptr<PublicKeyVerify>> verifier =
      (*public_handle)->GetPrimitive<PublicKeyVerify>(config);
  ASSERT_THAT(verifier, IsOk());
  EXPECT_THAT((*verifier)->Verify(*signature, param.message), IsOk());
}

INSTANTIATE_TEST_SUITE_P(
    RsaSsaPssSignKeyManagerTestVectorTest,
    RsaSsaPssSignKeyManagerTestVectorTest,
    testing::ValuesIn(internal::CreateRsaSsaPssTestVectors()));

TEST(RsaSsaPssSignKeyManagerTest, CreateFailsWithEmptyKey) {
  EXPECT_THAT(RsaSsaPssSignKeyManager().GetPrimitive<PublicKeySign>(
                  RsaSsaPssPrivateKeyProto()),
              Not(IsOk()));
}

TEST(RsaSsaPssSignKeyManagerTest, CreateFailsWithUnknownHash) {
  RsaSsaPssPrivateKeyProto key =
      ToRsaSsaPssPrivateKeyProto(internal::Create3072BitTestVector());
  key.mutable_public_key()->mutable_params()->set_sig_hash(
      HashType::UNKNOWN_HASH);
  key.mutable_public_key()->mutable_params()->set_mgf1_hash(
      HashType::UNKNOWN_HASH);
  EXPECT_THAT(RsaSsaPssSignKeyManager().GetPrimitive<PublicKeySign>(key),
              Not(IsOk()));
}

TEST(RsaSsaPssSignKeyManagerTest, CreateFailsWithNegativeSaltLength) {
  RsaSsaPssPrivateKeyProto key =
      ToRsaSsaPssPrivateKeyProto(internal::Create3072BitTestVector());
  key.mutable_public_key()->mutable_params()->set_salt_length(-1);
  EXPECT_THAT(RsaSsaPssSignKeyManager().GetPrimitive<PublicKeySign>(key),
              Not(IsOk()));
}

TEST(RsaSsaPssSignKeyManagerTest, CreateFailsWithCorruptedCrtParams) {
  RsaSsaPssPrivateKeyProto key =
      ToRsaSsaPssPrivateKeyProto(internal::Create3072BitTestVector());
  (*key.mutable_crt())[0] ^= 1;
  EXPECT_THAT(RsaSsaPssSignKeyManager().GetPrimitive<PublicKeySign>(key),
              Not(IsOk()));
}

TEST(RsaSsaPssSignKeyManagerTest,
     CreateFailsWhenSaltLengthExceedsModulusCapacity) {
  RsaSsaPssPrivateKeyProto key =
      ToRsaSsaPssPrivateKeyProto(internal::Create2048BitTestVector());
  key.mutable_public_key()->mutable_params()->set_salt_length(256);
  EXPECT_THAT(RsaSsaPssSignKeyManager().GetPrimitive<PublicKeySign>(key),
              StatusIs(absl::StatusCode::kInternal));
}

TEST(RsaSsaPssSignKeyManagerTest, CreateAcceptsInputsWithLeadingZeros) {
  RsaSsaPssPrivateKeyProto key =
      ToRsaSsaPssPrivateKeyProto(internal::Create3072BitTestVector());
  const std::string zero_byte(1, '\0');
  key.set_d(absl::StrCat(zero_byte, key.d()));
  key.set_p(absl::StrCat(zero_byte, key.p()));
  key.set_q(absl::StrCat(zero_byte, key.q()));
  key.set_dp(absl::StrCat(zero_byte, key.dp()));
  key.set_dq(absl::StrCat(zero_byte, key.dq()));
  key.set_crt(absl::StrCat(zero_byte, key.crt()));
  key.mutable_public_key()->set_n(
      absl::StrCat(zero_byte, key.public_key().n()));
  key.mutable_public_key()->set_e(
      absl::StrCat(zero_byte, key.public_key().e()));

  absl::StatusOr<std::unique_ptr<PublicKeySign>> signer =
      RsaSsaPssSignKeyManager().GetPrimitive<PublicKeySign>(key);
  ASSERT_THAT(signer, IsOk());
  absl::StatusOr<std::unique_ptr<PublicKeyVerify>> verifier =
      RsaSsaPssVerifyKeyManager().GetPrimitive<PublicKeyVerify>(
          key.public_key());
  ASSERT_THAT(verifier, IsOk());

  absl::StatusOr<std::string> signature = (*signer)->Sign("Some message");
  ASSERT_THAT(signature, IsOk());
  EXPECT_THAT((*verifier)->Verify(*signature, "Some message"), IsOk());
}

}  // namespace
}  // namespace tink
}  // namespace crypto
