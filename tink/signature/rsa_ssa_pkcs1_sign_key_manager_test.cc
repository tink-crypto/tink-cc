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

#include "tink/signature/rsa_ssa_pkcs1_sign_key_manager.h"

#include <memory>
#include <string>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/container/flat_hash_set.h"
#include "absl/log/absl_check.h"
#include "absl/status/status.h"
#include "absl/status/status_matchers.h"
#include "absl/status/statusor.h"
#include "openssl/bn.h"
#include "openssl/rsa.h"
#include "tink/config/global_registry.h"
#include "tink/insecure_secret_key_access.h"
#include "tink/internal/bn_util.h"
#include "tink/internal/rsa_util.h"
#include "tink/internal/ssl_unique_ptr.h"
#include "tink/key_status.h"
#include "tink/keyset_handle.h"
#include "tink/partial_key_access.h"
#include "tink/public_key_sign.h"
#include "tink/public_key_verify.h"
#include "tink/rtti.h"
#include "tink/signature/internal/rsa_ssa_pkcs1_verify_boringssl.h"
#include "tink/signature/internal/testing/rsa_ssa_pkcs1_test_vectors.h"
#include "tink/signature/internal/testing/signature_test_vector.h"
#include "tink/signature/rsa_ssa_pkcs1_parameters.h"
#include "tink/signature/rsa_ssa_pkcs1_private_key.h"
#include "tink/signature/rsa_ssa_pkcs1_public_key.h"
#include "tink/signature/signature_config.h"
#include "tink/subtle/common_enums.h"
#include "proto/common.pb.h"
#include "proto/rsa_ssa_pkcs1.pb.h"
#include "proto/tink.pb.h"

namespace crypto {
namespace tink {
namespace {

using ::absl_testing::IsOk;
using ::absl_testing::StatusIs;
using ::google::crypto::tink::HashType;
using ::google::crypto::tink::KeyData;
using ::google::crypto::tink::RsaSsaPkcs1KeyFormat;
using RsaSsaPkcs1PrivateKeyProto =
    ::google::crypto::tink::RsaSsaPkcs1PrivateKey;
using RsaSsaPkcs1PublicKeyProto = ::google::crypto::tink::RsaSsaPkcs1PublicKey;
using ::testing::Eq;
using ::testing::Not;
using ::testing::SizeIs;

TEST(RsaSsaPkcsSignKeyManagerTest, Basic) {
  EXPECT_THAT(RsaSsaPkcs1SignKeyManager().get_version(), Eq(0));
  EXPECT_THAT(RsaSsaPkcs1SignKeyManager().key_material_type(),
              Eq(KeyData::ASYMMETRIC_PRIVATE));
  EXPECT_THAT(
      RsaSsaPkcs1SignKeyManager().get_key_type(),
      Eq("type.googleapis.com/google.crypto.tink.RsaSsaPkcs1PrivateKey"));
}

RsaSsaPkcs1KeyFormat CreateKeyFormat(HashType hash_type,
                                     int modulus_size_in_bits,
                                     int public_exponent) {
  RsaSsaPkcs1KeyFormat key_format;
  auto params = key_format.mutable_params();
  params->set_hash_type(hash_type);
  key_format.set_modulus_size_in_bits(modulus_size_in_bits);
  internal::SslUniquePtr<BIGNUM> e(BN_new());
  BN_set_word(e.get(), public_exponent);
  key_format.set_public_exponent(
      internal::BignumToString(e.get(), BN_num_bytes(e.get())).value());
  return key_format;
}

RsaSsaPkcs1KeyFormat ValidKeyFormat() {
  return CreateKeyFormat(HashType::SHA256, 3072, RSA_F4);
}

TEST(RsaSsaPkcs1SignKeyManagerTest, ValidateKeyFormat) {
  EXPECT_THAT(RsaSsaPkcs1SignKeyManager().ValidateKeyFormat(ValidKeyFormat()),
              IsOk());
}

TEST(RsaSsaPkcs1SignKeyManagerTest, ValidateKeyFormatSha384Allowed) {
  RsaSsaPkcs1KeyFormat key_format = ValidKeyFormat();
  key_format.mutable_params()->set_hash_type(HashType::SHA384);
  EXPECT_THAT(RsaSsaPkcs1SignKeyManager().ValidateKeyFormat(key_format),
              IsOk());
}

TEST(RsaSsaPkcs1SignKeyManagerTest, ValidateKeyFormatSha512Allowed) {
  RsaSsaPkcs1KeyFormat key_format = ValidKeyFormat();
  key_format.mutable_params()->set_hash_type(HashType::SHA512);
  EXPECT_THAT(RsaSsaPkcs1SignKeyManager().ValidateKeyFormat(key_format),
              IsOk());
}

TEST(RsaSsaPkcs1SignKeyManagerTest, ValidateKeyFormatSha1Disallowed) {
  RsaSsaPkcs1KeyFormat key_format = ValidKeyFormat();
  key_format.mutable_params()->set_hash_type(HashType::SHA1);
  EXPECT_THAT(RsaSsaPkcs1SignKeyManager().ValidateKeyFormat(key_format),
              Not(IsOk()));
}

TEST(RsaSsaPkcs1SignKeyManagerTest, ValidateKeyFormatUnkownHashDisallowed) {
  RsaSsaPkcs1KeyFormat key_format = ValidKeyFormat();
  key_format.mutable_params()->set_hash_type(HashType::UNKNOWN_HASH);
  EXPECT_THAT(RsaSsaPkcs1SignKeyManager().ValidateKeyFormat(key_format),
              Not(IsOk()));
}

TEST(RsaSsaPkcs1SignKeyManagerTest, ValidateKeyFormatSmallModulusDisallowed) {
  RsaSsaPkcs1KeyFormat key_format = ValidKeyFormat();
  key_format.set_modulus_size_in_bits(2047);
  EXPECT_THAT(RsaSsaPkcs1SignKeyManager().ValidateKeyFormat(key_format),
              Not(IsOk()));
}

// Checks whether given key is compatible with the given format.
void CheckNewKey(const RsaSsaPkcs1PrivateKeyProto& private_key,
                 const RsaSsaPkcs1KeyFormat& key_format) {
  RsaSsaPkcs1SignKeyManager key_manager;
  RsaSsaPkcs1PublicKeyProto public_key = private_key.public_key();
  EXPECT_EQ(0, private_key.version());
  EXPECT_TRUE(private_key.has_public_key());
  EXPECT_EQ(0, public_key.version());
  EXPECT_GT(public_key.n().length(), 0);
  EXPECT_GT(public_key.e().length(), 0);
  EXPECT_EQ(public_key.params().SerializeAsString(),
            key_format.params().SerializeAsString());
  EXPECT_EQ(key_format.public_exponent(), public_key.e());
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

TEST(RsaSsaPkcs1SignKeyManagerTest, CreateKey) {
  RsaSsaPkcs1KeyFormat key_format =
      CreateKeyFormat(HashType::SHA256, 3072, RSA_F4);
  absl::StatusOr<RsaSsaPkcs1PrivateKeyProto> private_key_or =
      RsaSsaPkcs1SignKeyManager().CreateKey(key_format);
  ASSERT_THAT(private_key_or, IsOk());
  CheckNewKey(private_key_or.value(), key_format);
}

TEST(RsaSsaPkcs1SignKeyManagerTest, CreateKeySmallKey) {
  RsaSsaPkcs1KeyFormat key_format =
      CreateKeyFormat(HashType::SHA256, 2048, RSA_F4);

  absl::StatusOr<RsaSsaPkcs1PrivateKeyProto> private_key_or =
      RsaSsaPkcs1SignKeyManager().CreateKey(key_format);
  ASSERT_THAT(private_key_or, IsOk());
  CheckNewKey(private_key_or.value(), key_format);
}

TEST(RsaSsaPkcs1SignKeyManagerTest, CreateKeyLargeKey) {
  RsaSsaPkcs1KeyFormat key_format =
      CreateKeyFormat(HashType::SHA512, 4096, RSA_F4);

  absl::StatusOr<RsaSsaPkcs1PrivateKeyProto> private_key_or =
      RsaSsaPkcs1SignKeyManager().CreateKey(key_format);
  ASSERT_THAT(private_key_or, IsOk());
  CheckNewKey(private_key_or.value(), key_format);
}

TEST(RsaSsaPkcs1SignKeyManagerTest, CreateKeyValid) {
  absl::StatusOr<RsaSsaPkcs1PrivateKeyProto> key_or =
      RsaSsaPkcs1SignKeyManager().CreateKey(ValidKeyFormat());
  ASSERT_THAT(key_or, IsOk());
  EXPECT_THAT(RsaSsaPkcs1SignKeyManager().ValidateKey(key_or.value()), IsOk());
}

// Check that in a bunch of CreateKey calls all generated primes are distinct.
TEST(RsaSsaPkcs1SignKeyManagerTest, CreateKeyAlwaysNewRsaPair) {
  absl::flat_hash_set<std::string> keys;
  // This test takes about a second per key.
  int num_generated_keys = 5;
  for (int i = 0; i < num_generated_keys; ++i) {
    absl::StatusOr<RsaSsaPkcs1PrivateKeyProto> key_or =
        RsaSsaPkcs1SignKeyManager().CreateKey(ValidKeyFormat());
    ASSERT_THAT(key_or, IsOk());
    keys.insert(key_or.value().p());
    keys.insert(key_or.value().q());
  }
  EXPECT_THAT(keys, SizeIs(2 * num_generated_keys));
}

HashType ToProtoHashType(RsaSsaPkcs1Parameters::HashType hash_type) {
  switch (hash_type) {
    case RsaSsaPkcs1Parameters::HashType::kSha256:
      return HashType::SHA256;
    case RsaSsaPkcs1Parameters::HashType::kSha384:
      return HashType::SHA384;
    case RsaSsaPkcs1Parameters::HashType::kSha512:
      return HashType::SHA512;
    default:
      return HashType::UNKNOWN_HASH;
  }
}

subtle::HashType ToSubtleHashType(HashType hash_type) {
  switch (hash_type) {
    case HashType::SHA256:
      return subtle::HashType::SHA256;
    case HashType::SHA384:
      return subtle::HashType::SHA384;
    case HashType::SHA512:
      return subtle::HashType::SHA512;
    default:
      return subtle::HashType::UNKNOWN_HASH;
  }
}

RsaSsaPkcs1PrivateKeyProto ToRsaSsaPkcs1PrivateKeyProto(
    const internal::SignatureTestVector& test_vector) {
  const RsaSsaPkcs1PrivateKey* private_key_ptr =
      DynamicCast<const RsaSsaPkcs1PrivateKey*>(
          test_vector.signature_private_key.get());
  ABSL_CHECK(private_key_ptr != nullptr);
  const RsaSsaPkcs1PrivateKey& private_key = *private_key_ptr;
  const RsaSsaPkcs1PublicKey& public_key = private_key.GetPublicKey();
  RsaSsaPkcs1PrivateKeyProto proto;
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
  RsaSsaPkcs1PublicKeyProto* public_proto = proto.mutable_public_key();
  public_proto->set_version(0);
  public_proto->set_n(
      std::string(public_key.GetModulus(GetPartialKeyAccess()).GetValue()));
  public_proto->set_e(
      std::string(public_key.GetParameters().GetPublicExponent().GetValue()));
  public_proto->mutable_params()->set_hash_type(
      ToProtoHashType(public_key.GetParameters().GetHashType()));
  return proto;
}

TEST(RsaSsaPkcs1SignKeyManagerTest, GetPublicKey) {
  RsaSsaPkcs1PrivateKeyProto key =
      ToRsaSsaPkcs1PrivateKeyProto(internal::Create3072BitsTestVector());
  absl::StatusOr<RsaSsaPkcs1PublicKeyProto> public_key_or =
      RsaSsaPkcs1SignKeyManager().GetPublicKey(key);
  ASSERT_THAT(public_key_or, IsOk());
  EXPECT_THAT(public_key_or.value().version(), Eq(key.public_key().version()));
  EXPECT_THAT(public_key_or.value().params().hash_type(),
              Eq(key.public_key().params().hash_type()));
  EXPECT_THAT(public_key_or.value().n(), Eq(key.public_key().n()));
  EXPECT_THAT(public_key_or.value().e(), Eq(key.public_key().e()));
}

TEST(RsaSsaPkcs1SignKeyManagerTest, Create) {
  RsaSsaPkcs1PrivateKeyProto key =
      ToRsaSsaPkcs1PrivateKeyProto(internal::Create3072BitsTestVector());

  absl::StatusOr<std::unique_ptr<PublicKeySign>> signer_or =
      RsaSsaPkcs1SignKeyManager().GetPrimitive<PublicKeySign>(key);
  ASSERT_THAT(signer_or, IsOk());

  internal::RsaSsaPkcs1Params params;
  params.hash_type = ToSubtleHashType(key.public_key().params().hash_type());
  absl::StatusOr<std::unique_ptr<PublicKeyVerify>> direct_verifier_or =
      internal::NewRsaSsaPkcs1VerifyBoringSsl(
          {key.public_key().n(), key.public_key().e()}, params);
  ASSERT_THAT(direct_verifier_or, IsOk());

  std::string message = "Some message";
  EXPECT_THAT(direct_verifier_or.value()->Verify(
                  signer_or.value()->Sign(message).value(), message),
              IsOk());
}

using RsaSsaPkcs1SignKeyManagerTestVectorTest =
    testing::TestWithParam<internal::SignatureTestVector>;

// RsaSsaPkcs1 is deterministic, so we can compute the signature.
TEST_P(RsaSsaPkcs1SignKeyManagerTestVectorTest, ComputeSignatureInTestVector) {
  ASSERT_THAT(SignatureConfig::Register(), IsOk());
  const internal::SignatureTestVector& param = GetParam();
  absl::StatusOr<KeysetHandle> handle =
      KeysetHandleBuilder()
          .AddEntry(KeysetHandleBuilder::Entry::CreateFromKey(
              param.signature_private_key, KeyStatus::kEnabled,
              /*is_primary=*/true))
          .Build();
  ASSERT_THAT(handle, IsOk());
  absl::StatusOr<std::unique_ptr<PublicKeySign>> signer =
      handle->GetPrimitive<PublicKeySign>(ConfigGlobalRegistry());
  ASSERT_THAT(signer, IsOk());
  absl::StatusOr<std::string> signature = (*signer)->Sign(param.message);
  ASSERT_THAT(signature, IsOk());
  EXPECT_THAT(*signature, Eq(param.signature));
}

TEST_P(RsaSsaPkcs1SignKeyManagerTestVectorTest, VerifySignatureInTestVector) {
  ASSERT_THAT(SignatureConfig::Register(), IsOk());
  const internal::SignatureTestVector& param = GetParam();
  absl::StatusOr<KeysetHandle> handle =
      KeysetHandleBuilder()
          .AddEntry(KeysetHandleBuilder::Entry::CreateFromKey(
              param.signature_private_key, KeyStatus::kEnabled,
              /*is_primary=*/true))
          .Build();
  ASSERT_THAT(handle, IsOk());
  absl::StatusOr<std::unique_ptr<KeysetHandle>> public_handle =
      handle->GetPublicKeysetHandle(KeyGenConfigGlobalRegistry());
  ASSERT_THAT(public_handle, IsOk());
  absl::StatusOr<std::unique_ptr<PublicKeyVerify>> verifier =
      (*public_handle)->GetPrimitive<PublicKeyVerify>(ConfigGlobalRegistry());
  ASSERT_THAT(verifier, IsOk());
  EXPECT_THAT((*verifier)->Verify(param.signature, param.message), IsOk());
}

INSTANTIATE_TEST_SUITE_P(
    RsaSsaPkcs1SignKeyManagerTestVectorTest,
    RsaSsaPkcs1SignKeyManagerTestVectorTest,
    testing::ValuesIn(internal::CreateRsaSsaPkcs1TestVectors()));

TEST(RsaSsaPkcs1SignKeyManagerTest, CreateFailsWithWrongVersion) {
  RsaSsaPkcs1PrivateKeyProto key =
      ToRsaSsaPkcs1PrivateKeyProto(internal::Create3072BitsTestVector());
  key.set_version(1);
  EXPECT_THAT(RsaSsaPkcs1SignKeyManager().GetPrimitive<PublicKeySign>(key),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST(RsaSsaPkcs1SignKeyManagerTest, CreateFailsWithWrongPublicKeyVersion) {
  RsaSsaPkcs1PrivateKeyProto key =
      ToRsaSsaPkcs1PrivateKeyProto(internal::Create3072BitsTestVector());
  key.mutable_public_key()->set_version(1);
  EXPECT_THAT(RsaSsaPkcs1SignKeyManager().GetPrimitive<PublicKeySign>(key),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

}  // namespace
}  // namespace tink
}  // namespace crypto
