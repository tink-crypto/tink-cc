// Copyright 2021 Google LLC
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

#include "tink/jwt/internal/raw_jwt_rsa_ssa_pss_sign_key_manager.h"

#include <memory>
#include <string>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/container/flat_hash_set.h"
#include "absl/log/absl_check.h"
#include "absl/log/absl_log.h"
#include "absl/status/status_matchers.h"
#include "absl/status/statusor.h"
#include "openssl/bn.h"
#include "openssl/rsa.h"
#include "tink/insecure_secret_key_access.h"
#include "tink/internal/bn_util.h"
#include "tink/internal/ssl_unique_ptr.h"
#include "tink/jwt/internal/testing/jwt_rsa_ssa_test_vectors.h"
#include "tink/jwt/jwt_rsa_ssa_pss_parameters.h"
#include "tink/jwt/jwt_rsa_ssa_pss_private_key.h"
#include "tink/jwt/jwt_rsa_ssa_pss_public_key.h"
#include "tink/partial_key_access.h"
#include "tink/public_key_sign.h"
#include "tink/public_key_verify.h"
#include "tink/signature/internal/rsa_ssa_pss_verify_boringssl.h"
#include "proto/jwt_rsa_ssa_pss.pb.h"
#include "proto/tink.pb.h"

namespace crypto {
namespace tink {
namespace {

using ::absl_testing::IsOk;
using ::google::crypto::tink::JwtRsaSsaPssAlgorithm;
using ::google::crypto::tink::JwtRsaSsaPssKeyFormat;
using ::google::crypto::tink::JwtRsaSsaPssPrivateKey;
using ::google::crypto::tink::JwtRsaSsaPssPublicKey;
using ::google::crypto::tink::KeyData;
using ::testing::Eq;
using ::testing::Gt;
using ::testing::Not;
using ::testing::SizeIs;
using ::testing::ValuesIn;

TEST(RawJwtRsaSsaPssSignKeyManagerTest, Basic) {
  EXPECT_THAT(RawJwtRsaSsaPssSignKeyManager().get_version(), Eq(0));
  EXPECT_THAT(RawJwtRsaSsaPssSignKeyManager().key_material_type(),
              Eq(KeyData::ASYMMETRIC_PRIVATE));
  EXPECT_THAT(
      RawJwtRsaSsaPssSignKeyManager().get_key_type(),
      Eq("type.googleapis.com/google.crypto.tink.JwtRsaSsaPssPrivateKey"));
}

JwtRsaSsaPssKeyFormat CreateKeyFormat(JwtRsaSsaPssAlgorithm algorithm,
                                      int modulus_size_in_bits,
                                      int public_exponent) {
  JwtRsaSsaPssKeyFormat key_format;
  key_format.set_algorithm(algorithm);
  key_format.set_modulus_size_in_bits(modulus_size_in_bits);

  internal::SslUniquePtr<BIGNUM> e(BN_new());
  BN_set_word(e.get(), public_exponent);
  absl::StatusOr<std::string> e_str =
      internal::BignumToString(e.get(), BN_num_bytes(e.get()));
  ABSL_CHECK_OK(e_str);
  key_format.set_public_exponent(*e_str);

  return key_format;
}

TEST(RawJwtRsaSsaPssSignKeyManagerTest, ValidatePs256KeyFormat) {
  JwtRsaSsaPssKeyFormat key_format =
      CreateKeyFormat(JwtRsaSsaPssAlgorithm::PS256, 3072, RSA_F4);
  EXPECT_THAT(RawJwtRsaSsaPssSignKeyManager().ValidateKeyFormat(key_format),
              IsOk());
}

TEST(RawJwtRsaSsaPssSignKeyManagerTest, ValidatePs512KeyFormat) {
  JwtRsaSsaPssKeyFormat key_format =
      CreateKeyFormat(JwtRsaSsaPssAlgorithm::PS512, 3072, RSA_F4);
  EXPECT_THAT(RawJwtRsaSsaPssSignKeyManager().ValidateKeyFormat(key_format),
              IsOk());
}

TEST(RawJwtRsaSsaPssSignKeyManagerTest, KeyWithSmallModulusIsInvalid) {
  JwtRsaSsaPssKeyFormat key_format =
      CreateKeyFormat(JwtRsaSsaPssAlgorithm::PS256, 512, RSA_F4);
  key_format.set_modulus_size_in_bits(512);
  EXPECT_THAT(RawJwtRsaSsaPssSignKeyManager().ValidateKeyFormat(key_format),
              Not(IsOk()));
}

TEST(RawJwtRsaSsaPssSignKeyManagerTest, ValidateKeyFormatUnkownHashDisallowed) {
  JwtRsaSsaPssKeyFormat key_format =
      CreateKeyFormat(JwtRsaSsaPssAlgorithm::PS_UNKNOWN, 3072, RSA_F4);
  EXPECT_THAT(RawJwtRsaSsaPssSignKeyManager().ValidateKeyFormat(key_format),
              Not(IsOk()));
}

// Runs several sanity checks, checking if a given private key fits a format.
void CheckNewKey(const JwtRsaSsaPssPrivateKey& private_key,
                 const JwtRsaSsaPssKeyFormat& key_format) {
  JwtRsaSsaPssPublicKey public_key = private_key.public_key();

  EXPECT_THAT(private_key.version(), Eq(0));
  EXPECT_THAT(private_key.version(), Eq(public_key.version()));
  EXPECT_THAT(public_key.n().length(), Gt(0));
  EXPECT_THAT(public_key.e().length(), Gt(0));
  EXPECT_THAT(public_key.algorithm(), Eq(key_format.algorithm()));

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

TEST(RawJwtRsaSsaPssSignKeyManagerTest, CreatePs256KeyValid) {
  JwtRsaSsaPssKeyFormat key_format =
      CreateKeyFormat(JwtRsaSsaPssAlgorithm::PS256, 2048, RSA_F4);
  absl::StatusOr<JwtRsaSsaPssPrivateKey> private_key =
      RawJwtRsaSsaPssSignKeyManager().CreateKey(key_format);
  ASSERT_THAT(private_key, IsOk());
  CheckNewKey(*private_key, key_format);
  EXPECT_THAT(RawJwtRsaSsaPssSignKeyManager().ValidateKey(*private_key),
              IsOk());
}

TEST(RawJwtRsaSsaPssSignKeyManagerTest, CreatePs384KeyValid) {
  JwtRsaSsaPssKeyFormat key_format =
      CreateKeyFormat(JwtRsaSsaPssAlgorithm::PS384, 3072, RSA_F4);
  absl::StatusOr<JwtRsaSsaPssPrivateKey> private_key =
      RawJwtRsaSsaPssSignKeyManager().CreateKey(key_format);
  ASSERT_THAT(private_key, IsOk());
  CheckNewKey(*private_key, key_format);
  EXPECT_THAT(RawJwtRsaSsaPssSignKeyManager().ValidateKey(*private_key),
              IsOk());
}

TEST(RawJwtRsaSsaPssSignKeyManagerTest, CreatePs512KeyValid) {
  JwtRsaSsaPssKeyFormat key_format =
      CreateKeyFormat(JwtRsaSsaPssAlgorithm::PS512, 4096, RSA_F4);
  absl::StatusOr<JwtRsaSsaPssPrivateKey> private_key =
      RawJwtRsaSsaPssSignKeyManager().CreateKey(key_format);
  ASSERT_THAT(private_key, IsOk());
  CheckNewKey(*private_key, key_format);
  EXPECT_THAT(RawJwtRsaSsaPssSignKeyManager().ValidateKey(*private_key),
              IsOk());
}

// Check that in a bunch of CreateKey calls all generated primes are distinct.
TEST(RawJwtRsaSsaPssSignKeyManagerTest, CreateKeyAlwaysNewRsaPair) {
  JwtRsaSsaPssKeyFormat key_format =
      CreateKeyFormat(JwtRsaSsaPssAlgorithm::PS256, 2048, RSA_F4);
  absl::flat_hash_set<std::string> keys;
  // This test takes about a second per key.
  int num_generated_keys = 5;
  for (int i = 0; i < num_generated_keys; ++i) {
    absl::StatusOr<JwtRsaSsaPssPrivateKey> key =
        RawJwtRsaSsaPssSignKeyManager().CreateKey(key_format);
    ASSERT_THAT(key, IsOk());
    keys.insert(key->p());
    keys.insert(key->q());
  }
  EXPECT_THAT(keys, SizeIs(2 * num_generated_keys));
}

JwtRsaSsaPssAlgorithm ToProtoAlgorithm(
    JwtRsaSsaPssParameters::Algorithm algorithm) {
  switch (algorithm) {
    case JwtRsaSsaPssParameters::Algorithm::kPs256:
      return JwtRsaSsaPssAlgorithm::PS256;
    case JwtRsaSsaPssParameters::Algorithm::kPs384:
      return JwtRsaSsaPssAlgorithm::PS384;
    case JwtRsaSsaPssParameters::Algorithm::kPs512:
      return JwtRsaSsaPssAlgorithm::PS512;
    default:
      ABSL_LOG(FATAL) << "Unsupported algorithm";
  }
}

JwtRsaSsaPssPrivateKey ToJwtRsaSsaPssPrivateKeyProto(
    const crypto::tink::JwtRsaSsaPssPrivateKey& private_key) {
  JwtRsaSsaPssPrivateKey key;
  key.set_version(0);
  key.set_d(private_key.GetPrivateExponentData(GetPartialKeyAccess())
                .GetSecret(InsecureSecretKeyAccess::Get()));
  key.set_p(private_key.GetPrimePData(GetPartialKeyAccess())
                .GetSecret(InsecureSecretKeyAccess::Get()));
  key.set_q(private_key.GetPrimeQData(GetPartialKeyAccess())
                .GetSecret(InsecureSecretKeyAccess::Get()));
  key.set_dp(private_key.GetPrimeExponentPData(GetPartialKeyAccess())
                 .GetSecret(InsecureSecretKeyAccess::Get()));
  key.set_dq(private_key.GetPrimeExponentQData(GetPartialKeyAccess())
                 .GetSecret(InsecureSecretKeyAccess::Get()));
  key.set_crt(private_key.GetCrtCoefficientData(GetPartialKeyAccess())
                  .GetSecret(InsecureSecretKeyAccess::Get()));
  JwtRsaSsaPssPublicKey* public_key = key.mutable_public_key();
  public_key->set_version(0);
  public_key->set_algorithm(ToProtoAlgorithm(
      private_key.GetPublicKey().GetParameters().GetAlgorithm()));
  public_key->set_n(std::string(
      private_key.GetPublicKey().GetModulus(GetPartialKeyAccess()).GetValue()));
  public_key->set_e(std::string(private_key.GetPublicKey()
                                    .GetParameters()
                                    .GetPublicExponent()
                                    .GetValue()));
  return key;
}

TEST(RawJwtRsaSsaPssSignKeyManagerTest, GetPublicKey) {
  JwtRsaSsaPssPrivateKey key = ToJwtRsaSsaPssPrivateKeyProto(
      jwt_internal::GetJwtRsaSsaPssTestVector(
          JwtRsaSsaPssParameters::Algorithm::kPs256)
          .key);
  absl::StatusOr<JwtRsaSsaPssPublicKey> public_key =
      RawJwtRsaSsaPssSignKeyManager().GetPublicKey(key);
  ASSERT_THAT(public_key, IsOk());
  EXPECT_THAT(public_key->version(), Eq(key.public_key().version()));
  EXPECT_THAT(public_key->n(), Eq(key.public_key().n()));
  EXPECT_THAT(public_key->e(), Eq(key.public_key().e()));
}

using RawJwtRsaSsaPssSignKeyManagerTestVectorTest =
    testing::TestWithParam<jwt_internal::JwtRsaSsaPssTestVector>;

TEST_P(RawJwtRsaSsaPssSignKeyManagerTestVectorTest, Create) {
  const crypto::tink::JwtRsaSsaPssPrivateKey& private_key = GetParam().key;
  JwtRsaSsaPssPrivateKey key = ToJwtRsaSsaPssPrivateKeyProto(private_key);

  absl::StatusOr<std::unique_ptr<PublicKeySign>> signer =
      RawJwtRsaSsaPssSignKeyManager().GetPrimitive<PublicKeySign>(key);
  ASSERT_THAT(signer, IsOk());

  absl::StatusOr<std::unique_ptr<PublicKeyVerify>> direct_verifier =
      internal::NewRsaSsaPssVerifyBoringSsl(
          private_key.GetPublicKey().GetRsaSsaPssPublicKey(
              GetPartialKeyAccess()));
  ASSERT_THAT(direct_verifier, IsOk());

  std::string message = "Some message";
  absl::StatusOr<std::string> sig = (*signer)->Sign(message);
  ASSERT_THAT(sig, IsOk());
  EXPECT_THAT((*direct_verifier)->Verify(*sig, message), IsOk());
}

INSTANTIATE_TEST_SUITE_P(
    RawJwtRsaSsaPssSignKeyManagerTestVectorTests,
    RawJwtRsaSsaPssSignKeyManagerTestVectorTest,
    ValuesIn(jwt_internal::CreateJwtRsaSsaPssTestVectors()));

TEST(RawJwtRsaSsaPssSignKeyManagerTest, CreateWrongKey) {
  JwtRsaSsaPssPrivateKey key = ToJwtRsaSsaPssPrivateKeyProto(
      jwt_internal::GetJwtRsaSsaPssTestVector(
          JwtRsaSsaPssParameters::Algorithm::kPs256)
          .key);

  absl::StatusOr<std::unique_ptr<PublicKeySign>> signer =
      RawJwtRsaSsaPssSignKeyManager().GetPrimitive<PublicKeySign>(key);
  ASSERT_THAT(signer, IsOk());

  const crypto::tink::JwtRsaSsaPssPrivateKey& second_key =
      jwt_internal::GetJwtRsaSsaPssTestVector(
          JwtRsaSsaPssParameters::Algorithm::kPs384)
          .key;
  absl::StatusOr<std::unique_ptr<PublicKeyVerify>> direct_verifier =
      internal::NewRsaSsaPssVerifyBoringSsl(
          second_key.GetPublicKey().GetRsaSsaPssPublicKey(
              GetPartialKeyAccess()));
  ASSERT_THAT(direct_verifier, IsOk());

  std::string message = "Some message";
  absl::StatusOr<std::string> sig = (*signer)->Sign(message);
  ASSERT_THAT(sig, IsOk());
  EXPECT_THAT((*direct_verifier)->Verify(*sig, message), Not(IsOk()));
}

JwtRsaSsaPssPrivateKey CreatePs256PrivateKeyFromVector(
    const jwt_internal::RsaSsaTestVector& test_vector =
        jwt_internal::GetRsa2048BitVector1()) {
  JwtRsaSsaPssPrivateKey key;
  key.set_version(0);
  key.set_d(test_vector.d);
  key.set_p(test_vector.p);
  key.set_q(test_vector.q);
  key.set_dp(test_vector.dp);
  key.set_dq(test_vector.dq);
  key.set_crt(test_vector.q_inv);
  JwtRsaSsaPssPublicKey* public_key = key.mutable_public_key();
  public_key->set_version(0);
  public_key->set_algorithm(JwtRsaSsaPssAlgorithm::PS256);
  public_key->set_n(test_vector.n);
  public_key->set_e(test_vector.e);
  return key;
}

TEST(RawJwtRsaSsaPssSignKeyManagerTest, CreateFailsWithEmptyKey) {
  EXPECT_THAT(RawJwtRsaSsaPssSignKeyManager().GetPrimitive<PublicKeySign>(
                  JwtRsaSsaPssPrivateKey()),
              Not(IsOk()));
}

TEST(RawJwtRsaSsaPssSignKeyManagerTest, CreateFailsWithWrongVersion) {
  JwtRsaSsaPssPrivateKey key = CreatePs256PrivateKeyFromVector();
  key.set_version(1);

  EXPECT_THAT(RawJwtRsaSsaPssSignKeyManager().GetPrimitive<PublicKeySign>(key),
              Not(IsOk()));
}

TEST(RawJwtRsaSsaPssSignKeyManagerTest, CreateFailsWithUnknownAlgorithm) {
  JwtRsaSsaPssPrivateKey key = CreatePs256PrivateKeyFromVector();
  key.mutable_public_key()->set_algorithm(JwtRsaSsaPssAlgorithm::PS_UNKNOWN);

  EXPECT_THAT(RawJwtRsaSsaPssSignKeyManager().GetPrimitive<PublicKeySign>(key),
              Not(IsOk()));
}

TEST(RawJwtRsaSsaPssSignKeyManagerTest, CreateFailsWithSmallModulus) {
  JwtRsaSsaPssPrivateKey key = CreatePs256PrivateKeyFromVector();
  key.mutable_public_key()->set_n("\x23");

  EXPECT_THAT(RawJwtRsaSsaPssSignKeyManager().GetPrimitive<PublicKeySign>(key),
              Not(IsOk()));
}

TEST(RawJwtRsaSsaPssSignKeyManagerTest, CreateFailsWithMismatchedPublicKey) {
  JwtRsaSsaPssPrivateKey key =
      CreatePs256PrivateKeyFromVector(jwt_internal::GetRsa2048BitVector1());
  JwtRsaSsaPssPrivateKey other_key =
      CreatePs256PrivateKeyFromVector(jwt_internal::GetRsa2048BitVector2());
  *key.mutable_public_key() = other_key.public_key();

  EXPECT_THAT(RawJwtRsaSsaPssSignKeyManager().ValidateKey(key), IsOk());
  EXPECT_THAT(RawJwtRsaSsaPssSignKeyManager().GetPrimitive<PublicKeySign>(key),
              Not(IsOk()));
}

TEST(RawJwtRsaSsaPssSignKeyManagerTest, CreateFailsWithCorruptedD) {
  JwtRsaSsaPssPrivateKey key =
      CreatePs256PrivateKeyFromVector(jwt_internal::GetRsa2048BitVector1());
  key.set_d(jwt_internal::GetRsa2048BitVector2().d);

  EXPECT_THAT(RawJwtRsaSsaPssSignKeyManager().ValidateKey(key), IsOk());
  EXPECT_THAT(RawJwtRsaSsaPssSignKeyManager().GetPrimitive<PublicKeySign>(key),
              Not(IsOk()));
}

TEST(RawJwtRsaSsaPssSignKeyManagerTest, CreateFailsWithCorruptedP) {
  JwtRsaSsaPssPrivateKey key =
      CreatePs256PrivateKeyFromVector(jwt_internal::GetRsa2048BitVector1());
  key.set_p(jwt_internal::GetRsa2048BitVector2().p);

  EXPECT_THAT(RawJwtRsaSsaPssSignKeyManager().ValidateKey(key), IsOk());
  EXPECT_THAT(RawJwtRsaSsaPssSignKeyManager().GetPrimitive<PublicKeySign>(key),
              Not(IsOk()));
}

TEST(RawJwtRsaSsaPssSignKeyManagerTest, CreateFailsWithCorruptedQ) {
  JwtRsaSsaPssPrivateKey key =
      CreatePs256PrivateKeyFromVector(jwt_internal::GetRsa2048BitVector1());
  key.set_q(jwt_internal::GetRsa2048BitVector2().q);

  EXPECT_THAT(RawJwtRsaSsaPssSignKeyManager().ValidateKey(key), IsOk());
  EXPECT_THAT(RawJwtRsaSsaPssSignKeyManager().GetPrimitive<PublicKeySign>(key),
              Not(IsOk()));
}

TEST(RawJwtRsaSsaPssSignKeyManagerTest, CreateFailsWithCorruptedDp) {
  JwtRsaSsaPssPrivateKey key =
      CreatePs256PrivateKeyFromVector(jwt_internal::GetRsa2048BitVector1());
  key.set_dp(jwt_internal::GetRsa2048BitVector2().dp);

  EXPECT_THAT(RawJwtRsaSsaPssSignKeyManager().ValidateKey(key), IsOk());
  EXPECT_THAT(RawJwtRsaSsaPssSignKeyManager().GetPrimitive<PublicKeySign>(key),
              Not(IsOk()));
}

TEST(RawJwtRsaSsaPssSignKeyManagerTest, CreateFailsWithCorruptedDq) {
  JwtRsaSsaPssPrivateKey key =
      CreatePs256PrivateKeyFromVector(jwt_internal::GetRsa2048BitVector1());
  key.set_dq(jwt_internal::GetRsa2048BitVector2().dq);

  EXPECT_THAT(RawJwtRsaSsaPssSignKeyManager().ValidateKey(key), IsOk());
  EXPECT_THAT(RawJwtRsaSsaPssSignKeyManager().GetPrimitive<PublicKeySign>(key),
              Not(IsOk()));
}

TEST(RawJwtRsaSsaPssSignKeyManagerTest, CreateFailsWithCorruptedCrt) {
  JwtRsaSsaPssPrivateKey key =
      CreatePs256PrivateKeyFromVector(jwt_internal::GetRsa2048BitVector1());
  key.set_crt(jwt_internal::GetRsa2048BitVector2().q_inv);

  EXPECT_THAT(RawJwtRsaSsaPssSignKeyManager().ValidateKey(key), IsOk());
  EXPECT_THAT(RawJwtRsaSsaPssSignKeyManager().GetPrimitive<PublicKeySign>(key),
              Not(IsOk()));
}

TEST(RawJwtRsaSsaPssSignKeyManagerTest, CreateFailsWithOversizedDp) {
  JwtRsaSsaPssPrivateKey key =
      CreatePs256PrivateKeyFromVector(jwt_internal::GetRsa2048BitVector1());
  key.set_dp(std::string(key.p().size() + 1, '\x01'));

  EXPECT_THAT(RawJwtRsaSsaPssSignKeyManager().ValidateKey(key), IsOk());
  EXPECT_THAT(RawJwtRsaSsaPssSignKeyManager().GetPrimitive<PublicKeySign>(key),
              Not(IsOk()));
}

}  // namespace
}  // namespace tink
}  // namespace crypto
