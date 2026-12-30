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
////////////////////////////////////////////////////////////////////////////////

#include "tink/config/config_2026.h"

#include <memory>
#include <string>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/status/status.h"
#include "absl/status/status_matchers.h"
#include "absl/status/statusor.h"
#include "tink/aead.h"
#include "tink/aead/aes_ctr_hmac_aead_parameters.h"
#include "tink/aead/aes_eax_parameters.h"
#include "tink/aead/aes_gcm_parameters.h"
#include "tink/aead/aes_gcm_siv_parameters.h"
#include "tink/aead/cord_aead.h"
#include "tink/aead/internal/testing/aead_test_vector.h"
#include "tink/aead/internal/testing/aes_ctr_hmac_aead_test_vectors.h"
#include "tink/aead/internal/testing/aes_eax_test_vectors.h"
#include "tink/aead/internal/testing/aes_gcm_siv_test_vectors.h"
#include "tink/aead/internal/testing/aes_gcm_test_vectors.h"
#include "tink/aead/internal/testing/xchacha20_poly1305_test_vectors.h"
#include "tink/aead/xchacha20_poly1305_parameters.h"
#include "tink/chunked_mac.h"
#include "tink/config/key_gen_config_2026.h"
#include "tink/daead/aes_siv_parameters.h"
#include "tink/daead/internal/aes_siv_test_vectors.h"
#include "tink/deterministic_aead.h"
#include "tink/hybrid/hpke_parameters.h"
#include "tink/hybrid/hybrid_private_key.h"
#include "tink/hybrid/internal/testing/ecies_aead_hkdf_test_vectors.h"
#include "tink/hybrid/internal/testing/hpke_test_vectors.h"
#include "tink/hybrid_decrypt.h"
#include "tink/hybrid_encrypt.h"
#include "tink/internal/configuration_impl.h"
#include "tink/internal/keyset_wrapper_store.h"
#include "tink/internal/primitive_mode.h"
#include "tink/key.h"
#include "tink/key_status.h"
#include "tink/keyset_handle.h"
#include "tink/mac.h"
#include "tink/mac/hmac_parameters.h"
#include "tink/mac/internal/aes_cmac_test_vectors.h"
#include "tink/mac/internal/hmac_test_vectors.h"
#include "tink/prf/hkdf_prf_parameters.h"
#include "tink/prf/hmac_prf_parameters.h"
#include "tink/prf/internal/aes_cmac_prf_test_vectors.h"
#include "tink/prf/internal/hkdf_prf_test_vectors.h"
#include "tink/prf/internal/hmac_prf_test_vectors.h"
#include "tink/prf/prf_set.h"
#include "tink/public_key_sign.h"
#include "tink/public_key_verify.h"
#include "tink/signature/chunked_prehash.h"
#include "tink/signature/ecdsa_parameters.h"
#include "tink/signature/ed25519_parameters.h"
#include "tink/signature/internal/testing/ecdsa_test_vectors.h"
#include "tink/signature/internal/testing/ed25519_test_vectors.h"
#include "tink/signature/internal/testing/rsa_ssa_pkcs1_test_vectors.h"
#include "tink/signature/internal/testing/rsa_ssa_pss_test_vectors.h"
#include "tink/signature/internal/testing/signature_test_vector.h"
#include "tink/signature/prehash.h"
#include "tink/signature/rsa_ssa_pkcs1_parameters.h"
#include "tink/signature/rsa_ssa_pss_parameters.h"
#include "tink/signature/sign_prehash.h"
#include "tink/streaming_aead.h"
#include "tink/streamingaead/internal/testing/aes_ctr_hmac_streaming_test_vectors.h"
#include "tink/streamingaead/internal/testing/aes_gcm_hkdf_streaming_test_vectors.h"
#include "tink/subtle/common_enums.h"

namespace crypto {
namespace tink {
namespace {

using ::absl_testing::IsOk;
using ::absl_testing::IsOkAndHolds;
using ::absl_testing::StatusIs;
using ::testing::Not;
using ::testing::TestParamInfo;
using ::testing::TestWithParam;
using ::testing::Values;

TEST(Config2026Test, PrimitiveWrappers) {
  absl::StatusOr<const internal::KeysetWrapperStore*> store =
      internal::ConfigurationImpl::GetKeysetWrapperStore(Config2026());
  ASSERT_THAT(store, IsOk());

  EXPECT_THAT((*store)->Get<Mac>(), IsOk());
  EXPECT_THAT((*store)->GetPrimitiveMode<Mac>(),
              IsOkAndHolds(internal::PrimitiveMode::kPreferFull));
  EXPECT_THAT((*store)->Get<ChunkedMac>(), IsOk());
  EXPECT_THAT((*store)->GetPrimitiveMode<ChunkedMac>(),
              IsOkAndHolds(internal::PrimitiveMode::kPreferFull));
  EXPECT_THAT((*store)->Get<Aead>(), IsOk());
  EXPECT_THAT((*store)->GetPrimitiveMode<Aead>(),
              IsOkAndHolds(internal::PrimitiveMode::kPreferFull));
  EXPECT_THAT((*store)->Get<CordAead>(), IsOk());
  EXPECT_THAT((*store)->GetPrimitiveMode<CordAead>(),
              IsOkAndHolds(internal::PrimitiveMode::kPreferFull));
  EXPECT_THAT((*store)->Get<DeterministicAead>(), IsOk());
  EXPECT_THAT((*store)->GetPrimitiveMode<DeterministicAead>(),
              IsOkAndHolds(internal::PrimitiveMode::kPreferFull));
  EXPECT_THAT((*store)->Get<StreamingAead>(), IsOk());
  EXPECT_THAT((*store)->Get<HybridEncrypt>(), IsOk());
  EXPECT_THAT((*store)->Get<HybridDecrypt>(), IsOk());
  EXPECT_THAT((*store)->Get<PrfSet>(), IsOk());
  EXPECT_THAT((*store)->Get<PublicKeySign>(), IsOk());
  EXPECT_THAT((*store)->GetPrimitiveMode<PublicKeySign>(),
              IsOkAndHolds(internal::PrimitiveMode::kPreferFull));
  EXPECT_THAT((*store)->Get<PublicKeyVerify>(), IsOk());
  EXPECT_THAT((*store)->GetPrimitiveMode<PublicKeyVerify>(),
              IsOkAndHolds(internal::PrimitiveMode::kPreferFull));
  EXPECT_THAT((*store)->Get<Prehash>(), IsOk());
  EXPECT_THAT((*store)->GetPrimitiveMode<Prehash>(),
              IsOkAndHolds(internal::PrimitiveMode::kPreferFull));
  EXPECT_THAT((*store)->Get<SignPrehash>(), IsOk());
  EXPECT_THAT((*store)->GetPrimitiveMode<SignPrehash>(),
              IsOkAndHolds(internal::PrimitiveMode::kPreferFull));
  EXPECT_THAT((*store)->Get<ChunkedPrehash>(), IsOk());
  EXPECT_THAT((*store)->GetPrimitiveMode<ChunkedPrehash>(),
              IsOkAndHolds(internal::PrimitiveMode::kPreferFull));
}

absl::StatusOr<KeysetHandle> BuildKeysetHandle(const Key& key) {
  return KeysetHandleBuilder()
      .AddEntry(KeysetHandleBuilder::Entry::CreateFromKey(
          key.Clone(), KeyStatus::kEnabled, /*is_primary=*/true))
      .Build(KeyGenConfig2026());
}

struct Config2026MacTestVector {
  std::string test_name;
  const Key* key;
  std::string message;
  std::string tag;
};

using Config2026MacTest = TestWithParam<Config2026MacTestVector>;

TEST_P(Config2026MacTest, GetPrimitive) {
  const Config2026MacTestVector& test_vector = GetParam();
  absl::StatusOr<KeysetHandle> handle = BuildKeysetHandle(*test_vector.key);
  ASSERT_THAT(handle, IsOk());

  absl::StatusOr<std::unique_ptr<Mac>> mac =
      handle->GetPrimitive<Mac>(Config2026());
  ASSERT_THAT(mac, IsOk());
  EXPECT_THAT((*mac)->VerifyMac(test_vector.tag, test_vector.message), IsOk());
  EXPECT_THAT((*mac)->ComputeMac(test_vector.message),
              IsOkAndHolds(test_vector.tag));
  EXPECT_THAT((*mac)->VerifyMac(test_vector.tag, test_vector.message + "x"),
              StatusIs(absl::StatusCode::kInvalidArgument));

  absl::StatusOr<std::unique_ptr<ChunkedMac>> chunked_mac =
      handle->GetPrimitive<ChunkedMac>(Config2026());
  ASSERT_THAT(chunked_mac, IsOk());
  absl::StatusOr<std::unique_ptr<ChunkedMacVerification>> verification =
      (*chunked_mac)->CreateVerification(test_vector.tag);
  ASSERT_THAT(verification, IsOk());
  ASSERT_THAT((*verification)->Update(test_vector.message), IsOk());
  EXPECT_THAT((*verification)->VerifyMac(), IsOk());

  absl::StatusOr<std::unique_ptr<ChunkedMacVerification>> bad_verification =
      (*chunked_mac)->CreateVerification(test_vector.tag);
  ASSERT_THAT(bad_verification, IsOk());
  ASSERT_THAT((*bad_verification)->Update(test_vector.message + "x"), IsOk());
  EXPECT_THAT((*bad_verification)->VerifyMac(),
              StatusIs(absl::StatusCode::kUnknown));

  absl::StatusOr<std::unique_ptr<ChunkedMacComputation>> computation =
      (*chunked_mac)->CreateComputation();
  ASSERT_THAT(computation, IsOk());
  ASSERT_THAT((*computation)->Update(test_vector.message), IsOk());
  EXPECT_THAT((*computation)->ComputeMac(), IsOkAndHolds(test_vector.tag));
}

INSTANTIATE_TEST_SUITE_P(
    Mac, Config2026MacTest,
    Values(
        Config2026MacTestVector{
            "HmacNoPrefix",
            &internal::GetHmacTestVector(/*key_size_in_bytes=*/16,
                                         HmacParameters::HashType::kSha256,
                                         HmacParameters::Variant::kNoPrefix)
                 .key,
            internal::GetHmacTestVector(/*key_size_in_bytes=*/16,
                                        HmacParameters::HashType::kSha256,
                                        HmacParameters::Variant::kNoPrefix)
                .message,
            internal::GetHmacTestVector(/*key_size_in_bytes=*/16,
                                        HmacParameters::HashType::kSha256,
                                        HmacParameters::Variant::kNoPrefix)
                .tag,
        },
        Config2026MacTestVector{
            "HmacTink",
            &internal::GetHmacTestVector(/*key_size_in_bytes=*/40,
                                         HmacParameters::HashType::kSha256,
                                         HmacParameters::Variant::kTink)
                 .key,
            internal::GetHmacTestVector(/*key_size_in_bytes=*/40,
                                        HmacParameters::HashType::kSha256,
                                        HmacParameters::Variant::kTink)
                .message,
            internal::GetHmacTestVector(/*key_size_in_bytes=*/40,
                                        HmacParameters::HashType::kSha256,
                                        HmacParameters::Variant::kTink)
                .tag,
        },
        Config2026MacTestVector{
            "HmacCrunchy",
            &internal::GetHmacTestVector(/*key_size_in_bytes=*/20,
                                         HmacParameters::HashType::kSha384,
                                         HmacParameters::Variant::kCrunchy)
                 .key,
            internal::GetHmacTestVector(/*key_size_in_bytes=*/20,
                                        HmacParameters::HashType::kSha384,
                                        HmacParameters::Variant::kCrunchy)
                .message,
            internal::GetHmacTestVector(/*key_size_in_bytes=*/20,
                                        HmacParameters::HashType::kSha384,
                                        HmacParameters::Variant::kCrunchy)
                .tag,
        },
        Config2026MacTestVector{
            "HmacLegacy",
            &internal::GetHmacTestVector(/*key_size_in_bytes=*/32,
                                         HmacParameters::HashType::kSha1,
                                         HmacParameters::Variant::kLegacy)
                 .key,
            internal::GetHmacTestVector(/*key_size_in_bytes=*/32,
                                        HmacParameters::HashType::kSha1,
                                        HmacParameters::Variant::kLegacy)
                .message,
            internal::GetHmacTestVector(/*key_size_in_bytes=*/32,
                                        HmacParameters::HashType::kSha1,
                                        HmacParameters::Variant::kLegacy)
                .tag,
        },
        Config2026MacTestVector{
            "AesCmac",
            &internal::GetAesCmacTestVector(/*key_size_in_bytes=*/32).key,
            internal::GetAesCmacTestVector(/*key_size_in_bytes=*/32).message,
            internal::GetAesCmacTestVector(/*key_size_in_bytes=*/32).tag,
        }),
    [](const TestParamInfo<Config2026MacTestVector>& info) {
      return info.param.test_name;
    });

using Config2026AeadTest = TestWithParam<const internal::AeadTestVector*>;

TEST_P(Config2026AeadTest, GetPrimitive) {
  const internal::AeadTestVector& test_vector = *GetParam();
  absl::StatusOr<KeysetHandle> handle =
      BuildKeysetHandle(*test_vector.aead_key);
  ASSERT_THAT(handle, IsOk());

  absl::StatusOr<std::unique_ptr<Aead>> aead =
      handle->GetPrimitive<Aead>(Config2026());
  ASSERT_THAT(aead, IsOk());
  EXPECT_THAT(
      (*aead)->Decrypt(test_vector.ciphertext, test_vector.associated_data),
      IsOkAndHolds(test_vector.plaintext));
}

INSTANTIATE_TEST_SUITE_P(
    Aead, Config2026AeadTest,
    Values(&internal::GetAesCtrHmacAeadTestVector(
               /*aes_key_size_in_bytes=*/16,
               AesCtrHmacAeadParameters::Variant::kTink),
           &internal::GetAesGcmTestVector(/*key_size_in_bytes=*/16,
                                          AesGcmParameters::Variant::kTink),
           &internal::GetAesGcmSivTestVector(
               /*key_size_in_bytes=*/16, AesGcmSivParameters::Variant::kTink),
           &internal::GetAesEaxTestVector(/*key_size_in_bytes=*/16,
                                          AesEaxParameters::Variant::kTink),
           &internal::GetXChaCha20Poly1305TestVector(
               XChaCha20Poly1305Parameters::Variant::kTink)));

TEST(Config2026Test, GetDeterministicAeadPrimitive) {
  const internal::AesSivTestVector& test_vector = internal::GetAesSivTestVector(
      /*key_size_in_bytes=*/64, AesSivParameters::Variant::kTink);
  absl::StatusOr<KeysetHandle> handle = BuildKeysetHandle(test_vector.key);
  ASSERT_THAT(handle, IsOk());

  absl::StatusOr<std::unique_ptr<DeterministicAead>> daead =
      handle->GetPrimitive<DeterministicAead>(Config2026());
  ASSERT_THAT(daead, IsOk());
  EXPECT_THAT((*daead)->DecryptDeterministically(test_vector.ciphertext,
                                                 test_vector.aad),
              IsOkAndHolds(test_vector.plaintext));
}

using Config2026StreamingAeadTest = TestWithParam<const Key*>;

TEST_P(Config2026StreamingAeadTest, GetPrimitive) {
  absl::StatusOr<KeysetHandle> handle = BuildKeysetHandle(*GetParam());
  ASSERT_THAT(handle, IsOk());
  EXPECT_THAT(handle->GetPrimitive<StreamingAead>(Config2026()), IsOk());
}

INSTANTIATE_TEST_SUITE_P(
    StreamingAead, Config2026StreamingAeadTest,
    Values(internal::GetAesGcmHkdfStreamingTestVector(/*key_size_in_bytes=*/32)
               .streamingaead_key.get(),
           internal::GetAesCtrHmacStreamingTestVector(/*key_size_in_bytes=*/32)
               .streamingaead_key.get()));

using Config2026HybridTest = TestWithParam<const HybridPrivateKey*>;

TEST_P(Config2026HybridTest, GetPrimitive) {
  const HybridPrivateKey& private_key = *GetParam();
  absl::StatusOr<KeysetHandle> handle = BuildKeysetHandle(private_key);
  ASSERT_THAT(handle, IsOk());
  EXPECT_THAT(handle->GetPrimitive<HybridDecrypt>(Config2026()), IsOk());

  absl::StatusOr<KeysetHandle> public_handle =
      BuildKeysetHandle(private_key.GetPublicKey());
  ASSERT_THAT(public_handle, IsOk());
  EXPECT_THAT(public_handle->GetPrimitive<HybridEncrypt>(Config2026()), IsOk());
}

INSTANTIATE_TEST_SUITE_P(
    Hybrid, Config2026HybridTest,
    Values(
        internal::GetEciesPrivateKey(subtle::EllipticCurveType::NIST_P256),
        internal::GetHpkeTestVector(HpkeParameters::KemId::kDhkemP256HkdfSha256,
                                    HpkeParameters::KdfId::kHkdfSha256,
                                    HpkeParameters::AeadId::kAesGcm128,
                                    HpkeParameters::Variant::kTink)
            .hybrid_private_key.get()));

using Config2026PrfTest = TestWithParam<const Key*>;

TEST_P(Config2026PrfTest, GetPrimitive) {
  absl::StatusOr<KeysetHandle> handle = BuildKeysetHandle(*GetParam());
  ASSERT_THAT(handle, IsOk());
  EXPECT_THAT(handle->GetPrimitive<PrfSet>(Config2026()), IsOk());
}

INSTANTIATE_TEST_SUITE_P(
    Prf, Config2026PrfTest,
    Values(&internal::GetHmacPrfTestVector(/*key_size_in_bytes=*/40,
                                           HmacPrfParameters::HashType::kSha256)
                .key,
           &internal::GetHkdfPrfTestVector(/*key_size_in_bytes=*/80,
                                           HkdfPrfParameters::HashType::kSha256)
                .key,
           &internal::GetAesCmacPrfTestVector(/*key_size_in_bytes=*/32).key));

using Config2026SignatureTest =
    TestWithParam<const internal::SignatureTestVector*>;

TEST_P(Config2026SignatureTest, GetPrimitive) {
  const internal::SignatureTestVector& test_vector = *GetParam();
  absl::StatusOr<KeysetHandle> handle =
      BuildKeysetHandle(*test_vector.signature_private_key);
  ASSERT_THAT(handle, IsOk());
  absl::StatusOr<std::unique_ptr<PublicKeySign>> sign =
      handle->GetPrimitive<PublicKeySign>(Config2026());
  ASSERT_THAT(sign, IsOk());

  absl::StatusOr<KeysetHandle> public_handle =
      BuildKeysetHandle(test_vector.signature_private_key->GetPublicKey());
  ASSERT_THAT(public_handle, IsOk());
  absl::StatusOr<std::unique_ptr<PublicKeyVerify>> verify =
      public_handle->GetPrimitive<PublicKeyVerify>(Config2026());
  ASSERT_THAT(verify, IsOk());
  EXPECT_THAT((*verify)->Verify(test_vector.signature, test_vector.message),
              IsOk());

  absl::StatusOr<std::string> sig = (*sign)->Sign("data");
  ASSERT_THAT(sig, IsOk());
  EXPECT_THAT((*verify)->Verify(*sig, "data"), IsOk());
  EXPECT_THAT((*verify)->Verify(*sig, "wrong data"), Not(IsOk()));
}

INSTANTIATE_TEST_SUITE_P(
    Signature, Config2026SignatureTest,
    Values(&internal::GetEcdsaTestVector(
               EcdsaParameters::CurveType::kNistP256,
               EcdsaParameters::HashType::kSha256,
               EcdsaParameters::SignatureEncoding::kIeeeP1363,
               EcdsaParameters::Variant::kTink),
           &internal::GetEcdsaTestVector(
               EcdsaParameters::CurveType::kNistP256,
               EcdsaParameters::HashType::kSha256,
               EcdsaParameters::SignatureEncoding::kIeeeP1363,
               EcdsaParameters::Variant::kLegacy),
           &internal::GetEd25519TestVector(Ed25519Parameters::Variant::kTink),
           &internal::GetEd25519TestVector(Ed25519Parameters::Variant::kLegacy),
           &internal::GetRsaSsaPkcs1TestVector(
               /*modulus_size_in_bits=*/2048,
               RsaSsaPkcs1Parameters::HashType::kSha512,
               RsaSsaPkcs1Parameters::Variant::kTink),
           &internal::GetRsaSsaPssTestVector(
               /*modulus_size_in_bits=*/2048,
               RsaSsaPssParameters::HashType::kSha512,
               RsaSsaPssParameters::Variant::kTink)));

}  // namespace
}  // namespace tink
}  // namespace crypto
