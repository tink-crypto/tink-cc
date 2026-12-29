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

#include "tink/config/fips_140_2.h"

#include <cstddef>
#include <functional>
#include <memory>
#include <string>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/log/absl_check.h"
#include "absl/status/status.h"
#include "absl/status/status_matchers.h"
#include "absl/status/statusor.h"
#include "absl/strings/str_cat.h"
#include "absl/strings/string_view.h"
#include "tink/aead.h"
#include "tink/aead/aead_key.h"
#include "tink/aead/aead_key_templates.h"
#include "tink/aead/aes_ctr_hmac_aead_key_manager.h"
#include "tink/aead/aes_eax_parameters.h"
#include "tink/aead/aes_gcm_key_manager.h"
#include "tink/aead/aes_gcm_siv_parameters.h"
#include "tink/aead/internal/aes_eax_key_creator.h"
#include "tink/aead/internal/aes_eax_proto_serialization_impl.h"
#include "tink/aead/internal/aes_gcm_siv_key_creator.h"
#include "tink/aead/internal/aes_gcm_siv_proto_serialization_impl.h"
#include "tink/aead/internal/x_aes_gcm_key_creator.h"
#include "tink/aead/internal/x_aes_gcm_proto_serialization_impl.h"
#include "tink/aead/internal/xchacha20_poly1305_key_creator.h"
#include "tink/aead/internal/xchacha20_poly1305_proto_serialization_impl.h"
#include "tink/aead/x_aes_gcm_parameters.h"
#include "tink/aead/xchacha20_poly1305_parameters.h"
#include "tink/chunked_mac.h"
#include "tink/config/internal/testing/fips_140_2_test_vectors.h"
#include "tink/config/key_gen_fips_140_2.h"
#include "tink/insecure_secret_key_access.h"
#include "tink/internal/configuration_impl.h"
#include "tink/internal/fips_utils.h"
#include "tink/internal/key_gen_configuration_impl.h"
#include "tink/internal/key_type_info_store.h"
#include "tink/internal/keyset_wrapper_store.h"
#include "tink/internal/mutable_serialization_registry.h"
#include "tink/internal/primitive_mode.h"
#include "tink/internal/proto_key_serialization.h"
#include "tink/internal/proto_parameters_serialization.h"
#include "tink/internal/serialization.h"
#include "tink/internal/serialization_registry.h"
#include "tink/key.h"
#include "tink/key_gen_configuration.h"
#include "tink/key_status.h"
#include "tink/keyset_handle.h"
#include "tink/mac.h"
#include "tink/mac/aes_cmac_key_manager.h"
#include "tink/mac/aes_cmac_parameters.h"
#include "tink/mac/hmac_key.h"
#include "tink/mac/hmac_key_manager.h"
#include "tink/mac/hmac_parameters.h"
#include "tink/mac/internal/aes_cmac_key_creator.h"
#include "tink/mac/internal/aes_cmac_proto_serialization_impl.h"
#include "tink/mac/internal/hmac_test_vectors.h"
#include "tink/mac/mac_key.h"
#include "tink/parameters.h"
#include "tink/prf/aes_cmac_prf_parameters.h"
#include "tink/prf/hkdf_prf_parameters.h"
#include "tink/prf/hmac_prf_key_manager.h"
#include "tink/prf/internal/aes_cmac_prf_key_creator.h"
#include "tink/prf/internal/aes_cmac_prf_proto_serialization_impl.h"
#include "tink/prf/internal/hkdf_prf_key_creator.h"
#include "tink/prf/internal/hkdf_prf_proto_serialization_impl.h"
#include "tink/prf/prf_set.h"
#include "tink/public_key_sign.h"
#include "tink/public_key_verify.h"
#include "tink/rtti.h"
#include "tink/signature/ecdsa_verify_key_manager.h"
#include "tink/signature/ed25519_parameters.h"
#include "tink/signature/internal/ed25519_key_creator.h"
#include "tink/signature/internal/ed25519_proto_serialization_impl.h"
#include "tink/signature/internal/testing/ecdsa_test_vectors.h"
#include "tink/signature/internal/testing/rsa_ssa_pkcs1_test_vectors.h"
#include "tink/signature/internal/testing/rsa_ssa_pss_test_vectors.h"
#include "tink/signature/internal/testing/signature_test_vector.h"
#include "tink/signature/rsa_ssa_pkcs1_verify_key_manager.h"
#include "tink/signature/rsa_ssa_pss_verify_key_manager.h"
#include "tink/signature/signature_private_key.h"
#include "tink/signature/signature_public_key.h"

namespace crypto {
namespace tink {
namespace {

using ::absl_testing::IsOk;
using ::absl_testing::IsOkAndHolds;
using ::absl_testing::StatusIs;
using ::crypto::tink::internal::AllowedAeadParameters;
using ::crypto::tink::internal::AllowedFips1402Keys;
using ::crypto::tink::internal::AllowedMacParameters;
using ::crypto::tink::internal::AllowedPrfParameters;
using ::crypto::tink::internal::AllowedSignatureParameters;
using ::crypto::tink::internal::DeniedAeadParameters;
using ::crypto::tink::internal::DeniedMacParameters;
using ::crypto::tink::internal::DeniedPrfParameters;
using ::crypto::tink::internal::DeniedSignatureParameters;
using ::crypto::tink::internal::Fips1402KeyTestCase;
using ::crypto::tink::internal::Fips1402TestCase;
using ::crypto::tink::internal::RoundTripKey;
using ::testing::Eq;
using ::testing::Not;
using ::testing::NotNull;
using ::testing::Pointee;
using ::testing::SizeIs;
using ::testing::StartsWith;
using ::testing::TestParamInfo;
using ::testing::ValuesIn;

class Fips1402Test : public ::testing::Test {
 protected:
  void TearDown() override { internal::UnSetFipsRestricted(); }
};

TEST_F(Fips1402Test, PrimitiveWrappers) {
  if (!internal::IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Only test in FIPS mode";
  }

  absl::StatusOr<const internal::KeysetWrapperStore *> store =
      internal::ConfigurationImpl::GetKeysetWrapperStore(ConfigFips140_2());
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
  EXPECT_THAT((*store)->Get<PrfSet>(), IsOk());
  EXPECT_THAT((*store)->Get<PublicKeySign>(), IsOk());
  EXPECT_THAT((*store)->GetPrimitiveMode<PublicKeySign>(),
              IsOkAndHolds(internal::PrimitiveMode::kPreferFull));
  EXPECT_THAT((*store)->Get<PublicKeyVerify>(), IsOk());
  EXPECT_THAT((*store)->GetPrimitiveMode<PublicKeyVerify>(),
              IsOkAndHolds(internal::PrimitiveMode::kPreferFull));
}

TEST_F(Fips1402Test, AeadGlobalProtoSerializationsRegistered) {
  if (!internal::IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Only test in FIPS mode";
  }

  (void)ConfigFips140_2();

  int checked_aead_keys = 0;
  for (const Fips1402KeyTestCase& test_case : AllowedFips1402Keys()) {
    const AeadKey* aead_key = DynamicCast<const AeadKey*>(test_case.key.get());
    if (aead_key == nullptr) {
      continue;
    }
    ++checked_aead_keys;
    SCOPED_TRACE(test_case.name);
    absl::StatusOr<std::unique_ptr<internal::ProtoKeySerialization>>
        serialized_key =
            internal::MutableSerializationRegistry::GlobalInstance()
                .SerializeKey<internal::ProtoKeySerialization>(
                    *aead_key, InsecureSecretKeyAccess::Get());
    ASSERT_THAT(serialized_key, IsOk());
    EXPECT_THAT(
        internal::MutableSerializationRegistry::GlobalInstance().ParseKey(
            **serialized_key, InsecureSecretKeyAccess::Get()),
        IsOkAndHolds(Pointee(Eq(std::cref(*aead_key)))));
  }
  EXPECT_EQ(checked_aead_keys, 2);
}

TEST_F(Fips1402Test, MacGlobalProtoSerializationsRegistered) {
  if (!internal::IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Only test in FIPS mode";
  }

  (void)ConfigFips140_2();

  int checked_mac_keys = 0;
  for (const Fips1402KeyTestCase& test_case : AllowedFips1402Keys()) {
    const MacKey* mac_key = DynamicCast<const MacKey*>(test_case.key.get());
    if (mac_key == nullptr) {
      continue;
    }
    ++checked_mac_keys;
    SCOPED_TRACE(test_case.name);
    absl::StatusOr<std::unique_ptr<internal::ProtoKeySerialization>>
        serialized_key =
            internal::MutableSerializationRegistry::GlobalInstance()
                .SerializeKey<internal::ProtoKeySerialization>(
                    *mac_key, InsecureSecretKeyAccess::Get());
    ASSERT_THAT(serialized_key, IsOk());
    EXPECT_THAT(
        internal::MutableSerializationRegistry::GlobalInstance().ParseKey(
            **serialized_key, InsecureSecretKeyAccess::Get()),
        IsOkAndHolds(Pointee(Eq(std::cref(*mac_key)))));
  }
  EXPECT_EQ(checked_mac_keys, 1);
}

TEST_F(Fips1402Test, SignatureGlobalProtoSerializationsRegistered) {
  if (!internal::IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Only test in FIPS mode";
  }

  (void)ConfigFips140_2();

  int checked_signature_keys = 0;
  for (const Fips1402KeyTestCase& test_case : AllowedFips1402Keys()) {
    const Key* key =
        DynamicCast<const SignaturePrivateKey*>(test_case.key.get());
    if (key == nullptr) {
      key = DynamicCast<const SignaturePublicKey*>(test_case.key.get());
    }
    if (key == nullptr) {
      continue;
    }
    ++checked_signature_keys;
    SCOPED_TRACE(test_case.name);
    absl::StatusOr<std::unique_ptr<internal::ProtoKeySerialization>>
        serialized_key =
            internal::MutableSerializationRegistry::GlobalInstance()
                .SerializeKey<internal::ProtoKeySerialization>(
                    *key, InsecureSecretKeyAccess::Get());
    ASSERT_THAT(serialized_key, IsOk());
    EXPECT_THAT(
        internal::MutableSerializationRegistry::GlobalInstance().ParseKey(
            **serialized_key, InsecureSecretKeyAccess::Get()),
        IsOkAndHolds(Pointee(Eq(std::cref(*key)))));
  }
  EXPECT_EQ(checked_signature_keys, 6);
}

TEST_F(Fips1402Test, KeyManagers) {
  if (!internal::IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Only test in FIPS mode";
  }

  absl::StatusOr<const internal::KeyTypeInfoStore *> store =
      internal::ConfigurationImpl::GetKeyTypeInfoStore(ConfigFips140_2());
  ASSERT_THAT(store, IsOk());

  EXPECT_THAT((*store)->Get(HmacKeyManager().get_key_type()), IsOk());
  EXPECT_THAT((*store)->Get(AesCtrHmacAeadKeyManager().get_key_type()), IsOk());
  EXPECT_THAT((*store)->Get(AesGcmKeyManager().get_key_type()), IsOk());
  EXPECT_THAT((*store)->Get(HmacPrfKeyManager().get_key_type()), IsOk());
  EXPECT_THAT((*store)->Get(EcdsaVerifyKeyManager().get_key_type()), IsOk());
  EXPECT_THAT((*store)->Get(RsaSsaPssVerifyKeyManager().get_key_type()),
              IsOk());
  EXPECT_THAT((*store)->Get(RsaSsaPkcs1VerifyKeyManager().get_key_type()),
              IsOk());
}

TEST_F(Fips1402Test, FailsInNonFipsMode) {
  if (internal::IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Only test in non-FIPS mode";
  }

  EXPECT_DEATH_IF_SUPPORTED(
      ConfigFips140_2(), "BoringSSL not built with the BoringCrypto module.");
}

TEST_F(Fips1402Test, NonFipsTypeNotPresent) {
  if (!internal::IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Only test in FIPS mode";
  }

  absl::StatusOr<const internal::KeyTypeInfoStore *> store =
      internal::ConfigurationImpl::GetKeyTypeInfoStore(ConfigFips140_2());
  ASSERT_THAT(store, IsOk());
  EXPECT_THAT((*store)->Get(AesCmacKeyManager().get_key_type()).status(),
              StatusIs(absl::StatusCode::kNotFound));
}

TEST_F(Fips1402Test, GetPrimitive) {
  if (!internal::IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Only test in FIPS mode";
  }

  absl::StatusOr<std::unique_ptr<KeysetHandle>> handle =
      KeysetHandle::GenerateNew(AeadKeyTemplates::Aes128Gcm(),
                                KeyGenConfigFips140_2());
  ASSERT_THAT(handle, IsOk());

  absl::StatusOr<std::unique_ptr<Aead>> aead =
      (*handle)->GetPrimitive<Aead>(ConfigFips140_2());
  ASSERT_THAT(aead, IsOk());

  std::string plaintext = "plaintext";
  std::string ad = "ad";
  absl::StatusOr<std::string> ciphertext = (*aead)->Encrypt(plaintext, ad);
  ASSERT_THAT(ciphertext, IsOk());
  EXPECT_THAT((*aead)->Decrypt(*ciphertext, ad), IsOkAndHolds(plaintext));
}

std::string TestCaseName(const TestParamInfo<Fips1402TestCase>& info) {
  return info.param.name;
}

std::string HmacTestVectorName(
    const TestParamInfo<internal::HmacTestVector>& info) {
  const HmacParameters& params = info.param.key.GetParameters();
  absl::string_view hash_name = "UnknownHash";
  switch (params.GetHashType()) {
    case HmacParameters::HashType::kSha1:
      hash_name = "Sha1";
      break;
    case HmacParameters::HashType::kSha224:
      hash_name = "Sha224";
      break;
    case HmacParameters::HashType::kSha256:
      hash_name = "Sha256";
      break;
    case HmacParameters::HashType::kSha384:
      hash_name = "Sha384";
      break;
    case HmacParameters::HashType::kSha512:
      hash_name = "Sha512";
      break;
    default:
      break;
  }
  absl::string_view variant_name = "UnknownVariant";
  switch (params.GetVariant()) {
    case HmacParameters::Variant::kTink:
      variant_name = "Tink";
      break;
    case HmacParameters::Variant::kCrunchy:
      variant_name = "Crunchy";
      break;
    case HmacParameters::Variant::kLegacy:
      variant_name = "Legacy";
      break;
    case HmacParameters::Variant::kNoPrefix:
      variant_name = "NoPrefix";
      break;
    default:
      break;
  }
  return absl::StrCat("Key", params.KeySizeInBytes(), "_", hash_name, "_Tag",
                      params.CryptographicTagSizeInBytes(), "_", variant_name);
}

// A non-FIPS key generation configuration which supports all the parameters
// in the Denied*Parameters() tables. Must be used with FIPS restrictions
// disabled.
const KeyGenConfiguration& NonFipsKeyGenConfig() {
  static const KeyGenConfiguration* instance = [] {
    KeyGenConfiguration* config = new KeyGenConfiguration();
    absl::StatusOr<internal::SerializationRegistry*> registry =
        internal::KeyGenConfigurationImpl::GetSerializationRegistry(*config);
    ABSL_CHECK_OK(registry);
    // AEAD.
    ABSL_CHECK_OK(
        internal::RegisterAesGcmSivProtoSerializationWithRegistry(**registry));
    ABSL_CHECK_OK(
        internal::KeyGenConfigurationImpl::AddKeyCreator<AesGcmSivParameters>(
            internal::CreateAesGcmSivKey, *config));
    ABSL_CHECK_OK(
        internal::RegisterAesEaxProtoSerializationWithRegistry(**registry));
    ABSL_CHECK_OK(
        internal::KeyGenConfigurationImpl::AddKeyCreator<AesEaxParameters>(
            internal::CreateAesEaxKey, *config));
    ABSL_CHECK_OK(
        internal::RegisterXChaCha20Poly1305ProtoSerializationWithRegistry(
            **registry));
    ABSL_CHECK_OK(internal::KeyGenConfigurationImpl::AddKeyCreator<
                  XChaCha20Poly1305Parameters>(
        internal::CreateXChaCha20Poly1305Key, *config));
    ABSL_CHECK_OK(
        internal::RegisterXAesGcmProtoSerializationWithRegistry(**registry));
    ABSL_CHECK_OK(
        internal::KeyGenConfigurationImpl::AddKeyCreator<XAesGcmParameters>(
            internal::CreateXAesGcmKey, *config));
    // MAC.
    ABSL_CHECK_OK(
        internal::RegisterAesCmacProtoSerializationWithRegistry(**registry));
    ABSL_CHECK_OK(
        internal::KeyGenConfigurationImpl::AddKeyCreator<AesCmacParameters>(
            internal::CreateAesCmacKey, *config));
    // PRF.
    ABSL_CHECK_OK(
        internal::RegisterAesCmacPrfProtoSerializationWithRegistry(**registry));
    ABSL_CHECK_OK(
        internal::KeyGenConfigurationImpl::AddKeyCreator<AesCmacPrfParameters>(
            internal::CreateAesCmacPrfKey, *config));
    ABSL_CHECK_OK(
        internal::RegisterHkdfPrfProtoSerializationWithRegistry(**registry));
    ABSL_CHECK_OK(
        internal::KeyGenConfigurationImpl::AddKeyCreator<HkdfPrfParameters>(
            internal::CreateHkdfPrfKey, *config));
    // Signature.
    ABSL_CHECK_OK(
        internal::RegisterEd25519ProtoSerializationWithRegistry(**registry));
    ABSL_CHECK_OK(
        internal::KeyGenConfigurationImpl::AddKeyCreator<Ed25519Parameters>(
            internal::CreateEd25519Key, *config));
    return config;
  }();
  return *instance;
}

// Base fixture for the tests parameterized over the tables in
// internal/testing/fips_140_2_test_vectors.h.
class Fips1402ParamTest : public ::testing::TestWithParam<Fips1402TestCase> {
 protected:
  void SetUp() override {
    if (!internal::IsFipsEnabledInSsl()) {
      GTEST_SKIP() << "Only test in FIPS mode";
    }
    // TODO(ambrosin): Check if we can do this in KeyGenConfigFips140_2()
    // / ConfigFips140_2(). Without this, generating a keyset from `Parameters`
    // with KeyGenConfigFips140_2() fails with "Failed to serialize legacy proto
    // parameters".
    ASSERT_THAT(internal::RegisterFips1402TestProtoSerializations(), IsOk());
    // ConfigFips140_2() and KeyGenConfigFips140_2() only enable the FIPS
    // restrictions once, when the static configuration is created, while
    // TearDown() disables them. Enable them explicitly for every test.
    internal::SetFipsRestricted();
  }

  void TearDown() override { internal::UnSetFipsRestricted(); }

  // Generates a keyset with a single key with the parameters of the current
  // test case, using `config`.
  absl::StatusOr<KeysetHandle> GenerateKeyset(
      const KeyGenConfiguration& config) {
    return KeysetHandleBuilder()
        .AddEntry(KeysetHandleBuilder::Entry::CreateFromParams(
            GetParam().params, KeyStatus::kEnabled, /*is_primary=*/true))
        .Build(config);
  }

  // Generates a keyset as in GenerateKeyset(), using a non-FIPS key gen config
  // and with FIPS restrictions disabled. This simulates a key which was
  // generated elsewhere (e.g. read from storage).
  absl::StatusOr<KeysetHandle> GenerateNonFipsKeyset() {
    internal::UnSetFipsRestricted();
    absl::StatusOr<KeysetHandle> handle = GenerateKeyset(NonFipsKeyGenConfig());
    internal::SetFipsRestricted();
    return handle;
  }
};

// AEAD.

using Fips1402AeadTest = Fips1402ParamTest;

TEST_P(Fips1402AeadTest, EncryptDecrypt) {
  absl::StatusOr<KeysetHandle> handle = GenerateKeyset(KeyGenConfigFips140_2());
  ASSERT_THAT(handle, IsOk());
  absl::StatusOr<std::unique_ptr<Aead>> aead =
      handle->GetPrimitive<Aead>(ConfigFips140_2());
  ASSERT_THAT(aead, IsOk());

  std::string plaintext = "plaintext";
  std::string ad = "ad";
  absl::StatusOr<std::string> ciphertext = (*aead)->Encrypt(plaintext, ad);
  ASSERT_THAT(ciphertext, IsOk());
  EXPECT_THAT((*aead)->Decrypt(*ciphertext, ad), IsOkAndHolds(plaintext));
  EXPECT_THAT((*aead)->Decrypt(*ciphertext, "wrong ad"), Not(IsOk()));
}

TEST_P(Fips1402AeadTest, GetPrimitiveFromKey) {
  absl::StatusOr<KeysetHandle> handle = GenerateKeyset(KeyGenConfigFips140_2());
  ASSERT_THAT(handle, IsOk());
  std::shared_ptr<const Key> key = handle->GetPrimary().GetKey();
  const AeadKey* aead_key = DynamicCast<const AeadKey*>(key.get());
  ASSERT_THAT(aead_key, NotNull());

  absl::StatusOr<std::unique_ptr<Aead>> aead =
      internal::ConfigurationImpl::GetPrimitiveFromKey<Aead>(ConfigFips140_2(),
                                                             *aead_key);
  ASSERT_THAT(aead, IsOk());

  std::string plaintext = "plaintext";
  std::string ad = "ad";
  absl::StatusOr<std::string> ciphertext = (*aead)->Encrypt(plaintext, ad);
  ASSERT_THAT(ciphertext, IsOk());
  EXPECT_THAT(*ciphertext, StartsWith(aead_key->GetOutputPrefix()));
  EXPECT_THAT((*aead)->Decrypt(*ciphertext, ad), IsOkAndHolds(plaintext));
  EXPECT_THAT((*aead)->Decrypt(*ciphertext, "wrong ad"), Not(IsOk()));
}

INSTANTIATE_TEST_SUITE_P(Fips1402AeadTests, Fips1402AeadTest,
                         ValuesIn(AllowedAeadParameters()), TestCaseName);

using Fips1402DeniedAeadTest = Fips1402ParamTest;

TEST_P(Fips1402DeniedAeadTest, GetPrimitiveFails) {
  absl::StatusOr<KeysetHandle> handle = GenerateNonFipsKeyset();
  ASSERT_THAT(handle, IsOk());
  EXPECT_THAT(handle->GetPrimitive<Aead>(ConfigFips140_2()), Not(IsOk()));
}

TEST_P(Fips1402DeniedAeadTest, GetPrimitiveFromKeyFails) {
  absl::StatusOr<KeysetHandle> handle = GenerateNonFipsKeyset();
  ASSERT_THAT(handle, IsOk());
  EXPECT_THAT(internal::ConfigurationImpl::GetPrimitiveFromKey<Aead>(
                  ConfigFips140_2(), *handle->GetPrimary().GetKey()),
              StatusIs(absl::StatusCode::kNotFound));
}

INSTANTIATE_TEST_SUITE_P(Fips1402DeniedAeadTests, Fips1402DeniedAeadTest,
                         ValuesIn(DeniedAeadParameters()), TestCaseName);

// MAC.

using Fips1402MacTest = Fips1402ParamTest;

TEST_P(Fips1402MacTest, ComputeVerify) {
  absl::StatusOr<KeysetHandle> handle = GenerateKeyset(KeyGenConfigFips140_2());
  ASSERT_THAT(handle, IsOk());
  absl::StatusOr<std::unique_ptr<Mac>> mac =
      handle->GetPrimitive<Mac>(ConfigFips140_2());
  ASSERT_THAT(mac, IsOk());

  std::string data = "data";
  absl::StatusOr<std::string> tag = (*mac)->ComputeMac(data);
  ASSERT_THAT(tag, IsOk());
  EXPECT_THAT((*mac)->VerifyMac(*tag, data), IsOk());
  EXPECT_THAT((*mac)->VerifyMac(*tag, "wrong data"), Not(IsOk()));
}

TEST_P(Fips1402MacTest, ChunkedComputeVerify) {
  absl::StatusOr<KeysetHandle> handle = GenerateKeyset(KeyGenConfigFips140_2());
  ASSERT_THAT(handle, IsOk());
  absl::StatusOr<std::unique_ptr<ChunkedMac>> chunked_mac =
      handle->GetPrimitive<ChunkedMac>(ConfigFips140_2());
  ASSERT_THAT(chunked_mac, IsOk());
  absl::StatusOr<std::unique_ptr<Mac>> mac =
      handle->GetPrimitive<Mac>(ConfigFips140_2());
  ASSERT_THAT(mac, IsOk());

  absl::StatusOr<std::unique_ptr<ChunkedMacComputation>> computation =
      (*chunked_mac)->CreateComputation();
  ASSERT_THAT(computation, IsOk());
  ASSERT_THAT((*computation)->Update("da"), IsOk());
  ASSERT_THAT((*computation)->Update("ta"), IsOk());
  absl::StatusOr<std::string> tag = (*computation)->ComputeMac();
  ASSERT_THAT(tag, IsOk());

  absl::StatusOr<std::unique_ptr<ChunkedMacVerification>> verification =
      (*chunked_mac)->CreateVerification(*tag);
  ASSERT_THAT(verification, IsOk());
  ASSERT_THAT((*verification)->Update("data"), IsOk());
  EXPECT_THAT((*verification)->VerifyMac(), IsOk());
  // The chunked tag is the same as the non-chunked one.
  EXPECT_THAT((*mac)->VerifyMac(*tag, "data"), IsOk());
}

TEST_P(Fips1402MacTest, GetPrimitiveFromKey) {
  absl::StatusOr<KeysetHandle> handle = GenerateKeyset(KeyGenConfigFips140_2());
  ASSERT_THAT(handle, IsOk());
  std::shared_ptr<const Key> key = handle->GetPrimary().GetKey();
  const MacKey* mac_key = DynamicCast<const MacKey*>(key.get());
  ASSERT_THAT(mac_key, NotNull());

  absl::StatusOr<std::unique_ptr<Mac>> mac =
      internal::ConfigurationImpl::GetPrimitiveFromKey<Mac>(ConfigFips140_2(),
                                                            *mac_key);
  ASSERT_THAT(mac, IsOk());

  std::string data = "data";
  absl::StatusOr<std::string> tag = (*mac)->ComputeMac(data);
  ASSERT_THAT(tag, IsOk());
  EXPECT_THAT(*tag, StartsWith(mac_key->GetOutputPrefix()));
  EXPECT_THAT((*mac)->VerifyMac(*tag, data), IsOk());
  EXPECT_THAT((*mac)->VerifyMac(*tag, "wrong data"), Not(IsOk()));

  absl::StatusOr<std::unique_ptr<ChunkedMac>> chunked_mac =
      internal::ConfigurationImpl::GetPrimitiveFromKey<ChunkedMac>(
          ConfigFips140_2(), *mac_key);
  ASSERT_THAT(chunked_mac, IsOk());

  absl::StatusOr<std::unique_ptr<ChunkedMacComputation>> computation =
      (*chunked_mac)->CreateComputation();
  ASSERT_THAT(computation, IsOk());
  ASSERT_THAT((*computation)->Update(data), IsOk());
  absl::StatusOr<std::string> chunked_tag = (*computation)->ComputeMac();
  ASSERT_THAT(chunked_tag, IsOk());
  EXPECT_THAT(*chunked_tag, StartsWith(mac_key->GetOutputPrefix()));
  EXPECT_THAT(*chunked_tag, Eq(*tag));

  absl::StatusOr<std::unique_ptr<ChunkedMacVerification>> verification =
      (*chunked_mac)->CreateVerification(*chunked_tag);
  ASSERT_THAT(verification, IsOk());
  ASSERT_THAT((*verification)->Update(data), IsOk());
  EXPECT_THAT((*verification)->VerifyMac(), IsOk());
}

INSTANTIATE_TEST_SUITE_P(Fips1402MacTests, Fips1402MacTest,
                         ValuesIn(AllowedMacParameters()), TestCaseName);

class Fips1402HmacVectorsTest
    : public ::testing::TestWithParam<internal::HmacTestVector> {
 protected:
  void SetUp() override {
    if (!internal::IsFipsEnabledInSsl()) {
      GTEST_SKIP() << "Only test in FIPS mode";
    }
    internal::SetFipsRestricted();
  }

  void TearDown() override { internal::UnSetFipsRestricted(); }
};

TEST_P(Fips1402HmacVectorsTest, ComputeAndVerifyViaKeysetHandle) {
  const internal::HmacTestVector& test_vector = GetParam();
  absl::StatusOr<KeysetHandle> handle =
      KeysetHandleBuilder()
          .AddEntry(KeysetHandleBuilder::Entry::CreateFromCopyableKey(
              test_vector.key, KeyStatus::kEnabled, /*is_primary=*/true))
          .Build(KeyGenConfigFips140_2());
  ASSERT_THAT(handle, IsOk());

  absl::StatusOr<std::unique_ptr<Mac>> mac =
      handle->GetPrimitive<Mac>(ConfigFips140_2());
  ASSERT_THAT(mac, IsOk());
  EXPECT_THAT((*mac)->ComputeMac(test_vector.message),
              IsOkAndHolds(Eq(test_vector.tag)));
  EXPECT_THAT((*mac)->VerifyMac(test_vector.tag, test_vector.message), IsOk());
  EXPECT_THAT((*mac)->VerifyMac(test_vector.tag, test_vector.message + "x"),
              StatusIs(absl::StatusCode::kInvalidArgument));
  for (size_t i = 0; i < test_vector.tag.size(); ++i) {
    SCOPED_TRACE(absl::StrCat("i = ", i));
    std::string modified_tag = test_vector.tag;
    modified_tag[i] ^= 0x01;
    EXPECT_THAT((*mac)->VerifyMac(modified_tag, test_vector.message),
                StatusIs(absl::StatusCode::kInvalidArgument));
  }

  absl::StatusOr<std::unique_ptr<ChunkedMac>> chunked_mac =
      handle->GetPrimitive<ChunkedMac>(ConfigFips140_2());
  ASSERT_THAT(chunked_mac, IsOk());

  size_t split = test_vector.message.size() / 2;
  absl::string_view message_view(test_vector.message);
  absl::StatusOr<std::unique_ptr<ChunkedMacComputation>> computation =
      (*chunked_mac)->CreateComputation();
  ASSERT_THAT(computation, IsOk());
  ASSERT_THAT((*computation)->Update(message_view.substr(0, split)), IsOk());
  ASSERT_THAT((*computation)->Update(message_view.substr(split)), IsOk());
  EXPECT_THAT((*computation)->ComputeMac(), IsOkAndHolds(Eq(test_vector.tag)));

  absl::StatusOr<std::unique_ptr<ChunkedMacVerification>> verification =
      (*chunked_mac)->CreateVerification(test_vector.tag);
  ASSERT_THAT(verification, IsOk());
  ASSERT_THAT((*verification)->Update(message_view.substr(0, split)), IsOk());
  ASSERT_THAT((*verification)->Update(message_view.substr(split)), IsOk());
  EXPECT_THAT((*verification)->VerifyMac(), IsOk());

  absl::StatusOr<std::unique_ptr<ChunkedMacVerification>> bad_verification =
      (*chunked_mac)->CreateVerification(test_vector.tag);
  ASSERT_THAT(bad_verification, IsOk());
  ASSERT_THAT((*bad_verification)->Update(test_vector.message + "x"), IsOk());
  EXPECT_THAT((*bad_verification)->VerifyMac(),
              StatusIs(absl::StatusCode::kUnknown));
}

TEST_P(Fips1402HmacVectorsTest, GetPrimitiveFromKey) {
  const internal::HmacTestVector& test_vector = GetParam();
  absl::StatusOr<std::unique_ptr<Mac>> mac =
      internal::ConfigurationImpl::GetPrimitiveFromKey<Mac>(ConfigFips140_2(),
                                                            test_vector.key);
  ASSERT_THAT(mac, IsOk());
  EXPECT_THAT((*mac)->ComputeMac(test_vector.message),
              IsOkAndHolds(Eq(test_vector.tag)));
  EXPECT_THAT((*mac)->VerifyMac(test_vector.tag, test_vector.message), IsOk());
  EXPECT_THAT((*mac)->VerifyMac(test_vector.tag, test_vector.message + "x"),
              StatusIs(absl::StatusCode::kInvalidArgument));

  absl::StatusOr<std::unique_ptr<ChunkedMac>> chunked_mac =
      internal::ConfigurationImpl::GetPrimitiveFromKey<ChunkedMac>(
          ConfigFips140_2(), test_vector.key);
  ASSERT_THAT(chunked_mac, IsOk());

  size_t split = test_vector.message.size() / 2;
  absl::string_view message_view(test_vector.message);
  absl::StatusOr<std::unique_ptr<ChunkedMacComputation>> computation =
      (*chunked_mac)->CreateComputation();
  ASSERT_THAT(computation, IsOk());
  ASSERT_THAT((*computation)->Update(message_view.substr(0, split)), IsOk());
  ASSERT_THAT((*computation)->Update(message_view.substr(split)), IsOk());
  EXPECT_THAT((*computation)->ComputeMac(), IsOkAndHolds(Eq(test_vector.tag)));

  absl::StatusOr<std::unique_ptr<ChunkedMacVerification>> verification =
      (*chunked_mac)->CreateVerification(test_vector.tag);
  ASSERT_THAT(verification, IsOk());
  ASSERT_THAT((*verification)->Update(message_view.substr(0, split)), IsOk());
  ASSERT_THAT((*verification)->Update(message_view.substr(split)), IsOk());
  EXPECT_THAT((*verification)->VerifyMac(), IsOk());

  absl::StatusOr<std::unique_ptr<ChunkedMacVerification>> bad_verification =
      (*chunked_mac)->CreateVerification(test_vector.tag);
  ASSERT_THAT(bad_verification, IsOk());
  ASSERT_THAT((*bad_verification)->Update(test_vector.message + "x"), IsOk());
  EXPECT_THAT((*bad_verification)->VerifyMac(),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

INSTANTIATE_TEST_SUITE_P(Fips1402HmacVectorsTests, Fips1402HmacVectorsTest,
                         ValuesIn(internal::CreateHmacTestVectors()),
                         HmacTestVectorName);

using Fips1402DeniedMacTest = Fips1402ParamTest;

TEST_P(Fips1402DeniedMacTest, GetPrimitiveFails) {
  absl::StatusOr<KeysetHandle> handle = GenerateNonFipsKeyset();
  ASSERT_THAT(handle, IsOk());
  EXPECT_THAT(handle->GetPrimitive<Mac>(ConfigFips140_2()), Not(IsOk()));
  EXPECT_THAT(handle->GetPrimitive<ChunkedMac>(ConfigFips140_2()), Not(IsOk()));
}

TEST_P(Fips1402DeniedMacTest, GetPrimitiveFromKeyFails) {
  absl::StatusOr<KeysetHandle> handle = GenerateNonFipsKeyset();
  ASSERT_THAT(handle, IsOk());
  EXPECT_THAT(internal::ConfigurationImpl::GetPrimitiveFromKey<Mac>(
                  ConfigFips140_2(), *handle->GetPrimary().GetKey()),
              StatusIs(absl::StatusCode::kNotFound));
  EXPECT_THAT(internal::ConfigurationImpl::GetPrimitiveFromKey<ChunkedMac>(
                  ConfigFips140_2(), *handle->GetPrimary().GetKey()),
              StatusIs(absl::StatusCode::kNotFound));
}

INSTANTIATE_TEST_SUITE_P(Fips1402DeniedMacTests, Fips1402DeniedMacTest,
                         ValuesIn(DeniedMacParameters()), TestCaseName);

// PRF.

using Fips1402PrfTest = Fips1402ParamTest;

TEST_P(Fips1402PrfTest, ComputePrimary) {
  absl::StatusOr<KeysetHandle> handle = GenerateKeyset(KeyGenConfigFips140_2());
  ASSERT_THAT(handle, IsOk());
  absl::StatusOr<std::unique_ptr<PrfSet>> prf_set =
      handle->GetPrimitive<PrfSet>(ConfigFips140_2());
  ASSERT_THAT(prf_set, IsOk());

  absl::StatusOr<std::string> output =
      (*prf_set)->ComputePrimary("input", /*output_length=*/16);
  ASSERT_THAT(output, IsOk());
  EXPECT_THAT(*output, SizeIs(16));
}

INSTANTIATE_TEST_SUITE_P(Fips1402PrfTests, Fips1402PrfTest,
                         ValuesIn(AllowedPrfParameters()), TestCaseName);

using Fips1402DeniedPrfTest = Fips1402ParamTest;

TEST_P(Fips1402DeniedPrfTest, GetPrimitiveFails) {
  absl::StatusOr<KeysetHandle> handle = GenerateNonFipsKeyset();
  ASSERT_THAT(handle, IsOk());
  EXPECT_THAT(handle->GetPrimitive<PrfSet>(ConfigFips140_2()), Not(IsOk()));
}

INSTANTIATE_TEST_SUITE_P(Fips1402DeniedPrfTests, Fips1402DeniedPrfTest,
                         ValuesIn(DeniedPrfParameters()), TestCaseName);

// Signature.

using Fips1402SignatureTest = Fips1402ParamTest;

TEST_P(Fips1402SignatureTest, SignVerify) {
  absl::StatusOr<KeysetHandle> handle = GenerateKeyset(KeyGenConfigFips140_2());
  ASSERT_THAT(handle, IsOk());
  absl::StatusOr<std::unique_ptr<PublicKeySign>> signer =
      handle->GetPrimitive<PublicKeySign>(ConfigFips140_2());
  ASSERT_THAT(signer, IsOk());

  std::string data = "data";
  absl::StatusOr<std::string> signature = (*signer)->Sign(data);
  ASSERT_THAT(signature, IsOk());

  absl::StatusOr<std::unique_ptr<KeysetHandle>> public_handle =
      handle->GetPublicKeysetHandle(KeyGenConfigFips140_2());
  ASSERT_THAT(public_handle, IsOk());
  absl::StatusOr<std::unique_ptr<PublicKeyVerify>> verifier =
      (*public_handle)->GetPrimitive<PublicKeyVerify>(ConfigFips140_2());
  ASSERT_THAT(verifier, IsOk());
  EXPECT_THAT((*verifier)->Verify(*signature, data), IsOk());
  EXPECT_THAT((*verifier)->Verify(*signature, "wrong data"), Not(IsOk()));
}

TEST_P(Fips1402SignatureTest, GetPrimitiveFromKey) {
  absl::StatusOr<KeysetHandle> handle = GenerateKeyset(KeyGenConfigFips140_2());
  ASSERT_THAT(handle, IsOk());
  std::shared_ptr<const Key> key = handle->GetPrimary().GetKey();
  const SignaturePrivateKey* private_key =
      DynamicCast<const SignaturePrivateKey*>(key.get());
  ASSERT_THAT(private_key, NotNull());

  absl::StatusOr<std::unique_ptr<PublicKeySign>> signer =
      internal::ConfigurationImpl::GetPrimitiveFromKey<PublicKeySign>(
          ConfigFips140_2(), *private_key);
  ASSERT_THAT(signer, IsOk());

  std::string data = "data";
  absl::StatusOr<std::string> signature = (*signer)->Sign(data);
  ASSERT_THAT(signature, IsOk());
  EXPECT_THAT(*signature, StartsWith(private_key->GetOutputPrefix()));

  absl::StatusOr<std::unique_ptr<PublicKeyVerify>> verifier =
      internal::ConfigurationImpl::GetPrimitiveFromKey<PublicKeyVerify>(
          ConfigFips140_2(), private_key->GetPublicKey());
  ASSERT_THAT(verifier, IsOk());
  EXPECT_THAT((*verifier)->Verify(*signature, data), IsOk());
  EXPECT_THAT((*verifier)->Verify(*signature, "wrong data"), Not(IsOk()));

  absl::StatusOr<std::unique_ptr<KeysetHandle>> public_handle =
      handle->GetPublicKeysetHandle(KeyGenConfigFips140_2());
  ASSERT_THAT(public_handle, IsOk());
  absl::StatusOr<std::unique_ptr<PublicKeyVerify>> wrapped_verifier =
      (*public_handle)->GetPrimitive<PublicKeyVerify>(ConfigFips140_2());
  ASSERT_THAT(wrapped_verifier, IsOk());
  EXPECT_THAT((*wrapped_verifier)->Verify(*signature, data), IsOk());
}

INSTANTIATE_TEST_SUITE_P(Fips1402SignatureTests, Fips1402SignatureTest,
                         ValuesIn(AllowedSignatureParameters()), TestCaseName);

class Fips1402SignatureVectorsTest
    : public ::testing::TestWithParam<internal::SignatureTestVector> {
 protected:
  void SetUp() override {
    if (!internal::IsFipsEnabledInSsl()) {
      GTEST_SKIP() << "Only test in FIPS mode";
    }
    internal::SetFipsRestricted();
  }

  void TearDown() override { internal::UnSetFipsRestricted(); }
};

TEST_P(Fips1402SignatureVectorsTest, SignAndVerifyViaKeysetHandle) {
  const internal::SignatureTestVector& test_vector = GetParam();
  absl::StatusOr<KeysetHandle> handle =
      KeysetHandleBuilder()
          .AddEntry(KeysetHandleBuilder::Entry::CreateFromKey(
              test_vector.signature_private_key, KeyStatus::kEnabled,
              /*is_primary=*/true))
          .Build(KeyGenConfigFips140_2());
  ASSERT_THAT(handle, IsOk());
  absl::StatusOr<std::unique_ptr<KeysetHandle>> public_handle =
      handle->GetPublicKeysetHandle(KeyGenConfigFips140_2());
  ASSERT_THAT(public_handle, IsOk());

  absl::StatusOr<std::unique_ptr<PublicKeyVerify>> verifier =
      (*public_handle)->GetPrimitive<PublicKeyVerify>(ConfigFips140_2());
  ASSERT_THAT(verifier, IsOk());
  EXPECT_THAT((*verifier)->Verify(test_vector.signature, test_vector.message),
              IsOk());
  EXPECT_THAT(
      (*verifier)->Verify(test_vector.signature, test_vector.message + "x"),
      Not(IsOk()));
  ASSERT_FALSE(test_vector.signature.empty());
  for (size_t idx : {size_t{0}, test_vector.signature.size() / 2,
                     test_vector.signature.size() - 1}) {
    std::string modified_signature = test_vector.signature;
    modified_signature[idx] ^= 0x01;
    EXPECT_THAT((*verifier)->Verify(modified_signature, test_vector.message),
                Not(IsOk()));
  }

  absl::StatusOr<std::unique_ptr<PublicKeySign>> signer =
      handle->GetPrimitive<PublicKeySign>(ConfigFips140_2());
  ASSERT_THAT(signer, IsOk());
  absl::StatusOr<std::string> signature = (*signer)->Sign(test_vector.message);
  ASSERT_THAT(signature, IsOk());
  EXPECT_THAT(*signature,
              StartsWith(test_vector.signature_private_key->GetOutputPrefix()));
  EXPECT_THAT((*verifier)->Verify(*signature, test_vector.message), IsOk());
  EXPECT_THAT((*verifier)->Verify(*signature, test_vector.message + "x"),
              Not(IsOk()));
}

TEST_P(Fips1402SignatureVectorsTest, GetPrimitiveFromKey) {
  const internal::SignatureTestVector& test_vector = GetParam();
  absl::StatusOr<std::unique_ptr<PublicKeyVerify>> verifier =
      internal::ConfigurationImpl::GetPrimitiveFromKey<PublicKeyVerify>(
          ConfigFips140_2(), test_vector.signature_private_key->GetPublicKey());
  ASSERT_THAT(verifier, IsOk());
  EXPECT_THAT((*verifier)->Verify(test_vector.signature, test_vector.message),
              IsOk());
  EXPECT_THAT(
      (*verifier)->Verify(test_vector.signature, test_vector.message + "x"),
      Not(IsOk()));
  ASSERT_FALSE(test_vector.signature.empty());
  for (size_t idx : {size_t{0}, test_vector.signature.size() / 2,
                     test_vector.signature.size() - 1}) {
    std::string modified_signature = test_vector.signature;
    modified_signature[idx] ^= 0x01;
    EXPECT_THAT((*verifier)->Verify(modified_signature, test_vector.message),
                Not(IsOk()));
  }

  absl::StatusOr<std::unique_ptr<PublicKeySign>> signer =
      internal::ConfigurationImpl::GetPrimitiveFromKey<PublicKeySign>(
          ConfigFips140_2(), *test_vector.signature_private_key);
  ASSERT_THAT(signer, IsOk());
  absl::StatusOr<std::string> signature = (*signer)->Sign(test_vector.message);
  ASSERT_THAT(signature, IsOk());
  EXPECT_THAT(*signature,
              StartsWith(test_vector.signature_private_key->GetOutputPrefix()));
  EXPECT_THAT((*verifier)->Verify(*signature, test_vector.message), IsOk());
  EXPECT_THAT((*verifier)->Verify(*signature, test_vector.message + "x"),
              Not(IsOk()));
}

INSTANTIATE_TEST_SUITE_P(Ecdsa, Fips1402SignatureVectorsTest,
                         ValuesIn(internal::CreateEcdsaTestVectors()));
INSTANTIATE_TEST_SUITE_P(RsaSsaPkcs1, Fips1402SignatureVectorsTest,
                         ValuesIn(internal::CreateRsaSsaPkcs1TestVectors()));
INSTANTIATE_TEST_SUITE_P(RsaSsaPss, Fips1402SignatureVectorsTest,
                         ValuesIn(internal::CreateRsaSsaPssTestVectors()));

using Fips1402DeniedSignatureTest = Fips1402ParamTest;

TEST_P(Fips1402DeniedSignatureTest, GetPrimitiveFails) {
  absl::StatusOr<KeysetHandle> handle = GenerateNonFipsKeyset();
  ASSERT_THAT(handle, IsOk());
  internal::UnSetFipsRestricted();
  absl::StatusOr<std::unique_ptr<KeysetHandle>> public_handle =
      handle->GetPublicKeysetHandle(NonFipsKeyGenConfig());
  internal::SetFipsRestricted();
  ASSERT_THAT(public_handle, IsOk());

  EXPECT_THAT(handle->GetPrimitive<PublicKeySign>(ConfigFips140_2()),
              Not(IsOk()));
  EXPECT_THAT(
      (*public_handle)->GetPrimitive<PublicKeyVerify>(ConfigFips140_2()),
      Not(IsOk()));
}

TEST_P(Fips1402DeniedSignatureTest, GetPrimitiveFromKeyFails) {
  absl::StatusOr<KeysetHandle> handle = GenerateNonFipsKeyset();
  ASSERT_THAT(handle, IsOk());
  internal::UnSetFipsRestricted();
  absl::StatusOr<std::unique_ptr<KeysetHandle>> public_handle =
      handle->GetPublicKeysetHandle(NonFipsKeyGenConfig());
  internal::SetFipsRestricted();
  ASSERT_THAT(public_handle, IsOk());

  EXPECT_THAT(internal::ConfigurationImpl::GetPrimitiveFromKey<PublicKeySign>(
                  ConfigFips140_2(), *handle->GetPrimary().GetKey()),
              StatusIs(absl::StatusCode::kNotFound));
  EXPECT_THAT(internal::ConfigurationImpl::GetPrimitiveFromKey<PublicKeyVerify>(
                  ConfigFips140_2(), *(*public_handle)->GetPrimary().GetKey()),
              StatusIs(absl::StatusCode::kNotFound));
}

INSTANTIATE_TEST_SUITE_P(Fips1402DeniedSignatureTests,
                         Fips1402DeniedSignatureTest,
                         ValuesIn(DeniedSignatureParameters()), TestCaseName);

using Fips1402AllowedSerializationTest = Fips1402ParamTest;

TEST_P(Fips1402AllowedSerializationTest, SerializationRegistry) {
  absl::StatusOr<const internal::SerializationRegistry*> registry =
      internal::ConfigurationImpl::GetSerializationRegistry(ConfigFips140_2());
  ASSERT_THAT(registry, IsOk());

  absl::StatusOr<std::unique_ptr<Serialization>> serialized_params =
      (*registry)->SerializeParameters<internal::ProtoParametersSerialization>(
          *GetParam().params);
  ASSERT_THAT(serialized_params, IsOk());
  absl::StatusOr<std::unique_ptr<Parameters>> parsed_params =
      (*registry)->ParseParameters(**serialized_params);
  ASSERT_THAT(parsed_params, IsOk());
  EXPECT_EQ(**parsed_params, *GetParam().params);
}

INSTANTIATE_TEST_SUITE_P(Aead, Fips1402AllowedSerializationTest,
                         ValuesIn(AllowedAeadParameters()), TestCaseName);
INSTANTIATE_TEST_SUITE_P(Mac, Fips1402AllowedSerializationTest,
                         ValuesIn(AllowedMacParameters()), TestCaseName);
INSTANTIATE_TEST_SUITE_P(Prf, Fips1402AllowedSerializationTest,
                         ValuesIn(AllowedPrfParameters()), TestCaseName);
INSTANTIATE_TEST_SUITE_P(Signature, Fips1402AllowedSerializationTest,
                         ValuesIn(AllowedSignatureParameters()), TestCaseName);

using Fips1402DeniedSerializationTest = Fips1402ParamTest;

TEST_P(Fips1402DeniedSerializationTest,
       SerializationRegistryRejectsDeniedParameters) {
  absl::StatusOr<const internal::SerializationRegistry*> registry =
      internal::ConfigurationImpl::GetSerializationRegistry(ConfigFips140_2());
  ASSERT_THAT(registry, IsOk());

  EXPECT_THAT(
      (*registry)->SerializeParameters<internal::ProtoParametersSerialization>(
          *GetParam().params),
      StatusIs(absl::StatusCode::kNotFound));
}

INSTANTIATE_TEST_SUITE_P(Aead, Fips1402DeniedSerializationTest,
                         ValuesIn(DeniedAeadParameters()), TestCaseName);
INSTANTIATE_TEST_SUITE_P(Mac, Fips1402DeniedSerializationTest,
                         ValuesIn(DeniedMacParameters()), TestCaseName);
INSTANTIATE_TEST_SUITE_P(Prf, Fips1402DeniedSerializationTest,
                         ValuesIn(DeniedPrfParameters()), TestCaseName);
INSTANTIATE_TEST_SUITE_P(Signature, Fips1402DeniedSerializationTest,
                         ValuesIn(DeniedSignatureParameters()), TestCaseName);

class Fips1402KeySerializationTest
    : public ::testing::TestWithParam<Fips1402KeyTestCase> {
 protected:
  void SetUp() override {
    if (!internal::IsFipsEnabledInSsl()) {
      GTEST_SKIP() << "Only test in FIPS mode";
    }
    internal::SetFipsRestricted();
  }

  void TearDown() override { internal::UnSetFipsRestricted(); }
};

TEST_P(Fips1402KeySerializationTest, KeySerializationRoundTrip) {
  absl::StatusOr<const internal::SerializationRegistry*> registry =
      internal::ConfigurationImpl::GetSerializationRegistry(ConfigFips140_2());
  ASSERT_THAT(registry, IsOk());

  EXPECT_THAT(RoundTripKey(**registry, *GetParam().key),
              IsOkAndHolds(Pointee(Eq(std::cref(*GetParam().key)))));
}

INSTANTIATE_TEST_SUITE_P(
    Fips1402KeySerializationTests, Fips1402KeySerializationTest,
    ValuesIn(AllowedFips1402Keys()),
    [](const TestParamInfo<Fips1402KeyTestCase>& info) {
      return info.param.name;
    });

}  // namespace
}  // namespace tink
}  // namespace crypto
