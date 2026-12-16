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

#include "tink/aead/internal/kms_aead_config_2026.h"

#include <atomic>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <utility>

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
#include "tink/aead/aead_parameters.h"
#include "tink/aead/aes_ctr_hmac_aead_key_manager.h"
#include "tink/aead/aes_ctr_hmac_aead_parameters.h"
#include "tink/aead/aes_eax_key_manager.h"
#include "tink/aead/aes_eax_parameters.h"
#include "tink/aead/aes_gcm_key_manager.h"
#include "tink/aead/aes_gcm_parameters.h"
#include "tink/aead/aes_gcm_siv_key_manager.h"
#include "tink/aead/aes_gcm_siv_parameters.h"
#include "tink/aead/internal/kms_aead_key_gen_config_2026.h"
#include "tink/aead/legacy_kms_aead_key.h"
#include "tink/aead/legacy_kms_aead_parameters.h"
#include "tink/aead/legacy_kms_envelope_aead_key.h"
#include "tink/aead/legacy_kms_envelope_aead_parameters.h"
#include "tink/aead/xchacha20_poly1305_key_manager.h"
#include "tink/aead/xchacha20_poly1305_parameters.h"
#include "tink/configuration.h"
#include "tink/insecure_secret_key_access.h"
#include "tink/internal/configuration_impl.h"
#include "tink/internal/key_gen_configuration_impl.h"
#include "tink/internal/keyset_wrapper_store.h"
#include "tink/internal/legacy_proto_key.h"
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
#include "tink/kms_client.h"
#include "tink/kms_clients.h"
#include "tink/parameters.h"
#include "tink/proto_keyset_format.h"
#include "tink/registry.h"
#include "tink/rtti.h"
#include "tink/secret_data.h"
#include "tink/util/test_util.h"

namespace crypto {
namespace tink {
namespace internal {
namespace {

using ::absl_testing::IsOk;
using ::absl_testing::IsOkAndHolds;
using ::absl_testing::StatusIs;
using ::crypto::tink::test::HexDecodeOrDie;
using ::testing::HasSubstr;
using ::testing::NotNull;
using ::testing::StartsWith;
using ::testing::Test;
using ::testing::TestParamInfo;
using ::testing::TestWithParam;
using ::testing::Values;

constexpr absl::string_view kKeyUriPrefix = "dummy-kms://";
constexpr absl::string_view kKeyUri = "dummy-kms://some_key";
constexpr absl::string_view kNullAeadKeyUri = "null-kms://null_key";
constexpr absl::string_view kNotFoundKeyUri = "not-found-kms://missing_key";
constexpr absl::string_view kMissingClientKeyUri = "missing-kms://unknown_key";

// NIST SP 800-38D AES-128-GCM golden test vector (raw IV || C || T).
constexpr absl::string_view kAesGcmGoldenPlaintextHex =
    "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a31"
    "8a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39"
    "1aafd255";
// Serialized AesGcmKey proto (field 3 = 16-byte key_value).
constexpr absl::string_view kAesGcmGoldenKeyProtoHex =
    "1a10feffe9928665731c6d6a8f9467308308";
constexpr absl::string_view kAesGcmGoldenCiphertextHex =
    "cafebabefacedbaddecaf88842831ec2217774244b7221b784d0d49ce3aa"
    "212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa05"
    "1ba30b396a0aac973d58e091473f59854d5c2af327cd64a62cf35abd2ba6"
    "fab4";
// 4-byte big-endian length of DummyAead("dummy-kms://some_key").Encrypt(
// kAesGcmGoldenKeyProtoHex, "") = 25 + 18 = 43 (0x0000002b).
constexpr absl::string_view kGoldenEnvelopeDekLengthHex = "0000002b";
constexpr absl::string_view kDummyAeadEmptyAdHeader =
    "20:0:dummy-kms://some_key";

std::atomic<int>& NotFoundKmsClientGetAeadCount() {
  static std::atomic<int> count{0};
  return count;
}

class NullAeadKmsClient : public KmsClient {
 public:
  bool DoesSupport(absl::string_view key_uri) const override {
    return key_uri == kNullAeadKeyUri;
  }

  absl::StatusOr<std::unique_ptr<Aead>> GetAead(
      absl::string_view key_uri) const override {
    if (!DoesSupport(key_uri)) {
      return absl::Status(absl::StatusCode::kInvalidArgument,
                          "key_uri not supported");
    }
    return std::unique_ptr<Aead>(nullptr);
  }
};

class CountingNotFoundKmsClient : public KmsClient {
 public:
  bool DoesSupport(absl::string_view key_uri) const override {
    return key_uri == kNotFoundKeyUri;
  }

  absl::StatusOr<std::unique_ptr<Aead>> GetAead(
      absl::string_view key_uri) const override {
    if (!DoesSupport(key_uri)) {
      return absl::InvalidArgumentError("key_uri not supported");
    }
    NotFoundKmsClientGetAeadCount().fetch_add(1, std::memory_order_relaxed);
    return absl::NotFoundError("simulated KMS key not found");
  }
};

void RegisterTestKmsClientsOnce() {
  static const bool kRegistered = [] {
    ABSL_CHECK_OK(KmsClients::Add(
        std::make_unique<test::DummyKmsClient>(kKeyUriPrefix, kKeyUri)));
    ABSL_CHECK_OK(KmsClients::Add(std::make_unique<NullAeadKmsClient>()));
    ABSL_CHECK_OK(
        KmsClients::Add(std::make_unique<CountingNotFoundKmsClient>()));
    return true;
  }();
  ABSL_CHECK(kRegistered);
}

std::shared_ptr<const AeadKey> CreateLegacyKmsAeadTestKey(
    LegacyKmsAeadParameters::Variant variant, std::optional<int> id_requirement,
    absl::string_view key_uri = kKeyUri) {
  absl::StatusOr<LegacyKmsAeadParameters> kms_params =
      LegacyKmsAeadParameters::Create(key_uri, variant);
  ABSL_CHECK_OK(kms_params);
  absl::StatusOr<LegacyKmsAeadKey> kms_key =
      LegacyKmsAeadKey::Create(*kms_params, id_requirement);
  ABSL_CHECK_OK(kms_key);
  return std::make_shared<LegacyKmsAeadKey>(*kms_key);
}

std::shared_ptr<const AeadKey> CreateLegacyKmsEnvelopeAeadTestKeyWithDek(
    LegacyKmsEnvelopeAeadParameters::Variant variant,
    std::optional<int> id_requirement,
    LegacyKmsEnvelopeAeadParameters::DekParsingStrategy dek_parsing_strategy,
    const AeadParameters& dek_params, absl::string_view key_uri = kKeyUri) {
  absl::StatusOr<LegacyKmsEnvelopeAeadParameters> envelope_params =
      LegacyKmsEnvelopeAeadParameters::Create(key_uri, variant,
                                              dek_parsing_strategy, dek_params);
  ABSL_CHECK_OK(envelope_params);
  absl::StatusOr<LegacyKmsEnvelopeAeadKey> envelope_key =
      LegacyKmsEnvelopeAeadKey::Create(*envelope_params, id_requirement);
  ABSL_CHECK_OK(envelope_key);
  return std::make_shared<LegacyKmsEnvelopeAeadKey>(*envelope_key);
}

std::shared_ptr<const AeadKey> CreateLegacyKmsEnvelopeAeadTestKey(
    LegacyKmsEnvelopeAeadParameters::Variant variant,
    std::optional<int> id_requirement, absl::string_view key_uri = kKeyUri) {
  absl::StatusOr<AesGcmParameters> dek_params =
      AesGcmParameters::Builder()
          .SetKeySizeInBytes(16)
          .SetIvSizeInBytes(12)
          .SetTagSizeInBytes(16)
          .SetVariant(AesGcmParameters::Variant::kNoPrefix)
          .Build();
  ABSL_CHECK_OK(dek_params);
  return CreateLegacyKmsEnvelopeAeadTestKeyWithDek(
      variant, id_requirement,
      LegacyKmsEnvelopeAeadParameters::DekParsingStrategy::kAssumeAesGcm,
      *dek_params, key_uri);
}

std::shared_ptr<const AeadKey> CreateAesCtrHmacEnvelopeTestKey() {
  absl::StatusOr<AesCtrHmacAeadParameters> dek_params =
      AesCtrHmacAeadParameters::Builder()
          .SetAesKeySizeInBytes(16)
          .SetHmacKeySizeInBytes(16)
          .SetIvSizeInBytes(12)
          .SetTagSizeInBytes(32)
          .SetHashType(AesCtrHmacAeadParameters::HashType::kSha256)
          .SetVariant(AesCtrHmacAeadParameters::Variant::kNoPrefix)
          .Build();
  ABSL_CHECK_OK(dek_params);
  return CreateLegacyKmsEnvelopeAeadTestKeyWithDek(
      LegacyKmsEnvelopeAeadParameters::Variant::kTink, /*id_requirement=*/456,
      LegacyKmsEnvelopeAeadParameters::DekParsingStrategy::kAssumeAesCtrHmac,
      *dek_params);
}

std::shared_ptr<const AeadKey> CreateAesEaxEnvelopeTestKey() {
  absl::StatusOr<AesEaxParameters> dek_params =
      AesEaxParameters::Builder()
          .SetKeySizeInBytes(16)
          .SetIvSizeInBytes(12)
          .SetTagSizeInBytes(16)
          .SetVariant(AesEaxParameters::Variant::kNoPrefix)
          .Build();
  ABSL_CHECK_OK(dek_params);
  return CreateLegacyKmsEnvelopeAeadTestKeyWithDek(
      LegacyKmsEnvelopeAeadParameters::Variant::kTink, /*id_requirement=*/456,
      LegacyKmsEnvelopeAeadParameters::DekParsingStrategy::kAssumeAesEax,
      *dek_params);
}

std::shared_ptr<const AeadKey> CreateAesGcmSivEnvelopeTestKey() {
  absl::StatusOr<AesGcmSivParameters> dek_params = AesGcmSivParameters::Create(
      /*key_size_in_bytes=*/16, AesGcmSivParameters::Variant::kNoPrefix);
  ABSL_CHECK_OK(dek_params);
  return CreateLegacyKmsEnvelopeAeadTestKeyWithDek(
      LegacyKmsEnvelopeAeadParameters::Variant::kTink, /*id_requirement=*/456,
      LegacyKmsEnvelopeAeadParameters::DekParsingStrategy::kAssumeAesGcmSiv,
      *dek_params);
}

std::shared_ptr<const AeadKey> CreateXChaCha20Poly1305EnvelopeTestKey() {
  absl::StatusOr<XChaCha20Poly1305Parameters> dek_params =
      XChaCha20Poly1305Parameters::Create(
          XChaCha20Poly1305Parameters::Variant::kNoPrefix);
  ABSL_CHECK_OK(dek_params);
  return CreateLegacyKmsEnvelopeAeadTestKeyWithDek(
      LegacyKmsEnvelopeAeadParameters::Variant::kTink, /*id_requirement=*/456,
      LegacyKmsEnvelopeAeadParameters::DekParsingStrategy::
          kAssumeXChaCha20Poly1305,
      *dek_params);
}

class KmsAead2026Test : public Test {
 public:
  static void SetUpTestSuite() { RegisterTestKmsClientsOnce(); }

  void SetUp() override {
    Registry::Reset();
    MutableSerializationRegistry::GlobalInstance().Reset();
  }

  void TearDown() override {
    Registry::Reset();
    MutableSerializationRegistry::GlobalInstance().Reset();
  }
};

TEST_F(KmsAead2026Test, PrimitiveWrapper) {
  Configuration config;
  ASSERT_THAT(AddKmsAead2026(config), IsOk());
  absl::StatusOr<const KeysetWrapperStore*> store =
      ConfigurationImpl::GetKeysetWrapperStore(config);
  ASSERT_THAT(store, IsOk());

  EXPECT_THAT((*store)->Get<Aead>(), IsOk());
  EXPECT_THAT((*store)->GetPrimitiveMode<Aead>(),
              IsOkAndHolds(PrimitiveMode::kPreferFull));
}

struct NamedKmsAeadKey {
  std::string test_name;
  std::shared_ptr<const AeadKey> key;
};

struct KmsAeadTestVector {
  std::string test_name;
  std::shared_ptr<const AeadKey> key;
  int32_t key_id;
  std::string plaintext;
  std::string associated_data;
  std::string ciphertext;
  std::string expected_ciphertext_prefix;
};

class KmsAead2026KeyTest : public TestWithParam<KmsAeadTestVector> {
 public:
  static void SetUpTestSuite() { RegisterTestKmsClientsOnce(); }

  void SetUp() override {
    Registry::Reset();
    MutableSerializationRegistry::GlobalInstance().Reset();
  }

  void TearDown() override {
    Registry::Reset();
    MutableSerializationRegistry::GlobalInstance().Reset();
  }
};

INSTANTIATE_TEST_SUITE_P(
    KmsAead2026KeyTestSuite, KmsAead2026KeyTest,
    Values(
        KmsAeadTestVector{
            /*test_name=*/"LegacyKmsAeadTink",
            /*key=*/
            CreateLegacyKmsAeadTestKey(LegacyKmsAeadParameters::Variant::kTink,
                                       /*id_requirement=*/123),
            /*key_id=*/123,
            /*plaintext=*/"plaintext",
            /*associated_data=*/"ad",
            /*ciphertext=*/
            absl::StrCat(HexDecodeOrDie("010000007b"),
                         "20:2:dummy-kms://some_keyadplaintext"),
            /*expected_ciphertext_prefix=*/
            absl::StrCat(HexDecodeOrDie("010000007b"),
                         "20:2:dummy-kms://some_keyadplaintext")},
        KmsAeadTestVector{/*test_name=*/"LegacyKmsAeadNoPrefix",
                          /*key=*/
                          CreateLegacyKmsAeadTestKey(
                              LegacyKmsAeadParameters::Variant::kNoPrefix,
                              /*id_requirement=*/std::nullopt),
                          /*key_id=*/123,
                          /*plaintext=*/"plaintext",
                          /*associated_data=*/"ad",
                          /*ciphertext=*/"20:2:dummy-kms://some_keyadplaintext",
                          /*expected_ciphertext_prefix=*/
                          "20:2:dummy-kms://some_keyadplaintext"},
        KmsAeadTestVector{
            /*test_name=*/"LegacyKmsEnvelopeAeadTink",
            /*key=*/
            CreateLegacyKmsEnvelopeAeadTestKey(
                LegacyKmsEnvelopeAeadParameters::Variant::kTink,
                /*id_requirement=*/456),
            /*key_id=*/456,
            /*plaintext=*/HexDecodeOrDie(kAesGcmGoldenPlaintextHex),
            /*associated_data=*/"",
            /*ciphertext=*/
            absl::StrCat(HexDecodeOrDie("01000001c8"),
                         HexDecodeOrDie(kGoldenEnvelopeDekLengthHex),
                         kDummyAeadEmptyAdHeader,
                         HexDecodeOrDie(kAesGcmGoldenKeyProtoHex),
                         HexDecodeOrDie(kAesGcmGoldenCiphertextHex)),
            /*expected_ciphertext_prefix=*/
            absl::StrCat(HexDecodeOrDie("01000001c8"),
                         HexDecodeOrDie(kGoldenEnvelopeDekLengthHex),
                         kDummyAeadEmptyAdHeader)},
        KmsAeadTestVector{
            /*test_name=*/"LegacyKmsEnvelopeAeadNoPrefix",
            /*key=*/
            CreateLegacyKmsEnvelopeAeadTestKey(
                LegacyKmsEnvelopeAeadParameters::Variant::kNoPrefix,
                /*id_requirement=*/std::nullopt),
            /*key_id=*/456,
            /*plaintext=*/HexDecodeOrDie(kAesGcmGoldenPlaintextHex),
            /*associated_data=*/"",
            /*ciphertext=*/
            absl::StrCat(HexDecodeOrDie(kGoldenEnvelopeDekLengthHex),
                         kDummyAeadEmptyAdHeader,
                         HexDecodeOrDie(kAesGcmGoldenKeyProtoHex),
                         HexDecodeOrDie(kAesGcmGoldenCiphertextHex)),
            /*expected_ciphertext_prefix=*/
            absl::StrCat(HexDecodeOrDie(kGoldenEnvelopeDekLengthHex),
                         kDummyAeadEmptyAdHeader)}),
    [](const TestParamInfo<KmsAeadTestVector>& info) {
      return info.param.test_name;
    });

TEST_P(KmsAead2026KeyTest, GetPrimitive) {
  // KmsEnvelopeAead still uses the global Registry to create and use DEKs.
  ASSERT_THAT(
      Registry::RegisterKeyTypeManager(std::make_unique<AesGcmKeyManager>(),
                                       /*new_key_allowed=*/true),
      IsOk());

  KeyGenConfiguration key_gen_config;
  ASSERT_THAT(AddKmsAeadKeyGen2026(key_gen_config), IsOk());
  Configuration config;
  ASSERT_THAT(AddKmsAead2026(config), IsOk());

  absl::StatusOr<std::unique_ptr<KeysetHandle>> handle =
      KeysetHandle::GenerateNewFromParameters(GetParam().key->GetParameters(),
                                              key_gen_config);
  ASSERT_THAT(handle, IsOk());

  absl::StatusOr<std::unique_ptr<Aead>> aead =
      (*handle)->GetPrimitive<Aead>(config);
  ASSERT_THAT(aead, IsOk());

  absl::StatusOr<std::string> ciphertext = (*aead)->Encrypt("plaintext", "ad");
  ASSERT_THAT(ciphertext, IsOk());
  EXPECT_THAT((*aead)->Decrypt(*ciphertext, "ad"), IsOkAndHolds("plaintext"));
}

TEST_P(KmsAead2026KeyTest, GetPrimitiveMatchesGoldenVector) {
  // KmsEnvelopeAead still uses the global Registry to create and use DEKs.
  ASSERT_THAT(
      Registry::RegisterKeyTypeManager(std::make_unique<AesGcmKeyManager>(),
                                       /*new_key_allowed=*/true),
      IsOk());

  KeyGenConfiguration key_gen_config;
  ASSERT_THAT(AddKmsAeadKeyGen2026(key_gen_config), IsOk());
  Configuration config;
  ASSERT_THAT(AddKmsAead2026(config), IsOk());

  const KmsAeadTestVector& vector = GetParam();
  KeysetHandleBuilder::Entry entry = KeysetHandleBuilder::Entry::CreateFromKey(
      vector.key, KeyStatus::kEnabled, /*is_primary=*/true);
  entry.SetFixedId(vector.key_id);
  absl::StatusOr<KeysetHandle> handle =
      KeysetHandleBuilder().AddEntry(std::move(entry)).Build(key_gen_config);
  ASSERT_THAT(handle, IsOk());

  absl::StatusOr<std::unique_ptr<Aead>> aead =
      handle->GetPrimitive<Aead>(config);
  ASSERT_THAT(aead, IsOk());

  EXPECT_THAT((*aead)->Decrypt(vector.ciphertext, vector.associated_data),
              IsOkAndHolds(vector.plaintext));
  absl::StatusOr<std::string> ciphertext =
      (*aead)->Encrypt(vector.plaintext, vector.associated_data);
  ASSERT_THAT(ciphertext, IsOk());
  EXPECT_THAT(*ciphertext, StartsWith(vector.expected_ciphertext_prefix));
  EXPECT_THAT((*aead)->Decrypt(*ciphertext, vector.associated_data),
              IsOkAndHolds(vector.plaintext));
}

TEST_P(KmsAead2026KeyTest, GetPrimitiveFromKey) {
  // KmsEnvelopeAead still uses the global Registry to create and use DEKs.
  ASSERT_THAT(
      Registry::RegisterKeyTypeManager(std::make_unique<AesGcmKeyManager>(),
                                       /*new_key_allowed=*/true),
      IsOk());

  Configuration config;
  ASSERT_THAT(AddKmsAead2026(config), IsOk());

  const KmsAeadTestVector& vector = GetParam();
  absl::StatusOr<std::unique_ptr<Aead>> aead =
      ConfigurationImpl::GetPrimitiveFromKey<Aead>(config, *vector.key);
  ASSERT_THAT(aead, IsOk());

  EXPECT_THAT((*aead)->Decrypt(vector.ciphertext, vector.associated_data),
              IsOkAndHolds(vector.plaintext));
  absl::StatusOr<std::string> ciphertext =
      (*aead)->Encrypt(vector.plaintext, vector.associated_data);
  ASSERT_THAT(ciphertext, IsOk());
  EXPECT_THAT(*ciphertext, StartsWith(vector.expected_ciphertext_prefix));
  EXPECT_THAT((*aead)->Decrypt(*ciphertext, vector.associated_data),
              IsOkAndHolds(vector.plaintext));
}

class LegacyKmsAead2026GoldenEncryptTest
    : public TestWithParam<KmsAeadTestVector> {
 public:
  static void SetUpTestSuite() { RegisterTestKmsClientsOnce(); }

  void SetUp() override {
    MutableSerializationRegistry::GlobalInstance().Reset();
  }

  void TearDown() override {
    MutableSerializationRegistry::GlobalInstance().Reset();
  }
};

INSTANTIATE_TEST_SUITE_P(
    LegacyKmsAead2026GoldenEncryptTestSuite, LegacyKmsAead2026GoldenEncryptTest,
    Values(
        KmsAeadTestVector{
            /*test_name=*/"LegacyKmsAeadTink",
            /*key=*/
            CreateLegacyKmsAeadTestKey(LegacyKmsAeadParameters::Variant::kTink,
                                       /*id_requirement=*/123),
            /*key_id=*/123,
            /*plaintext=*/"plaintext",
            /*associated_data=*/"ad",
            /*ciphertext=*/
            absl::StrCat(HexDecodeOrDie("010000007b"),
                         "20:2:dummy-kms://some_keyadplaintext"),
            /*expected_ciphertext_prefix=*/""},
        KmsAeadTestVector{/*test_name=*/"LegacyKmsAeadNoPrefix",
                          /*key=*/
                          CreateLegacyKmsAeadTestKey(
                              LegacyKmsAeadParameters::Variant::kNoPrefix,
                              /*id_requirement=*/std::nullopt),
                          /*key_id=*/123,
                          /*plaintext=*/"plaintext",
                          /*associated_data=*/"ad",
                          /*ciphertext=*/"20:2:dummy-kms://some_keyadplaintext",
                          /*expected_ciphertext_prefix=*/""}),
    [](const TestParamInfo<KmsAeadTestVector>& info) {
      return info.param.test_name;
    });

TEST_P(LegacyKmsAead2026GoldenEncryptTest, EncryptMatchesGoldenCiphertext) {
  KeyGenConfiguration key_gen_config;
  ASSERT_THAT(AddKmsAeadKeyGen2026(key_gen_config), IsOk());
  Configuration config;
  ASSERT_THAT(AddKmsAead2026(config), IsOk());

  const KmsAeadTestVector& vector = GetParam();
  absl::StatusOr<std::unique_ptr<Aead>> from_key =
      ConfigurationImpl::GetPrimitiveFromKey<Aead>(config, *vector.key);
  ASSERT_THAT(from_key, IsOk());
  EXPECT_THAT((*from_key)->Encrypt(vector.plaintext, vector.associated_data),
              IsOkAndHolds(vector.ciphertext));

  KeysetHandleBuilder::Entry entry = KeysetHandleBuilder::Entry::CreateFromKey(
      vector.key, KeyStatus::kEnabled, /*is_primary=*/true);
  entry.SetFixedId(vector.key_id);
  absl::StatusOr<KeysetHandle> handle =
      KeysetHandleBuilder().AddEntry(std::move(entry)).Build(key_gen_config);
  ASSERT_THAT(handle, IsOk());

  absl::StatusOr<std::unique_ptr<Aead>> from_handle =
      handle->GetPrimitive<Aead>(config);
  ASSERT_THAT(from_handle, IsOk());
  EXPECT_THAT((*from_handle)->Encrypt(vector.plaintext, vector.associated_data),
              IsOkAndHolds(vector.ciphertext));
}

class KmsAead2026TinkPrefixKeyTest : public TestWithParam<NamedKmsAeadKey> {
 public:
  static void SetUpTestSuite() { RegisterTestKmsClientsOnce(); }

  void SetUp() override {
    Registry::Reset();
    MutableSerializationRegistry::GlobalInstance().Reset();
  }

  void TearDown() override {
    Registry::Reset();
    MutableSerializationRegistry::GlobalInstance().Reset();
  }
};

INSTANTIATE_TEST_SUITE_P(
    KmsAead2026TinkPrefixKeyTestSuite, KmsAead2026TinkPrefixKeyTest,
    Values(NamedKmsAeadKey{"LegacyKmsAeadTink",
                           CreateLegacyKmsAeadTestKey(
                               LegacyKmsAeadParameters::Variant::kTink,
                               /*id_requirement=*/123)},
           NamedKmsAeadKey{"LegacyKmsEnvelopeAeadTink",
                           CreateLegacyKmsEnvelopeAeadTestKey(
                               LegacyKmsEnvelopeAeadParameters::Variant::kTink,
                               /*id_requirement=*/456)}),
    [](const TestParamInfo<NamedKmsAeadKey>& info) {
      return info.param.test_name;
    });

TEST_P(KmsAead2026TinkPrefixKeyTest, DecryptFailsOnMismatchedPrefix) {
  ASSERT_THAT(
      Registry::RegisterKeyTypeManager(std::make_unique<AesGcmKeyManager>(),
                                       /*new_key_allowed=*/true),
      IsOk());

  Configuration config;
  ASSERT_THAT(AddKmsAead2026(config), IsOk());

  const AeadKey& key = *GetParam().key;
  absl::StatusOr<std::unique_ptr<Aead>> aead =
      ConfigurationImpl::GetPrimitiveFromKey<Aead>(config, key);
  ASSERT_THAT(aead, IsOk());

  absl::StatusOr<std::string> ciphertext = (*aead)->Encrypt("plaintext", "ad");
  ASSERT_THAT(ciphertext, IsOk());
  ASSERT_THAT(*ciphertext, StartsWith(key.GetOutputPrefix()));

  std::string bad_prefix_ciphertext = *ciphertext;
  bad_prefix_ciphertext[0] ^= 0xff;
  EXPECT_THAT((*aead)->Decrypt(bad_prefix_ciphertext, "ad"),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

class KmsEnvelopeAead2026DekTest : public TestWithParam<NamedKmsAeadKey> {
 public:
  static void SetUpTestSuite() { RegisterTestKmsClientsOnce(); }

  void SetUp() override {
    Registry::Reset();
    MutableSerializationRegistry::GlobalInstance().Reset();
  }

  void TearDown() override {
    Registry::Reset();
    MutableSerializationRegistry::GlobalInstance().Reset();
  }
};

INSTANTIATE_TEST_SUITE_P(
    KmsEnvelopeAead2026DekTestSuite, KmsEnvelopeAead2026DekTest,
    Values(NamedKmsAeadKey{"AesCtrHmacAead", CreateAesCtrHmacEnvelopeTestKey()},
           NamedKmsAeadKey{"AesEax", CreateAesEaxEnvelopeTestKey()},
           NamedKmsAeadKey{"AesGcm",
                           CreateLegacyKmsEnvelopeAeadTestKey(
                               LegacyKmsEnvelopeAeadParameters::Variant::kTink,
                               /*id_requirement=*/456)},
           NamedKmsAeadKey{"AesGcmSiv", CreateAesGcmSivEnvelopeTestKey()},
           NamedKmsAeadKey{"XChaCha20Poly1305",
                           CreateXChaCha20Poly1305EnvelopeTestKey()}),
    [](const TestParamInfo<NamedKmsAeadKey>& info) {
      return info.param.test_name;
    });

TEST_P(KmsEnvelopeAead2026DekTest, GetPrimitiveFromKey) {
  ASSERT_THAT(Registry::RegisterKeyTypeManager(
                  std::make_unique<AesCtrHmacAeadKeyManager>(),
                  /*new_key_allowed=*/true),
              IsOk());
  ASSERT_THAT(
      Registry::RegisterKeyTypeManager(std::make_unique<AesEaxKeyManager>(),
                                       /*new_key_allowed=*/true),
      IsOk());
  ASSERT_THAT(
      Registry::RegisterKeyTypeManager(std::make_unique<AesGcmKeyManager>(),
                                       /*new_key_allowed=*/true),
      IsOk());
  ASSERT_THAT(
      Registry::RegisterKeyTypeManager(std::make_unique<AesGcmSivKeyManager>(),
                                       /*new_key_allowed=*/true),
      IsOk());
  ASSERT_THAT(Registry::RegisterKeyTypeManager(
                  std::make_unique<XChaCha20Poly1305KeyManager>(),
                  /*new_key_allowed=*/true),
              IsOk());

  Configuration config;
  ASSERT_THAT(AddKmsAead2026(config), IsOk());

  const AeadKey& key = *GetParam().key;
  absl::StatusOr<std::unique_ptr<Aead>> aead =
      ConfigurationImpl::GetPrimitiveFromKey<Aead>(config, key);
  ASSERT_THAT(aead, IsOk());

  absl::StatusOr<std::string> ciphertext = (*aead)->Encrypt("plaintext", "ad");
  ASSERT_THAT(ciphertext, IsOk());
  EXPECT_THAT(*ciphertext, StartsWith(key.GetOutputPrefix()));
  EXPECT_THAT((*aead)->Decrypt(*ciphertext, "ad"), IsOkAndHolds("plaintext"));
}

TEST_F(KmsAead2026Test, GetPrimitiveFromKeyFailsWhenKmsClientReturnsNull) {
  Configuration config;
  ASSERT_THAT(AddKmsAead2026(config), IsOk());

  std::shared_ptr<const AeadKey> key =
      CreateLegacyKmsAeadTestKey(LegacyKmsAeadParameters::Variant::kTink,
                                 /*id_requirement=*/123, kNullAeadKeyUri);
  EXPECT_THAT(ConfigurationImpl::GetPrimitiveFromKey<Aead>(config, *key),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

class KmsAead2026MissingClientTest : public TestWithParam<NamedKmsAeadKey> {
 public:
  static void SetUpTestSuite() { RegisterTestKmsClientsOnce(); }

  void SetUp() override {
    Registry::Reset();
    MutableSerializationRegistry::GlobalInstance().Reset();
  }

  void TearDown() override {
    Registry::Reset();
    MutableSerializationRegistry::GlobalInstance().Reset();
  }
};

INSTANTIATE_TEST_SUITE_P(
    KmsAead2026MissingClientTestSuite, KmsAead2026MissingClientTest,
    Values(NamedKmsAeadKey{"LegacyKmsAead",
                           CreateLegacyKmsAeadTestKey(
                               LegacyKmsAeadParameters::Variant::kTink,
                               /*id_requirement=*/123, kMissingClientKeyUri)},
           NamedKmsAeadKey{"LegacyKmsEnvelopeAead",
                           CreateLegacyKmsEnvelopeAeadTestKey(
                               LegacyKmsEnvelopeAeadParameters::Variant::kTink,
                               /*id_requirement=*/456, kMissingClientKeyUri)}),
    [](const TestParamInfo<NamedKmsAeadKey>& info) {
      return info.param.test_name;
    });

TEST_P(KmsAead2026MissingClientTest, GetPrimitiveFailsWhenKmsClientIsMissing) {
  ASSERT_THAT(
      Registry::RegisterKeyTypeManager(std::make_unique<AesGcmKeyManager>(),
                                       /*new_key_allowed=*/true),
      IsOk());

  KeyGenConfiguration key_gen_config;
  ASSERT_THAT(AddKmsAeadKeyGen2026(key_gen_config), IsOk());
  Configuration config;
  ASSERT_THAT(AddKmsAead2026(config), IsOk());

  absl::StatusOr<std::unique_ptr<KeysetHandle>> handle =
      KeysetHandle::GenerateNewFromParameters(GetParam().key->GetParameters(),
                                              key_gen_config);
  ASSERT_THAT(handle, IsOk());

  EXPECT_THAT(
      (*handle)->GetPrimitive<Aead>(config),
      StatusIs(absl::StatusCode::kNotFound, HasSubstr("no KmsClient found")));
}

class KmsAead2026GetAeadNotFoundTest : public TestWithParam<NamedKmsAeadKey> {
 public:
  static void SetUpTestSuite() { RegisterTestKmsClientsOnce(); }

  void SetUp() override {
    Registry::Reset();
    MutableSerializationRegistry::GlobalInstance().Reset();
  }

  void TearDown() override {
    Registry::Reset();
    MutableSerializationRegistry::GlobalInstance().Reset();
  }
};

INSTANTIATE_TEST_SUITE_P(
    KmsAead2026GetAeadNotFoundTestSuite, KmsAead2026GetAeadNotFoundTest,
    Values(NamedKmsAeadKey{"LegacyKmsAead",
                           CreateLegacyKmsAeadTestKey(
                               LegacyKmsAeadParameters::Variant::kTink,
                               /*id_requirement=*/123, kNotFoundKeyUri)},
           NamedKmsAeadKey{"LegacyKmsEnvelopeAead",
                           CreateLegacyKmsEnvelopeAeadTestKey(
                               LegacyKmsEnvelopeAeadParameters::Variant::kTink,
                               /*id_requirement=*/456, kNotFoundKeyUri)}),
    [](const TestParamInfo<NamedKmsAeadKey>& info) {
      return info.param.test_name;
    });

TEST_P(KmsAead2026GetAeadNotFoundTest,
       GetPrimitiveDoesNotRetryWhenKmsClientReturnsNotFound) {
  ASSERT_THAT(
      Registry::RegisterKeyTypeManager(std::make_unique<AesGcmKeyManager>(),
                                       /*new_key_allowed=*/true),
      IsOk());

  KeyGenConfiguration key_gen_config;
  ASSERT_THAT(AddKmsAeadKeyGen2026(key_gen_config), IsOk());
  Configuration config;
  ASSERT_THAT(AddKmsAead2026(config), IsOk());

  absl::StatusOr<std::unique_ptr<KeysetHandle>> handle =
      KeysetHandle::GenerateNewFromParameters(GetParam().key->GetParameters(),
                                              key_gen_config);
  ASSERT_THAT(handle, IsOk());

  NotFoundKmsClientGetAeadCount().store(0, std::memory_order_relaxed);
  EXPECT_THAT((*handle)->GetPrimitive<Aead>(config),
              StatusIs(absl::StatusCode::kNotFound,
                       HasSubstr("simulated KMS key not found")));
  EXPECT_EQ(NotFoundKmsClientGetAeadCount().load(std::memory_order_relaxed), 1);
}

TEST_F(KmsAead2026Test, GetPrimitiveFailsWhenDekKeyManagerIsMissing) {
  KeyGenConfiguration key_gen_config;
  ASSERT_THAT(AddKmsAeadKeyGen2026(key_gen_config), IsOk());
  Configuration config;
  ASSERT_THAT(AddKmsAead2026(config), IsOk());

  std::shared_ptr<const AeadKey> key = CreateLegacyKmsEnvelopeAeadTestKey(
      LegacyKmsEnvelopeAeadParameters::Variant::kTink, /*id_requirement=*/456);
  absl::StatusOr<std::unique_ptr<KeysetHandle>> handle =
      KeysetHandle::GenerateNewFromParameters(key->GetParameters(),
                                              key_gen_config);
  ASSERT_THAT(handle, IsOk());

  EXPECT_THAT((*handle)->GetPrimitive<Aead>(config),
              StatusIs(absl::StatusCode::kNotFound, HasSubstr("AesGcmKey")));
}

TEST_P(KmsAead2026KeyTest, GetPrimitiveFromKeyFailsInFipsMode) {
  Configuration config;
  ASSERT_THAT(AddKmsAead2026(config), IsOk());

  ScopedFipsRestriction fips_restriction;
  EXPECT_THAT(
      ConfigurationImpl::GetPrimitiveFromKey<Aead>(config, *GetParam().key),
      StatusIs(absl::StatusCode::kInternal));
}

TEST_P(KmsAead2026KeyTest, GlobalSerializationRegistry) {
  MutableSerializationRegistry::GlobalInstance().Reset();
  Configuration config;
  ASSERT_THAT(AddKmsAead2026(config), IsOk());

  const Key& key = *GetParam().key;
  absl::StatusOr<std::unique_ptr<ProtoKeySerialization>> serialized_key =
      MutableSerializationRegistry::GlobalInstance()
          .SerializeKey<ProtoKeySerialization>(key,
                                               InsecureSecretKeyAccess::Get());
  ASSERT_THAT(serialized_key, IsOk());
  absl::StatusOr<std::unique_ptr<Key>> parsed_key =
      MutableSerializationRegistry::GlobalInstance().ParseKey(
          **serialized_key, InsecureSecretKeyAccess::Get());
  ASSERT_THAT(parsed_key, IsOk());
  EXPECT_EQ(**parsed_key, key);
}

TEST_P(KmsAead2026KeyTest, GetPrimitiveFromLegacyProtoKeyHandle) {
  // KmsEnvelopeAead still uses the global Registry to create and use DEKs.
  ASSERT_THAT(
      Registry::RegisterKeyTypeManager(std::make_unique<AesGcmKeyManager>(),
                                       /*new_key_allowed=*/true),
      IsOk());

  KeyGenConfiguration key_gen_config;
  ASSERT_THAT(AddKmsAeadKeyGen2026(key_gen_config), IsOk());

  const KmsAeadTestVector& vector = GetParam();
  KeysetHandleBuilder::Entry entry = KeysetHandleBuilder::Entry::CreateFromKey(
      vector.key, KeyStatus::kEnabled, /*is_primary=*/true);
  entry.SetFixedId(vector.key_id);
  absl::StatusOr<KeysetHandle> typed_handle =
      KeysetHandleBuilder().AddEntry(std::move(entry)).Build(key_gen_config);
  ASSERT_THAT(typed_handle, IsOk());

  absl::StatusOr<SecretData> serialized_keyset =
      SerializeKeysetToProtoKeysetFormat(*typed_handle,
                                         InsecureSecretKeyAccess::Get());
  ASSERT_THAT(serialized_keyset, IsOk());

  // Parse before `AddKmsAead2026` registers global proto serializations so the
  // handle caches a `LegacyProtoKey`.
  MutableSerializationRegistry::GlobalInstance().Reset();
  absl::StatusOr<KeysetHandle> legacy_handle = ParseKeysetFromProtoKeysetFormat(
      serialized_keyset->AsStringView(), InsecureSecretKeyAccess::Get());
  ASSERT_THAT(legacy_handle, IsOk());
  ASSERT_THAT(DynamicCast<const LegacyProtoKey*>(
                  legacy_handle->GetPrimary().GetKey().get()),
              NotNull());

  Configuration config;
  ASSERT_THAT(AddKmsAead2026(config), IsOk());

  absl::StatusOr<std::unique_ptr<Aead>> aead =
      legacy_handle->GetPrimitive<Aead>(config);
  ASSERT_THAT(aead, IsOk());
  EXPECT_THAT((*aead)->Decrypt(vector.ciphertext, vector.associated_data),
              IsOkAndHolds(vector.plaintext));
  absl::StatusOr<std::string> ciphertext =
      (*aead)->Encrypt(vector.plaintext, vector.associated_data);
  ASSERT_THAT(ciphertext, IsOk());
  EXPECT_THAT(*ciphertext, StartsWith(vector.expected_ciphertext_prefix));
  EXPECT_THAT((*aead)->Decrypt(*ciphertext, vector.associated_data),
              IsOkAndHolds(vector.plaintext));
}

TEST_P(KmsAead2026KeyTest, SerializationRegistry) {
  Configuration config;
  ASSERT_THAT(AddKmsAead2026(config), IsOk());
  absl::StatusOr<SerializationRegistry*> registry =
      ConfigurationImpl::GetSerializationRegistry(config);
  ASSERT_THAT(registry, IsOk());

  KeyGenConfiguration key_gen_config;
  ASSERT_THAT(AddKmsAeadKeyGen2026(key_gen_config), IsOk());
  absl::StatusOr<SerializationRegistry*> key_gen_registry =
      KeyGenConfigurationImpl::GetSerializationRegistry(key_gen_config);
  ASSERT_THAT(key_gen_registry, IsOk());

  const Key& key = *GetParam().key;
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
                key.GetParameters());
    ASSERT_THAT(serialized_params, IsOk());
    absl::StatusOr<std::unique_ptr<Parameters>> parsed_params =
        serialization_registry->ParseParameters(**serialized_params);
    ASSERT_THAT(parsed_params, IsOk());
    EXPECT_EQ(**parsed_params, key.GetParameters());

    absl::StatusOr<std::unique_ptr<Serialization>> serialized_key =
        serialization_registry->SerializeKey<ProtoKeySerialization>(
            key, InsecureSecretKeyAccess::Get());
    ASSERT_THAT(serialized_key, IsOk());
    absl::StatusOr<std::unique_ptr<Key>> parsed_key =
        serialization_registry->ParseKey(**serialized_key,
                                         InsecureSecretKeyAccess::Get());
    ASSERT_THAT(parsed_key, IsOk());
    EXPECT_EQ(**parsed_key, key);
  }
}

}  // namespace
}  // namespace internal
}  // namespace tink
}  // namespace crypto
