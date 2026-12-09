// Copyright 2022 Google LLC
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

#include "tink/hybrid/internal/hpke_util.h"

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/status/status.h"
#include "absl/status/status_matchers.h"
#include "absl/status/statusor.h"
#include "tink/hybrid/hpke_parameters.h"
#include "tink/hybrid/internal/hpke_test_util.h"
#include "tink/util/test_matchers.h"
#include "proto/hpke.pb.h"

namespace crypto {
namespace tink {
namespace internal {
namespace {

using ::absl_testing::IsOk;
using ::absl_testing::IsOkAndHolds;
using ::absl_testing::StatusIs;
using ::testing::Eq;
using ::testing::Values;

struct HpkeParamsConversionTestCase {
  google::crypto::tink::HpkeParams input;
  HpkeParams expected;
};

using HpkeParamsConversionTest =
    testing::TestWithParam<HpkeParamsConversionTestCase>;

INSTANTIATE_TEST_SUITE_P(
    HpkeParamsConversionTestSuite, HpkeParamsConversionTest,
    Values(
        HpkeParamsConversionTestCase{
            CreateHpkeParams(google::crypto::tink::DHKEM_P256_HKDF_SHA256,
                             google::crypto::tink::HKDF_SHA256,
                             google::crypto::tink::AES_128_GCM),
            HpkeParams{HpkeKem::kP256HkdfSha256, HpkeKdf::kHkdfSha256,
                       HpkeAead::kAes128Gcm}},
        HpkeParamsConversionTestCase{
            CreateHpkeParams(google::crypto::tink::DHKEM_P256_HKDF_SHA256,
                             google::crypto::tink::HKDF_SHA256,
                             google::crypto::tink::AES_256_GCM),
            HpkeParams{HpkeKem::kP256HkdfSha256, HpkeKdf::kHkdfSha256,
                       HpkeAead::kAes256Gcm}},
        HpkeParamsConversionTestCase{
            CreateHpkeParams(google::crypto::tink::DHKEM_P256_HKDF_SHA256,
                             google::crypto::tink::HKDF_SHA256,
                             google::crypto::tink::CHACHA20_POLY1305),
            HpkeParams{HpkeKem::kP256HkdfSha256, HpkeKdf::kHkdfSha256,
                       HpkeAead::kChaCha20Poly1305}},
        HpkeParamsConversionTestCase{
            CreateHpkeParams(google::crypto::tink::DHKEM_P384_HKDF_SHA384,
                             google::crypto::tink::HKDF_SHA256,
                             google::crypto::tink::AES_128_GCM),
            HpkeParams{HpkeKem::kP384HkdfSha384, HpkeKdf::kHkdfSha256,
                       HpkeAead::kAes128Gcm}},
        HpkeParamsConversionTestCase{
            CreateHpkeParams(google::crypto::tink::DHKEM_P384_HKDF_SHA384,
                             google::crypto::tink::HKDF_SHA384,
                             google::crypto::tink::AES_128_GCM),
            HpkeParams{HpkeKem::kP384HkdfSha384, HpkeKdf::kHkdfSha384,
                       HpkeAead::kAes128Gcm}},
        HpkeParamsConversionTestCase{
            CreateHpkeParams(google::crypto::tink::DHKEM_P384_HKDF_SHA384,
                             google::crypto::tink::HKDF_SHA384,
                             google::crypto::tink::AES_256_GCM),
            HpkeParams{HpkeKem::kP384HkdfSha384, HpkeKdf::kHkdfSha384,
                       HpkeAead::kAes256Gcm}},
        HpkeParamsConversionTestCase{
            CreateHpkeParams(google::crypto::tink::DHKEM_P384_HKDF_SHA384,
                             google::crypto::tink::HKDF_SHA384,
                             google::crypto::tink::CHACHA20_POLY1305),
            HpkeParams{HpkeKem::kP384HkdfSha384, HpkeKdf::kHkdfSha384,
                       HpkeAead::kChaCha20Poly1305}},
        HpkeParamsConversionTestCase{
            CreateHpkeParams(google::crypto::tink::DHKEM_X25519_HKDF_SHA256,
                             google::crypto::tink::HKDF_SHA256,
                             google::crypto::tink::AES_128_GCM),
            HpkeParams{HpkeKem::kX25519HkdfSha256, HpkeKdf::kHkdfSha256,
                       HpkeAead::kAes128Gcm}},
        HpkeParamsConversionTestCase{
            CreateHpkeParams(google::crypto::tink::DHKEM_X25519_HKDF_SHA256,
                             google::crypto::tink::HKDF_SHA256,
                             google::crypto::tink::AES_256_GCM),
            HpkeParams{HpkeKem::kX25519HkdfSha256, HpkeKdf::kHkdfSha256,
                       HpkeAead::kAes256Gcm}},
        HpkeParamsConversionTestCase{
            CreateHpkeParams(google::crypto::tink::DHKEM_X25519_HKDF_SHA256,
                             google::crypto::tink::HKDF_SHA256,
                             google::crypto::tink::CHACHA20_POLY1305),
            HpkeParams{HpkeKem::kX25519HkdfSha256, HpkeKdf::kHkdfSha256,
                       HpkeAead::kChaCha20Poly1305}},
        HpkeParamsConversionTestCase{
            CreateHpkeParams(google::crypto::tink::X_WING,
                             google::crypto::tink::HKDF_SHA256,
                             google::crypto::tink::AES_128_GCM),
            HpkeParams{HpkeKem::kXWing, HpkeKdf::kHkdfSha256,
                       HpkeAead::kAes128Gcm}},
        HpkeParamsConversionTestCase{
            CreateHpkeParams(google::crypto::tink::X_WING,
                             google::crypto::tink::HKDF_SHA256,
                             google::crypto::tink::AES_256_GCM),
            HpkeParams{HpkeKem::kXWing, HpkeKdf::kHkdfSha256,
                       HpkeAead::kAes256Gcm}},
        HpkeParamsConversionTestCase{
            CreateHpkeParams(google::crypto::tink::X_WING,
                             google::crypto::tink::HKDF_SHA256,
                             google::crypto::tink::CHACHA20_POLY1305),
            HpkeParams{HpkeKem::kXWing, HpkeKdf::kHkdfSha256,
                       HpkeAead::kChaCha20Poly1305}},
        HpkeParamsConversionTestCase{
            CreateHpkeParams(google::crypto::tink::ML_KEM768,
                             google::crypto::tink::HKDF_SHA256,
                             google::crypto::tink::AES_128_GCM),
            HpkeParams{HpkeKem::kMlKem768, HpkeKdf::kHkdfSha256,
                       HpkeAead::kAes128Gcm}},
        HpkeParamsConversionTestCase{
            CreateHpkeParams(google::crypto::tink::ML_KEM768,
                             google::crypto::tink::HKDF_SHA256,
                             google::crypto::tink::AES_256_GCM),
            HpkeParams{HpkeKem::kMlKem768, HpkeKdf::kHkdfSha256,
                       HpkeAead::kAes256Gcm}},
        HpkeParamsConversionTestCase{
            CreateHpkeParams(google::crypto::tink::ML_KEM768,
                             google::crypto::tink::HKDF_SHA256,
                             google::crypto::tink::CHACHA20_POLY1305),
            HpkeParams{HpkeKem::kMlKem768, HpkeKdf::kHkdfSha256,
                       HpkeAead::kChaCha20Poly1305}},
        HpkeParamsConversionTestCase{
            CreateHpkeParams(google::crypto::tink::ML_KEM1024,
                             google::crypto::tink::HKDF_SHA256,
                             google::crypto::tink::AES_128_GCM),
            HpkeParams{HpkeKem::kMlKem1024, HpkeKdf::kHkdfSha256,
                       HpkeAead::kAes128Gcm}},
        HpkeParamsConversionTestCase{
            CreateHpkeParams(google::crypto::tink::ML_KEM1024,
                             google::crypto::tink::HKDF_SHA256,
                             google::crypto::tink::AES_256_GCM),
            HpkeParams{HpkeKem::kMlKem1024, HpkeKdf::kHkdfSha256,
                       HpkeAead::kAes256Gcm}},
        HpkeParamsConversionTestCase{
            CreateHpkeParams(google::crypto::tink::ML_KEM1024,
                             google::crypto::tink::HKDF_SHA256,
                             google::crypto::tink::CHACHA20_POLY1305),
            HpkeParams{HpkeKem::kMlKem1024, HpkeKdf::kHkdfSha256,
                       HpkeAead::kChaCha20Poly1305}}));

TEST_P(HpkeParamsConversionTest, HpkeParamsProtoToStruct) {
  HpkeParamsConversionTestCase test_case = GetParam();
  absl::StatusOr<HpkeParams> params = HpkeParamsProtoToStruct(test_case.input);
  ASSERT_THAT(params, IsOk());

  EXPECT_THAT(params->kem, Eq(test_case.expected.kem));
  EXPECT_THAT(params->kdf, Eq(test_case.expected.kdf));
  EXPECT_THAT(params->aead, Eq(test_case.expected.aead));
}

using HpkeBadParamsTest =
    testing::TestWithParam<google::crypto::tink::HpkeParams>;

INSTANTIATE_TEST_SUITE_P(
    HpkeBadParamsTestSuite, HpkeBadParamsTest,
    Values(CreateHpkeParams(google::crypto::tink::KEM_UNKNOWN,
                            google::crypto::tink::HKDF_SHA256,
                            google::crypto::tink::AES_128_GCM),
           CreateHpkeParams(google::crypto::tink::DHKEM_X25519_HKDF_SHA256,
                            google::crypto::tink::KDF_UNKNOWN,
                            google::crypto::tink::AES_256_GCM),
           CreateHpkeParams(google::crypto::tink::DHKEM_X25519_HKDF_SHA256,
                            google::crypto::tink::HKDF_SHA256,
                            google::crypto::tink::AEAD_UNKNOWN)));

TEST_P(HpkeBadParamsTest, HpkeParamsProtoToStruct) {
  google::crypto::tink::HpkeParams params = GetParam();
  EXPECT_THAT(HpkeParamsProtoToStruct(params).status(),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST(HpkeKemEncodingSizeTest, HpkeEncapsulatedKeyLength) {
  // Encapsulated key length should match 'Nenc' column from
  // https://www.rfc-editor.org/rfc/rfc9180.html#section-7.1,
  // https://datatracker.ietf.org/doc/html/draft-connolly-cfrg-xwing-kem-09
  // and https://datatracker.ietf.org/doc/html/draft-ietf-hpke-pq-01.
  EXPECT_THAT(
      HpkeEncapsulatedKeyLength(google::crypto::tink::DHKEM_P256_HKDF_SHA256),
      IsOkAndHolds(65));
  EXPECT_THAT(
      HpkeEncapsulatedKeyLength(google::crypto::tink::DHKEM_P384_HKDF_SHA384),
      IsOkAndHolds(97));
  EXPECT_THAT(
      HpkeEncapsulatedKeyLength(google::crypto::tink::DHKEM_X25519_HKDF_SHA256),
      IsOkAndHolds(32));
  EXPECT_THAT(HpkeEncapsulatedKeyLength(google::crypto::tink::X_WING),
              IsOkAndHolds(1120));
  EXPECT_THAT(HpkeEncapsulatedKeyLength(google::crypto::tink::ML_KEM768),
              IsOkAndHolds(1088));
  EXPECT_THAT(HpkeEncapsulatedKeyLength(google::crypto::tink::ML_KEM1024),
              IsOkAndHolds(1568));
}

TEST(HpkeKemEncodingSizeTest, HpkeEncapsulatedKeyLengthWithKemId) {
  // Encapsulated key length should match 'Nenc' column from
  // https://www.rfc-editor.org/rfc/rfc9180.html#section-7.1,
  // https://datatracker.ietf.org/doc/html/draft-connolly-cfrg-xwing-kem-09
  // and https://datatracker.ietf.org/doc/html/draft-ietf-hpke-pq-01.
  EXPECT_THAT(
      HpkeEncapsulatedKeyLength(HpkeParameters::KemId::kDhkemP256HkdfSha256),
      IsOkAndHolds(65));
  EXPECT_THAT(
      HpkeEncapsulatedKeyLength(HpkeParameters::KemId::kDhkemP384HkdfSha384),
      IsOkAndHolds(97));
  EXPECT_THAT(
      HpkeEncapsulatedKeyLength(HpkeParameters::KemId::kDhkemX25519HkdfSha256),
      IsOkAndHolds(32));
  EXPECT_THAT(HpkeEncapsulatedKeyLength(HpkeParameters::KemId::kXWing),
              IsOkAndHolds(1120));
  EXPECT_THAT(HpkeEncapsulatedKeyLength(HpkeParameters::KemId::kMlKem768),
              IsOkAndHolds(1088));
  EXPECT_THAT(HpkeEncapsulatedKeyLength(HpkeParameters::KemId::kMlKem1024),
              IsOkAndHolds(1568));
}

TEST(HpkeKemEncodingSizeTest, HpkeEncapsulatedKeyLengthWithInvalidKemId) {
  EXPECT_THAT(HpkeEncapsulatedKeyLength(
                  HpkeParameters::KemId::
                      kDoNotUseInsteadUseDefaultWhenWritingSwitchStatements),
              StatusIs(absl::StatusCode::kInvalidArgument));
  EXPECT_THAT(
      HpkeEncapsulatedKeyLength(static_cast<HpkeParameters::KemId>(12345)),
      StatusIs(absl::StatusCode::kInvalidArgument));
}

struct EncryptionOverheadTestCase {
  HpkeParameters::KemId kem_id;
  HpkeParameters::AeadId aead_id;
  HpkeParameters::Variant variant;
  int expected_overhead;
};

using HpkeEncryptionOverheadTest =
    testing::TestWithParam<EncryptionOverheadTestCase>;

INSTANTIATE_TEST_SUITE_P(
    HpkeEncryptionOverheadTestSuite, HpkeEncryptionOverheadTest,
    Values(
        EncryptionOverheadTestCase{
            HpkeParameters::KemId::kDhkemX25519HkdfSha256,
            HpkeParameters::AeadId::kAesGcm128,
            HpkeParameters::Variant::kNoPrefix,
            /*expected_overhead=*/32 + 16 + 0},
        EncryptionOverheadTestCase{
            HpkeParameters::KemId::kDhkemX25519HkdfSha256,
            HpkeParameters::AeadId::kAesGcm128, HpkeParameters::Variant::kTink,
            /*expected_overhead=*/32 + 16 + 5},
        EncryptionOverheadTestCase{
            HpkeParameters::KemId::kDhkemX25519HkdfSha256,
            HpkeParameters::AeadId::kChaCha20Poly1305,
            HpkeParameters::Variant::kCrunchy,
            /*expected_overhead=*/32 + 16 + 5},
        EncryptionOverheadTestCase{HpkeParameters::KemId::kDhkemP256HkdfSha256,
                                   HpkeParameters::AeadId::kAesGcm256,
                                   HpkeParameters::Variant::kTink,
                                   /*expected_overhead=*/65 + 16 + 5},
        EncryptionOverheadTestCase{HpkeParameters::KemId::kDhkemP256HkdfSha256,
                                   HpkeParameters::AeadId::kAesGcm128,
                                   HpkeParameters::Variant::kNoPrefix,
                                   /*expected_overhead=*/65 + 16 + 0},
        EncryptionOverheadTestCase{HpkeParameters::KemId::kDhkemP384HkdfSha384,
                                   HpkeParameters::AeadId::kAesGcm256,
                                   HpkeParameters::Variant::kTink,
                                   /*expected_overhead=*/97 + 16 + 5},
        EncryptionOverheadTestCase{HpkeParameters::KemId::kDhkemP384HkdfSha384,
                                   HpkeParameters::AeadId::kAesGcm128,
                                   HpkeParameters::Variant::kNoPrefix,
                                   /*expected_overhead=*/97 + 16 + 0},
        EncryptionOverheadTestCase{HpkeParameters::KemId::kXWing,
                                   HpkeParameters::AeadId::kAesGcm128,
                                   HpkeParameters::Variant::kTink,
                                   /*expected_overhead=*/1120 + 16 + 5},
        EncryptionOverheadTestCase{HpkeParameters::KemId::kMlKem768,
                                   HpkeParameters::AeadId::kAesGcm256,
                                   HpkeParameters::Variant::kNoPrefix,
                                   /*expected_overhead=*/1088 + 16 + 0},
        EncryptionOverheadTestCase{HpkeParameters::KemId::kMlKem1024,
                                   HpkeParameters::AeadId::kChaCha20Poly1305,
                                   HpkeParameters::Variant::kTink,
                                   /*expected_overhead=*/1568 + 16 + 5}));

TEST_P(HpkeEncryptionOverheadTest, HpkeEncryptionOverheadWithHpkeParameters) {
  EncryptionOverheadTestCase test_case = GetParam();
  absl::StatusOr<HpkeParameters> params =
      HpkeParameters::Builder()
          .SetKemId(test_case.kem_id)
          .SetKdfId(HpkeParameters::KdfId::kHkdfSha256)
          .SetAeadId(test_case.aead_id)
          .SetVariant(test_case.variant)
          .Build();
  ASSERT_THAT(params, IsOk());
  EXPECT_THAT(HpkeEncryptionOverhead(*params),
              IsOkAndHolds(test_case.expected_overhead));
}

}  // namespace
}  // namespace internal
}  // namespace tink
}  // namespace crypto
