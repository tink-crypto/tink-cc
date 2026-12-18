// Copyright 2024 Google LLC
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

#include "tink/keyderivation/internal/key_derivers.h"

#include <memory>
#include <optional>
#include <utility>

#include "absl/container/flat_hash_map.h"
#include "absl/functional/any_invocable.h"
#include "absl/log/absl_check.h"
#include "absl/memory/memory.h"
#include "absl/status/status.h"
#include "absl/status/statusor.h"
#include "absl/strings/str_cat.h"
#include "absl/strings/string_view.h"
#include "tink/aead/aes_ctr_hmac_aead_key.h"
#include "tink/aead/aes_ctr_hmac_aead_parameters.h"
#include "tink/aead/aes_ctr_hmac_aead_proto_serialization.h"
#include "tink/aead/aes_gcm_key.h"
#include "tink/aead/aes_gcm_parameters.h"
#include "tink/aead/aes_gcm_proto_serialization.h"
#include "tink/aead/xchacha20_poly1305_key.h"
#include "tink/aead/xchacha20_poly1305_parameters.h"
#include "tink/aead/xchacha20_poly1305_proto_serialization.h"
#include "tink/big_integer.h"
#include "tink/daead/aes_siv_key.h"
#include "tink/daead/aes_siv_parameters.h"
#include "tink/daead/aes_siv_proto_serialization.h"
#include "tink/ec_point.h"
#include "tink/hybrid/hpke_parameters.h"
#include "tink/hybrid/hpke_private_key.h"
#include "tink/hybrid/hpke_proto_serialization.h"
#include "tink/hybrid/hpke_public_key.h"
#include "tink/input_stream.h"
#include "tink/insecure_secret_key_access.h"
#include "tink/internal/ec_key_from_seed.h"
#include "tink/internal/ec_util.h"
#include "tink/internal/xwing_util.h"
#include "tink/key.h"
#include "tink/mac/hmac_key.h"
#include "tink/mac/hmac_parameters.h"
#include "tink/mac/hmac_proto_serialization.h"
#include "tink/parameters.h"
#include "tink/partial_key_access.h"
#include "tink/prf/aes_cmac_prf_key.h"
#include "tink/prf/aes_cmac_prf_parameters.h"
#include "tink/prf/aes_cmac_prf_proto_serialization.h"
#include "tink/prf/hkdf_prf_key.h"
#include "tink/prf/hkdf_prf_parameters.h"
#include "tink/prf/hkdf_prf_proto_serialization.h"
#include "tink/prf/hmac_prf_key.h"
#include "tink/prf/hmac_prf_parameters.h"
#include "tink/prf/hmac_prf_proto_serialization.h"
#include "tink/restricted_data.h"
#include "tink/rtti.h"
#include "tink/secret_data.h"
#include "tink/signature/ecdsa_parameters.h"
#include "tink/signature/ecdsa_private_key.h"
#include "tink/signature/ecdsa_proto_serialization.h"
#include "tink/signature/ecdsa_public_key.h"
#include "tink/signature/ed25519_parameters.h"
#include "tink/signature/ed25519_private_key.h"
#include "tink/signature/ed25519_proto_serialization.h"
#include "tink/signature/ed25519_public_key.h"
#include "tink/signature/internal/ml_dsa_proto_serialization.h"
#include "tink/signature/internal/slh_dsa_parameter_set.h"
#include "tink/signature/internal/slh_dsa_proto_serialization.h"
#include "tink/signature/ml_dsa_parameters.h"
#include "tink/signature/ml_dsa_private_key.h"
#include "tink/signature/slh_dsa_parameters.h"
#include "tink/signature/slh_dsa_private_key.h"
#include "tink/streamingaead/aes_ctr_hmac_streaming_key.h"
#include "tink/streamingaead/aes_ctr_hmac_streaming_parameters.h"
#include "tink/streamingaead/aes_ctr_hmac_streaming_proto_serialization.h"
#include "tink/streamingaead/aes_gcm_hkdf_streaming_key.h"
#include "tink/streamingaead/aes_gcm_hkdf_streaming_parameters.h"
#include "tink/streamingaead/aes_gcm_hkdf_streaming_proto_serialization.h"
#include "tink/subtle/common_enums.h"
#include "tink/util/input_stream_util.h"
#include "tink/util/secret_data.h"
#include "proto/aes_gcm.pb.h"
#include "proto/tink.pb.h"

namespace crypto {
namespace tink {
namespace internal {

namespace {

constexpr int kEd25519PrivKeyLen = 32;
constexpr int kMlDsaPrivKeyLen = 32;
constexpr int kXChaCha20Poly1305KeyLen = 32;

using KeyDeriverFn = absl::AnyInvocable<absl::StatusOr<std::unique_ptr<Key>>(
    const Parameters&, InputStream*, std::optional<int>) const>;
using KeyDeriverFnMap = absl::flat_hash_map<TypeIndex, KeyDeriverFn>;

absl::StatusOr<std::unique_ptr<AesCtrHmacAeadKey>> DeriveAesCtrHmacAeadKey(
    const Parameters& generic_params, InputStream* rand_stream,
    std::optional<int> id_requirement) {
  // To ensure the resulting key provides key commitment, derive the AES key
  // first, then the HMAC key.
  //
  // Consider the following scenario:
  //   - Derive the HMAC key before the AES key from the keystream.
  //   - Brute force raw key material so the 32nd byte of the keystream is 0.
  //   - Give party A a key with this raw key material with HMAC key size 32
  //     bytes and AES key size 16 bytes.
  //   - Give party B a key with this raw key material with HMAC key size 31
  //     bytes and AES key size 16 bytes.
  //   - HMAC pads its key with zeroes, so both parties will end up with the
  //     same HMAC key, but different AES keys (offset by 1 byte).

  const AesCtrHmacAeadParameters* params =
      DynamicCast<const AesCtrHmacAeadParameters*>(&generic_params);
  if (params == nullptr) {
    return absl::Status(absl::StatusCode::kInternal,
                        "Parameters is not AesCtrHmacAeadParameters.");
  }
  absl::StatusOr<SecretData> aes_key_bytes =
      ReadSecretBytesFromStream(params->GetAesKeySizeInBytes(), rand_stream);
  if (!aes_key_bytes.ok()) {
    return aes_key_bytes.status();
  }
  absl::StatusOr<SecretData> hmac_key_bytes =
      ReadSecretBytesFromStream(params->GetHmacKeySizeInBytes(), rand_stream);
  if (!hmac_key_bytes.ok()) {
    return hmac_key_bytes.status();
  }
  absl::StatusOr<AesCtrHmacAeadKey> key =
      AesCtrHmacAeadKey::Builder()
          .SetParameters(*params)
          .SetAesKeyBytes(
              RestrictedData(*aes_key_bytes, InsecureSecretKeyAccess::Get()))
          .SetHmacKeyBytes(
              RestrictedData(*hmac_key_bytes, InsecureSecretKeyAccess::Get()))
          .SetIdRequirement(id_requirement)
          .Build(GetPartialKeyAccess());
  if (!key.ok()) {
    return key.status();
  }
  return std::make_unique<AesCtrHmacAeadKey>(*key);
}

absl::StatusOr<std::unique_ptr<AesGcmKey>> DeriveAesGcmKey(
    const Parameters& generic_params, InputStream* rand_stream,
    std::optional<int> id_requirement) {
  const AesGcmParameters* params =
      DynamicCast<const AesGcmParameters*>(&generic_params);
  if (params == nullptr) {
    return absl::Status(absl::StatusCode::kInternal,
                        "Parameters is not AesGcmParameters.");
  }
  absl::StatusOr<SecretData> rand =
      ReadSecretBytesFromStream(params->KeySizeInBytes(), rand_stream);
  if (!rand.ok()) {
    return rand.status();
  }
  absl::StatusOr<AesGcmKey> key = AesGcmKey::Create(
      *params, RestrictedData(*rand, InsecureSecretKeyAccess::Get()),
      id_requirement, GetPartialKeyAccess());
  if (!key.ok()) {
    return key.status();
  }
  return std::make_unique<AesGcmKey>(*key);
}

absl::StatusOr<std::unique_ptr<XChaCha20Poly1305Key>>
DeriveXChaCha20Poly1305Key(const Parameters& generic_params,
                           InputStream* rand_stream,
                           std::optional<int> id_requirement) {
  const XChaCha20Poly1305Parameters* params =
      DynamicCast<const XChaCha20Poly1305Parameters*>(&generic_params);
  if (params == nullptr) {
    return absl::Status(absl::StatusCode::kInternal,
                        "Parameters is not XChaCha20Poly1305Parameters.");
  }
  absl::StatusOr<SecretData> rand =
      ReadSecretBytesFromStream(kXChaCha20Poly1305KeyLen, rand_stream);
  if (!rand.ok()) {
    return rand.status();
  }
  absl::StatusOr<XChaCha20Poly1305Key> key = XChaCha20Poly1305Key::Create(
      params->GetVariant(),
      RestrictedData(*rand, InsecureSecretKeyAccess::Get()), id_requirement,
      GetPartialKeyAccess());
  if (!key.ok()) {
    return key.status();
  }
  return std::make_unique<XChaCha20Poly1305Key>(*key);
}

absl::StatusOr<std::unique_ptr<AesSivKey>> DeriveAesSivKey(
    const Parameters& generic_params, InputStream* rand_stream,
    std::optional<int> id_requirement) {
  const AesSivParameters* params =
      DynamicCast<const AesSivParameters*>(&generic_params);
  if (params == nullptr) {
    return absl::Status(absl::StatusCode::kInternal,
                        "Parameters is not AesSivParameters.");
  }
  absl::StatusOr<SecretData> rand =
      ReadSecretBytesFromStream(params->KeySizeInBytes(), rand_stream);
  if (!rand.ok()) {
    return rand.status();
  }
  absl::StatusOr<AesSivKey> key = AesSivKey::Create(
      *params, RestrictedData(*rand, InsecureSecretKeyAccess::Get()),
      id_requirement, GetPartialKeyAccess());
  if (!key.ok()) {
    return key.status();
  }
  return std::make_unique<AesSivKey>(*key);
}

absl::StatusOr<std::unique_ptr<HpkePrivateKey>> DeriveHpkePrivateKey(
    const Parameters& generic_params, InputStream* rand_stream,
    std::optional<int> id_requirement) {
  const HpkeParameters* params =
      DynamicCast<const HpkeParameters*>(&generic_params);
  if (params == nullptr) {
    return absl::Status(absl::StatusCode::kInternal,
                        "Parameters is not HpkeParameters.");
  }

  if (params->GetKemId() != HpkeParameters::KemId::kXWing) {
    return absl::Status(
        absl::StatusCode::kInvalidArgument,
        "HPKE KEM does not support key derivation, only X-Wing is supported.");
  }

  absl::StatusOr<SecretData> secret_seed =
      ReadSecretBytesFromStream(kXWingKeyPrivKeySize, rand_stream);
  if (!secret_seed.ok()) {
    return secret_seed.status();
  }
  absl::StatusOr<XWingKey> xwing_key = XWingKeyFromPrivateKey(*secret_seed);
  if (!xwing_key.ok()) {
    return xwing_key.status();
  }
  absl::string_view public_key_bytes(
      reinterpret_cast<const char*>(xwing_key->public_key.data()),
      xwing_key->public_key.size());
  absl::StatusOr<HpkePublicKey> public_key = HpkePublicKey::Create(
      *params, public_key_bytes, id_requirement, GetPartialKeyAccess());
  if (!public_key.ok()) {
    return public_key.status();
  }
  RestrictedData private_key_bytes(xwing_key->private_key,
                                   InsecureSecretKeyAccess::Get());
  absl::StatusOr<HpkePrivateKey> private_key = HpkePrivateKey::Create(
      *public_key, private_key_bytes, GetPartialKeyAccess());
  if (!private_key.ok()) {
    return private_key.status();
  }
  return std::make_unique<HpkePrivateKey>(std::move(*private_key));
}

absl::StatusOr<std::unique_ptr<HmacKey>> DeriveHmacKey(
    const Parameters& generic_params, InputStream* rand_stream,
    std::optional<int> id_requirement) {
  const HmacParameters* params =
      DynamicCast<const HmacParameters*>(&generic_params);
  if (params == nullptr) {
    return absl::Status(absl::StatusCode::kInternal,
                        "Parameters is not HmacParameters.");
  }
  absl::StatusOr<SecretData> rand =
      ReadSecretBytesFromStream(params->KeySizeInBytes(), rand_stream);
  if (!rand.ok()) {
    return rand.status();
  }
  absl::StatusOr<HmacKey> key = HmacKey::Create(
      *params, RestrictedData(*rand, InsecureSecretKeyAccess::Get()),
      id_requirement, GetPartialKeyAccess());
  if (!key.ok()) {
    return key.status();
  }
  return std::make_unique<HmacKey>(*key);
}

absl::StatusOr<std::unique_ptr<AesCmacPrfKey>> DeriveAesCmacPrfKey(
    const Parameters& generic_params, InputStream* rand_stream,
    std::optional<int> /*id_requirement*/) {
  const AesCmacPrfParameters* params =
      DynamicCast<const AesCmacPrfParameters*>(&generic_params);
  if (params == nullptr) {
    return absl::Status(absl::StatusCode::kInternal,
                        "Parameters is not AesCmacPrfParameters.");
  }
  absl::StatusOr<SecretData> rand =
      ReadSecretBytesFromStream(params->KeySizeInBytes(), rand_stream);
  if (!rand.ok()) {
    return rand.status();
  }
  absl::StatusOr<AesCmacPrfKey> key = AesCmacPrfKey::Create(
      RestrictedData(*rand, InsecureSecretKeyAccess::Get()),
      GetPartialKeyAccess());
  if (!key.ok()) {
    return key.status();
  }
  return std::make_unique<AesCmacPrfKey>(*key);
}

absl::StatusOr<std::unique_ptr<HkdfPrfKey>> DeriveHkdfPrfKey(
    const Parameters& generic_params, InputStream* rand_stream,
    std::optional<int> /*id_requirement*/) {
  const HkdfPrfParameters* params =
      DynamicCast<const HkdfPrfParameters*>(&generic_params);
  if (params == nullptr) {
    return absl::Status(absl::StatusCode::kInternal,
                        "Parameters is not HkdfPrfParameters.");
  }
  absl::StatusOr<SecretData> rand =
      ReadSecretBytesFromStream(params->KeySizeInBytes(), rand_stream);
  if (!rand.ok()) {
    return rand.status();
  }
  absl::StatusOr<HkdfPrfKey> key = HkdfPrfKey::Create(
      *params, RestrictedData(*rand, InsecureSecretKeyAccess::Get()),
      GetPartialKeyAccess());
  if (!key.ok()) {
    return key.status();
  }
  return std::make_unique<HkdfPrfKey>(*key);
}

absl::StatusOr<std::unique_ptr<HmacPrfKey>> DeriveHmacPrfKey(
    const Parameters& generic_params, InputStream* rand_stream,
    std::optional<int> /*id_requirement*/) {
  const HmacPrfParameters* params =
      DynamicCast<const HmacPrfParameters*>(&generic_params);
  if (params == nullptr) {
    return absl::Status(absl::StatusCode::kInternal,
                        "Parameters is not HmacPrfParameters.");
  }
  absl::StatusOr<SecretData> rand =
      ReadSecretBytesFromStream(params->KeySizeInBytes(), rand_stream);
  if (!rand.ok()) {
    return rand.status();
  }
  absl::StatusOr<HmacPrfKey> key = HmacPrfKey::Create(
      *params, RestrictedData(*rand, InsecureSecretKeyAccess::Get()),
      GetPartialKeyAccess());
  if (!key.ok()) {
    return key.status();
  }
  return std::make_unique<HmacPrfKey>(*key);
}

absl::StatusOr<std::unique_ptr<EcdsaPrivateKey>> DeriveEcdsaPrivateKey(
    const Parameters& generic_params, InputStream* rand_stream,
    std::optional<int> id_requirement) {
  const EcdsaParameters* params =
      DynamicCast<const EcdsaParameters*>(&generic_params);
  if (params == nullptr) {
    return absl::Status(absl::StatusCode::kInternal,
                        "Parameters is not EcdsaParameters.");
  }

  subtle::EllipticCurveType curve_type;
  int num_rand_bytes = 0;
  switch (params->GetCurveType()) {
    case EcdsaParameters::CurveType::kNistP256:
      curve_type = subtle::EllipticCurveType::NIST_P256;
      num_rand_bytes = 16;
      break;
    case EcdsaParameters::CurveType::kNistP384:
      curve_type = subtle::EllipticCurveType::NIST_P384;
      num_rand_bytes = 24;
      break;
    case EcdsaParameters::CurveType::kNistP521:
      curve_type = subtle::EllipticCurveType::NIST_P521;
      num_rand_bytes = 32;
      break;
    default:
      return absl::Status(absl::StatusCode::kInvalidArgument,
                          "ECDSA curve does not support key derivation.");
  }
  absl::StatusOr<SecretData> secret_seed =
      ReadSecretBytesFromStream(num_rand_bytes, rand_stream);
  if (!secret_seed.ok()) {
    return secret_seed.status();
  }
  absl::StatusOr<internal::EcKey> ec_key =
      internal::NewEcKeyFromSeed(curve_type, *secret_seed);
  if (!ec_key.ok()) {
    return ec_key.status();
  }

  EcPoint public_point(BigInteger(ec_key->pub_x), BigInteger(ec_key->pub_y));
  absl::StatusOr<EcdsaPublicKey> public_key = EcdsaPublicKey::Create(
      *params, public_point, id_requirement, GetPartialKeyAccess());
  if (!public_key.ok()) {
    return public_key.status();
  }

  RestrictedData private_key_value =
      RestrictedData(util::SecretDataAsStringView(ec_key->priv),
                     InsecureSecretKeyAccess::Get());
  absl::StatusOr<EcdsaPrivateKey> private_key = EcdsaPrivateKey::Create(
      *public_key, private_key_value, GetPartialKeyAccess());
  if (!private_key.ok()) {
    return private_key.status();
  }
  return std::make_unique<EcdsaPrivateKey>(*private_key);
}

absl::StatusOr<std::unique_ptr<Ed25519PrivateKey>> DeriveEd25519PrivateKey(
    const Parameters& generic_params, InputStream* rand_stream,
    std::optional<int> id_requirement) {
  const Ed25519Parameters* params =
      DynamicCast<const Ed25519Parameters*>(&generic_params);
  if (params == nullptr) {
    return absl::Status(absl::StatusCode::kInternal,
                        "Parameters is not Ed25519Parameters.");
  }

  absl::StatusOr<SecretData> secret_seed =
      ReadSecretBytesFromStream(kEd25519PrivKeyLen, rand_stream);
  if (!secret_seed.ok()) {
    return secret_seed.status();
  }
  absl::StatusOr<std::unique_ptr<internal::Ed25519Key>> key_pair =
      internal::NewEd25519Key(*secret_seed);
  if (!key_pair.ok()) {
    return key_pair.status();
  }

  absl::StatusOr<Ed25519PublicKey> public_key = Ed25519PublicKey::Create(
      *params, (*key_pair)->public_key, id_requirement, GetPartialKeyAccess());
  if (!public_key.ok()) {
    return public_key.status();
  }

  RestrictedData private_key_bytes =
      RestrictedData((*key_pair)->private_key, InsecureSecretKeyAccess::Get());
  absl::StatusOr<Ed25519PrivateKey> private_key = Ed25519PrivateKey::Create(
      *public_key, private_key_bytes, GetPartialKeyAccess());
  if (!private_key.ok()) {
    return private_key.status();
  }
  return std::make_unique<Ed25519PrivateKey>(*private_key);
}

absl::StatusOr<std::unique_ptr<MlDsaPrivateKey>> DeriveMlDsaPrivateKey(
    const Parameters& generic_params, InputStream* rand_stream,
    std::optional<int> id_requirement) {
  const MlDsaParameters* params =
      DynamicCast<const MlDsaParameters*>(&generic_params);
  if (params == nullptr) {
    return absl::Status(absl::StatusCode::kInternal,
                        "Parameters is not MlDsaParameters.");
  }

  absl::StatusOr<SecretData> secret_seed_status =
      ReadSecretBytesFromStream(kMlDsaPrivKeyLen, rand_stream);
  if (!secret_seed_status.ok()) {
    return secret_seed_status.status();
  }
  RestrictedData private_seed_data =
      RestrictedData(*secret_seed_status, InsecureSecretKeyAccess::Get());
  absl::StatusOr<MlDsaPrivateKey> private_key = MlDsaPrivateKey::Create(
      *params, private_seed_data, id_requirement, GetPartialKeyAccess());
  if (!private_key.ok()) {
    return private_key.status();
  }
  return std::make_unique<MlDsaPrivateKey>(*private_key);
}

absl::StatusOr<std::unique_ptr<SlhDsaPrivateKey>> DeriveSlhDsaPrivateKey(
    const Parameters& generic_params, InputStream* rand_stream,
    std::optional<int> id_requirement) {
  const SlhDsaParameters* params =
      DynamicCast<const SlhDsaParameters*>(&generic_params);
  if (params == nullptr) {
    return absl::Status(absl::StatusCode::kInternal,
                        "Parameters is not SlhDsaParameters.");
  }

  absl::StatusOr<SlhDsaParameterSet> parameter_set =
      GetSlhDsaParameterSet(*params);
  if (!parameter_set.ok()) {
    return parameter_set.status();
  }

  absl::StatusOr<SecretData> secret_seed_bytes_status =
      ReadSecretBytesFromStream(parameter_set->GetPrivateSeedSizeInBytes(),
                                rand_stream);
  if (!secret_seed_bytes_status.ok()) {
    return secret_seed_bytes_status.status();
  }
  RestrictedData secret_seed_bytes =
      RestrictedData(*secret_seed_bytes_status, InsecureSecretKeyAccess::Get());
  absl::StatusOr<SlhDsaPrivateKey> private_key =
      SlhDsaPrivateKey::CreateFromSeed(*params, secret_seed_bytes,
                                       id_requirement, GetPartialKeyAccess());
  if (!private_key.ok()) {
    return private_key.status();
  }
  return std::make_unique<SlhDsaPrivateKey>(*private_key);
}

absl::StatusOr<std::unique_ptr<AesCtrHmacStreamingKey>>
DeriveAesCtrHmacStreamingKey(const Parameters& generic_params,
                             InputStream* rand_stream,
                             std::optional<int> /*id_requirement*/) {
  const AesCtrHmacStreamingParameters* params =
      DynamicCast<const AesCtrHmacStreamingParameters*>(&generic_params);
  if (params == nullptr) {
    return absl::Status(absl::StatusCode::kInternal,
                        "Parameters is not AesCtrHmacStreamingParameters.");
  }
  absl::StatusOr<SecretData> rand =
      ReadSecretBytesFromStream(params->KeySizeInBytes(), rand_stream);
  if (!rand.ok()) {
    return rand.status();
  }
  absl::StatusOr<AesCtrHmacStreamingKey> key = AesCtrHmacStreamingKey::Create(
      *params, RestrictedData(*rand, InsecureSecretKeyAccess::Get()),
      GetPartialKeyAccess());
  if (!key.ok()) {
    return key.status();
  }
  return std::make_unique<AesCtrHmacStreamingKey>(*key);
}

absl::StatusOr<std::unique_ptr<AesGcmHkdfStreamingKey>>
DeriveAesGcmHkdfStreamingKey(const Parameters& generic_params,
                             InputStream* rand_stream,
                             std::optional<int> /*id_requirement*/) {
  const AesGcmHkdfStreamingParameters* params =
      DynamicCast<const AesGcmHkdfStreamingParameters*>(&generic_params);
  if (params == nullptr) {
    return absl::Status(absl::StatusCode::kInternal,
                        "Parameters is not AesGcmHkdfStreamingParameters.");
  }
  absl::StatusOr<SecretData> rand =
      ReadSecretBytesFromStream(params->KeySizeInBytes(), rand_stream);
  if (!rand.ok()) {
    return rand.status();
  }
  absl::StatusOr<AesGcmHkdfStreamingKey> key = AesGcmHkdfStreamingKey::Create(
      *params, RestrictedData(*rand, InsecureSecretKeyAccess::Get()),
      GetPartialKeyAccess());
  if (!key.ok()) {
    return key.status();
  }
  return std::make_unique<AesGcmHkdfStreamingKey>(*key);
}

const KeyDeriverFnMap& ParametersToKeyDeriver() {
  static const KeyDeriverFnMap* instance = [] {
    static KeyDeriverFnMap* m = new KeyDeriverFnMap();

    // AEAD.
    ABSL_CHECK_OK(RegisterAesCtrHmacAeadProtoSerialization());
    m->insert({GetStaticTypeIndex<AesCtrHmacAeadParameters>(),
               DeriveAesCtrHmacAeadKey});
    ABSL_CHECK_OK(RegisterAesGcmProtoSerialization());
    m->insert({GetStaticTypeIndex<AesGcmParameters>(), DeriveAesGcmKey});
    ABSL_CHECK_OK(RegisterXChaCha20Poly1305ProtoSerialization());
    m->insert({GetStaticTypeIndex<XChaCha20Poly1305Parameters>(),
               DeriveXChaCha20Poly1305Key});

    // Deterministic AEAD.
    ABSL_CHECK_OK(RegisterAesSivProtoSerialization());
    m->insert({GetStaticTypeIndex<AesSivParameters>(), DeriveAesSivKey});

    // Hybrid.
    ABSL_CHECK_OK(RegisterHpkeProtoSerialization());
    m->insert({GetStaticTypeIndex<HpkeParameters>(), DeriveHpkePrivateKey});

    // MAC.
    ABSL_CHECK_OK(RegisterHmacProtoSerialization());
    m->insert({GetStaticTypeIndex<HmacParameters>(), DeriveHmacKey});

    // PRF.
    ABSL_CHECK_OK(RegisterAesCmacPrfProtoSerialization());
    m->insert(
        {GetStaticTypeIndex<AesCmacPrfParameters>(), DeriveAesCmacPrfKey});
    ABSL_CHECK_OK(RegisterHkdfPrfProtoSerialization());
    m->insert({GetStaticTypeIndex<HkdfPrfParameters>(), DeriveHkdfPrfKey});
    ABSL_CHECK_OK(RegisterHmacPrfProtoSerialization());
    m->insert({GetStaticTypeIndex<HmacPrfParameters>(), DeriveHmacPrfKey});

    // Signature.
    ABSL_CHECK_OK(RegisterEcdsaProtoSerialization());
    m->insert(
        {GetStaticTypeIndex<EcdsaParameters>(), DeriveEcdsaPrivateKey});
    ABSL_CHECK_OK(RegisterEd25519ProtoSerialization());
    m->insert(
        {GetStaticTypeIndex<Ed25519Parameters>(), DeriveEd25519PrivateKey});
    ABSL_CHECK_OK(RegisterMlDsaProtoSerialization());
    m->insert(
        {GetStaticTypeIndex<MlDsaParameters>(), DeriveMlDsaPrivateKey});
    ABSL_CHECK_OK(RegisterSlhDsaProtoSerialization());
    m->insert(
        {GetStaticTypeIndex<SlhDsaParameters>(), DeriveSlhDsaPrivateKey});

    // Streaming AEAD.
    ABSL_CHECK_OK(RegisterAesCtrHmacStreamingProtoSerialization());
    m->insert({GetStaticTypeIndex<AesCtrHmacStreamingParameters>(),
               DeriveAesCtrHmacStreamingKey});
    ABSL_CHECK_OK(RegisterAesGcmHkdfStreamingProtoSerialization());
    m->insert({GetStaticTypeIndex<AesGcmHkdfStreamingParameters>(),
               DeriveAesGcmHkdfStreamingKey});

    return m;
  }();
  return *instance;
}

}  // namespace

absl::StatusOr<std::unique_ptr<Key>> DeriveKey(
    const Parameters& params, InputStream* rand_stream,
    std::optional<int> id_requirement) {
  TypeIndex type_index = GetTypeIndex(params);
  auto it = ParametersToKeyDeriver().find(type_index);
  if (it == ParametersToKeyDeriver().end()) {
    return absl::Status(
        absl::StatusCode::kUnimplemented,
        absl::StrCat("Key deriver not found for ", type_index.name()));
  }
  if (params.HasIdRequirement() != id_requirement.has_value()) {
    return absl::InvalidArgumentError(
        params.HasIdRequirement()
            ? "Cannot derive a key without an ID requirement for parameters "
              "with an ID requirement."
            : "Cannot derive a key with an ID requirement for parameters "
              "without an ID requirement.");
  }
  return it->second(params, rand_stream, id_requirement);
}

}  // namespace internal
}  // namespace tink
}  // namespace crypto
