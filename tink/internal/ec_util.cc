// Copyright 2021 Google LLC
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
#include "tink/internal/ec_util.h"

#include <array>
#include <cstdint>
#include <cstring>
#include <memory>
#include <string>
#include <utility>

#include "absl/algorithm/container.h"
#include "absl/log/absl_check.h"
#include "absl/log/log.h"
#include "absl/status/status.h"
#include "absl/status/status_macros.h"
#include "absl/status/statusor.h"
#include "absl/strings/str_cat.h"
#include "absl/strings/string_view.h"
#include "absl/types/span.h"
#include "openssl/bn.h"
#include "openssl/crypto.h"
#include "openssl/ec.h"
#include "openssl/ecdsa.h"
#include "openssl/evp.h"
#include "tink/big_integer.h"
#include "tink/ec_point.h"
#include "tink/internal/bn_util.h"
#include "tink/internal/call_with_core_dump_protection.h"
#include "tink/internal/dfsan_forwarders.h"
#include "tink/internal/secret_buffer.h"
#include "tink/internal/ssl_unique_ptr.h"
#include "tink/internal/util.h"
#include "tink/secret_data.h"
#include "tink/signature/ecdsa_parameters.h"
#include "tink/subtle/common_enums.h"
#include "tink/subtle/random.h"
#include "tink/subtle/subtle_util.h"
#include "tink/util/secret_data.h"

namespace crypto {
namespace tink {
namespace internal {
namespace {

using ::crypto::tink::subtle::EcdsaSignatureEncoding;
using ::crypto::tink::subtle::EcPointFormat;
using ::crypto::tink::subtle::EllipticCurveType;
using ::crypto::tink::subtle::HashType;

// Encodes the given `point` to string, according to a `conversion_form`.
absl::StatusOr<std::string> SslEcPointEncode(
    EC_GROUP* group, const EC_POINT* point,
    point_conversion_form_t conversion_form) {
  // Get the buffer size first passing a NULL buffer.
  size_t buffer_size =
      EC_POINT_point2oct(group, point, conversion_form,
                         /*buf=*/nullptr, /*max_out=*/0, /*ctx=*/nullptr);
  if (buffer_size == 0) {
    return absl::Status(absl::StatusCode::kInternal,
                        "EC_POINT_point2oct failed");
  }

  std::string encoded_point;
  subtle::ResizeStringUninitialized(&encoded_point, buffer_size);
  size_t size =
      EC_POINT_point2oct(group, point, conversion_form,
                         reinterpret_cast<uint8_t*>(&encoded_point[0]),
                         buffer_size, /*ctx=*/nullptr);
  if (size == 0) {
    return absl::Status(absl::StatusCode::kInternal,
                        "EC_POINT_point2oct failed");
  }
  return encoded_point;
}

// Field size of NIST P-521, the largest curve supported by Tink.
constexpr size_t kMaxCoordinateSizeInBytes = (521 + 7) / 8;  // 66

size_t SslEcFieldSizeInBytes(const EC_GROUP* group) {
  unsigned degree_bits = EC_GROUP_get_degree(group);
  return (degree_bits + 7) / 8;
}

// Returns an EC_POINT from `group`, and encoded (bigendian string
// representation of BIGNUMs) point coordinates `pubx`, `puby`.
absl::StatusOr<SslUniquePtr<EC_POINT>> SslGetEcPointFromCoordinates(
    const EC_GROUP* group, absl::string_view pubx, absl::string_view puby) {
  const size_t field_len = SslEcFieldSizeInBytes(group);

  absl::string_view pub_x_no_leading_zeros = WithoutLeadingZeros(pubx);
  absl::string_view pub_y_no_leading_zeros = WithoutLeadingZeros(puby);

  if (pub_x_no_leading_zeros.size() > field_len ||
      pub_y_no_leading_zeros.size() > field_len) {
    return absl::Status(absl::StatusCode::kInvalidArgument,
                        "Coordinates too large");
  }

  // To allow stack allocation of the public point we limit the size Tink
  // supports: P-256, P-384, and P-521. P-521 has a 66-byte field length, so the
  // stack usage is 133 bytes.
  if (field_len > kMaxCoordinateSizeInBytes) {
    return absl::Status(absl::StatusCode::kInternal, "Unsupported field size");
  }

  // Uncompressed format: 0x04 || X || Y.
  // Max stack usage: 133 bytes.
  std::array<uint8_t, 1 + 2 * kMaxCoordinateSizeInBytes> buffer = {};

  auto coordinates = absl::Span<uint8_t>(buffer).subspan(0, 1 + 2 * field_len);
  coordinates[0] = POINT_CONVERSION_UNCOMPRESSED;  // 0x04
  auto x = coordinates.subspan(1, field_len);
  auto y = coordinates.last(field_len);

  absl::c_copy(pub_x_no_leading_zeros,
               x.last(pub_x_no_leading_zeros.size()).begin());
  absl::c_copy(pub_y_no_leading_zeros,
               y.last(pub_y_no_leading_zeros.size()).begin());

  SslUniquePtr<EC_POINT> point(EC_POINT_new(group));
  // Already checks that point is on curve.
  if (EC_POINT_oct2point(group, point.get(),
                         reinterpret_cast<const uint8_t*>(buffer.data()),
                         1 + 2 * field_len, nullptr) != 1) {
    return absl::Status(absl::StatusCode::kInternal,
                        "EC_POINT_oct2point failed");
  }
  return std::move(point);
}

// Returns an EC_POINT from an `encoded` point with format `format` and curve
// type `curve`. `format` is either COMPRESSED or UNCOMPRESSED.
absl::StatusOr<SslUniquePtr<EC_POINT>> SslGetEcPointFromEncoded(
    EllipticCurveType curve, EcPointFormat format, absl::string_view encoded) {
  if (format != EcPointFormat::UNCOMPRESSED &&
      format != EcPointFormat::COMPRESSED) {
    return absl::Status(
        absl::StatusCode::kInvalidArgument,
        absl::StrCat("Invalid format ", subtle::EnumToString(format)));
  }
  absl::StatusOr<SslUniquePtr<EC_GROUP>> group = EcGroupFromCurveType(curve);
  if (!group.ok()) {
    return group.status();
  }

  absl::StatusOr<int32_t> encoding_size =
      EcPointEncodingSizeInBytes(curve, format);
  if (!encoding_size.ok()) {
    return encoding_size.status();
  }
  ABSL_CHECK_GE(*encoding_size, 0);
  if (encoded.size() != static_cast<size_t>(*encoding_size)) {
    return absl::Status(absl::StatusCode::kInternal,
                        absl::StrCat("Encoded point's size is ", encoded.size(),
                                     " bytes; expected ", *encoding_size));
  }

  // Check starting byte.
  if (format == EcPointFormat::UNCOMPRESSED &&
      static_cast<int>(encoded[0]) != 0x04) {
    return absl::Status(
        absl::StatusCode::kInternal,
        "Uncompressed point should start with 0x04, but input doesn't");
  } else if (format == EcPointFormat::COMPRESSED &&
             static_cast<int>(encoded[0]) != 0x03 &&
             static_cast<int>(encoded[0]) != 0x02) {
    return absl::Status(absl::StatusCode::kInternal,
                        "Compressed point should start with either 0x02 or "
                        "0x03, but input doesn't");
  }

  SslUniquePtr<EC_POINT> point(EC_POINT_new(group->get()));
  if (EC_POINT_oct2point(group->get(), point.get(),
                         reinterpret_cast<const uint8_t*>(encoded.data()),
                         encoded.size(), nullptr) != 1) {
    return absl::Status(absl::StatusCode::kInternal,
                        "EC_POINT_toc2point failed");
  }
  // Check that point is on curve.
  if (EC_POINT_is_on_curve(group->get(), point.get(), nullptr) != 1) {
    return absl::Status(absl::StatusCode::kInternal, "Point is not on curve");
  }

  return std::move(point);
}

// OpenSSL/BoringSSL's EC_POINT as a pair of BIGNUMs.
struct EcPointCoordinates {
  SslUniquePtr<BIGNUM> x;
  SslUniquePtr<BIGNUM> y;
};

// Returns a given `point` as a pair of BIGNUMs. Precondition: `group` and
// `point` are not null.
absl::StatusOr<EcPointCoordinates> SslGetEcPointCoordinates(
    const EC_GROUP* group, const EC_POINT* point) {
  EcPointCoordinates coordinates = {
      SslUniquePtr<BIGNUM>(BN_new()),
      SslUniquePtr<BIGNUM>(BN_new()),
  };
  if (coordinates.x == nullptr || coordinates.y == nullptr) {
    return absl::Status(absl::StatusCode::kInternal,
                        "Unable to allocate memory for the point coordinates");
  }
  int get_affine_coordinates_result = CallWithCoreDumpProtection([&]() {
    return EC_POINT_get_affine_coordinates_GFp(
        group, point, coordinates.x.get(), coordinates.y.get(), nullptr);
  });
  if (get_affine_coordinates_result != 1) {
    return absl::Status(absl::StatusCode::kInternal,
                        "EC_POINT_get_affine_coordinates_GFp failed");
  }
  return std::move(coordinates);
}

size_t ScalarSizeInBytes(const EC_GROUP* group) {
  return BN_num_bytes(EC_GROUP_get0_order(group));
}

enum SslEvpPkeyType {
  kX25519Key = EVP_PKEY_X25519,
  kEd25519Key = EVP_PKEY_ED25519
};

// Returns a new EVP_PKEY key from the given `key_type`.
absl::StatusOr<SslUniquePtr<EVP_PKEY>> SslNewEvpKey(SslEvpPkeyType key_type) {
  EVP_PKEY* private_key = nullptr;
  SslUniquePtr<EVP_PKEY_CTX> pctx(EVP_PKEY_CTX_new_id(key_type, /*e=*/nullptr));
  if (pctx == nullptr) {
    return absl::Status(
        absl::StatusCode::kInternal,
        absl::StrCat("EVP_PKEY_CTX_new_id failed for id ", key_type));
  }

  if (EVP_PKEY_keygen_init(pctx.get()) != 1) {
    return absl::Status(absl::StatusCode::kInternal,
                        "EVP_PKEY_keygen_init failed");
  }
  if (CallWithCoreDumpProtection(
          [&]() { return EVP_PKEY_keygen(pctx.get(), &private_key); }) != 1) {
    return absl::Status(absl::StatusCode::kInternal, "EVP_PKEY_keygen failed");
  }
  return {SslUniquePtr<EVP_PKEY>(private_key)};
}

namespace {
// Given a private EVP_PKEY `evp_key` of key type `key_type` fills `priv_key`
// and `pub_key` with raw private and public keys, respectively.
absl::Status SslNewKeyPairFromEcKey(SslEvpPkeyType key_type,
                                    const EVP_PKEY& evp_key,
                                    absl::Span<uint8_t> priv_key,
                                    absl::Span<uint8_t> pub_key) {
  size_t len = priv_key.size();
  bool created = internal::CallWithCoreDumpProtection([&] {
    return EVP_PKEY_get_raw_private_key(&evp_key, priv_key.data(), &len) == 1;
  });
  if (!created) {
    return absl::Status(absl::StatusCode::kInternal,
                        "EVP_PKEY_get_raw_private_key failed");
  }
  if (len != priv_key.size()) {
    return absl::Status(absl::StatusCode::kInternal,
                        absl::StrCat("Invalid private key size; expected ",
                                     priv_key.size(), " got ", len));
  }

  len = pub_key.size();
  // The public key will depend on the private key but is safe to leak. We
  // assume that BoringSSL will not write intermediate values into the buffer.
  ScopedAssumeRegionCoreDumpSafe scope(pub_key.data(), len);
  if (CallWithCoreDumpProtection([&] {
        return EVP_PKEY_get_raw_public_key(&evp_key, pub_key.data(), &len);
      }) != 1) {
    return absl::Status(absl::StatusCode::kInternal,
                        "EVP_PKEY_get_raw_public_key failed");
  }
  if (len != pub_key.size()) {
    return absl::Status(absl::StatusCode::kInternal,
                        absl::StrCat("Invalid public key size; expected ",
                                     pub_key.size(), " got ", len));
  }
  DfsanClearLabel(pub_key.data(), len);
  return absl::OkStatus();
}
}  // namespace

absl::StatusOr<std::string> SslEcdsaSignatureToBytes(
    const ECDSA_SIG* ecdsa_signature) {
  if (ecdsa_signature == nullptr) {
    return absl::Status(absl::StatusCode::kInvalidArgument,
                        "ECDSA signature is null");
  }
  uint8_t* der = nullptr;
  int der_len = i2d_ECDSA_SIG(ecdsa_signature, &der);
  if (der_len <= 0) {
    return absl::Status(absl::StatusCode::kInternal, "i2d_ECDSA_SIG failed");
  }
  auto result = std::string(reinterpret_cast<char*>(der), der_len);
  OPENSSL_free(der);
  return result;
}

// Converts `bn` (representing a public EC point coordinate) into a fixed-size
// big-endian byte string. Runs under core dump protection and clears the DFSan
// label on the public output bytes in case `bn` was derived from a secret key.
absl::StatusOr<std::string> PublicCoordinateBignumToString(const BIGNUM& bn,
                                                           size_t len) {
  std::string buffer;
  subtle::ResizeStringUninitialized(&buffer, len);
  ABSL_RETURN_IF_ERROR(CallWithCoreDumpProtection([&]() {
    ScopedAssumeRegionCoreDumpSafe scope(buffer.data(), buffer.size());
    absl::Status res = BignumToBinaryPadded(absl::MakeSpan(buffer), &bn);
    DfsanClearLabel(buffer.data(), buffer.size());
    return res;
  }));
  return buffer;
}

}  // namespace

absl::StatusOr<EcKey> EcKeyFromSslEcKey(EllipticCurveType curve,
                                        const EC_KEY& key) {
  absl::StatusOr<SslUniquePtr<EC_GROUP>> group = EcGroupFromCurveType(curve);
  if (!group.ok()) {
    return group.status();
  }
  const BIGNUM* priv_key = EC_KEY_get0_private_key(&key);
  const EC_POINT* pub_key = EC_KEY_get0_public_key(&key);

  absl::StatusOr<EcPointCoordinates> pub_key_bns =
      SslGetEcPointCoordinates(group->get(), pub_key);
  if (!pub_key_bns.ok()) {
    return pub_key_bns.status();
  }

  const int kFieldElementSizeInBytes = SslEcFieldSizeInBytes(group->get());

  absl::StatusOr<std::string> pub_x_str =
      PublicCoordinateBignumToString(*pub_key_bns->x, kFieldElementSizeInBytes);
  if (!pub_x_str.ok()) {
    return pub_x_str.status();
  }
  absl::StatusOr<std::string> pub_y_str =
      PublicCoordinateBignumToString(*pub_key_bns->y, kFieldElementSizeInBytes);
  if (!pub_y_str.ok()) {
    return pub_y_str.status();
  }
  absl::StatusOr<SecretData> priv_key_data =
      BignumToSecretData(priv_key, ScalarSizeInBytes(group->get()));
  if (!priv_key_data.ok()) {
    return priv_key_data.status();
  }
  EcKey ec_key = {
      /*curve=*/curve,
      /*pub_x=*/*std::move(pub_x_str),
      /*pub_y=*/*std::move(pub_y_str),
      /*priv=*/*std::move(priv_key_data),
  };
  return ec_key;
}

absl::StatusOr<int32_t> EcFieldSizeInBytes(EllipticCurveType curve_type) {
  if (curve_type == EllipticCurveType::CURVE25519) {
    return 32;
  }
  absl::StatusOr<SslUniquePtr<EC_GROUP>> ec_group =
      EcGroupFromCurveType(curve_type);
  if (!ec_group.ok()) {
    return ec_group.status();
  }
  return SslEcFieldSizeInBytes(ec_group->get());
}

absl::StatusOr<int32_t> EcPointEncodingSizeInBytes(EllipticCurveType curve_type,
                                                   EcPointFormat point_format) {
  absl::StatusOr<int32_t> coordinate_size = EcFieldSizeInBytes(curve_type);
  if (!coordinate_size.ok()) {
    return coordinate_size.status();
  }
  if (curve_type == EllipticCurveType::CURVE25519) {
    return coordinate_size;
  }
  if (*coordinate_size == 0) {
    return absl::Status(absl::StatusCode::kInvalidArgument,
                        absl::StrCat("Unsupported elliptic curve type: ",
                                     EnumToString(curve_type)));
  }
  switch (point_format) {
    case EcPointFormat::UNCOMPRESSED:
      return 2 * (*coordinate_size) + 1;
    case EcPointFormat::COMPRESSED:
      return (*coordinate_size) + 1;
    case EcPointFormat::DO_NOT_USE_CRUNCHY_UNCOMPRESSED:
      return 2 * (*coordinate_size);
    default:
      return absl::Status(
          absl::StatusCode::kInvalidArgument,
          absl::StrCat("Unsupported elliptic curve point format: ",
                       EnumToString(point_format)));
  }
}

namespace {

EcKey EcKeyFromX25519Key(const X25519Key* x25519_key) {
  EcKey ec_key;
  ec_key.curve = subtle::EllipticCurveType::CURVE25519;
  // Curve25519 public key is x, not (x,y).
  ec_key.pub_x =
      std::string(reinterpret_cast<const char*>(x25519_key->public_value),
                  X25519KeyPubKeySize());
  ec_key.priv = x25519_key->private_key;
  return ec_key;
}

}  // namespace

absl::StatusOr<EcKey> NewEcKey(EllipticCurveType curve_type) {
  if (curve_type == EllipticCurveType::CURVE25519) {
    absl::StatusOr<std::unique_ptr<X25519Key>> key = NewX25519Key();
    if (!key.ok()) {
      return key.status();
    }
    return EcKeyFromX25519Key(key->get());
  }
  absl::StatusOr<SslUniquePtr<EC_GROUP>> group =
      EcGroupFromCurveType(curve_type);
  if (!group.ok()) {
    return group.status();
  }
  SslUniquePtr<EC_KEY> key(EC_KEY_new());

  if (key.get() == nullptr) {
    return absl::Status(absl::StatusCode::kInternal, "EC_KEY_new failed");
  }
  if (EC_KEY_set_group(key.get(), group->get()) != 1) {
    return absl::Status(absl::StatusCode::kInternal,
                        "EC_KEY_set_group failed");
  }
  if (CallWithCoreDumpProtection(
          [&]() { return EC_KEY_generate_key(key.get()); }) != 1) {
    return absl::Status(absl::StatusCode::kInternal,
                        "EC_KEY_generate_key failed");
  }
  return EcKeyFromSslEcKey(curve_type, *key);
}

absl::StatusOr<std::unique_ptr<X25519Key>> NewX25519Key() {
  absl::StatusOr<SslUniquePtr<EVP_PKEY>> private_key =
      SslNewEvpKey(SslEvpPkeyType::kX25519Key);
  if (!private_key.ok()) {
    return private_key.status();
  }

  auto key = std::make_unique<X25519Key>();
  internal::SecretBuffer x22519_priv_key_buffer(X25519KeyPrivKeySize());
  absl::Status res = SslNewKeyPairFromEcKey(
      SslEvpPkeyType::kX25519Key, **private_key,
      absl::MakeSpan(x22519_priv_key_buffer.data(), X25519KeyPrivKeySize()),
      absl::MakeSpan(key->public_value, X25519KeyPubKeySize()));
  if (!res.ok()) {
    return res;
  }
  key->private_key = SecretData(std::move(x22519_priv_key_buffer));
  return std::move(key);
}

absl::StatusOr<std::unique_ptr<Ed25519Key>> NewEd25519Key() {
  SecretData seed = subtle::Random::GetRandomKeyBytes(Ed25519KeyPrivKeySize());
  return NewEd25519Key(seed);
}

absl::StatusOr<std::unique_ptr<Ed25519Key>> NewEd25519Key(
    const SecretData& secret_seed) {
  if (secret_seed.size() != static_cast<size_t>(Ed25519KeyPrivKeySize())) {
    return absl::Status(
        absl::StatusCode::kInvalidArgument,
        absl::StrCat("Invalid seed of length ", secret_seed.size(),
                     "; expected ", Ed25519KeyPrivKeySize()));
  }

  // In BoringSSL this calls ED25519_keypair_from_seed. Accessing the public key
  // with EVP_PKEY_get_raw_public_key returns the last 32 bytes of the private
  // key stored by BoringSSL.
  auto key = std::make_unique<Ed25519Key>();
  internal::SecretBuffer priv_key_buffer(Ed25519KeyPrivKeySize());
  subtle::ResizeStringUninitialized(&key->public_key, Ed25519KeyPubKeySize());
  uint8_t* priv_key_ptr = priv_key_buffer.data();
  uint8_t* pub_key_ptr = reinterpret_cast<uint8_t*>(&key->public_key[0]);

  absl::Status res = internal::CallWithCoreDumpProtection([&]() {
    SslUniquePtr<EVP_PKEY> priv_key =
        SslUniquePtr<EVP_PKEY>(EVP_PKEY_new_raw_private_key(
            SslEvpPkeyType::kEd25519Key, nullptr, secret_seed.data(),
            Ed25519KeyPrivKeySize()));
    if (priv_key == nullptr) {
      return absl::Status(absl::StatusCode::kInternal,
                          "EVP_PKEY_new_raw_private_key failed");
    }

    // The EVP_PKEY interface returns only the first 32 bytes of the private
    // key.
    absl::Status res = SslNewKeyPairFromEcKey(
        SslEvpPkeyType::kEd25519Key, *priv_key,
        absl::MakeSpan(priv_key_ptr, Ed25519KeyPrivKeySize()),
        absl::MakeSpan(pub_key_ptr, Ed25519KeyPubKeySize()));
    return res;
  });
  if (!res.ok()) {
    return res;
  }
  key->private_key = SecretData(std::move(priv_key_buffer));
  return std::move(key);
}

absl::StatusOr<SecretData> ComputeX25519SharedSecret(
    EVP_PKEY* private_key, EVP_PKEY* peer_public_key) {
  // Make sure the keys are actually X25519 keys.
  if (EVP_PKEY_id(private_key) != SslEvpPkeyType::kX25519Key) {
    return absl::Status(absl::StatusCode::kInvalidArgument,
                        "Invalid type for private key");
  }
  if (EVP_PKEY_id(peer_public_key) != SslEvpPkeyType::kX25519Key) {
    return absl::Status(absl::StatusCode::kInvalidArgument,
                        "Invalid type for peer's public key");
  }

  internal::SslUniquePtr<EVP_PKEY_CTX> pctx(
      EVP_PKEY_CTX_new(private_key, nullptr));
  internal::SecretBuffer shared_secret(internal::X25519KeySharedKeySize());
  size_t out_key_length = shared_secret.size();
  if (EVP_PKEY_derive_init(pctx.get()) <= 0 ||
      EVP_PKEY_derive_set_peer(pctx.get(), peer_public_key) <= 0 ||
      CallWithCoreDumpProtection([&]() {
        return EVP_PKEY_derive(pctx.get(), shared_secret.data(),
                               &out_key_length);
      }) <= 0) {
    return absl::Status(absl::StatusCode::kInternal,
                        "Secret generation failed");
  }
  return SecretData(std::move(shared_secret));
}

absl::StatusOr<std::unique_ptr<X25519Key>> X25519KeyFromPrivateKey(
    const SecretData& private_key) {
  if (private_key.size() != static_cast<size_t>(X25519KeyPrivKeySize())) {
    return absl::Status(absl::StatusCode::kInvalidArgument,
                        "Invalid length for private key");
  }

  internal::SslUniquePtr<EVP_PKEY> pkey(CallWithCoreDumpProtection([&]() {
    return EVP_PKEY_new_raw_private_key(SslEvpPkeyType::kX25519Key, nullptr,
                                        private_key.data(), private_key.size());
  }));
  if (pkey == nullptr) {
    return absl::Status(absl::StatusCode::kInternal,
                        "EVP_PKEY_new_raw_private_key failed");
  }
  auto key = std::make_unique<X25519Key>();
  internal::SecretBuffer priv_key_buffer(X25519KeyPrivKeySize());
  absl::Status res = SslNewKeyPairFromEcKey(
      SslEvpPkeyType::kX25519Key, *pkey,
      absl::MakeSpan(priv_key_buffer.data(), X25519KeyPrivKeySize()),
      absl::MakeSpan(key->public_value, X25519KeyPubKeySize()));
  if (!res.ok()) {
    return res;
  }
  key->private_key = SecretData(std::move(priv_key_buffer));
  return std::move(key);
}

absl::StatusOr<std::string> EcPointEncode(EllipticCurveType curve,
                                          EcPointFormat format,
                                          const EC_POINT* point) {
  absl::StatusOr<SslUniquePtr<EC_GROUP>> group = EcGroupFromCurveType(curve);
  if (!group.ok()) {
    return group.status();
  }
  if (EC_POINT_is_on_curve(group->get(), point, nullptr) != 1) {
    return absl::Status(absl::StatusCode::kInternal, "Point is not on curve");
  }
  switch (format) {
    case EcPointFormat::UNCOMPRESSED: {
      return SslEcPointEncode(group->get(), point,
                              POINT_CONVERSION_UNCOMPRESSED);
    }
    case EcPointFormat::COMPRESSED: {
      return SslEcPointEncode(group->get(), point, POINT_CONVERSION_COMPRESSED);
    }
    case EcPointFormat::DO_NOT_USE_CRUNCHY_UNCOMPRESSED: {
      absl::StatusOr<EcPointCoordinates> ec_point_xy =
          SslGetEcPointCoordinates(group->get(), point);
      if (!ec_point_xy.ok()) {
        return ec_point_xy.status();
      }
      const int kCurveSizeInBytes = SslEcFieldSizeInBytes(group->get());
      std::string encoded_point;
      subtle::ResizeStringUninitialized(&encoded_point, 2 * kCurveSizeInBytes);
      absl::Status res = BignumToBinaryPadded(
          absl::MakeSpan(&encoded_point[0], kCurveSizeInBytes),
          ec_point_xy->x.get());
      if (!res.ok()) {
        return absl::Status(
            absl::StatusCode::kInternal,
            absl::StrCat(res.message(), " serializing the x coordinate"));
      }

      res = BignumToBinaryPadded(
          absl::MakeSpan(&encoded_point[kCurveSizeInBytes], kCurveSizeInBytes),
          ec_point_xy->y.get());
      if (!res.ok()) {
        return absl::Status(
            absl::StatusCode::kInternal,
            absl::StrCat(res.message(), " serializing the y coordinate"));
      }
      return encoded_point;
    }
    default:
      return absl::Status(absl::StatusCode::kInternal,
                          "Unsupported point format");
  }
}

absl::StatusOr<SslUniquePtr<EC_POINT>> EcPointDecode(
    EllipticCurveType curve, EcPointFormat format, absl::string_view encoded) {
  switch (format) {
    case EcPointFormat::UNCOMPRESSED:
    case EcPointFormat::COMPRESSED:
      return SslGetEcPointFromEncoded(curve, format, encoded);
    case EcPointFormat::DO_NOT_USE_CRUNCHY_UNCOMPRESSED: {
      absl::StatusOr<SslUniquePtr<EC_GROUP>> group =
          EcGroupFromCurveType(curve);
      if (!group.ok()) {
        return group.status();
      }
      const size_t kCurveSizeInBytes = SslEcFieldSizeInBytes(group->get());
      if (encoded.size() != 2 * kCurveSizeInBytes) {
        return absl::Status(
            absl::StatusCode::kInternal,
            absl::StrCat("Encoded point's size is ", encoded.size(),
                         " bytes; expected ", 2 * kCurveSizeInBytes));
      }
      // SslGetEcPoint already checks if the point is on curve so we can return
      // directly.
      return SslGetEcPointFromCoordinates(group->get(),
                                          encoded.substr(0, kCurveSizeInBytes),
                                          encoded.substr(kCurveSizeInBytes));
    }
    default:
      return absl::Status(absl::StatusCode::kInternal, "Unsupported format");
  }
}

absl::StatusOr<SslUniquePtr<EC_GROUP>> EcGroupFromCurveType(
    EllipticCurveType curve_type) {
  EC_GROUP* ec_group = nullptr;
  switch (curve_type) {
    case EllipticCurveType::NIST_P256: {
      ec_group = EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1);
      break;
    }
    case EllipticCurveType::NIST_P384: {
      ec_group = EC_GROUP_new_by_curve_name(NID_secp384r1);
      break;
    }
    case EllipticCurveType::NIST_P521: {
      ec_group = EC_GROUP_new_by_curve_name(NID_secp521r1);
      break;
    }
    default:
      return absl::Status(absl::StatusCode::kUnimplemented,
                          "Unsupported elliptic curve");
  }
  if (ec_group == nullptr) {
    return absl::Status(absl::StatusCode::kInternal,
                        "EC_GROUP_new_by_curve_name failed");
  }
  return {SslUniquePtr<EC_GROUP>(ec_group)};
}

absl::StatusOr<EllipticCurveType> CurveTypeFromEcGroup(const EC_GROUP* group) {
  if (group == nullptr) {
    return absl::Status(absl::StatusCode::kInvalidArgument,
                        "Null group provided");
  }
  switch (EC_GROUP_get_curve_name(group)) {
    case NID_X9_62_prime256v1:
      return EllipticCurveType::NIST_P256;
    case NID_secp384r1:
      return EllipticCurveType::NIST_P384;
    case NID_secp521r1:
      return EllipticCurveType::NIST_P521;
    default:
      return absl::Status(absl::StatusCode::kUnimplemented,
                          "Unsupported elliptic curve");
  }
}

absl::StatusOr<EllipticCurveType> ToSubtleEllipticCurveType(
    EcdsaParameters::CurveType curve_type) {
  switch (curve_type) {
    case EcdsaParameters::CurveType::kNistP256:
      return EllipticCurveType::NIST_P256;
    case EcdsaParameters::CurveType::kNistP384:
      return EllipticCurveType::NIST_P384;
    case EcdsaParameters::CurveType::kNistP521:
      return EllipticCurveType::NIST_P521;
    default:
      return absl::InvalidArgumentError(
          absl::StrCat("Unknown curve type: ", curve_type));
  }
}

absl::StatusOr<EcdsaParameters::CurveType> ToEcdsaCurveType(
    EllipticCurveType curve_type) {
  switch (curve_type) {
    case EllipticCurveType::NIST_P256:
      return EcdsaParameters::CurveType::kNistP256;
    case EllipticCurveType::NIST_P384:
      return EcdsaParameters::CurveType::kNistP384;
    case EllipticCurveType::NIST_P521:
      return EcdsaParameters::CurveType::kNistP521;
    default:
      return absl::InvalidArgumentError(
          absl::StrCat("Unknown curve type: ", static_cast<int>(curve_type)));
  }
}

absl::StatusOr<HashType> ToSubtleHashType(EcdsaParameters::HashType hash_type) {
  switch (hash_type) {
    case EcdsaParameters::HashType::kSha256:
      return HashType::SHA256;
    case EcdsaParameters::HashType::kSha384:
      return HashType::SHA384;
    case EcdsaParameters::HashType::kSha512:
      return HashType::SHA512;
    default:
      return absl::InvalidArgumentError(
          absl::StrCat("Unknown hash type: ", static_cast<int>(hash_type)));
  }
}

absl::StatusOr<EcdsaParameters::HashType> ToEcdsaHashType(HashType hash_type) {
  switch (hash_type) {
    case HashType::SHA256:
      return EcdsaParameters::HashType::kSha256;
    case HashType::SHA384:
      return EcdsaParameters::HashType::kSha384;
    case HashType::SHA512:
      return EcdsaParameters::HashType::kSha512;
    default:
      return absl::InvalidArgumentError(
          absl::StrCat("Unknown hash type: ", static_cast<int>(hash_type)));
  }
}

absl::StatusOr<EcdsaSignatureEncoding> ToSubtleSignatureEncoding(
    EcdsaParameters::SignatureEncoding encoding) {
  switch (encoding) {
    case EcdsaParameters::SignatureEncoding::kDer:
      return EcdsaSignatureEncoding::DER;
    case EcdsaParameters::SignatureEncoding::kIeeeP1363:
      return EcdsaSignatureEncoding::IEEE_P1363;
    default:
      return absl::InvalidArgumentError(absl::StrCat(
          "Unknown signature encoding: ", static_cast<int>(encoding)));
  }
}

absl::StatusOr<EcdsaParameters::SignatureEncoding> ToSignatureEncoding(
    EcdsaSignatureEncoding encoding) {
  switch (encoding) {
    case EcdsaSignatureEncoding::DER:
      return EcdsaParameters::SignatureEncoding::kDer;
    case EcdsaSignatureEncoding::IEEE_P1363:
      return EcdsaParameters::SignatureEncoding::kIeeeP1363;
    default:
      return absl::InvalidArgumentError(absl::StrCat(
          "Unknown signature encoding: ", static_cast<int>(encoding)));
  }
}

EcPoint GetEcPointFromEcKey(const EcKey& ec_key) {
  return EcPoint(BigInteger(ec_key.pub_x), BigInteger(ec_key.pub_y));
}

absl::StatusOr<SslUniquePtr<EC_POINT>> GetEcPoint(EllipticCurveType curve,
                                                  absl::string_view pubx,
                                                  absl::string_view puby) {
  absl::StatusOr<SslUniquePtr<EC_GROUP>> group = EcGroupFromCurveType(curve);
  if (!group.ok()) {
    return group.status();
  }
  return SslGetEcPointFromCoordinates(group->get(), pubx, puby);
}

namespace {

absl::Status ValidatePointFormat(EcPointFormat format) {
  if (format != EcPointFormat::UNCOMPRESSED &&
      format != EcPointFormat::COMPRESSED) {
    return absl::InvalidArgumentError(
        absl::StrCat("Unsupported point format: ", subtle::EnumToString(format),
                     "; expected UNCOMPRESSED or COMPRESSED"));
  }
  return absl::OkStatus();
}

absl::Status PointErrorAsInvalidArgument(const absl::Status& status) {
  return absl::InvalidArgumentError(status.message());
}

}  // namespace

absl::StatusOr<EcPoint> DecodeToEcPoint(EllipticCurveType curve,
                                        EcPointFormat format,
                                        absl::string_view encoded_point) {
  ABSL_RETURN_IF_ERROR(ValidatePointFormat(format));
  ABSL_ASSIGN_OR_RETURN(SslUniquePtr<EC_GROUP> group,
                        EcGroupFromCurveType(curve));
  ABSL_ASSIGN_OR_RETURN(int32_t field_size, EcFieldSizeInBytes(curve));

  absl::StatusOr<SslUniquePtr<EC_POINT>> point =
      EcPointDecode(curve, format, encoded_point);
  if (!point.ok()) {
    return PointErrorAsInvalidArgument(point.status());
  }

  SslUniquePtr<BIGNUM> x(BN_new());
  SslUniquePtr<BIGNUM> y(BN_new());
  if (x == nullptr || y == nullptr) {
    return absl::InternalError("BN_new failed");
  }
  if (EC_POINT_get_affine_coordinates_GFp(group.get(), point->get(), x.get(),
                                          y.get(), /*ctx=*/nullptr) != 1) {
    return absl::InternalError("EC_POINT_get_affine_coordinates_GFp failed");
  }
  ABSL_ASSIGN_OR_RETURN(std::string x_bytes,
                        BignumToString(x.get(), field_size));
  ABSL_ASSIGN_OR_RETURN(std::string y_bytes,
                        BignumToString(y.get(), field_size));
  return EcPoint(BigInteger(x_bytes), BigInteger(y_bytes));
}

absl::StatusOr<std::string> EncodeEcPointToString(EllipticCurveType curve,
                                                  EcPointFormat format,
                                                  const EcPoint& point) {
  ABSL_RETURN_IF_ERROR(ValidatePointFormat(format));
  // Fail with the group's error (e.g. UNIMPLEMENTED) for unsupported curves
  // before interpreting the coordinates.
  ABSL_RETURN_IF_ERROR(EcGroupFromCurveType(curve).status());

  // `GetEcPoint` fails if the coordinates do not describe a point on `curve`.
  absl::StatusOr<SslUniquePtr<EC_POINT>> ssl_point =
      GetEcPoint(curve, point.GetX().GetValue(), point.GetY().GetValue());
  if (!ssl_point.ok()) {
    return PointErrorAsInvalidArgument(ssl_point.status());
  }
  return EcPointEncode(curve, format, ssl_point->get());
}

absl::StatusOr<crypto::tink::EcPoint> ComputePublicPoint(
    EllipticCurveType curve, const SecretData& priv_key_value) {
  absl::StatusOr<SslUniquePtr<EC_GROUP>> group = EcGroupFromCurveType(curve);
  if (!group.ok()) {
    return group.status();
  }
  SslUniquePtr<EC_GROUP> ssl_group = *std::move(group);

  SslUniquePtr<EC_POINT> pub_point(EC_POINT_new(ssl_group.get()));
  if (pub_point == nullptr) {
    return absl::InternalError("Failed to allocate EC_POINT");
  }
  const BIGNUM* order = EC_GROUP_get0_order(ssl_group.get());
  if (order == nullptr) {
    return absl::InvalidArgumentError(
        "Invalid private key scalar: must be 1 <= d < order.");
  }

  absl::Status mul_status = CallWithCoreDumpProtection([&]() -> absl::Status {
    // 1. Validate 1 <= d < order.
    absl::StatusOr<SslUniquePtr<BIGNUM>> priv_bn =
        SecretDataToBignum(priv_key_value);
    if (!priv_bn.ok()) {
      return absl::InvalidArgumentError(absl::StrCat(
          "Invalid private key scalar: ", priv_bn.status().message()));
    }
    if (BN_is_zero((*priv_bn).get()) || BN_is_negative((*priv_bn).get()) ||
        BN_cmp((*priv_bn).get(), order) >= 0) {
      return absl::InvalidArgumentError(
          "Invalid private key scalar: must be 1 <= d < order.");
    }

    // 2. Compute public point W = d * G.
    if (EC_POINT_mul(ssl_group.get(), pub_point.get(), (*priv_bn).get(),
                     /*q=*/nullptr, /*m=*/nullptr, /*ctx=*/nullptr) != 1) {
      return absl::InternalError("EC_POINT_mul failed");
    }
    return absl::OkStatus();
  });
  if (!mul_status.ok()) {
    return mul_status;
  }

  // 3. Retrieve coordinates.
  absl::StatusOr<EcPointCoordinates> coords =
      SslGetEcPointCoordinates(ssl_group.get(), pub_point.get());
  if (!coords.ok()) {
    return coords.status();
  }
  EcPointCoordinates point_coords = *std::move(coords);

  absl::StatusOr<int32_t> field_size = EcFieldSizeInBytes(curve);
  if (!field_size.ok()) {
    return field_size.status();
  }
  int32_t field_size_val = *field_size;

  absl::StatusOr<std::string> x_str =
      PublicCoordinateBignumToString(*point_coords.x, field_size_val);
  if (!x_str.ok()) {
    return x_str.status();
  }
  absl::StatusOr<std::string> y_str =
      PublicCoordinateBignumToString(*point_coords.y, field_size_val);
  if (!y_str.ok()) {
    return y_str.status();
  }
  return EcPoint{BigInteger(std::move(*x_str)), BigInteger(std::move(*y_str))};
}

absl::StatusOr<SecretData> ComputeEcdhSharedSecret(EllipticCurveType curve,
                                                   const BIGNUM* priv_key,
                                                   const EC_POINT* pub_key) {
  absl::StatusOr<internal::SslUniquePtr<EC_GROUP>> priv_group =
      internal::EcGroupFromCurveType(curve);
  if (!priv_group.ok()) {
    return priv_group.status();
  }
  if (EC_POINT_is_on_curve(priv_group->get(), pub_key, /*ctx=*/nullptr) != 1) {
    return absl::Status(absl::StatusCode::kInternal,
                        absl::StrCat("Public key is not on curve ",
                                     subtle::EnumToString(curve)));
  }

  // Compute the shared point and make sure it is on `curve`.
  internal::SslUniquePtr<EC_POINT> shared_point(
      EC_POINT_new(priv_group->get()));
  int ec_point_mul_result =
      CallWithCoreDumpProtection([&, &priv_group = *priv_group]() {
        return EC_POINT_mul(priv_group.get(), shared_point.get(), /*n=*/nullptr,
                            pub_key, priv_key, /*ctx=*/nullptr);
      });
  if (ec_point_mul_result != 1) {
    return absl::Status(absl::StatusCode::kInternal,
                        "Point multiplication failed");
  }
  int ec_point_is_on_curve_result =
      CallWithCoreDumpProtection([&, &priv_group = *priv_group]() {
        int result = EC_POINT_is_on_curve(priv_group.get(), shared_point.get(),
                                          /*ctx=*/nullptr);
        DfsanClearLabel(&result, sizeof(result));
        return result;
      });
  if (ec_point_is_on_curve_result != 1) {
    return absl::Status(absl::StatusCode::kInternal,
                        absl::StrCat("Shared point is not on curve ",
                                     subtle::EnumToString(curve)));
  }

  absl::StatusOr<EcPointCoordinates> shared_point_coordinates =
      SslGetEcPointCoordinates(priv_group->get(), shared_point.get());
  if (!shared_point_coordinates.ok()) {
    return shared_point_coordinates.status();
  }

  // We need only the x coordinate.
  return internal::BignumToSecretData(shared_point_coordinates->x.get(),
                                      SslEcFieldSizeInBytes(priv_group->get()));
}

absl::StatusOr<std::string> EcSignatureIeeeToDer(const EC_GROUP* group,
                                                 absl::string_view ieee_sig) {
  const size_t kFieldSizeInBytes = SslEcFieldSizeInBytes(group);
  if (ieee_sig.size() != kFieldSizeInBytes * 2) {
    return absl::Status(absl::StatusCode::kInvalidArgument,
                        "Signature is not valid.");
  }
  absl::StatusOr<SslUniquePtr<BIGNUM>> r =
      internal::StringToBignum(ieee_sig.substr(0, kFieldSizeInBytes));
  if (!r.ok()) {
    return r.status();
  }
  absl::StatusOr<SslUniquePtr<BIGNUM>> s =
      internal::StringToBignum(ieee_sig.substr(kFieldSizeInBytes));
  if (!s.ok()) {
    return s.status();
  }
  internal::SslUniquePtr<ECDSA_SIG> ecdsa(ECDSA_SIG_new());
  if (ECDSA_SIG_set0(ecdsa.get(), r->get(), s->get()) != 1) {
    return absl::Status(absl::StatusCode::kInternal, "ECDSA_SIG_set0 failed");
  }
  // ECDSA_SIG_set0 takes ownership of s and r's pointers.
  r->release();
  s->release();

  return SslEcdsaSignatureToBytes(ecdsa.get());
}

absl::StatusOr<std::string> EcSignatureDerToIeee(const EC_GROUP* group,
                                                 absl::string_view der_sig) {
  const size_t kFieldSizeInBytes = SslEcFieldSizeInBytes(group);

  const uint8_t* der_ptr = reinterpret_cast<const uint8_t*>(der_sig.data());
  // d2i_ECDSA_SIG is deprecated in BoringSSL in favor of ECDSA_SIG_from_bytes.
  // It is used because this code must also compile against OpenSSL, which
  // does not have ECDSA_SIG_from_bytes. Trailing bytes are rejected by
  // checking that the whole input was consumed.
  SslUniquePtr<ECDSA_SIG> ecdsa(
      d2i_ECDSA_SIG(nullptr, &der_ptr, der_sig.size()));
  if (ecdsa == nullptr || der_ptr != reinterpret_cast<const uint8_t*>(
                                         der_sig.data() + der_sig.size())) {
    return absl::Status(absl::StatusCode::kInternal, "d2i_ECDSA_SIG failed");
  }
  // OpenSSL's d2i_ECDSA_SIG accepts BER (e.g. non-minimal integer encodings),
  // while BoringSSL's only accepts DER. Re-encoding the signature and comparing
  // it with the input ensures that only strict DER is accepted with both.
  absl::StatusOr<std::string> reencoded_der =
      SslEcdsaSignatureToBytes(ecdsa.get());
  if (!reencoded_der.ok()) {
    return reencoded_der.status();
  }
  if (*reencoded_der != der_sig) {
    return absl::Status(absl::StatusCode::kInternal,
                        "ECDSA signature decoding failed");
  }

  const BIGNUM* r_bn;
  const BIGNUM* s_bn;
  ECDSA_SIG_get0(ecdsa.get(), &r_bn, &s_bn);
  absl::StatusOr<std::string> r = BignumToString(r_bn, kFieldSizeInBytes);
  if (!r.ok()) {
    return r.status();
  }
  absl::StatusOr<std::string> s = BignumToString(s_bn, kFieldSizeInBytes);
  if (!s.ok()) {
    return s.status();
  }
  return absl::StrCat(*r, *s);
}

}  // namespace internal
}  // namespace tink
}  // namespace crypto
