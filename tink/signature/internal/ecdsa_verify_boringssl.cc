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
///////////////////////////////////////////////////////////////////////////////

#include "tink/signature/internal/ecdsa_verify_boringssl.h"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <memory>
#include <string>
#include <utility>

#include "absl/algorithm/container.h"
#include "absl/status/status.h"
#include "absl/status/status_macros.h"
#include "absl/status/statusor.h"
#include "absl/strings/str_cat.h"
#include "absl/strings/string_view.h"
#include "absl/strings/strip.h"
#include "absl/types/span.h"
#include "openssl/ecdsa.h"
#include "openssl/evp.h"
#include "openssl/opensslv.h"  // To get OPENSSL_IS_BORINGSSL if needed
#ifdef OPENSSL_IS_BORINGSSL
#include "openssl/base.h"
#include "openssl/ec_key.h"
#else
#include "openssl/ec.h"
#endif
#include "tink/internal/ec_util.h"
#include "tink/internal/err_util.h"
#include "tink/internal/fips_utils.h"
#include "tink/internal/md_util.h"
#include "tink/internal/ssl_unique_ptr.h"
#include "tink/internal/util.h"
#include "tink/partial_key_access.h"
#include "tink/public_key_verify.h"
#include "tink/signature/ecdsa_parameters.h"
#include "tink/signature/ecdsa_public_key.h"
#include "tink/subtle/common_enums.h"

namespace crypto {
namespace tink {
namespace internal {

namespace {

using ::crypto::tink::subtle::EcdsaSignatureEncoding;
using ::crypto::tink::subtle::EllipticCurveType;
using ::crypto::tink::subtle::HashType;

absl::StatusOr<SslUniquePtr<EC_KEY>> BuildEcKey(EllipticCurveType curve,
                                                absl::string_view x,
                                                absl::string_view y) {
  ABSL_ASSIGN_OR_RETURN(SslUniquePtr<EC_GROUP> group,
                        EcGroupFromCurveType(curve));
  SslUniquePtr<EC_KEY> key(EC_KEY_new());
  if (key == nullptr) {
    return absl::InternalError(
        absl::StrCat("EC_KEY_new failed: ", GetSslErrors()));
  }
  if (1 != EC_KEY_set_group(key.get(), group.get())) {
    return absl::InternalError(
        absl::StrCat("EC_KEY_set_group failed: ", GetSslErrors()));
  }
  ABSL_ASSIGN_OR_RETURN(SslUniquePtr<EC_POINT> pub_key,
                        GetEcPoint(curve, x, y));
  if (!EC_KEY_set_public_key(key.get(), pub_key.get())) {
    return absl::InvalidArgumentError(
        absl::StrCat("Invalid public key: ", GetSslErrors()));
  }
  return key;
}

// Packs the curve coordinates into a fixed 2 * field_size byte buffer so
// unverified keys avoid separate per-coordinate string allocations.
class CompactEcCoordinates {
 public:
  static absl::StatusOr<CompactEcCoordinates> Create(
      const EcdsaPublicKey& public_key) {
    const int field_size = public_key.GetParameters().GetPrivateKeyLength();
    if (field_size <= 0 || field_size > 255) {
      return absl::InvalidArgumentError(
          absl::StrCat("Unsupported EC curve field size: ", field_size));
    }
    const absl::string_view x = WithoutLeadingZeros(
        public_key.GetPublicPoint(GetPartialKeyAccess()).GetX().GetValue());
    const absl::string_view y = WithoutLeadingZeros(
        public_key.GetPublicPoint(GetPartialKeyAccess()).GetY().GetValue());
    const size_t coord_size = static_cast<size_t>(field_size);
    if (x.size() > coord_size || y.size() > coord_size) {
      return absl::InvalidArgumentError("EC public point coordinate too large");
    }
    auto coords = std::make_unique<char[]>(2 * coord_size);
    absl::Span<char> coords_span = absl::MakeSpan(coords.get(), 2 * coord_size);
    if (!x.empty()) {
      absl::c_copy(
          x, coords_span.subspan(coord_size - x.size(), x.size()).begin());
    }
    if (!y.empty()) {
      absl::c_copy(
          y, coords_span.subspan(2 * coord_size - y.size(), y.size()).begin());
    }
    return CompactEcCoordinates(std::move(coords),
                                static_cast<uint8_t>(field_size));
  }

  absl::string_view x() const {
    return absl::string_view(coords_.get(), field_size_);
  }

  absl::string_view y() const {
    return absl::string_view(coords_.get(),
                             2 * static_cast<size_t>(field_size_))
        .substr(field_size_, field_size_);
  }

 private:
  CompactEcCoordinates(std::unique_ptr<char[]> coords, uint8_t field_size)
      : coords_(std::move(coords)), field_size_(field_size) {}

  std::unique_ptr<char[]> coords_;
  uint8_t field_size_ = 0;
};
static_assert(sizeof(CompactEcCoordinates) <= 16);

// Holds ECDSA verification state and defers BoringSSL EC_KEY allocation until
// the first signature verification.
class EcdsaVerifyCore {
 public:
  EcdsaVerifyCore(EllipticCurveType curve, CompactEcCoordinates coords,
                  const EVP_MD* hash, EcdsaSignatureEncoding encoding)
      : hash_(hash),
        coords_(std::move(coords)),
        curve_(curve),
        encoding_(encoding) {}

  EcdsaVerifyCore(const EcdsaVerifyCore&) = delete;
  EcdsaVerifyCore& operator=(const EcdsaVerifyCore&) = delete;

  ~EcdsaVerifyCore() { EC_KEY_free(key_.load(std::memory_order_relaxed)); }

  absl::Status VerifyWithoutPrefix(absl::string_view signature,
                                   absl::string_view data,
                                   bool append_null_byte) const {
    // BoringSSL expects a non-null pointer for data,
    // regardless of whether the size is 0.
    data = EnsureStringNonNull(data);

    EC_KEY* key = key_.load(std::memory_order_acquire);
    if (key == nullptr) {
      ABSL_ASSIGN_OR_RETURN(key, GetOrCreateEcKey());
    }

    ABSL_ASSIGN_OR_RETURN(Hasher hasher, Hasher::Create(*hash_));
    ABSL_RETURN_IF_ERROR(hasher.Update(data));
    if (append_null_byte) {
      ABSL_RETURN_IF_ERROR(hasher.Update(absl::string_view("\0", 1)));
    }
    ABSL_ASSIGN_OR_RETURN(absl::string_view digest, hasher.Finalize());

    absl::string_view der_sig = EnsureStringNonNull(signature);
    std::string converted_der_sig;
    if (encoding_ == EcdsaSignatureEncoding::IEEE_P1363) {
      const EC_GROUP* group = EC_KEY_get0_group(key);
      if (group == nullptr) {
        return absl::InternalError("EC_KEY has no group.");
      }
      ABSL_ASSIGN_OR_RETURN(converted_der_sig,
                            EcSignatureIeeeToDer(group, signature));
      der_sig = converted_der_sig;
    }

    if (der_sig.size() > static_cast<size_t>(std::numeric_limits<int>::max())) {
      return absl::InvalidArgumentError("Signature is not valid.");
    }

    if (1 != ECDSA_verify(
                 0 /* unused */,
                 reinterpret_cast<const uint8_t*>(digest.data()), digest.size(),
                 reinterpret_cast<const uint8_t*>(der_sig.data()),
                 der_sig.size(), key)) {
      GetSslErrors();
      return absl::InvalidArgumentError("Signature is not valid.");
    }
    return absl::OkStatus();
  }

 private:
  absl::StatusOr<EC_KEY*> GetOrCreateEcKey() const {
    ABSL_ASSIGN_OR_RETURN(SslUniquePtr<EC_KEY> created,
                          BuildEcKey(curve_, coords_.x(), coords_.y()));
    EC_KEY* expected = nullptr;
    if (key_.compare_exchange_strong(expected, created.get(),
                                     std::memory_order_release,
                                     std::memory_order_acquire)) {
      return created.release();
    }
    return expected;
  }

  // Owned by this instance; initialized at most once and freed on destruction.
  mutable std::atomic<EC_KEY*> key_{nullptr};
  const EVP_MD* const hash_;  // Owned by BoringSSL.
  const CompactEcCoordinates coords_;
  const EllipticCurveType curve_;
  const EcdsaSignatureEncoding encoding_;
};

class EcdsaVerifyBoringSslImpl final : public PublicKeyVerify {
 public:
  static constexpr FipsCompatibility kFipsStatus =
      FipsCompatibility::kRequiresBoringCrypto;

  EcdsaVerifyBoringSslImpl(EllipticCurveType curve, CompactEcCoordinates coords,
                           const EVP_MD* hash, EcdsaSignatureEncoding encoding)
      : core_(curve, std::move(coords), hash, encoding) {}

  absl::Status Verify(absl::string_view signature,
                      absl::string_view data) const override {
    return core_.VerifyWithoutPrefix(signature, data,
                                     /*append_null_byte=*/false);
  }

 private:
  const EcdsaVerifyCore core_;
};

// Handles Tink output-prefix and legacy '\0'-suffix framing separately so
// unprefixed verifiers do not carry unused prefix/suffix state.
class EcdsaVerifyWithPrefix final : public PublicKeyVerify {
 public:
  EcdsaVerifyWithPrefix(EllipticCurveType curve, CompactEcCoordinates coords,
                        const EVP_MD* hash, EcdsaSignatureEncoding encoding,
                        absl::string_view output_prefix, bool append_null_byte)
      : core_(curve, std::move(coords), hash, encoding),
        output_prefix_(output_prefix),
        append_null_byte_(append_null_byte) {}

  absl::Status Verify(absl::string_view signature,
                      absl::string_view data) const override {
    if (!absl::ConsumePrefix(&signature, output_prefix_)) {
      return absl::InvalidArgumentError("OutputPrefix does not match");
    }
    return core_.VerifyWithoutPrefix(signature, data, append_null_byte_);
  }

 private:
  const EcdsaVerifyCore core_;
  const std::string output_prefix_;
  const bool append_null_byte_;
};

}  // namespace

absl::StatusOr<std::unique_ptr<PublicKeyVerify>> NewEcdsaVerifyBoringSsl(
    const EcdsaPublicKey& public_key) {
  ABSL_RETURN_IF_ERROR(CheckFipsCompatibility<EcdsaVerifyBoringSslImpl>());

  ABSL_ASSIGN_OR_RETURN(
      EllipticCurveType converted_curve_type,
      ToSubtleEllipticCurveType(public_key.GetParameters().GetCurveType()));
  ABSL_ASSIGN_OR_RETURN(
      HashType converted_hash_type,
      ToSubtleHashType(public_key.GetParameters().GetHashType()));
  ABSL_ASSIGN_OR_RETURN(
      EcdsaSignatureEncoding converted_signature_encoding,
      ToSubtleSignatureEncoding(
          public_key.GetParameters().GetSignatureEncoding()));
  ABSL_RETURN_IF_ERROR(IsHashTypeSafeForSignature(converted_hash_type));
  ABSL_ASSIGN_OR_RETURN(const EVP_MD* hash,
                        EvpHashFromHashType(converted_hash_type));

  ABSL_ASSIGN_OR_RETURN(CompactEcCoordinates coords,
                        CompactEcCoordinates::Create(public_key));
  const absl::string_view output_prefix = public_key.GetOutputPrefix();
  const bool append_null_byte = public_key.GetParameters().GetVariant() ==
                                EcdsaParameters::Variant::kLegacy;
  if (output_prefix.empty() && !append_null_byte) {
    return std::make_unique<EcdsaVerifyBoringSslImpl>(
        converted_curve_type, std::move(coords), hash,
        converted_signature_encoding);
  }
  return std::make_unique<EcdsaVerifyWithPrefix>(
      converted_curve_type, std::move(coords), hash,
      converted_signature_encoding, output_prefix, append_null_byte);
}

}  // namespace internal
}  // namespace tink
}  // namespace crypto
