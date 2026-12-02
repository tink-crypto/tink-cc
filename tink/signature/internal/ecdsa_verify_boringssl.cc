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

#include <cstdint>
#include <memory>
#include <string>
#include <utility>

#include "absl/status/status.h"
#include "absl/status/status_macros.h"
#include "absl/status/statusor.h"
#include "absl/strings/str_cat.h"
#include "absl/strings/string_view.h"
#include "absl/strings/strip.h"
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

class EcdsaVerifyBoringSslImpl : public PublicKeyVerify {
 public:
  static constexpr crypto::tink::internal::FipsCompatibility kFipsStatus =
      crypto::tink::internal::FipsCompatibility::kRequiresBoringCrypto;

  EcdsaVerifyBoringSslImpl(internal::SslUniquePtr<EC_KEY> key,
                           const EVP_MD* hash, EcdsaSignatureEncoding encoding,
                           absl::string_view output_prefix,
                           absl::string_view message_suffix)
      : key_(std::move(key)),
        hash_(hash),
        encoding_(encoding),
        output_prefix_(output_prefix),
        message_suffix_(message_suffix) {}

  absl::Status Verify(absl::string_view signature,
                      absl::string_view data) const override;

 private:
  absl::Status VerifyWithoutPrefix(absl::string_view signature,
                                   absl::string_view data) const;

  internal::SslUniquePtr<EC_KEY> key_;
  const EVP_MD* hash_;  // Owned by BoringSSL.
  EcdsaSignatureEncoding encoding_;
  const std::string output_prefix_;
  const std::string message_suffix_;
};

absl::Status EcdsaVerifyBoringSslImpl::VerifyWithoutPrefix(
    absl::string_view signature, absl::string_view data) const {
  // BoringSSL expects a non-null pointer for data,
  // regardless of whether the size is 0.
  data = internal::EnsureStringNonNull(data);

  // Compute the digest.
  ABSL_ASSIGN_OR_RETURN(internal::Hasher hasher,
                        internal::Hasher::Create(*hash_));
  ABSL_RETURN_IF_ERROR(hasher.Update(data));
  ABSL_RETURN_IF_ERROR(hasher.Update(message_suffix_));
  ABSL_ASSIGN_OR_RETURN(absl::string_view digest, hasher.Finalize());

  absl::string_view der_sig = internal::EnsureStringNonNull(signature);
  std::string converted_der_sig;
  if (encoding_ == EcdsaSignatureEncoding::IEEE_P1363) {
    const EC_GROUP* group = EC_KEY_get0_group(key_.get());
    ABSL_ASSIGN_OR_RETURN(converted_der_sig,
                          EcSignatureIeeeToDer(group, signature));
    der_sig = converted_der_sig;
  }

  // Verify the signature.
  if (1 != ECDSA_verify(
               0 /* unused */, reinterpret_cast<const uint8_t*>(digest.data()),
               digest.size(), reinterpret_cast<const uint8_t*>(der_sig.data()),
               der_sig.size(), key_.get())) {
    // signature is invalid
    return absl::InvalidArgumentError("Signature is not valid.");
  }
  // signature is valid
  return absl::OkStatus();
}

absl::Status EcdsaVerifyBoringSslImpl::Verify(absl::string_view signature,
                                              absl::string_view data) const {
  if (output_prefix_.empty() && message_suffix_.empty()) {
    return VerifyWithoutPrefix(signature, data);
  }
  if (!absl::ConsumePrefix(&signature, output_prefix_)) {
    return absl::InvalidArgumentError("OutputPrefix does not match");
  }
  return VerifyWithoutPrefix(signature, data);
}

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

  ABSL_ASSIGN_OR_RETURN(
      SslUniquePtr<EC_KEY> key,
      BuildEcKey(
          converted_curve_type,
          public_key.GetPublicPoint(GetPartialKeyAccess()).GetX().GetValue(),
          public_key.GetPublicPoint(GetPartialKeyAccess()).GetY().GetValue()));

  return std::make_unique<EcdsaVerifyBoringSslImpl>(
      std::move(key), hash, converted_signature_encoding,
      public_key.GetOutputPrefix(),
      public_key.GetParameters().GetVariant() ==
              EcdsaParameters::Variant::kLegacy
          ? std::string(1, 0)
          : "");
}

}  // namespace internal
}  // namespace tink
}  // namespace crypto
