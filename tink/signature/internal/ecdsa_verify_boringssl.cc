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
#include "absl/strings/match.h"
#include "absl/strings/str_cat.h"
#include "absl/strings/string_view.h"
#include "absl/strings/strip.h"
#include "openssl/bn.h"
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

using ::crypto::tink::subtle::DER;
using ::crypto::tink::subtle::EcdsaSignatureEncoding;
using ::crypto::tink::subtle::HashType;
using ::crypto::tink::subtle::IEEE_P1363;
using ::crypto::tink::subtle::SHA256;
using ::crypto::tink::subtle::SHA384;
using ::crypto::tink::subtle::SHA512;

absl::StatusOr<HashType> ConvertHashType(EcdsaParameters::HashType hash_type) {
  switch (hash_type) {
    case EcdsaParameters::HashType::kSha256:
      return SHA256;
    case EcdsaParameters::HashType::kSha384:
      return SHA384;
    case EcdsaParameters::HashType::kSha512:
      return SHA512;
    default:
      return absl::InvalidArgumentError(absl::StrCat(
          "Invalid hash type in EcdsaVerifyBoringSsl::New: ", hash_type));
  }
}

absl::StatusOr<EcdsaSignatureEncoding> ConvertSignatureEncoding(
    EcdsaParameters::SignatureEncoding signature_encoding) {
  switch (signature_encoding) {
    case EcdsaParameters::SignatureEncoding::kIeeeP1363:
      return IEEE_P1363;
    case EcdsaParameters::SignatureEncoding::kDer:
      return DER;
    default:
      return absl::InvalidArgumentError(absl::StrCat(
          "Invalid signature encoding in EcdsaVerifyBoringSsl::New: ",
          signature_encoding));
  }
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

  std::string derSig(signature);
  if (encoding_ == subtle::EcdsaSignatureEncoding::IEEE_P1363) {
    const EC_GROUP* group = EC_KEY_get0_group(key_.get());
    ABSL_ASSIGN_OR_RETURN(derSig,
                          internal::EcSignatureIeeeToDer(group, signature));
  }

  // Verify the signature.
  if (1 != ECDSA_verify(
               0 /* unused */, reinterpret_cast<const uint8_t*>(digest.data()),
               digest.size(), reinterpret_cast<const uint8_t*>(derSig.data()),
               derSig.size(), key_.get())) {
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
  if (!absl::StartsWith(signature, output_prefix_)) {
    return absl::InvalidArgumentError("OutputPrefix does not match");
  }
  return VerifyWithoutPrefix(absl::StripPrefix(signature, output_prefix_),
                             data);
}

absl::StatusOr<std::unique_ptr<PublicKeyVerify>> NewEcdsaVerifyBoringSsl(
    SslUniquePtr<EC_KEY> ec_key, subtle::HashType hash_type,
    subtle::EcdsaSignatureEncoding encoding, absl::string_view output_prefix,
    absl::string_view message_suffix) {
  ABSL_RETURN_IF_ERROR(
      internal::CheckFipsCompatibility<EcdsaVerifyBoringSslImpl>());

  // Check if the hash type is safe to use.
  ABSL_RETURN_IF_ERROR(internal::IsHashTypeSafeForSignature(hash_type));
  ABSL_ASSIGN_OR_RETURN(const EVP_MD* hash,
                        internal::EvpHashFromHashType(hash_type));
  return std::make_unique<EcdsaVerifyBoringSslImpl>(
      std::move(ec_key), hash, encoding, output_prefix, message_suffix);
}

}  // namespace

absl::StatusOr<std::unique_ptr<PublicKeyVerify>> NewEcdsaVerifyBoringSsl(
    const EcdsaPublicKey& public_key) {
  ABSL_RETURN_IF_ERROR(
      internal::CheckFipsCompatibility<EcdsaVerifyBoringSslImpl>());

  ABSL_ASSIGN_OR_RETURN(subtle::EllipticCurveType converted_curve_type,
                        internal::ToSubtleEllipticCurveType(
                            public_key.GetParameters().GetCurveType()));
  ABSL_ASSIGN_OR_RETURN(
      HashType converted_hash_type,
      ConvertHashType(public_key.GetParameters().GetHashType()));
  ABSL_ASSIGN_OR_RETURN(EcdsaSignatureEncoding converted_signature_encoding,
                        ConvertSignatureEncoding(
                            public_key.GetParameters().GetSignatureEncoding()));

  ABSL_ASSIGN_OR_RETURN(internal::SslUniquePtr<EC_GROUP> group,
                        internal::EcGroupFromCurveType(converted_curve_type));
  internal::SslUniquePtr<EC_KEY> key(EC_KEY_new());
  if (key == nullptr) {
    return absl::InternalError(
        absl::StrCat("EC_KEY_new failed: ", internal::GetSslErrors()));
  }
  if (1 != EC_KEY_set_group(key.get(), group.get())) {
    return absl::InternalError(
        absl::StrCat("EC_KEY_set_group failed: ", internal::GetSslErrors()));
  }

  ABSL_ASSIGN_OR_RETURN(
      internal::SslUniquePtr<EC_POINT> pub_key,
      internal::GetEcPoint(
          converted_curve_type,
          public_key.GetPublicPoint(GetPartialKeyAccess()).GetX().GetValue(),
          public_key.GetPublicPoint(GetPartialKeyAccess()).GetY().GetValue()));
  if (!EC_KEY_set_public_key(key.get(), pub_key.get())) {
    return absl::Status(
        absl::StatusCode::kInvalidArgument,
        absl::StrCat("Invalid public key: ", internal::GetSslErrors()));
  }

  return NewEcdsaVerifyBoringSsl(std::move(key), converted_hash_type,
                                 converted_signature_encoding,
                                 public_key.GetOutputPrefix(),
                                 public_key.GetParameters().GetVariant() ==
                                         EcdsaParameters::Variant::kLegacy
                                     ? std::string(1, 0)
                                     : "");
}

}  // namespace internal
}  // namespace tink
}  // namespace crypto
