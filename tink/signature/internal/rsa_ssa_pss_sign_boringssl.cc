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

#include "tink/signature/internal/rsa_ssa_pss_sign_boringssl.h"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <utility>

#include "absl/status/status.h"
#include "absl/status/status_macros.h"
#include "absl/status/statusor.h"
#include "absl/strings/str_cat.h"
#include "absl/strings/string_view.h"
#include "openssl/evp.h"
#include "openssl/rsa.h"
#include "tink/insecure_secret_key_access.h"
#include "tink/internal/call_with_core_dump_protection.h"
#include "tink/internal/dfsan_forwarders.h"
#include "tink/internal/err_util.h"
#include "tink/internal/fips_utils.h"
#include "tink/internal/md_util.h"
#include "tink/internal/rsa_util.h"
#include "tink/internal/secret_buffer.h"
#include "tink/internal/ssl_unique_ptr.h"
#include "tink/internal/util.h"
#include "tink/partial_key_access.h"
#include "tink/public_key_sign.h"
#include "tink/signature/rsa_ssa_pss_parameters.h"
#include "tink/signature/rsa_ssa_pss_private_key.h"
#include "tink/subtle/common_enums.h"
#include "tink/subtle/subtle_util.h"

namespace crypto {
namespace tink {
namespace internal {
namespace {

// Computes an RSA-SSA PSS signature using `rsa_private_key` over `digest`;
// `digest` is the digest of the message to sign computed with `sig_md`,
// `mgf1_md` is the hash function for generating the mask (if nullptr, `sig_md`
// is used), and `salt_length` the salt length in bytes.
//
// This function is equivalent to BoringSSL's `RSA_sign_pss_mgf1`[1], and
// differs from it only in that it uses `RSA_private_encrypt` instead of
// `RSA_sign_raw`, because the latter is not defined in OpenSSL. In BoringSSL
// `RSA_private_encrypt` is essentially an alias for `RSA_sign_raw` [2].
//
// OpenSSL uses the same sequence of API calls [3].
//
// [1]https://github.com/google/boringssl/blob/master/crypto/fipsmodule/rsa/rsa.c#L557
// [2]https://github.com/google/boringssl/blob/master/crypto/fipsmodule/rsa/rsa.c#L315
// [3]https://github.com/openssl/openssl/blob/master/crypto/rsa/rsa_pmeth.c#L181
absl::StatusOr<std::string> SslRsaSsaPssSign(RSA* rsa_private_key,
                                             absl::string_view digest,
                                             const EVP_MD* sig_md,
                                             const EVP_MD* mgf1_md,
                                             int32_t salt_length) {
  if (rsa_private_key == nullptr) {
    return absl::Status(absl::StatusCode::kInternal,
                        "RSA private key is null.");
  }
  const size_t kHashSize = EVP_MD_size(sig_md);
  // Make sure the size of the digest is correct.
  if (digest.size() != kHashSize) {
    return absl::Status(absl::StatusCode::kInvalidArgument,
                        absl::StrCat("Size of the digest doesn't match the one "
                                     "of the hashing algorithm; expected ",
                                     kHashSize, " got ", digest.size()));
  }
  const int kModulusSize = RSA_size(rsa_private_key);
  if (kModulusSize <= 0) {
    return absl::Status(absl::StatusCode::kInternal,
                        "Invalid RSA modulus size.");
  }
  // We store the signature temporarily in a secret data: it will depend on the
  // secret key and if we store it in an unprotected buffer, dfsan will notice
  // in tests.
  SecretBuffer temporary_buffer(kModulusSize);
  // This will write exactly kModulusSize bytes to temporary_buffer.
  if (RSA_padding_add_PKCS1_PSS_mgf1(
          /*rsa=*/rsa_private_key, /*EM=*/temporary_buffer.data(),
          /*mHash=*/reinterpret_cast<const uint8_t*>(digest.data()),
          /*Hash=*/sig_md,
          /*mgf1Hash=*/mgf1_md,
          /*sLen=*/salt_length) != 1) {
    GetSslErrors();
    return absl::Status(absl::StatusCode::kInternal,
                        "RSA_padding_add_PKCS1_PSS_mgf1 failed.");
  }
  std::string signature;
  subtle::ResizeStringUninitialized(&signature, kModulusSize);
  ScopedAssumeRegionCoreDumpSafe scope(signature.data(), kModulusSize);
  int signature_length = RSA_private_encrypt(
      /*flen=*/kModulusSize, /*from=*/temporary_buffer.data(),
      /*to=*/reinterpret_cast<uint8_t*>(signature.data()),
      /*rsa=*/rsa_private_key,
      /*padding=*/RSA_NO_PADDING);
  if (signature_length != kModulusSize) {
    GetSslErrors();
    return absl::Status(absl::StatusCode::kInternal,
                        "RSA_private_encrypt failed.");
  }
  DfsanClearLabel(signature.data(), kModulusSize);
  return signature;
}

absl::StatusOr<subtle::HashType> ToSubtle(
    crypto::tink::RsaSsaPssParameters::HashType hash_type) {
  switch (hash_type) {
    case crypto::tink::RsaSsaPssParameters::HashType::kSha256:
      return subtle::HashType::SHA256;
    case crypto::tink::RsaSsaPssParameters::HashType::kSha384:
      return subtle::HashType::SHA384;
    case crypto::tink::RsaSsaPssParameters::HashType::kSha512:
      return subtle::HashType::SHA512;
    default:
      return absl::Status(absl::StatusCode::kInvalidArgument,
                          absl::StrCat("Unsupported hash:", hash_type));
  }
}

class RsaSsaPssSignBoringSslImpl : public PublicKeySign {
 public:
  static constexpr FipsCompatibility kFipsStatus =
      FipsCompatibility::kRequiresBoringCrypto;

  RsaSsaPssSignBoringSslImpl(SslUniquePtr<RSA> private_key,
                             const EVP_MD* sig_hash, const EVP_MD* mgf1_hash,
                             int32_t salt_length,
                             absl::string_view output_prefix,
                             absl::string_view message_suffix)
      : private_key_(std::move(private_key)),
        sig_hash_(sig_hash),
        mgf1_hash_(mgf1_hash),
        salt_length_(salt_length),
        output_prefix_(output_prefix),
        message_suffix_(message_suffix) {}

  absl::StatusOr<std::string> Sign(absl::string_view data) const override;

 private:
  absl::StatusOr<std::string> SignWithoutPrefix(absl::string_view data) const;

  const SslUniquePtr<RSA> private_key_;
  const EVP_MD* sig_hash_;
  const EVP_MD* mgf1_hash_;
  const int32_t salt_length_;
  const std::string output_prefix_;
  const std::string message_suffix_;
};

absl::StatusOr<std::string> RsaSsaPssSignBoringSslImpl::SignWithoutPrefix(
    absl::string_view data) const {
  data = EnsureStringNonNull(data);
  ABSL_ASSIGN_OR_RETURN(Hasher hasher, Hasher::Create(*sig_hash_));
  ABSL_RETURN_IF_ERROR(hasher.Update(data));
  ABSL_RETURN_IF_ERROR(hasher.Update(message_suffix_));
  ABSL_ASSIGN_OR_RETURN(absl::string_view digest, hasher.Finalize());

  ABSL_ASSIGN_OR_RETURN(
      std::string signature, CallWithCoreDumpProtection([&]() {
        return SslRsaSsaPssSign(private_key_.get(), digest, sig_hash_,
                                mgf1_hash_, salt_length_);
      }));
  return signature;
}

absl::StatusOr<std::string> RsaSsaPssSignBoringSslImpl::Sign(
    absl::string_view data) const {
  absl::StatusOr<std::string> signature_without_prefix =
      SignWithoutPrefix(data);
  if (!signature_without_prefix.ok()) {
    return signature_without_prefix.status();
  }
  if (output_prefix_.empty()) {
    return signature_without_prefix;
  }
  return absl::StrCat(output_prefix_, *signature_without_prefix);
}

absl::StatusOr<std::unique_ptr<PublicKeySign>> NewRsaSsaPssSignBoringSsl(
    const RsaPrivateKey& private_key, const RsaSsaPssParams& params,
    absl::string_view output_prefix, absl::string_view message_suffix) {
  absl::Status status = CheckFipsCompatibility<RsaSsaPssSignBoringSslImpl>();
  if (!status.ok()) {
    return status;
  }

  if (params.salt_length < 0) {
    return absl::Status(absl::StatusCode::kInvalidArgument,
                        "Salt length is negative");
  }

  // Check if the hash type is safe to use.
  absl::Status is_safe = IsHashTypeSafeForSignature(params.sig_hash);
  if (!is_safe.ok()) {
    return is_safe;
  }

  absl::StatusOr<const EVP_MD*> sig_hash = EvpHashFromHashType(params.sig_hash);
  if (!sig_hash.ok()) {
    return sig_hash.status();
  }

  absl::StatusOr<const EVP_MD*> mgf1_hash =
      EvpHashFromHashType(params.mgf1_hash);
  if (!mgf1_hash.ok()) {
    return mgf1_hash.status();
  }

  // The RSA modulus and exponent are checked as part of the conversion to
  // SslUniquePtr<RSA>.
  absl::StatusOr<SslUniquePtr<RSA>> rsa = RsaPrivateKeyToRsa(private_key);
  if (!rsa.ok()) {
    return rsa.status();
  }

  return std::make_unique<RsaSsaPssSignBoringSslImpl>(
      *std::move(rsa), *sig_hash, *mgf1_hash, params.salt_length, output_prefix,
      message_suffix);
}

}  // namespace

absl::StatusOr<std::unique_ptr<PublicKeySign>> NewRsaSsaPssSignBoringSsl(
    const RsaSsaPssPrivateKey& key) {
  RsaPrivateKey private_key;
  private_key.n = std::string(
      key.GetPublicKey().GetModulus(GetPartialKeyAccess()).GetValue());
  private_key.e = std::string(
      key.GetPublicKey().GetParameters().GetPublicExponent().GetValue());
  private_key.d =
      key.GetPrivateExponentData().Get(InsecureSecretKeyAccess::Get());
  private_key.p = key.GetPrimePData(GetPartialKeyAccess())
                      .Get(InsecureSecretKeyAccess::Get());
  private_key.q = key.GetPrimeQData(GetPartialKeyAccess())
                      .Get(InsecureSecretKeyAccess::Get());
  private_key.dp =
      key.GetPrimeExponentPData().Get(InsecureSecretKeyAccess::Get());
  private_key.dq =
      key.GetPrimeExponentQData().Get(InsecureSecretKeyAccess::Get());
  private_key.crt =
      key.GetCrtCoefficientData().Get(InsecureSecretKeyAccess::Get());
  RsaSsaPssParams params;
  absl::StatusOr<subtle::HashType> mgf1_hash =
      ToSubtle(key.GetParameters().GetMgf1HashType());
  if (!mgf1_hash.ok()) {
    return mgf1_hash.status();
  }
  params.mgf1_hash = *mgf1_hash;
  absl::StatusOr<subtle::HashType> sig_hash =
      ToSubtle(key.GetParameters().GetSigHashType());
  if (!sig_hash.ok()) {
    return sig_hash.status();
  }
  params.sig_hash = *sig_hash;
  params.salt_length = key.GetParameters().GetSaltLengthInBytes();
  return NewRsaSsaPssSignBoringSsl(
      private_key, params, key.GetOutputPrefix(),
      key.GetParameters().GetVariant() == RsaSsaPssParameters::Variant::kLegacy
          ? std::string(1, 0)
          : "");
}

}  // namespace internal
}  // namespace tink
}  // namespace crypto
