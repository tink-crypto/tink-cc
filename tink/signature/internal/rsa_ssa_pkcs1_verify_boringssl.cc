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

#include "tink/signature/internal/rsa_ssa_pkcs1_verify_boringssl.h"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <memory>
#include <string>
#include <utility>

#include "absl/algorithm/container.h"
#include "absl/numeric/bits.h"
#include "absl/status/status.h"
#include "absl/status/status_macros.h"
#include "absl/status/statusor.h"
#include "absl/strings/str_cat.h"
#include "absl/strings/string_view.h"
#include "absl/strings/strip.h"
#include "absl/types/span.h"
#include "openssl/evp.h"
#include "openssl/rsa.h"
#include "tink/internal/err_util.h"
#include "tink/internal/fips_utils.h"
#include "tink/internal/md_util.h"
#include "tink/internal/rsa_util.h"
#include "tink/internal/ssl_unique_ptr.h"
#include "tink/internal/util.h"
#include "tink/partial_key_access.h"
#include "tink/public_key_verify.h"
#include "tink/signature/rsa_ssa_pkcs1_parameters.h"
#include "tink/signature/rsa_ssa_pkcs1_public_key.h"
#include "tink/subtle/common_enums.h"

namespace crypto {
namespace tink {
namespace internal {

namespace {

// Returns the exact bit length of a leading-zero-stripped big-endian integer so
// modulus size and FIPS constraints can be validated eagerly at construction
// without allocating a BoringSSL BIGNUM.
size_t ModulusBitLength(absl::string_view n) {
  if (n.empty()) return 0;
  if (n.size() > std::numeric_limits<size_t>::max() / 8) {
    return std::numeric_limits<size_t>::max();
  }
  return (n.size() - 1) * 8 +
         static_cast<size_t>(absl::bit_width(static_cast<uint8_t>(n[0])));
}

absl::Status RsaSsaPkcs1Verify(RSA* rsa, const EVP_MD* sig_hash,
                               absl::string_view signature,
                               absl::string_view data, bool append_null_byte) {
  // BoringSSL expects a non-null pointer for data and signature,
  // regardless of whether the size is 0.
  signature = EnsureStringNonNull(signature);
  data = EnsureStringNonNull(data);

  const int modulus_size = RSA_size(rsa);
  if (modulus_size <= 0) {
    return absl::Status(absl::StatusCode::kInternal,
                        "Invalid RSA modulus size.");
  }
  if (signature.size() != static_cast<size_t>(modulus_size)) {
    return absl::Status(absl::StatusCode::kInvalidArgument,
                        "Signature is not valid.");
  }

  ABSL_ASSIGN_OR_RETURN(Hasher hasher, Hasher::Create(*sig_hash));
  ABSL_RETURN_IF_ERROR(hasher.Update(data));
  if (append_null_byte) {
    ABSL_RETURN_IF_ERROR(hasher.Update(absl::string_view("\0", 1)));
  }
  ABSL_ASSIGN_OR_RETURN(absl::string_view digest, hasher.Finalize());

  if (RSA_verify(EVP_MD_type(sig_hash),
                 /*digest=*/reinterpret_cast<const uint8_t*>(digest.data()),
                 /*digest_len=*/digest.size(),
                 /*sig=*/reinterpret_cast<const uint8_t*>(signature.data()),
                 /*sig_len=*/signature.length(),
                 /*rsa=*/rsa) != 1) {
    GetSslErrors();
    // Signature is invalid.
    return absl::Status(absl::StatusCode::kInvalidArgument,
                        "Signature is not valid.");
  }

  return absl::OkStatus();
}

// Packs the stripped modulus, public exponent, and signature hash type so an
// unprefixed verifier fits in 32 bytes while common keys allocate only the
// modulus bytes.
class CompactPublicKey {
 public:
  static absl::StatusOr<CompactPublicKey> Create(absl::string_view n_bytes,
                                                 absl::string_view e_bytes,
                                                 subtle::HashType hash_type) {
    const absl::string_view n = WithoutLeadingZeros(n_bytes);
    ABSL_RETURN_IF_ERROR(ValidateRsaModulusSize(ModulusBitLength(n)));
    absl::string_view e = WithoutLeadingZeros(e_bytes);
    if (e.empty()) {
      return absl::Status(absl::StatusCode::kInvalidArgument,
                          "Public exponent must not be zero.");
    }
    if (e == GetRsaDefaultPublicExponent().GetValue()) {
      e = absl::string_view();
    }
    constexpr size_t kMaxParamSize = 65535;
    if (n.size() > kMaxParamSize || e.size() > kMaxParamSize) {
      return absl::Status(absl::StatusCode::kInvalidArgument,
                          "RSA public key parameter too large.");
    }
    const size_t total_size = n.size() + e.size();
    auto data = std::make_unique<char[]>(total_size);
    absl::Span<char> data_span = absl::MakeSpan(data.get(), total_size);
    absl::c_copy(n, data_span.subspan(0, n.size()).begin());
    if (!e.empty()) {
      absl::c_copy(e, data_span.subspan(n.size(), e.size()).begin());
    }
    return CompactPublicKey(std::move(data), static_cast<uint16_t>(n.size()),
                            static_cast<uint16_t>(e.size()), hash_type);
  }

  subtle::HashType hash_type() const { return hash_type_; }

  RsaPublicKey ToRsaPublicKey() const {
    const absl::string_view packed(data_.get(),
                                   static_cast<size_t>(n_size_) + e_size_);
    const absl::string_view e = e_size_ == 0
                                    ? GetRsaDefaultPublicExponent().GetValue()
                                    : packed.substr(n_size_, e_size_);
    return RsaPublicKey{std::string(packed.substr(0, n_size_)), std::string(e)};
  }

 private:
  CompactPublicKey(std::unique_ptr<char[]> data, uint16_t n_size,
                   uint16_t e_size, subtle::HashType hash_type)
      : data_(std::move(data)),
        n_size_(n_size),
        e_size_(e_size),
        hash_type_(hash_type) {}

  std::unique_ptr<char[]> data_;
  uint16_t n_size_ = 0;
  uint16_t e_size_ = 0;
  subtle::HashType hash_type_ = subtle::UNKNOWN_HASH;
};

// Holds RSA verification state and defers BoringSSL RSA key allocation until
// the first signature verification.
class RsaSsaPkcs1VerifyCore {
 public:
  explicit RsaSsaPkcs1VerifyCore(CompactPublicKey key)
      : key_(std::move(key)) {}

  RsaSsaPkcs1VerifyCore(const RsaSsaPkcs1VerifyCore&) = delete;
  RsaSsaPkcs1VerifyCore& operator=(const RsaSsaPkcs1VerifyCore&) = delete;

  ~RsaSsaPkcs1VerifyCore() { RSA_free(rsa_.load(std::memory_order_relaxed)); }

  absl::Status VerifyWithoutPrefix(absl::string_view signature,
                                   absl::string_view data,
                                   bool append_null_byte) const {
    RSA* rsa = rsa_.load(std::memory_order_acquire);
    if (rsa == nullptr) {
      ABSL_ASSIGN_OR_RETURN(rsa, GetOrCreateRsa());
    }
    ABSL_ASSIGN_OR_RETURN(const EVP_MD* sig_hash,
                          EvpHashFromHashType(key_.hash_type()));
    return RsaSsaPkcs1Verify(rsa, sig_hash, signature, data, append_null_byte);
  }

 private:
  absl::StatusOr<RSA*> GetOrCreateRsa() const {
    ABSL_ASSIGN_OR_RETURN(SslUniquePtr<RSA> created,
                          RsaPublicKeyToRsa(key_.ToRsaPublicKey()));
    RSA* expected = nullptr;
    if (rsa_.compare_exchange_strong(expected, created.get(),
                                     std::memory_order_release,
                                     std::memory_order_acquire)) {
      return created.release();
    }
    return expected;
  }

  // Owned by this instance; initialized at most once and freed on destruction.
  mutable std::atomic<RSA*> rsa_{nullptr};
  const CompactPublicKey key_;
};

class RsaSsaPkcs1VerifyBoringSslImpl final : public PublicKeyVerify {
 public:
  static constexpr FipsCompatibility kFipsStatus =
      FipsCompatibility::kRequiresBoringCrypto;

  explicit RsaSsaPkcs1VerifyBoringSslImpl(CompactPublicKey key)
      : core_(std::move(key)) {}

  absl::Status Verify(absl::string_view signature,
                      absl::string_view data) const override {
    return core_.VerifyWithoutPrefix(signature, data,
                                     /*append_null_byte=*/false);
  }

 private:
  const RsaSsaPkcs1VerifyCore core_;
};

// Handles Tink output-prefix and legacy '\0'-suffix framing separately so
// unprefixed verifiers do not carry unused prefix/suffix state.
class RsaSsaPkcs1VerifyWithPrefix final : public PublicKeyVerify {
 public:
  RsaSsaPkcs1VerifyWithPrefix(CompactPublicKey key,
                              absl::string_view output_prefix,
                              bool append_null_byte)
      : core_(std::move(key)),
        output_prefix_(output_prefix),
        append_null_byte_(append_null_byte) {}

  absl::Status Verify(absl::string_view signature,
                      absl::string_view data) const override {
    if (!absl::ConsumePrefix(&signature, output_prefix_)) {
      return absl::Status(absl::StatusCode::kInvalidArgument,
                          "OutputPrefix does not match");
    }
    return core_.VerifyWithoutPrefix(signature, data, append_null_byte_);
  }

 private:
  const RsaSsaPkcs1VerifyCore core_;
  const std::string output_prefix_;
  const bool append_null_byte_;
};

absl::StatusOr<std::unique_ptr<PublicKeyVerify>> NewVerifier(
    absl::string_view n_bytes, absl::string_view e_bytes,
    subtle::HashType hash_type, absl::string_view output_prefix,
    bool append_null_byte) {
  ABSL_RETURN_IF_ERROR(
      CheckFipsCompatibility<RsaSsaPkcs1VerifyBoringSslImpl>());
  ABSL_RETURN_IF_ERROR(IsHashTypeSafeForSignature(hash_type));
  ABSL_RETURN_IF_ERROR(EvpHashFromHashType(hash_type).status());
  ABSL_ASSIGN_OR_RETURN(CompactPublicKey key,
                        CompactPublicKey::Create(n_bytes, e_bytes, hash_type));
  if (output_prefix.empty() && !append_null_byte) {
    return std::make_unique<RsaSsaPkcs1VerifyBoringSslImpl>(std::move(key));
  }
  return std::make_unique<RsaSsaPkcs1VerifyWithPrefix>(
      std::move(key), output_prefix, append_null_byte);
}

}  // namespace

absl::StatusOr<std::unique_ptr<PublicKeyVerify>> NewRsaSsaPkcs1VerifyBoringSsl(
    const RsaSsaPkcs1PublicKey& key) {
  subtle::HashType hash_type;
  switch (key.GetParameters().GetHashType()) {
    case RsaSsaPkcs1Parameters::HashType::kSha256:
      hash_type = subtle::SHA256;
      break;
    case RsaSsaPkcs1Parameters::HashType::kSha384:
      hash_type = subtle::SHA384;
      break;
    case RsaSsaPkcs1Parameters::HashType::kSha512:
      hash_type = subtle::SHA512;
      break;
    default:
      return absl::Status(
          absl::StatusCode::kInvalidArgument,
          absl::StrCat("Unsupported hash:", key.GetParameters().GetHashType()));
  }
  return NewVerifier(key.GetModulus(GetPartialKeyAccess()).GetValue(),
                     key.GetParameters().GetPublicExponent().GetValue(),
                     hash_type, key.GetOutputPrefix(),
                     /*append_null_byte=*/key.GetParameters().GetVariant() ==
                         RsaSsaPkcs1Parameters::Variant::kLegacy);
}

absl::StatusOr<std::unique_ptr<PublicKeyVerify>> NewRsaSsaPkcs1VerifyBoringSsl(
    const RsaPublicKey& pub_key, const RsaSsaPkcs1Params& params) {
  return NewVerifier(pub_key.n, pub_key.e, params.hash_type,
                     /*output_prefix=*/"", /*append_null_byte=*/false);
}

}  // namespace internal
}  // namespace tink
}  // namespace crypto
