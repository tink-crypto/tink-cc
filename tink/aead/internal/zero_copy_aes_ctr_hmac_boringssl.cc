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

#include "tink/aead/internal/zero_copy_aes_ctr_hmac_boringssl.h"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <memory>
#include <string>
#include <utility>

#include "absl/log/absl_check.h"
#include "absl/status/status.h"
#include "absl/status/status_macros.h"
#include "absl/status/statusor.h"
#include "absl/strings/match.h"
#include "absl/strings/str_cat.h"
#include "absl/strings/string_view.h"
#include "absl/types/span.h"
#include "openssl/cipher.h"
#include "openssl/crypto.h"
#include "openssl/digest.h"
#include "openssl/evp.h"
#include "openssl/hmac.h"
#include "openssl/mem.h"
#include "tink/aead/aes_ctr_hmac_aead_key.h"
#include "tink/aead/aes_ctr_hmac_aead_parameters.h"
#include "tink/aead/internal/zero_copy_aead.h"
#include "tink/insecure_secret_key_access.h"
#include "tink/internal/aes_util.h"
#include "tink/internal/call_with_core_dump_protection.h"
#include "tink/internal/dfsan_forwarders.h"
#include "tink/internal/fips_utils.h"
#include "tink/internal/safe_stringops.h"
#include "tink/internal/ssl_unique_ptr.h"
#include "tink/internal/util.h"
#include "tink/partial_key_access.h"
#include "tink/secret_data.h"
#include "tink/subtle/random.h"

namespace crypto {
namespace tink {
namespace internal {
namespace {

constexpr int kMinIvSizeInBytes = 12;
constexpr size_t kMinHmacKeySizeInBytes = 16;
constexpr int kMinTagSizeInBytes = 10;

std::array<uint8_t, 8> StoreBigEndian64(uint64_t value) {
  std::array<uint8_t, 8> out = {};
  for (size_t i = out.size(); i > 0; --i) {
    out[i - 1] = static_cast<uint8_t>(value & 0xff);
    value >>= 8;
  }
  return out;
}

absl::StatusOr<const EVP_MD*> EvpMdFromHashType(
    AesCtrHmacAeadParameters::HashType hash_type) {
  switch (hash_type) {
    case AesCtrHmacAeadParameters::HashType::kSha1:
      return EVP_sha1();
    case AesCtrHmacAeadParameters::HashType::kSha224:
      return EVP_sha224();
    case AesCtrHmacAeadParameters::HashType::kSha256:
      return EVP_sha256();
    case AesCtrHmacAeadParameters::HashType::kSha384:
      return EVP_sha384();
    case AesCtrHmacAeadParameters::HashType::kSha512:
      return EVP_sha512();
    default:
      return absl::Status(absl::StatusCode::kUnimplemented,
                          "Unsupported hash type");
  }
}

class ZeroCopyAesCtrHmacBoringSsl final : public ZeroCopyAead {
 public:
  static constexpr FipsCompatibility kFipsStatus =
      FipsCompatibility::kRequiresBoringCrypto;

  ZeroCopyAesCtrHmacBoringSsl(
      internal::SslUniquePtr<EVP_CIPHER_CTX> base_aes_ctx,
      internal::SslUniquePtr<HMAC_CTX> base_hmac_ctx, int iv_size, int tag_size,
      absl::string_view output_prefix)
      : base_aes_ctx_(std::move(base_aes_ctx)),
        base_hmac_ctx_(std::move(base_hmac_ctx)),
        iv_size_(iv_size),
        tag_size_(tag_size),
        output_prefix_(output_prefix) {}

  int64_t MaxEncryptionSize(int64_t plaintext_size) const override;

  absl::StatusOr<int64_t> Encrypt(absl::string_view plaintext,
                                  absl::string_view associated_data,
                                  absl::Span<char> buffer) const override;

  int64_t MaxDecryptionSize(int64_t ciphertext_size) const override;

  absl::StatusOr<int64_t> Decrypt(absl::string_view ciphertext,
                                  absl::string_view associated_data,
                                  absl::Span<char> buffer) const override;

 private:
  const internal::SslUniquePtr<EVP_CIPHER_CTX> base_aes_ctx_;
  const internal::SslUniquePtr<HMAC_CTX> base_hmac_ctx_;
  const int iv_size_;
  const int tag_size_;
  const std::string output_prefix_;
};

int64_t ZeroCopyAesCtrHmacBoringSsl::MaxEncryptionSize(
    int64_t plaintext_size) const {
  const int64_t overhead =
      static_cast<int64_t>(output_prefix_.size()) + iv_size_ + tag_size_;
  if (plaintext_size < 0) {
    return overhead;
  }
  if (plaintext_size > std::numeric_limits<int64_t>::max() - overhead) {
    return std::numeric_limits<int64_t>::max();
  }
  return plaintext_size + overhead;
}

int64_t ZeroCopyAesCtrHmacBoringSsl::MaxDecryptionSize(
    int64_t ciphertext_size) const {
  const int64_t overhead =
      static_cast<int64_t>(output_prefix_.size()) + iv_size_ + tag_size_;
  if (ciphertext_size <= overhead) {
    return 0;
  }
  return ciphertext_size - overhead;
}

absl::StatusOr<int64_t> ZeroCopyAesCtrHmacBoringSsl::Encrypt(
    absl::string_view plaintext, absl::string_view associated_data,
    absl::Span<char> buffer) const {
  if (plaintext.size() > static_cast<size_t>(std::numeric_limits<int>::max())) {
    return absl::Status(absl::StatusCode::kInvalidArgument,
                        "Plaintext too large");
  }
  const int64_t max_encryption_size = MaxEncryptionSize(plaintext.size());
  ABSL_CHECK_GE(max_encryption_size, 0);
  if (buffer.size() < static_cast<size_t>(max_encryption_size)) {
    return absl::Status(
        absl::StatusCode::kInvalidArgument,
        absl::StrCat("Encryption buffer too small; expected at least ",
                     max_encryption_size, " bytes, got ", buffer.size()));
  }
  absl::string_view buffer_string(buffer.data(), buffer.size());
  if (BuffersOverlap(plaintext, buffer_string)) {
    return absl::Status(
        absl::StatusCode::kFailedPrecondition,
        "Plaintext and ciphertext buffers overlap; this is disallowed");
  }

  const uint64_t aad_size_bits =
      static_cast<uint64_t>(associated_data.size()) * 8;
  if (aad_size_bits / 8 != associated_data.size()) {
    return absl::Status(absl::StatusCode::kInvalidArgument,
                        "associated_data is too long");
  }

  if (!output_prefix_.empty()) {
    std::copy(output_prefix_.begin(), output_prefix_.end(), buffer.begin());
  }

  absl::Span<char> buffer_after_prefix = buffer.subspan(output_prefix_.size());
  absl::Span<char> iv_span = buffer_after_prefix.subspan(0, iv_size_);
  ABSL_RETURN_IF_ERROR(subtle::Random::GetRandomBytes(iv_span));

  std::array<uint8_t, internal::AesBlockSize()> iv_block = {};
  std::copy(iv_span.begin(), iv_span.end(), iv_block.begin());

  plaintext = internal::EnsureStringNonNull(plaintext);
  associated_data = internal::EnsureStringNonNull(associated_data);

  const std::array<uint8_t, 8> aad_bits_be = StoreBigEndian64(aad_size_bits);

  const size_t payload_size = static_cast<size_t>(iv_size_) + plaintext.size();
  absl::Span<char> payload_span = buffer_after_prefix.subspan(0, payload_size);
  absl::Span<char> ct_and_tag_span = buffer_after_prefix.subspan(
      iv_size_, plaintext.size() + static_cast<size_t>(tag_size_));
  absl::Span<char> raw_ct_span = ct_and_tag_span.subspan(0, plaintext.size());
  absl::Span<char> tag_span =
      ct_and_tag_span.subspan(plaintext.size(), tag_size_);

  internal::ScopedAssumeRegionCoreDumpSafe scope_out(ct_and_tag_span.data(),
                                                     ct_and_tag_span.size());

  absl::Status status =
      internal::CallWithCoreDumpProtection([&]() -> absl::Status {
        if (!plaintext.empty()) {
          bssl::ScopedEVP_CIPHER_CTX aes_ctx;
          if (EVP_CIPHER_CTX_copy(aes_ctx.get(), base_aes_ctx_.get()) != 1) {
            return absl::Status(absl::StatusCode::kInternal,
                                "EVP_CIPHER_CTX_copy failed");
          }
          if (EVP_CipherInit_ex(aes_ctx.get(), /*cipher=*/nullptr,
                                /*impl=*/nullptr, /*key=*/nullptr,
                                iv_block.data(),
                                /*enc=*/-1) != 1) {
            return absl::Status(absl::StatusCode::kInternal,
                                "EVP_CipherInit_ex failed");
          }
          int out_len = 0;
          if (EVP_CipherUpdate(
                  aes_ctx.get(), reinterpret_cast<uint8_t*>(raw_ct_span.data()),
                  &out_len, reinterpret_cast<const uint8_t*>(plaintext.data()),
                  static_cast<int>(plaintext.size())) != 1 ||
              out_len < 0 || static_cast<size_t>(out_len) != plaintext.size()) {
            return absl::Status(absl::StatusCode::kInternal,
                                "EVP_CipherUpdate failed");
          }
        }

        bssl::ScopedHMAC_CTX hmac_ctx;
        if (HMAC_CTX_copy_ex(hmac_ctx.get(), base_hmac_ctx_.get()) != 1) {
          return absl::Status(absl::StatusCode::kInternal,
                              "HMAC_CTX_copy_ex failed");
        }
        if (HMAC_Update(
                hmac_ctx.get(),
                reinterpret_cast<const uint8_t*>(associated_data.data()),
                associated_data.size()) != 1 ||
            HMAC_Update(hmac_ctx.get(),
                        reinterpret_cast<const uint8_t*>(payload_span.data()),
                        payload_span.size()) != 1 ||
            HMAC_Update(hmac_ctx.get(), aad_bits_be.data(),
                        aad_bits_be.size()) != 1) {
          return absl::Status(absl::StatusCode::kInternal,
                              "HMAC_Update failed");
        }
        std::array<uint8_t, EVP_MAX_MD_SIZE> tag_buf = {};
        unsigned int tag_len = 0;
        if (HMAC_Final(hmac_ctx.get(), tag_buf.data(), &tag_len) != 1 ||
            tag_len < static_cast<unsigned int>(tag_size_)) {
          OPENSSL_cleanse(tag_buf.data(), tag_buf.size());
          return absl::Status(absl::StatusCode::kInternal, "HMAC_Final failed");
        }
        absl::Span<const uint8_t> computed_tag =
            absl::MakeConstSpan(tag_buf).subspan(0, tag_size_);
        std::copy(computed_tag.begin(), computed_tag.end(), tag_span.begin());
        OPENSSL_cleanse(tag_buf.data(), tag_buf.size());
        return absl::OkStatus();
      });
  ABSL_RETURN_IF_ERROR(status);

  // Declassify the ciphertext: it can depend on the key, but that's
  // intentional.
  internal::DfsanClearLabel(ct_and_tag_span.data(), ct_and_tag_span.size());
  return max_encryption_size;
}

absl::StatusOr<int64_t> ZeroCopyAesCtrHmacBoringSsl::Decrypt(
    absl::string_view ciphertext, absl::string_view associated_data,
    absl::Span<char> buffer) const {
  const size_t min_ciphertext_size =
      output_prefix_.size() + iv_size_ + tag_size_;
  if (ciphertext.size() < min_ciphertext_size) {
    return absl::Status(
        absl::StatusCode::kInvalidArgument,
        absl::StrCat("Ciphertext too short; expected at least ",
                     min_ciphertext_size, " bytes, got ", ciphertext.size()));
  }
  if (ciphertext.size() - min_ciphertext_size >
      static_cast<size_t>(std::numeric_limits<int>::max())) {
    return absl::Status(absl::StatusCode::kInvalidArgument,
                        "Ciphertext too large");
  }

  const int64_t max_decryption_size = MaxDecryptionSize(ciphertext.size());
  ABSL_CHECK_GE(max_decryption_size, 0);
  if (buffer.size() < static_cast<size_t>(max_decryption_size)) {
    return absl::Status(
        absl::StatusCode::kInvalidArgument,
        absl::StrCat("Decryption buffer too small; expected at least ",
                     max_decryption_size, " bytes, got ", buffer.size()));
  }

  absl::string_view buffer_string(buffer.data(), buffer.size());
  if (BuffersOverlap(ciphertext, buffer_string)) {
    return absl::Status(
        absl::StatusCode::kFailedPrecondition,
        "Plaintext and ciphertext buffers overlap; this is disallowed");
  }

  const uint64_t aad_size_bits =
      static_cast<uint64_t>(associated_data.size()) * 8;
  if (aad_size_bits / 8 != associated_data.size()) {
    return absl::Status(absl::StatusCode::kInvalidArgument,
                        "associated_data is too long");
  }

  if (!output_prefix_.empty()) {
    if (!absl::StartsWith(ciphertext, output_prefix_)) {
      return absl::Status(absl::StatusCode::kInvalidArgument,
                          "Prefix mismatch");
    }
    ciphertext.remove_prefix(output_prefix_.size());
  }

  absl::string_view payload =
      ciphertext.substr(0, ciphertext.size() - tag_size_);
  absl::string_view tag =
      ciphertext.substr(ciphertext.size() - tag_size_, tag_size_);
  associated_data = internal::EnsureStringNonNull(associated_data);

  const std::array<uint8_t, 8> aad_bits_be = StoreBigEndian64(aad_size_bits);

  std::array<uint8_t, internal::AesBlockSize()> iv_block = {};
  absl::string_view iv_view = payload.substr(0, iv_size_);
  std::copy(iv_view.begin(), iv_view.end(), iv_block.begin());
  absl::string_view raw_ciphertext =
      internal::EnsureStringNonNull(payload.substr(iv_size_));

  char dummy = 0;
  char* scoped_pt_ptr = buffer.empty() ? &dummy : buffer.data();
  ScopedAssumeRegionCoreDumpSafe scope_pt(scoped_pt_ptr, raw_ciphertext.size());
  absl::Status decrypt_status =
      internal::CallWithCoreDumpProtection([&]() -> absl::Status {
        std::array<uint8_t, EVP_MAX_MD_SIZE> tag_buf = {};
        bssl::ScopedHMAC_CTX hmac_ctx;
        if (HMAC_CTX_copy_ex(hmac_ctx.get(), base_hmac_ctx_.get()) != 1) {
          return absl::Status(absl::StatusCode::kInternal,
                              "HMAC_CTX_copy_ex failed");
        }
        if (HMAC_Update(
                hmac_ctx.get(),
                reinterpret_cast<const uint8_t*>(associated_data.data()),
                associated_data.size()) != 1 ||
            HMAC_Update(hmac_ctx.get(),
                        reinterpret_cast<const uint8_t*>(payload.data()),
                        payload.size()) != 1 ||
            HMAC_Update(hmac_ctx.get(), aad_bits_be.data(),
                        aad_bits_be.size()) != 1) {
          return absl::Status(absl::StatusCode::kInternal,
                              "HMAC_Update failed");
        }
        unsigned int tag_len = 0;
        if (HMAC_Final(hmac_ctx.get(), tag_buf.data(), &tag_len) != 1 ||
            tag_len < static_cast<unsigned int>(tag_size_)) {
          OPENSSL_cleanse(tag_buf.data(), tag_buf.size());
          return absl::Status(absl::StatusCode::kInternal, "HMAC_Final failed");
        }
        bool mac_ok = internal::SafeCryptoMemEquals(tag_buf.data(), tag.data(),
                                                    tag_size_);
        internal::CutAllFlows(mac_ok);
        OPENSSL_cleanse(tag_buf.data(), tag_buf.size());
        if (!mac_ok) {
          return absl::Status(absl::StatusCode::kInvalidArgument,
                              "Verification failed");
        }

        if (!raw_ciphertext.empty()) {
          bssl::ScopedEVP_CIPHER_CTX aes_ctx;
          if (EVP_CIPHER_CTX_copy(aes_ctx.get(), base_aes_ctx_.get()) != 1) {
            return absl::Status(absl::StatusCode::kInternal,
                                "EVP_CIPHER_CTX_copy failed");
          }
          if (EVP_CipherInit_ex(aes_ctx.get(), /*cipher=*/nullptr,
                                /*impl=*/nullptr, /*key=*/nullptr,
                                iv_block.data(),
                                /*enc=*/-1) != 1) {
            return absl::Status(absl::StatusCode::kInternal,
                                "EVP_CipherInit_ex failed");
          }
          int out_len = 0;
          if (EVP_CipherUpdate(
                  aes_ctx.get(), reinterpret_cast<uint8_t*>(buffer.data()),
                  &out_len,
                  reinterpret_cast<const uint8_t*>(raw_ciphertext.data()),
                  static_cast<int>(raw_ciphertext.size())) != 1 ||
              out_len < 0 ||
              static_cast<size_t>(out_len) != raw_ciphertext.size()) {
            return absl::Status(absl::StatusCode::kInternal,
                                "EVP_CipherUpdate failed");
          }
        }
        return absl::OkStatus();
      });
  if (!decrypt_status.ok()) {
    if (!buffer.empty()) {
      OPENSSL_cleanse(buffer.data(), buffer.size());
    }
    return decrypt_status;
  }

  internal::DfsanClearLabel(scoped_pt_ptr, raw_ciphertext.size());
  return raw_ciphertext.size();
}

}  // namespace

absl::StatusOr<std::unique_ptr<ZeroCopyAead>> NewZeroCopyAesCtrHmacBoringSsl(
    const AesCtrHmacAeadKey& key) {
  ABSL_RETURN_IF_ERROR(
      internal::CheckFipsCompatibility<ZeroCopyAesCtrHmacBoringSsl>());

  const SecretData& aes_key = key.GetAesKeyBytes(GetPartialKeyAccess())
                                  .Get(InsecureSecretKeyAccess::Get());
  int iv_size = key.GetParameters().GetIvSizeInBytes();
  if (iv_size < kMinIvSizeInBytes || iv_size > internal::AesBlockSize()) {
    return absl::Status(
        absl::StatusCode::kInvalidArgument,
        absl::StrCat("Invalid IV size: ", iv_size,
                     " bytes; must be between 12 and 16 bytes"));
  }
  ABSL_ASSIGN_OR_RETURN(const EVP_CIPHER* cipher,
                        internal::GetAesCtrCipherForKeySize(aes_key.size()));

  const SecretData& hmac_key = key.GetHmacKeyBytes(GetPartialKeyAccess())
                                   .Get(InsecureSecretKeyAccess::Get());
  if (hmac_key.size() < kMinHmacKeySizeInBytes) {
    return absl::Status(absl::StatusCode::kInvalidArgument,
                        "Invalid HMAC key size: must be at least 16 bytes");
  }
  ABSL_ASSIGN_OR_RETURN(const EVP_MD* md,
                        EvpMdFromHashType(key.GetParameters().GetHashType()));
  int tag_size = key.GetParameters().GetTagSizeInBytes();
  if (tag_size < kMinTagSizeInBytes ||
      static_cast<size_t>(tag_size) > EVP_MD_size(md)) {
    return absl::Status(absl::StatusCode::kInvalidArgument,
                        "Invalid HMAC tag size");
  }

  internal::SslUniquePtr<EVP_CIPHER_CTX> base_aes_ctx(EVP_CIPHER_CTX_new());
  if (base_aes_ctx == nullptr) {
    return absl::Status(absl::StatusCode::kInternal,
                        "Failed to allocate EVP_CIPHER_CTX");
  }
  internal::SslUniquePtr<HMAC_CTX> base_hmac_ctx(HMAC_CTX_new());
  if (base_hmac_ctx == nullptr) {
    return absl::Status(absl::StatusCode::kInternal,
                        "Failed to allocate HMAC_CTX");
  }

  absl::Status init_status =
      internal::CallWithCoreDumpProtection([&]() -> absl::Status {
        if (EVP_CipherInit_ex(base_aes_ctx.get(), cipher, /*engine=*/nullptr,
                              aes_key.data(), /*iv=*/nullptr,
                              /*enc=*/1) != 1) {
          return absl::Status(absl::StatusCode::kInternal,
                              "Failed to initialize EVP_CIPHER_CTX");
        }
        if (HMAC_Init_ex(base_hmac_ctx.get(), hmac_key.data(), hmac_key.size(),
                         md, /*impl=*/nullptr) != 1) {
          return absl::Status(absl::StatusCode::kInternal,
                              "Failed to initialize HMAC_CTX");
        }
        return absl::OkStatus();
      });
  ABSL_RETURN_IF_ERROR(init_status);

  return std::make_unique<ZeroCopyAesCtrHmacBoringSsl>(
      std::move(base_aes_ctx), std::move(base_hmac_ctx), iv_size, tag_size,
      key.GetOutputPrefix());
}

}  // namespace internal
}  // namespace tink
}  // namespace crypto
