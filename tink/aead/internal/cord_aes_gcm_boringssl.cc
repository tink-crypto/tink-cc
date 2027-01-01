// Copyright 2020 Google LLC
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

#include "tink/aead/internal/cord_aes_gcm_boringssl.h"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <memory>
#include <string>
#include <utility>

#include "absl/status/status.h"
#include "absl/status/status_macros.h"
#include "absl/status/statusor.h"
#include "absl/strings/cord.h"
#include "absl/strings/cord_buffer.h"
#include "absl/strings/str_format.h"
#include "absl/strings/string_view.h"
#include "absl/types/span.h"
#include "openssl/base.h"
#include "openssl/cipher.h"
#include "tink/aead/aes_gcm_key.h"
#include "tink/aead/cord_aead.h"
#include "tink/aead/internal/aead_util.h"
#include "tink/aead/internal/cord_utils.h"
#include "tink/insecure_secret_key_access.h"
#include "tink/internal/fips_utils.h"
#include "tink/internal/ssl_unique_ptr.h"
#include "tink/partial_key_access.h"
#include "tink/secret_data.h"
#include "tink/subtle/random.h"

namespace crypto {
namespace tink {
namespace internal {
namespace {

constexpr int kIvSizeInBytes = 12;
constexpr int kTagSizeInBytes = 16;

// Encrypt/decrypt at most `kMaxSegmentSize` bytes at a time, then attempt to
// remove the processed segment from the Cord.
constexpr int kMaxSegmentSize = 512 << 10;  // 512 KiB

// Set the IV `iv` for the given `context`. if `encryption` is true, set the
// context for encryption, and for decryption otherwise.
absl::Status SetIvAndDirection(EVP_CIPHER_CTX* context, absl::string_view iv,
                               bool encryption) {
  if (iv.empty() ||
      iv.size() > static_cast<size_t>(std::numeric_limits<int>::max())) {
    return absl::Status(absl::StatusCode::kInvalidArgument, "Invalid IV size");
  }
  const int encryption_flag = encryption ? 1 : 0;
  // Set the IV size.
  if (EVP_CIPHER_CTX_ctrl(context, EVP_CTRL_GCM_SET_IVLEN,
                          static_cast<int>(iv.size()),
                          /*ptr=*/nullptr) <= 0) {
    return absl::Status(absl::StatusCode::kInternal,
                        "Failed to set the IV size");
  }
  // Finally set the IV bytes.
  if (EVP_CipherInit_ex(context, /*cipher=*/nullptr, /*engine=*/nullptr,
                        /*key=*/nullptr,
                        reinterpret_cast<const uint8_t*>(iv.data()),
                        /*enc=*/encryption_flag) <= 0) {
    return absl::Status(absl::StatusCode::kInternal, "Failed to set the IV");
  }

  return absl::OkStatus();
}

// Returns a new EVP_CIPHER_CTX for encryption (`encryption` == true) or
// decryption (`encryption` == false). It tries to skip part of the
// initialization copying `partial_context`.
absl::StatusOr<internal::SslUniquePtr<EVP_CIPHER_CTX>> NewContextFromPartial(
    EVP_CIPHER_CTX* partial_context, absl::string_view iv, bool encryption) {
  internal::SslUniquePtr<EVP_CIPHER_CTX> context(EVP_CIPHER_CTX_new());
  if (context == nullptr) {
    return absl::Status(absl::StatusCode::kInternal,
                        "EVP_CIPHER_CTX_new failed");
  }
  // Try making a copy of `partial_context` to skip some pre-computations.
  //
  // NOTE: With BoringSSL EVP_CIPHER_CTX_copy makes a copy of the `cipher_data`
  // field of `context` as well, which contains the key material and IV (see
  // [1]).
  //
  // [1]https://github.com/google/boringssl/blob/4c8bcf0da2951cacd8ed8eaa7fd2df4b22fca23b/crypto/fipsmodule/cipher/cipher.c#L116
  if (EVP_CIPHER_CTX_copy(context.get(), partial_context) <= 0) {
    return absl::Status(absl::StatusCode::kInternal,
                        "EVP_CIPHER_CTX_copy failed");
  }
  absl::Status res =
      SetIvAndDirection(context.get(), iv, /*encryption=*/encryption);
  if (!res.ok()) {
    return res;
  }
  return std::move(context);
}

// Encrypts/decrypts and removes `bytes_to_crypt` bytes from `input` using
// `context` and writes the result to `writer`. Returns true if the operation
// was successful, false otherwise.
bool DoCryptAndConsume(absl::Cord& input, size_t bytes_to_crypt,
                       EVP_CIPHER_CTX& context, CordWriter& writer) {
  if (input.size() < bytes_to_crypt) {
    return false;
  }
  while (bytes_to_crypt > 0) {
    // Process at most `kMaxSegmentSize` bytes at a time, then remove the
    // decrypted segment from the Cord.
    const size_t segment_size =
        std::min<size_t>(bytes_to_crypt, kMaxSegmentSize);
    CordReader reader(input);
    size_t left_in_segment = segment_size;
    while (left_in_segment > 0) {
      absl::string_view chunk = reader.Peek().substr(0, left_in_segment);
      if (chunk.empty()) {
        return false;
      }
      size_t chunk_size = chunk.size();
      while (!chunk.empty()) {
        absl::Span<char> buffer = writer.NextWriteBuffer();
        if (buffer.empty()) {
          return false;
        }
        // Portion of `chunk` that fits in `buffer`.
        absl::string_view to_crypt = chunk.substr(0, buffer.size());
        int out_len = 0;
        if (!EVP_CipherUpdate(
                &context, reinterpret_cast<uint8_t*>(buffer.data()), &out_len,
                reinterpret_cast<const uint8_t*>(to_crypt.data()),
                static_cast<int>(to_crypt.size()))) {
          return false;
        }
        if (out_len < 0 || static_cast<size_t>(out_len) != to_crypt.size()) {
          return false;
        }
        writer.Advance(to_crypt.size());
        chunk.remove_prefix(to_crypt.size());
      }
      left_in_segment -= chunk_size;
      reader.Skip(chunk_size);
    }
    input.RemovePrefix(segment_size);
    bytes_to_crypt -= segment_size;
  }
  return true;
}

absl::StatusOr<internal::SslUniquePtr<EVP_CIPHER_CTX>> CreatePartialContext(
    const SecretData& key_value) {
  ABSL_ASSIGN_OR_RETURN(const EVP_CIPHER* cipher,
                        internal::GetAesGcmCipherForKeySize(key_value.size()));
  internal::SslUniquePtr<EVP_CIPHER_CTX> partial_context(EVP_CIPHER_CTX_new());
  if (partial_context == nullptr) {
    return absl::Status(absl::StatusCode::kInternal,
                        "EVP_CIPHER_CTX_new failed");
  }
  // Initialize a partial context for the cipher to allow OpenSSL/BoringSSL
  // making some precomputations on the key. Encrypt and Decrypt will try making
  // a copy of this context to avoid doing the same initializations again and to
  // guarantee thread safety.
  //
  // NOTE: It doesn't matter at this point if we set the direction to encryption
  // or decryption, it will be overwritten later any time we call
  // EVP_CipherInit_ex.
  if (EVP_CipherInit_ex(partial_context.get(), cipher, /*engine=*/nullptr,
                        key_value.data(), /*iv=*/nullptr, /*enc=*/1) <= 0) {
    return absl::Status(absl::StatusCode::kInternal,
                        "Context initialization failed");
  }
  return partial_context;
}

class CordAesGcmBoringSsl final : public CordAead {
 public:
  static constexpr FipsCompatibility kFipsStatus =
      FipsCompatibility::kRequiresBoringCrypto;

  explicit CordAesGcmBoringSsl(
      internal::SslUniquePtr<EVP_CIPHER_CTX> partial_context,
      absl::string_view output_prefix)
      : partial_context_(std::move(partial_context)),
        output_prefix_(output_prefix) {}

  absl::StatusOr<absl::Cord> Encrypt(absl::Cord plaintext,
                                     absl::Cord associated_data) const override;

  absl::StatusOr<absl::Cord> Decrypt(absl::Cord ciphertext,
                                     absl::Cord associated_data) const override;

 private:
  // Partially-initialized EVP_CIPHER_CTX context that is copied for every
  // Encrypt/Decrypt operation.
  internal::SslUniquePtr<EVP_CIPHER_CTX> partial_context_;
  const std::string output_prefix_;
};

absl::StatusOr<absl::Cord> CordAesGcmBoringSsl::Encrypt(
    absl::Cord plaintext, absl::Cord associated_data) const {
  std::string iv = subtle::Random::GetRandomBytes(kIvSizeInBytes);

  absl::StatusOr<internal::SslUniquePtr<EVP_CIPHER_CTX>> context =
      NewContextFromPartial(partial_context_.get(), iv, /*encryption=*/true);
  if (!context.ok()) {
    return context.status();
  }

  int final_len = 0;
  // Process AAD.
  for (absl::string_view ad_chunk : associated_data.Chunks()) {
    if (ad_chunk.empty()) {
      continue;
    }
    if (!EVP_CipherUpdateAAD(
            context->get(), reinterpret_cast<const uint8_t*>(ad_chunk.data()),
            ad_chunk.size())) {
      return absl::Status(absl::StatusCode::kInternal, "Encryption failed");
    }
  }

  const size_t overhead =
      output_prefix_.size() + kIvSizeInBytes + kTagSizeInBytes;
  if (plaintext.size() > std::numeric_limits<size_t>::max() - overhead) {
    return absl::Status(absl::StatusCode::kInvalidArgument,
                        "Plaintext too large");
  }
  CordWriter writer(overhead + plaintext.size());
  writer.Write(output_prefix_);
  writer.Write(iv);
  if (!DoCryptAndConsume(plaintext, plaintext.size(), **context, writer)) {
    return absl::Status(absl::StatusCode::kInternal, "Encryption failed");
  }

  if (!EVP_EncryptFinal_ex(context->get(), /*out=*/nullptr, &final_len) ||
      final_len != 0) {
    return absl::Status(absl::StatusCode::kInternal, "Encryption failed");
  }

  std::array<char, kTagSizeInBytes> tag = {};
  if (!EVP_CIPHER_CTX_ctrl(context->get(), EVP_CTRL_GCM_GET_TAG,
                           static_cast<int>(tag.size()),
                           reinterpret_cast<uint8_t*>(tag.data()))) {
    return absl::Status(absl::StatusCode::kInternal, "Encryption failed");
  }
  writer.Write(absl::string_view(tag.data(), tag.size()));
  return std::move(writer).data();
}

absl::StatusOr<absl::Cord> CordAesGcmBoringSsl::Decrypt(
    absl::Cord ciphertext, absl::Cord associated_data) const {
  if (ciphertext.size() <
      output_prefix_.size() + kIvSizeInBytes + kTagSizeInBytes) {
    return absl::Status(absl::StatusCode::kInternal, "Ciphertext too short");
  }
  if (!output_prefix_.empty()) {
    if (!ciphertext.StartsWith(output_prefix_)) {
      return absl::Status(absl::StatusCode::kInvalidArgument,
                          "Prefix mismatch");
    }
    ciphertext.RemovePrefix(output_prefix_.size());
  }

  std::array<char, kIvSizeInBytes> iv = {};
  CordReader(ciphertext).ReadN(iv.size(), iv.data());
  ciphertext.RemovePrefix(iv.size());
  absl::string_view iv_view(iv.data(), iv.size());
  absl::StatusOr<internal::SslUniquePtr<EVP_CIPHER_CTX>> context =
      NewContextFromPartial(partial_context_.get(), iv_view,
                            /*encryption=*/false);
  if (!context.ok()) {
    return context.status();
  }

  int final_len = 0;
  // Process associated data.
  for (absl::string_view ad_chunk : associated_data.Chunks()) {
    if (ad_chunk.empty()) {
      continue;
    }
    if (!EVP_CipherUpdateAAD(
            context->get(), reinterpret_cast<const uint8_t*>(ad_chunk.data()),
            ad_chunk.size())) {
      return absl::Status(absl::StatusCode::kInternal, "Decryption failed");
    }
  }

  size_t ciphertext_size = ciphertext.size() - kTagSizeInBytes;
  CordWriter writer(ciphertext_size);
  if (!DoCryptAndConsume(ciphertext, ciphertext_size, **context, writer)) {
    return absl::Status(absl::StatusCode::kInternal, "Decryption failed");
  }

  // Set expected tag value to last chunk in ciphertext Cord.
  std::array<char, kTagSizeInBytes> tag = {};
  CordReader(ciphertext).ReadN(tag.size(), tag.data());

  if (!EVP_CIPHER_CTX_ctrl(context->get(), EVP_CTRL_GCM_SET_TAG,
                           static_cast<int>(tag.size()), tag.data())) {
    return absl::Status(absl::StatusCode::kInternal,
                        "Could not set authentication tag");
  }
  // Verify authentication tag.
  if (!EVP_DecryptFinal_ex(context->get(), /*out=*/nullptr, &final_len) ||
      final_len != 0) {
    return absl::Status(absl::StatusCode::kInternal, "Authentication failed");
  }
  return std::move(writer).data();
}

}  // namespace

absl::StatusOr<std::unique_ptr<CordAead>> NewCordAesGcmBoringSsl(
    const AesGcmKey& key) {
  ABSL_RETURN_IF_ERROR(CheckFipsCompatibility<CordAesGcmBoringSsl>());
  if (key.GetParameters().IvSizeInBytes() != kIvSizeInBytes) {
    return absl::Status(
        absl::StatusCode::kInvalidArgument,
        absl::StrFormat("Invalid IV size: expected %d bytes, got %d",
                        kIvSizeInBytes, key.GetParameters().IvSizeInBytes()));
  }
  if (key.GetParameters().TagSizeInBytes() != kTagSizeInBytes) {
    return absl::Status(
        absl::StatusCode::kInvalidArgument,
        absl::StrFormat("Invalid tag size: expected %d bytes, got %d",
                        kTagSizeInBytes, key.GetParameters().TagSizeInBytes()));
  }
  const SecretData& key_value = key.GetKeyBytes(GetPartialKeyAccess())
                                    .Get(InsecureSecretKeyAccess::Get());
  ABSL_ASSIGN_OR_RETURN(internal::SslUniquePtr<EVP_CIPHER_CTX> partial_context,
                        CreatePartialContext(key_value));
  return std::make_unique<CordAesGcmBoringSsl>(std::move(partial_context),
                                               key.GetOutputPrefix());
}

}  // namespace internal
}  // namespace tink
}  // namespace crypto
