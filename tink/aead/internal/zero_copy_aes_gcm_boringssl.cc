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

#include "tink/aead/internal/zero_copy_aes_gcm_boringssl.h"

#include <algorithm>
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
#include "absl/strings/str_format.h"
#include "absl/strings/string_view.h"
#include "absl/types/span.h"
#include "tink/aead/aes_gcm_key.h"
#include "tink/aead/internal/ssl_aead.h"
#include "tink/aead/internal/zero_copy_aead.h"
#include "tink/insecure_secret_key_access.h"
#include "tink/internal/fips_utils.h"
#include "tink/internal/util.h"
#include "tink/partial_key_access.h"
#include "tink/subtle/random.h"

namespace crypto {
namespace tink {
namespace internal {
namespace {

constexpr int kIvSizeInBytes = 12;
constexpr int kTagSizeInBytes = 16;

class ZeroCopyAesGcmBoringSsl final : public ZeroCopyAead {
 public:
  static constexpr FipsCompatibility kFipsStatus =
      FipsCompatibility::kRequiresBoringCrypto;

  explicit ZeroCopyAesGcmBoringSsl(std::unique_ptr<SslOneShotAead> aead,
                                   absl::string_view output_prefix)
      : aead_(std::move(aead)), output_prefix_(output_prefix) {}

  int64_t MaxEncryptionSize(int64_t plaintext_size) const override;

  absl::StatusOr<int64_t> Encrypt(absl::string_view plaintext,
                                  absl::string_view associated_data,
                                  absl::Span<char> buffer) const override;

  int64_t MaxDecryptionSize(int64_t ciphertext_size) const override;

  absl::StatusOr<int64_t> Decrypt(absl::string_view ciphertext,
                                  absl::string_view associated_data,
                                  absl::Span<char> buffer) const override;

 private:
  const std::unique_ptr<SslOneShotAead> aead_;
  const std::string output_prefix_;
};

int64_t ZeroCopyAesGcmBoringSsl::MaxEncryptionSize(
    int64_t plaintext_size) const {
  const int64_t prefix_and_iv =
      static_cast<int64_t>(output_prefix_.size()) + kIvSizeInBytes;
  const int64_t ct_size = aead_->CiphertextSize(plaintext_size);
  if (ct_size < 0) {
    return prefix_and_iv;
  }
  if (ct_size > std::numeric_limits<int64_t>::max() - prefix_and_iv) {
    return std::numeric_limits<int64_t>::max();
  }
  return prefix_and_iv + ct_size;
}

absl::StatusOr<int64_t> ZeroCopyAesGcmBoringSsl::Encrypt(
    absl::string_view plaintext, absl::string_view associated_data,
    absl::Span<char> buffer) const {
  const size_t overhead =
      output_prefix_.size() + kIvSizeInBytes + kTagSizeInBytes;
  if (plaintext.size() >
      static_cast<size_t>(std::numeric_limits<int64_t>::max()) - overhead) {
    return absl::Status(absl::StatusCode::kInvalidArgument,
                        "Plaintext too large");
  }
  const int64_t max_encryption_size =
      MaxEncryptionSize(static_cast<int64_t>(plaintext.size()));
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

  if (!output_prefix_.empty()) {
    std::copy(output_prefix_.begin(), output_prefix_.end(), buffer.begin());
  }

  absl::Span<char> buffer_after_prefix = buffer.subspan(output_prefix_.size());
  absl::Status res = subtle::Random::GetRandomBytes(
      buffer_after_prefix.subspan(0, kIvSizeInBytes));
  if (!res.ok()) {
    return res;
  }
  absl::string_view iv =
      absl::string_view(buffer_after_prefix.data(), buffer_after_prefix.size())
          .substr(0, kIvSizeInBytes);
  absl::Span<char> raw_cipher_and_tag_buffer =
      buffer_after_prefix.subspan(kIvSizeInBytes);

  absl::StatusOr<int64_t> written_bytes =
      aead_->Encrypt(plaintext, associated_data, iv, raw_cipher_and_tag_buffer);
  if (!written_bytes.ok()) {
    return written_bytes.status();
  }
  const int64_t prefix_and_iv =
      static_cast<int64_t>(output_prefix_.size() + kIvSizeInBytes);
  if (*written_bytes < 0 ||
      static_cast<uint64_t>(*written_bytes) >
          static_cast<uint64_t>(raw_cipher_and_tag_buffer.size()) ||
      *written_bytes > std::numeric_limits<int64_t>::max() - prefix_and_iv) {
    return absl::Status(absl::StatusCode::kInternal,
                        "Encryption produced invalid output length");
  }
  return prefix_and_iv + *written_bytes;
}

int64_t ZeroCopyAesGcmBoringSsl::MaxDecryptionSize(
    int64_t ciphertext_size) const {
  const int64_t overhead = static_cast<int64_t>(output_prefix_.size()) +
                           kIvSizeInBytes + kTagSizeInBytes;
  if (ciphertext_size <= overhead) {
    return 0;
  }
  return ciphertext_size - overhead;
}

absl::StatusOr<int64_t> ZeroCopyAesGcmBoringSsl::Decrypt(
    absl::string_view ciphertext, absl::string_view associated_data,
    absl::Span<char> buffer) const {
  const size_t min_ciphertext_size =
      output_prefix_.size() + kIvSizeInBytes + kTagSizeInBytes;
  if (ciphertext.size() < min_ciphertext_size) {
    return absl::Status(
        absl::StatusCode::kInvalidArgument,
        absl::StrCat("Ciphertext too short; expected at least ",
                     min_ciphertext_size, " bytes, got ", ciphertext.size()));
  }
  if (ciphertext.size() >
      static_cast<size_t>(std::numeric_limits<int64_t>::max())) {
    return absl::Status(absl::StatusCode::kInvalidArgument,
                        "Ciphertext too large");
  }

  const int64_t max_decryption_size =
      MaxDecryptionSize(static_cast<int64_t>(ciphertext.size()));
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

  if (!output_prefix_.empty()) {
    if (!absl::StartsWith(ciphertext, output_prefix_)) {
      return absl::Status(absl::StatusCode::kInvalidArgument,
                          "Prefix mismatch");
    }
    ciphertext.remove_prefix(output_prefix_.size());
  }

  absl::string_view iv = ciphertext.substr(0, kIvSizeInBytes);
  absl::string_view ciphertext_and_tag = ciphertext.substr(kIvSizeInBytes);
  return aead_->Decrypt(ciphertext_and_tag, associated_data, iv, buffer);
}

}  // namespace

absl::StatusOr<std::unique_ptr<ZeroCopyAead>> NewZeroCopyAesGcmBoringSsl(
    const AesGcmKey& key) {
  ABSL_RETURN_IF_ERROR(CheckFipsCompatibility<ZeroCopyAesGcmBoringSsl>());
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
  ABSL_ASSIGN_OR_RETURN(std::unique_ptr<internal::SslOneShotAead> aead,
                        internal::CreateAesGcmOneShotCrypter(
                            key.GetKeyBytes(GetPartialKeyAccess())
                                .Get(InsecureSecretKeyAccess::Get())));
  return std::make_unique<ZeroCopyAesGcmBoringSsl>(std::move(aead),
                                                   key.GetOutputPrefix());
}

}  // namespace internal
}  // namespace tink
}  // namespace crypto
