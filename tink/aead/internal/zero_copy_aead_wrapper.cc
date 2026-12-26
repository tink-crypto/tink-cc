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

#include "tink/aead/internal/zero_copy_aead_wrapper.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "absl/status/status.h"
#include "absl/strings/string_view.h"
#include "absl/types/span.h"
#include "tink/aead.h"
#include "tink/aead/internal/zero_copy_aead.h"
#include "tink/crypto_format.h"
#include "tink/internal/primitive_set.h"
#include "tink/subtle/subtle_util.h"

namespace crypto {
namespace tink {
namespace internal {

namespace {

typedef crypto::tink::internal::PrimitiveSet<ZeroCopyAead>::Entry<ZeroCopyAead>
    ZeroCopyAeadEntry;

constexpr uint64_t kMaxAllocationSize = std::min<uint64_t>(
    std::numeric_limits<size_t>::max(), std::numeric_limits<int64_t>::max());

absl::Status Validate(PrimitiveSet<ZeroCopyAead>* aead_set) {
  if (aead_set == nullptr) {
    return absl::Status(absl::StatusCode::kInternal,
                        "aead_set must be non-NULL");
  }
  if (aead_set->get_primary() == nullptr) {
    return absl::Status(absl::StatusCode::kInvalidArgument,
                        "aead_set has no primary");
  }
  for (const auto* entry : aead_set->get_all()) {
    if (!entry->has_primitive()) {
      return absl::Status(absl::StatusCode::kInvalidArgument,
                          "aead_set contains an entry without a primitive");
    }
  }
  return absl::OkStatus();
}

class ZeroCopyAeadSetWrapper : public Aead {
 public:
  explicit ZeroCopyAeadSetWrapper(
      std::unique_ptr<PrimitiveSet<ZeroCopyAead>> aead_set)
      : aead_set_(std::move(aead_set)) {}

  absl::StatusOr<std::string> Encrypt(
      absl::string_view plaintext,
      absl::string_view associated_data) const override;

  absl::StatusOr<std::string> Decrypt(
      absl::string_view ciphertext,
      absl::string_view associated_data) const override;

  ~ZeroCopyAeadSetWrapper() override = default;

 private:
  std::unique_ptr<PrimitiveSet<ZeroCopyAead>> aead_set_;
};

absl::StatusOr<std::string> ZeroCopyAeadSetWrapper::Encrypt(
    absl::string_view plaintext, absl::string_view associated_data) const {
  if (plaintext.size() >
      static_cast<size_t>(std::numeric_limits<int64_t>::max())) {
    return absl::InvalidArgumentError("Plaintext too large");
  }
  std::string ciphertext = aead_set_->get_primary()->get_identifier();
  const size_t key_id_size = ciphertext.size();
  ZeroCopyAead& aead = aead_set_->get_primary()->get_primitive();
  const int64_t max_encryption_size =
      aead.MaxEncryptionSize(static_cast<int64_t>(plaintext.size()));
  if (max_encryption_size < 0 ||
      static_cast<uint64_t>(key_id_size) > kMaxAllocationSize ||
      static_cast<uint64_t>(max_encryption_size) >
          kMaxAllocationSize - static_cast<uint64_t>(key_id_size)) {
    return absl::InternalError(
        "ZeroCopyAead::MaxEncryptionSize returned an invalid size");
  }
  subtle::ResizeStringUninitialized(
      &ciphertext, key_id_size + static_cast<size_t>(max_encryption_size));

  // Write ciphertext at position ciphertext + key_id_size.
  absl::StatusOr<int64_t> ciphertext_size =
      aead.Encrypt(plaintext, associated_data,
                   absl::MakeSpan(ciphertext).subspan(key_id_size));
  if (!ciphertext_size.ok()) return ciphertext_size.status();
  if (*ciphertext_size < 0 || *ciphertext_size > max_encryption_size) {
    return absl::InternalError(
        "ZeroCopyAead::Encrypt returned invalid output length");
  }
  ciphertext.resize(key_id_size + static_cast<size_t>(*ciphertext_size));

  return ciphertext;
}

absl::StatusOr<std::string> ZeroCopyAeadSetWrapper::Decrypt(
    absl::string_view ciphertext, absl::string_view associated_data) const {
  if (ciphertext.size() >
      static_cast<size_t>(std::numeric_limits<int64_t>::max())) {
    return absl::InvalidArgumentError("Ciphertext too large");
  }
  if (ciphertext.size() > CryptoFormat::kNonRawPrefixSize) {
    std::string key_id =
        std::string(ciphertext.substr(0, CryptoFormat::kNonRawPrefixSize));
    absl::StatusOr<const std::vector<std::unique_ptr<ZeroCopyAeadEntry>>*>
        primitives = aead_set_->get_primitives(key_id);

    if (primitives.ok() && *primitives != nullptr) {
      absl::string_view raw_ciphertext = ciphertext.substr(key_id.size());

      for (const std::unique_ptr<ZeroCopyAeadEntry>& entry : **primitives) {
        ZeroCopyAead& aead = entry->get_primitive();
        const int64_t max_decryption_size =
            aead.MaxDecryptionSize(static_cast<int64_t>(raw_ciphertext.size()));
        if (max_decryption_size < 0) {
          return absl::InternalError(
              "ZeroCopyAead::MaxDecryptionSize returned a negative size");
        }
        if constexpr (sizeof(size_t) < sizeof(int64_t)) {
          if (static_cast<uint64_t>(max_decryption_size) > kMaxAllocationSize) {
            return absl::InternalError(
                "ZeroCopyAead::MaxDecryptionSize exceeds size_t");
          }
        }
        std::string plaintext;
        subtle::ResizeStringUninitialized(
            &plaintext, static_cast<size_t>(max_decryption_size));
        absl::StatusOr<int64_t> plaintext_size = aead.Decrypt(
            raw_ciphertext, associated_data, absl::MakeSpan(plaintext));
        if (plaintext_size.ok()) {
          if (*plaintext_size < 0 || *plaintext_size > max_decryption_size) {
            return absl::InternalError(
                "ZeroCopyAead::Decrypt returned invalid output length");
          }
          plaintext.resize(static_cast<size_t>(*plaintext_size));
          return plaintext;
        }
      }
    }
  }

  // Try raw keys because matching keys failed to decrypt.
  absl::StatusOr<const std::vector<std::unique_ptr<ZeroCopyAeadEntry>>*>
      raw_primitives = aead_set_->get_raw_primitives();
  if (raw_primitives.ok() && *raw_primitives != nullptr) {
    for (const std::unique_ptr<ZeroCopyAeadEntry>& entry : **raw_primitives) {
      ZeroCopyAead& aead = entry->get_primitive();
      const int64_t max_decryption_size =
          aead.MaxDecryptionSize(static_cast<int64_t>(ciphertext.size()));
      if (max_decryption_size < 0) {
        return absl::InternalError(
            "ZeroCopyAead::MaxDecryptionSize returned a negative size");
      }
      if constexpr (sizeof(size_t) < sizeof(int64_t)) {
        if (static_cast<uint64_t>(max_decryption_size) > kMaxAllocationSize) {
          return absl::InternalError(
              "ZeroCopyAead::MaxDecryptionSize exceeds size_t");
        }
      }
      std::string plaintext;
      subtle::ResizeStringUninitialized(
          &plaintext, static_cast<size_t>(max_decryption_size));
      absl::StatusOr<int64_t> plaintext_size =
          aead.Decrypt(ciphertext, associated_data, absl::MakeSpan(plaintext));
      if (plaintext_size.ok()) {
        if (*plaintext_size < 0 || *plaintext_size > max_decryption_size) {
          return absl::InternalError(
              "ZeroCopyAead::Decrypt returned invalid output length");
        }
        plaintext.resize(static_cast<size_t>(*plaintext_size));
        return plaintext;
      }
    }
  }

  return absl::Status(absl::StatusCode::kInvalidArgument, "Decryption failed");
}

}  // anonymous namespace

absl::StatusOr<std::unique_ptr<Aead>> ZeroCopyAeadWrapper::Wrap(
    std::unique_ptr<PrimitiveSet<ZeroCopyAead>> aead_set) const {
  absl::Status status = Validate(aead_set.get());
  if (!status.ok()) return status;
  std::unique_ptr<Aead> aead =
      std::make_unique<ZeroCopyAeadSetWrapper>(std::move(aead_set));
  return std::move(aead);
}

}  // namespace internal
}  // namespace tink
}  // namespace crypto
