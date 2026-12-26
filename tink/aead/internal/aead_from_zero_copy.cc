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
#include "tink/aead/internal/aead_from_zero_copy.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <string>

#include "absl/status/status.h"
#include "absl/status/statusor.h"
#include "absl/strings/string_view.h"
#include "absl/types/span.h"
#include "tink/aead/internal/zero_copy_aead.h"
#include "tink/subtle/subtle_util.h"

namespace crypto {
namespace tink {
namespace internal {

absl::StatusOr<std::string> AeadFromZeroCopy::Encrypt(
    absl::string_view plaintext, absl::string_view associated_data) const {
  if (aead_ == nullptr) {
    return absl::InternalError("ZeroCopyAead must be non-null");
  }
  if (plaintext.size() >
      static_cast<size_t>(std::numeric_limits<int64_t>::max())) {
    return absl::InvalidArgumentError("Plaintext too large");
  }
  const int64_t max_size =
      aead_->MaxEncryptionSize(static_cast<int64_t>(plaintext.size()));
  if (max_size < 0) {
    return absl::InternalError("MaxEncryptionSize returned a negative value");
  }
  if constexpr (sizeof(size_t) < sizeof(int64_t)) {
    constexpr uint64_t kMaxSize =
        std::min<uint64_t>(std::numeric_limits<size_t>::max(),
                           std::numeric_limits<int64_t>::max());
    if (static_cast<uint64_t>(max_size) > kMaxSize) {
      return absl::InternalError("MaxEncryptionSize exceeds size_t");
    }
  }
  std::string result;
  subtle::ResizeStringUninitialized(&result, static_cast<size_t>(max_size));
  absl::StatusOr<int64_t> written_bytes =
      aead_->Encrypt(plaintext, associated_data, absl::MakeSpan(result));
  if (!written_bytes.ok()) {
    return written_bytes.status();
  }
  if (*written_bytes < 0 || static_cast<uint64_t>(*written_bytes) >
                                static_cast<uint64_t>(result.size())) {
    return absl::InternalError(
        "ZeroCopyAead::Encrypt returned invalid output length");
  }
  result.resize(static_cast<size_t>(*written_bytes));
  return result;
}

absl::StatusOr<std::string> AeadFromZeroCopy::Decrypt(
    absl::string_view ciphertext, absl::string_view associated_data) const {
  if (aead_ == nullptr) {
    return absl::InternalError("ZeroCopyAead must be non-null");
  }
  if (ciphertext.size() >
      static_cast<size_t>(std::numeric_limits<int64_t>::max())) {
    return absl::InvalidArgumentError("Ciphertext too large");
  }
  const int64_t max_size =
      aead_->MaxDecryptionSize(static_cast<int64_t>(ciphertext.size()));
  if (max_size < 0) {
    return absl::InternalError("MaxDecryptionSize returned a negative value");
  }
  if constexpr (sizeof(size_t) < sizeof(int64_t)) {
    constexpr uint64_t kMaxSize =
        std::min<uint64_t>(std::numeric_limits<size_t>::max(),
                           std::numeric_limits<int64_t>::max());
    if (static_cast<uint64_t>(max_size) > kMaxSize) {
      return absl::InternalError("MaxDecryptionSize exceeds size_t");
    }
  }
  std::string result;
  subtle::ResizeStringUninitialized(&result, static_cast<size_t>(max_size));
  absl::StatusOr<int64_t> bytes_written =
      aead_->Decrypt(ciphertext, associated_data, absl::MakeSpan(result));
  if (!bytes_written.ok()) {
    return bytes_written.status();
  }
  if (*bytes_written < 0 || static_cast<uint64_t>(*bytes_written) >
                                static_cast<uint64_t>(result.size())) {
    return absl::InternalError(
        "ZeroCopyAead::Decrypt returned invalid output length");
  }
  result.resize(static_cast<size_t>(*bytes_written));
  return result;
}

}  // namespace internal
}  // namespace tink
}  // namespace crypto
