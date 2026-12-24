// Copyright 2024 Google LLC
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

#include "tink/aead/internal/zero_copy_x_aes_gcm_boringssl.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <memory>
#include <optional>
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
#include "tink/aead/aes_gcm_key.h"
#include "tink/aead/aes_gcm_parameters.h"
#include "tink/aead/internal/base_x_aes_gcm.h"
#include "tink/aead/internal/zero_copy_aead.h"
#include "tink/aead/internal/zero_copy_aes_gcm_boringssl.h"
#include "tink/aead/x_aes_gcm_key.h"
#include "tink/insecure_secret_key_access.h"
#include "tink/internal/util.h"
#include "tink/partial_key_access.h"
#include "tink/restricted_data.h"
#include "tink/secret_data.h"
#include "tink/subtle/random.h"

namespace crypto {
namespace tink {
namespace internal {
namespace {

using ::crypto::tink::subtle::Random;

absl::StatusOr<std::unique_ptr<ZeroCopyAead>> NewDerivedZeroCopyAesGcm(
    SecretData derived_key) {
  ABSL_ASSIGN_OR_RETURN(AesGcmParameters parameters,
                        AesGcmParameters::Builder()
                            .SetKeySizeInBytes(derived_key.size())
                            .SetIvSizeInBytes(12)
                            .SetTagSizeInBytes(16)
                            .SetVariant(AesGcmParameters::Variant::kNoPrefix)
                            .Build());
  ABSL_ASSIGN_OR_RETURN(
      AesGcmKey key,
      AesGcmKey::Create(parameters,
                        RestrictedData(std::move(derived_key),
                                       InsecureSecretKeyAccess::Get()),
                        /*id_requirement=*/std::nullopt,
                        GetPartialKeyAccess()));
  return NewZeroCopyAesGcmBoringSsl(key);
}

class XAesGcmBoringSslZeroCopyAead : public ZeroCopyAead {
 public:
  explicit XAesGcmBoringSslZeroCopyAead(BaseXAesGcm base_x_aes_gcm,
                                        absl::string_view output_prefix)
      : base_x_aes_gcm_(std::move(base_x_aes_gcm)),
        output_prefix_(output_prefix) {}

  int64_t MaxEncryptionSize(int64_t plaintext_size) const override {
    const int64_t overhead = static_cast<int64_t>(output_prefix_.size()) +
                             base_x_aes_gcm_.min_ct_size();
    if (plaintext_size < 0) {
      return overhead;
    }
    if (plaintext_size > std::numeric_limits<int64_t>::max() - overhead) {
      return std::numeric_limits<int64_t>::max();
    }
    return plaintext_size + overhead;
  }

  absl::StatusOr<int64_t> Encrypt(absl::string_view plaintext,
                                  absl::string_view associated_data,
                                  absl::Span<char> buffer) const override {
    const size_t overhead =
        output_prefix_.size() + base_x_aes_gcm_.min_ct_size();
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
    absl::Span<char> buffer_after_prefix =
        buffer.subspan(output_prefix_.size());
    absl::Span<char> salt =
        buffer_after_prefix.subspan(0, base_x_aes_gcm_.salt_size());
    absl::Status status = Random::GetRandomBytes(salt);
    if (!status.ok()) {
      return status;
    }
    absl::StatusOr<SecretData> derived_key =
        base_x_aes_gcm_.DerivePerMessageKey(
            absl::string_view(salt.data(), salt.size()));
    if (!derived_key.ok()) {
      return derived_key.status();
    }
    ABSL_ASSIGN_OR_RETURN(std::unique_ptr<ZeroCopyAead> zero_copy_aead,
                          NewDerivedZeroCopyAesGcm(*std::move(derived_key)));
    absl::Span<char> encrypted_buffer =
        buffer_after_prefix.subspan(base_x_aes_gcm_.salt_size());
    absl::StatusOr<int64_t> written_bytes =
        zero_copy_aead->Encrypt(plaintext, associated_data, encrypted_buffer);
    if (!written_bytes.ok()) {
      return written_bytes.status();
    }
    const int64_t prefix_and_salt = static_cast<int64_t>(
        output_prefix_.size() + base_x_aes_gcm_.salt_size());
    if (*written_bytes < 0 ||
        static_cast<uint64_t>(*written_bytes) >
            static_cast<uint64_t>(encrypted_buffer.size()) ||
        *written_bytes >
            std::numeric_limits<int64_t>::max() - prefix_and_salt) {
      return absl::Status(absl::StatusCode::kInternal,
                          "Encryption produced invalid output length");
    }
    return prefix_and_salt + *written_bytes;
  }

  int64_t MaxDecryptionSize(int64_t ciphertext_size) const override {
    const int64_t overhead = static_cast<int64_t>(output_prefix_.size()) +
                             base_x_aes_gcm_.min_ct_size();
    if (ciphertext_size <= overhead) {
      return 0;
    }
    return ciphertext_size - overhead;
  }

  absl::StatusOr<int64_t> Decrypt(absl::string_view ciphertext,
                                  absl::string_view associated_data,
                                  absl::Span<char> buffer) const override {
    const size_t min_ct_size =
        output_prefix_.size() + base_x_aes_gcm_.min_ct_size();
    if (ciphertext.size() < min_ct_size) {
      return absl::Status(
          absl::StatusCode::kInvalidArgument,
          absl::StrCat("Ciphertext too short; expected at least ",
                       min_ct_size, " bytes, got ", ciphertext.size()));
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
    absl::StatusOr<SecretData> derived_key =
        base_x_aes_gcm_.DerivePerMessageKey(
            ciphertext.substr(0, base_x_aes_gcm_.salt_size()));
    if (!derived_key.ok()) {
      return derived_key.status();
    }
    ABSL_ASSIGN_OR_RETURN(std::unique_ptr<ZeroCopyAead> zero_copy_aead,
                          NewDerivedZeroCopyAesGcm(*std::move(derived_key)));
    return zero_copy_aead->Decrypt(
        ciphertext.substr(base_x_aes_gcm_.salt_size()), associated_data,
        buffer);
  }

 private:
  BaseXAesGcm base_x_aes_gcm_;
  const std::string output_prefix_;
};

}  // namespace

absl::StatusOr<std::unique_ptr<ZeroCopyAead>> NewZeroCopyXAesGcmBoringSsl(
    const XAesGcmKey& key) {
  absl::StatusOr<BaseXAesGcm> base_x_aes_gcm = BaseXAesGcm::New(key);
  if (!base_x_aes_gcm.ok()) {
    return base_x_aes_gcm.status();
  }
  return std::make_unique<XAesGcmBoringSslZeroCopyAead>(
      *std::move(base_x_aes_gcm), key.GetOutputPrefix());
}

}  // namespace internal
}  // namespace tink
}  // namespace crypto
