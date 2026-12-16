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

#ifndef TINK_AEAD_INTERNAL_CORD_AES_GCM_BORINGSSL_H_
#define TINK_AEAD_INTERNAL_CORD_AES_GCM_BORINGSSL_H_

#include <memory>
#include <string>
#include <utility>

#include "absl/status/statusor.h"
#include "absl/strings/cord.h"
#include "absl/strings/string_view.h"
#include "openssl/evp.h"
#include "tink/aead/aes_gcm_key.h"
#include "tink/aead/cord_aead.h"
#include "tink/internal/fips_utils.h"
#include "tink/internal/ssl_unique_ptr.h"
#include "tink/util/secret_data.h"
#include "tink/util/statusor.h"

namespace crypto {
namespace tink {
namespace internal {

class CordAesGcmBoringSsl : public CordAead {
 public:
  static constexpr FipsCompatibility kFipsStatus =
      FipsCompatibility::kRequiresBoringCrypto;

  // Both `New` overloads enforce `kFipsStatus` (`kRequiresBoringCrypto`).
  static absl::StatusOr<std::unique_ptr<CordAead>> New(
      const SecretData& key_value);

  static absl::StatusOr<std::unique_ptr<CordAead>> New(const AesGcmKey& key);

  absl::StatusOr<absl::Cord> Encrypt(absl::Cord plaintext,
                                     absl::Cord associated_data) const override;

  absl::StatusOr<absl::Cord> Decrypt(absl::Cord ciphertext,
                                     absl::Cord associated_data) const override;

 private:
  explicit CordAesGcmBoringSsl(
      internal::SslUniquePtr<EVP_CIPHER_CTX> partial_context,
      const SecretData& key, absl::string_view output_prefix = "")
      : partial_context_(std::move(partial_context)),
        key_(key),
        output_prefix_(output_prefix) {}

  // Partially-initialized EVP_CIPHER_CTX context that is copied for every
  // Encrypt/Decrypt operation.
  internal::SslUniquePtr<EVP_CIPHER_CTX> partial_context_;
  SecretData key_;
  const std::string output_prefix_;
};

}  // namespace internal
}  // namespace tink
}  // namespace crypto

#endif  // TINK_AEAD_INTERNAL_CORD_AES_GCM_BORINGSSL_H_
