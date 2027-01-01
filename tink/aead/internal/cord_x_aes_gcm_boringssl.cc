// Copyright 2024 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
////////////////////////////////////////////////////////////////////////////////

#include "tink/aead/internal/cord_x_aes_gcm_boringssl.h"

#include <array>
#include <cstddef>
#include <memory>
#include <optional>
#include <string>
#include <utility>

#include "absl/status/status.h"
#include "absl/status/status_macros.h"
#include "absl/status/statusor.h"
#include "absl/strings/cord.h"
#include "absl/strings/cord_buffer.h"
#include "absl/strings/str_format.h"
#include "absl/strings/string_view.h"
#include "tink/aead/aes_gcm_key.h"
#include "tink/aead/aes_gcm_parameters.h"
#include "tink/aead/cord_aead.h"
#include "tink/aead/internal/base_x_aes_gcm.h"
#include "tink/aead/internal/cord_aes_gcm_boringssl.h"
#include "tink/aead/internal/cord_utils.h"
#include "tink/aead/x_aes_gcm_key.h"
#include "tink/insecure_secret_key_access.h"
#include "tink/partial_key_access.h"
#include "tink/restricted_data.h"
#include "tink/secret_data.h"
#include "tink/subtle/random.h"
#include "tink/util/secret_data.h"

namespace crypto {
namespace tink {
namespace internal {
namespace {

using ::crypto::tink::CordAead;
using ::crypto::tink::subtle::Random;

absl::StatusOr<std::unique_ptr<CordAead>> NewDerivedCordAesGcm(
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
  return NewCordAesGcmBoringSsl(key);
}

class CordXAesGcmBoringSsl : public CordAead {
 public:
  explicit CordXAesGcmBoringSsl(BaseXAesGcm base_x_aes_gcm,
                                absl::string_view output_prefix)
      : base_x_aes_gcm_(std::move(base_x_aes_gcm)),
        output_prefix_(output_prefix) {}

  absl::StatusOr<absl::Cord> Encrypt(
      absl::Cord plaintext, absl::Cord associated_data) const override {
    // TODO(b/354285352): Consider using RAND_BYTES once for salt + IV.
    std::string salt = Random::GetRandomBytes(base_x_aes_gcm_.salt_size());

    ABSL_ASSIGN_OR_RETURN(SecretData derived_key,
                          base_x_aes_gcm_.DerivePerMessageKey(salt));
    ABSL_ASSIGN_OR_RETURN(std::unique_ptr<CordAead> aead,
                          NewDerivedCordAesGcm(std::move(derived_key)));
    ABSL_ASSIGN_OR_RETURN(absl::Cord ciphertext,
                          aead->Encrypt(plaintext, associated_data));
    ciphertext.Prepend(std::move(salt));
    ciphertext.Prepend(output_prefix_);
    return ciphertext;
  }

  absl::StatusOr<absl::Cord> Decrypt(
      absl::Cord ciphertext, absl::Cord associated_data) const override {
    const size_t min_ct_size =
        output_prefix_.size() + base_x_aes_gcm_.min_ct_size();
    if (ciphertext.size() < min_ct_size) {
      return absl::InvalidArgumentError(absl::StrFormat(
          "ciphertext too short, expected at least %d bytes", min_ct_size));
    }
    if (!output_prefix_.empty()) {
      if (!ciphertext.StartsWith(output_prefix_)) {
        return absl::InvalidArgumentError("Prefix mismatch");
      }
      ciphertext.RemovePrefix(output_prefix_.size());
    }
    const int salt_size = base_x_aes_gcm_.salt_size();
    if (salt_size < 0 ||
        static_cast<size_t>(salt_size) > BaseXAesGcm::kMaxSaltSize) {
      return absl::InternalError("Invalid salt size");
    }
    std::array<char, BaseXAesGcm::kMaxSaltSize> salt = {};
    CordReader(ciphertext).ReadN(static_cast<size_t>(salt_size), salt.data());
    ciphertext.RemovePrefix(static_cast<size_t>(salt_size));

    ABSL_ASSIGN_OR_RETURN(SecretData derived_key,
                          base_x_aes_gcm_.DerivePerMessageKey(absl::string_view(
                              salt.data(), static_cast<size_t>(salt_size))));
    ABSL_ASSIGN_OR_RETURN(std::unique_ptr<CordAead> aead,
                          NewDerivedCordAesGcm(std::move(derived_key)));
    return aead->Decrypt(std::move(ciphertext), associated_data);
  }

 private:
  BaseXAesGcm base_x_aes_gcm_;
  const std::string output_prefix_;
};

}  // namespace

absl::StatusOr<std::unique_ptr<CordAead>> NewCordXAesGcmBoringSsl(
    const XAesGcmKey& key) {
  absl::StatusOr<BaseXAesGcm> base_x_aes_gcm = BaseXAesGcm::New(key);
  if (!base_x_aes_gcm.ok()) {
    return base_x_aes_gcm.status();
  }
  return std::make_unique<CordXAesGcmBoringSsl>(*std::move(base_x_aes_gcm),
                                                key.GetOutputPrefix());
}

}  // namespace internal
}  // namespace tink
}  // namespace crypto
