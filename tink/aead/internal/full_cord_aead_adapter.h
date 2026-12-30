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

#ifndef TINK_AEAD_INTERNAL_FULL_CORD_AEAD_ADAPTER_H_
#define TINK_AEAD_INTERNAL_FULL_CORD_AEAD_ADAPTER_H_

#include <utility>

#include "absl/base/attributes.h"
#include "absl/base/nullability.h"
#include "absl/status/status.h"
#include "absl/status/status_macros.h"
#include "absl/status/statusor.h"
#include "absl/strings/cord.h"
#include "absl/strings/string_view.h"
#include "tink/aead/cord_aead.h"

namespace crypto {
namespace tink {
namespace internal {

// Non-owning adapter that turns a raw `CordAead` primitive into a full
// primitive by prepending `output_prefix` on encryption and
// validating/stripping it on decryption. Both `cord_aead` and `output_prefix`
// must outlive this object.
class FullCordAeadAdapter : public CordAead {
 public:
  FullCordAeadAdapter(
      const CordAead* /*absl_nonnull - not yet supported*/ cord_aead ABSL_ATTRIBUTE_LIFETIME_BOUND,
      absl::string_view output_prefix ABSL_ATTRIBUTE_LIFETIME_BOUND)
      : cord_aead_(cord_aead), output_prefix_(output_prefix) {}

  // Not copyable or movable.
  FullCordAeadAdapter(const FullCordAeadAdapter&) = delete;
  FullCordAeadAdapter& operator=(const FullCordAeadAdapter&) = delete;

  absl::StatusOr<absl::Cord> Encrypt(
      absl::Cord plaintext, absl::Cord associated_data) const override {
    ABSL_ASSIGN_OR_RETURN(
        absl::Cord ciphertext,
        cord_aead_->Encrypt(std::move(plaintext), std::move(associated_data)));
    if (!output_prefix_.empty()) {
      ciphertext.Prepend(output_prefix_);
    }
    return ciphertext;
  }

  absl::StatusOr<absl::Cord> Decrypt(
      absl::Cord ciphertext, absl::Cord associated_data) const override {
    if (!output_prefix_.empty()) {
      if (!ciphertext.StartsWith(output_prefix_)) {
        return absl::InvalidArgumentError(
            "decryption failed due to output prefix mismatch");
      }
      ciphertext.RemovePrefix(output_prefix_.size());
    }
    return cord_aead_->Decrypt(std::move(ciphertext),
                               std::move(associated_data));
  }

 private:
  const CordAead* /*absl_nonnull - not yet supported*/ cord_aead_;
  absl::string_view output_prefix_;
};

}  // namespace internal
}  // namespace tink
}  // namespace crypto

#endif  // TINK_AEAD_INTERNAL_FULL_CORD_AEAD_ADAPTER_H_
