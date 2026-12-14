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

#ifndef TINK_AEAD_INTERNAL_FULL_AEAD_ADAPTER_H_
#define TINK_AEAD_INTERNAL_FULL_AEAD_ADAPTER_H_

#include <string>

#include "absl/base/nullability.h"
#include "absl/status/status.h"
#include "absl/status/status_macros.h"
#include "absl/status/statusor.h"
#include "absl/strings/str_cat.h"
#include "absl/strings/string_view.h"
#include "absl/strings/strip.h"
#include "tink/aead.h"

namespace crypto {
namespace tink {
namespace internal {

// Non-owning adapter that turns a raw `Aead` primitive into a full primitive by
// prepending `output_prefix` on encryption and validating/stripping it on
// decryption. Both `aead` and `output_prefix` must outlive this object.
class FullAeadAdapter : public Aead {
 public:
  FullAeadAdapter(const Aead* /*absl_nonnull - not yet supported*/ aead,
                  absl::string_view output_prefix)
      : aead_(aead), output_prefix_(output_prefix) {}

  absl::StatusOr<std::string> Encrypt(
      absl::string_view plaintext,
      absl::string_view associated_data) const override {
    ABSL_ASSIGN_OR_RETURN(std::string ciphertext,
                          aead_->Encrypt(plaintext, associated_data));
    if (output_prefix_.empty()) {
      return ciphertext;
    }
    return absl::StrCat(output_prefix_, ciphertext);
  }

  absl::StatusOr<std::string> Decrypt(
      absl::string_view ciphertext,
      absl::string_view associated_data) const override {
    if (!absl::ConsumePrefix(&ciphertext, output_prefix_)) {
      return absl::InvalidArgumentError(
          "decryption failed due to output prefix mismatch");
    }
    return aead_->Decrypt(ciphertext, associated_data);
  }

 private:
  const Aead* /*absl_nonnull - not yet supported*/ aead_;
  absl::string_view output_prefix_;
};

}  // namespace internal
}  // namespace tink
}  // namespace crypto

#endif  // TINK_AEAD_INTERNAL_FULL_AEAD_ADAPTER_H_
