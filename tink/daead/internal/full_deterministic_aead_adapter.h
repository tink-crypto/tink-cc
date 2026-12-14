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

#ifndef TINK_DAEAD_INTERNAL_FULL_DETERMINISTIC_AEAD_ADAPTER_H_
#define TINK_DAEAD_INTERNAL_FULL_DETERMINISTIC_AEAD_ADAPTER_H_

#include <string>

#include "absl/base/nullability.h"
#include "absl/status/status.h"
#include "absl/status/status_macros.h"
#include "absl/status/statusor.h"
#include "absl/strings/str_cat.h"
#include "absl/strings/string_view.h"
#include "absl/strings/strip.h"
#include "tink/deterministic_aead.h"

namespace crypto {
namespace tink {
namespace internal {

// Non-owning adapter that turns a raw `DeterministicAead` primitive into a full
// primitive by prepending `output_prefix` on encryption and validating/
// stripping it on decryption. Both `daead` and `output_prefix` must outlive
// this object.
class FullDeterministicAeadAdapter : public DeterministicAead {
 public:
  FullDeterministicAeadAdapter(const DeterministicAead* /*absl_nonnull - not yet supported*/ daead,
                               absl::string_view output_prefix)
      : daead_(daead), output_prefix_(output_prefix) {}

  absl::StatusOr<std::string> EncryptDeterministically(
      absl::string_view plaintext,
      absl::string_view associated_data) const override {
    ABSL_ASSIGN_OR_RETURN(
        std::string ciphertext,
        daead_->EncryptDeterministically(plaintext, associated_data));
    if (output_prefix_.empty()) {
      return ciphertext;
    }
    return absl::StrCat(output_prefix_, ciphertext);
  }

  absl::StatusOr<std::string> DecryptDeterministically(
      absl::string_view ciphertext,
      absl::string_view associated_data) const override {
    if (!absl::ConsumePrefix(&ciphertext, output_prefix_)) {
      return absl::InvalidArgumentError(
          "decryption failed due to output prefix mismatch");
    }
    return daead_->DecryptDeterministically(ciphertext, associated_data);
  }

 private:
  const DeterministicAead* /*absl_nonnull - not yet supported*/ daead_;
  absl::string_view output_prefix_;
};

}  // namespace internal
}  // namespace tink
}  // namespace crypto

#endif  // TINK_DAEAD_INTERNAL_FULL_DETERMINISTIC_AEAD_ADAPTER_H_
