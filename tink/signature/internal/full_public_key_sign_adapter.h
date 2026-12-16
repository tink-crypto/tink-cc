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

#ifndef TINK_SIGNATURE_INTERNAL_FULL_PUBLIC_KEY_SIGN_ADAPTER_H_
#define TINK_SIGNATURE_INTERNAL_FULL_PUBLIC_KEY_SIGN_ADAPTER_H_

#include <string>
#include <utility>

#include "absl/base/attributes.h"
#include "absl/base/nullability.h"
#include "absl/status/status_macros.h"
#include "absl/status/statusor.h"
#include "absl/strings/str_cat.h"
#include "absl/strings/string_view.h"
#include "tink/public_key_sign.h"

namespace crypto {
namespace tink {
namespace internal {

// Adapter that turns a raw `PublicKeySign` primitive into a full primitive by
// appending `message_suffix` to the input data and prepending `output_prefix`
// to the signature. `public_key_sign` must outlive this object.
class FullPublicKeySignAdapter : public PublicKeySign {
 public:
  FullPublicKeySignAdapter(const PublicKeySign* /*absl_nonnull - not yet supported*/ public_key_sign
                               ABSL_ATTRIBUTE_LIFETIME_BOUND,
                           std::string output_prefix,
                           std::string message_suffix = "")
      : public_key_sign_(public_key_sign),
        output_prefix_(std::move(output_prefix)),
        message_suffix_(std::move(message_suffix)) {}

  // Not copyable or movable.
  FullPublicKeySignAdapter(const FullPublicKeySignAdapter&) = delete;
  FullPublicKeySignAdapter& operator=(const FullPublicKeySignAdapter&) = delete;

  absl::StatusOr<std::string> Sign(absl::string_view data) const override {
    std::string data_with_suffix;
    if (!message_suffix_.empty()) {
      data_with_suffix = absl::StrCat(data, message_suffix_);
      data = data_with_suffix;
    }
    ABSL_ASSIGN_OR_RETURN(std::string signature, public_key_sign_->Sign(data));
    if (output_prefix_.empty()) {
      return signature;
    }
    return absl::StrCat(output_prefix_, signature);
  }

 private:
  const PublicKeySign* /*absl_nonnull - not yet supported*/ public_key_sign_;
  std::string output_prefix_;
  std::string message_suffix_;
};

}  // namespace internal
}  // namespace tink
}  // namespace crypto

#endif  // TINK_SIGNATURE_INTERNAL_FULL_PUBLIC_KEY_SIGN_ADAPTER_H_
