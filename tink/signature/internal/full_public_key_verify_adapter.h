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

#ifndef TINK_SIGNATURE_INTERNAL_FULL_PUBLIC_KEY_VERIFY_ADAPTER_H_
#define TINK_SIGNATURE_INTERNAL_FULL_PUBLIC_KEY_VERIFY_ADAPTER_H_

#include <string>
#include <utility>

#include "absl/base/attributes.h"
#include "absl/base/nullability.h"
#include "absl/status/status.h"
#include "absl/strings/str_cat.h"
#include "absl/strings/string_view.h"
#include "absl/strings/strip.h"
#include "tink/public_key_verify.h"

namespace crypto {
namespace tink {
namespace internal {

// Adapter that turns a raw `PublicKeyVerify` primitive into a full primitive by
// validating and stripping `output_prefix` from the signature and appending
// `message_suffix` to the input data. `public_key_verify` must outlive this
// object.
class FullPublicKeyVerifyAdapter : public PublicKeyVerify {
 public:
  FullPublicKeyVerifyAdapter(
      const PublicKeyVerify* /*absl_nonnull - not yet supported*/ public_key_verify
          ABSL_ATTRIBUTE_LIFETIME_BOUND,
      std::string output_prefix, std::string message_suffix = "")
      : public_key_verify_(public_key_verify),
        output_prefix_(std::move(output_prefix)),
        message_suffix_(std::move(message_suffix)) {}

  // Not copyable or movable.
  FullPublicKeyVerifyAdapter(const FullPublicKeyVerifyAdapter&) = delete;
  FullPublicKeyVerifyAdapter& operator=(const FullPublicKeyVerifyAdapter&) =
      delete;

  absl::Status Verify(absl::string_view signature,
                      absl::string_view data) const override {
    if (!absl::ConsumePrefix(&signature, output_prefix_)) {
      return absl::InvalidArgumentError(
          "verification failed due to output prefix mismatch");
    }
    std::string data_with_suffix;
    if (!message_suffix_.empty()) {
      data_with_suffix = absl::StrCat(data, message_suffix_);
      data = data_with_suffix;
    }
    return public_key_verify_->Verify(signature, data);
  }

 private:
  const PublicKeyVerify* /*absl_nonnull - not yet supported*/ public_key_verify_;
  std::string output_prefix_;
  std::string message_suffix_;
};

}  // namespace internal
}  // namespace tink
}  // namespace crypto

#endif  // TINK_SIGNATURE_INTERNAL_FULL_PUBLIC_KEY_VERIFY_ADAPTER_H_
