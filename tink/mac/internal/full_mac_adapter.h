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

#ifndef TINK_MAC_INTERNAL_FULL_MAC_ADAPTER_H_
#define TINK_MAC_INTERNAL_FULL_MAC_ADAPTER_H_

#include <string>
#include <utility>

#include "absl/base/attributes.h"
#include "absl/base/nullability.h"
#include "absl/status/status.h"
#include "absl/status/status_macros.h"
#include "absl/status/statusor.h"
#include "absl/strings/str_cat.h"
#include "absl/strings/string_view.h"
#include "absl/strings/strip.h"
#include "tink/mac.h"

namespace crypto {
namespace tink {
namespace internal {

// Adapter that turns a raw `Mac` primitive into a full primitive by appending
// `message_suffix` to the input data, prepending `output_prefix` to the MAC on
// computation, and validating/stripping `output_prefix` on verification. `mac`
// must outlive this object.
class FullMacAdapter : public Mac {
 public:
  FullMacAdapter(const Mac* /*absl_nonnull - not yet supported*/ mac ABSL_ATTRIBUTE_LIFETIME_BOUND,
                 std::string output_prefix, std::string message_suffix = "")
      : mac_(mac),
        output_prefix_(std::move(output_prefix)),
        message_suffix_(std::move(message_suffix)) {}

  // Not copyable or movable.
  FullMacAdapter(const FullMacAdapter&) = delete;
  FullMacAdapter& operator=(const FullMacAdapter&) = delete;

  absl::StatusOr<std::string> ComputeMac(
      absl::string_view data) const override {
    std::string data_with_suffix;
    if (!message_suffix_.empty()) {
      data_with_suffix = absl::StrCat(data, message_suffix_);
      data = data_with_suffix;
    }
    ABSL_ASSIGN_OR_RETURN(std::string mac_value, mac_->ComputeMac(data));
    if (output_prefix_.empty()) {
      return mac_value;
    }
    return absl::StrCat(output_prefix_, mac_value);
  }

  absl::Status VerifyMac(absl::string_view mac_value,
                         absl::string_view data) const override {
    if (!absl::ConsumePrefix(&mac_value, output_prefix_)) {
      return absl::InvalidArgumentError(
          "verification failed due to output prefix mismatch");
    }
    std::string data_with_suffix;
    if (!message_suffix_.empty()) {
      data_with_suffix = absl::StrCat(data, message_suffix_);
      data = data_with_suffix;
    }
    return mac_->VerifyMac(mac_value, data);
  }

 private:
  const Mac* /*absl_nonnull - not yet supported*/ mac_;
  std::string output_prefix_;
  std::string message_suffix_;
};

}  // namespace internal
}  // namespace tink
}  // namespace crypto

#endif  // TINK_MAC_INTERNAL_FULL_MAC_ADAPTER_H_
