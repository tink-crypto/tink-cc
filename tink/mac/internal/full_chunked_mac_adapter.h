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

#ifndef TINK_MAC_INTERNAL_FULL_CHUNKED_MAC_ADAPTER_H_
#define TINK_MAC_INTERNAL_FULL_CHUNKED_MAC_ADAPTER_H_

#include <memory>
#include <string>
#include <utility>

#include "absl/base/attributes.h"
#include "absl/base/nullability.h"
#include "absl/status/statusor.h"
#include "absl/strings/string_view.h"
#include "tink/chunked_mac.h"

namespace crypto {
namespace tink {
namespace internal {

// Adapter that turns a raw `ChunkedMac` primitive into a full primitive by
// appending `message_suffix` before finalization, prepending `output_prefix` to
// the MAC on computation, and validating/stripping `output_prefix` on
// verification. `chunked_mac` must outlive this object; returned computation
// verification objects do not depend on the lifetime of
// `FullChunkedMacAdapter`.
class FullChunkedMacAdapter : public ChunkedMac {
 public:
  FullChunkedMacAdapter(
      const ChunkedMac* /*absl_nonnull - not yet supported*/ chunked_mac ABSL_ATTRIBUTE_LIFETIME_BOUND,
      std::string output_prefix, std::string message_suffix = "")
      : chunked_mac_(chunked_mac),
        output_prefix_(std::move(output_prefix)),
        message_suffix_(std::move(message_suffix)) {}

  // Not copyable or movable.
  FullChunkedMacAdapter(const FullChunkedMacAdapter&) = delete;
  FullChunkedMacAdapter& operator=(const FullChunkedMacAdapter&) = delete;

  absl::StatusOr<std::unique_ptr<ChunkedMacComputation>> CreateComputation()
      const override;

  absl::StatusOr<std::unique_ptr<ChunkedMacVerification>> CreateVerification(
      absl::string_view tag) const override;

 private:
  const ChunkedMac* /*absl_nonnull - not yet supported*/ chunked_mac_;
  std::string output_prefix_;
  std::string message_suffix_;
};

}  // namespace internal
}  // namespace tink
}  // namespace crypto

#endif  // TINK_MAC_INTERNAL_FULL_CHUNKED_MAC_ADAPTER_H_
