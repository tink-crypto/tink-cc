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
////////////////////////////////////////////////////////////////////////////////

#ifndef TINK_INTERNAL_OUTPUT_PREFIX_UTIL_H_
#define TINK_INTERNAL_OUTPUT_PREFIX_UTIL_H_

#include <cstdint>
#include <optional>
#include <string>

#include "absl/strings/string_view.h"
#include "tink/internal/endian.h"

namespace crypto {
namespace tink {
namespace internal {

inline constexpr int kOutputPrefixSize = 5;

struct OutputPrefix {
  uint8_t prefix_byte;
  uint32_t key_id;
};

// Returns the output prefix from the given `prefix_byte` and `id`.
//
// The result is encoded as a 5-byte string with `prefix_byte` as the first
// byte, and the remaining bytes are the `id` encoded as a big endian.
inline std::string ComputeOutputPrefix(uint8_t prefix_byte, int id) {
  std::string output_prefix;
  output_prefix.resize(kOutputPrefixSize);
  output_prefix[0] = prefix_byte;
  output_prefix[1] = (id >> 24) & 0xff;
  output_prefix[2] = (id >> 16) & 0xff;
  output_prefix[3] = (id >> 8) & 0xff;
  output_prefix[4] = id & 0xff;
  return output_prefix;
}

// Parses a 5-byte output prefix into its leading prefix byte and big-endian
// key ID. Returns std::nullopt if the input is shorter than 5 bytes.
inline std::optional<OutputPrefix> ParseOutputPrefix(absl::string_view data) {
  if (data.size() < kOutputPrefixSize) {
    return std::nullopt;
  }
  return OutputPrefix{
      static_cast<uint8_t>(data[0]),
      LoadBigEndian32(reinterpret_cast<const uint8_t*>(data.data() + 1)),
  };
}

}  // namespace internal
}  // namespace tink
}  // namespace crypto

#endif  // TINK_INTERNAL_OUTPUT_PREFIX_UTIL_H_
