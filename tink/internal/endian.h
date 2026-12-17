// Copyright 2025 Google LLC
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

#ifndef TINK_INTERNAL_ENDIAN_H_
#define TINK_INTERNAL_ENDIAN_H_

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <optional>

#include "absl/strings/string_view.h"

namespace crypto {
namespace tink {
namespace internal {

// The big-endian encoding of a 32-bit value.
//
// A fixed-size type instead of a raw `uint8_t*` lets the compiler check the
// size at the call sites: every conversion below either produces exactly
// `sizeof(uint32_t)` bytes or reports that the input is too short.
using BigEndian32 = std::array<uint8_t, sizeof(uint32_t)>;

// Returns the big-endian encoding of `value`.
inline BigEndian32 EncodeBigEndian32(uint32_t value) {
  return {static_cast<uint8_t>(value >> 24), static_cast<uint8_t>(value >> 16),
          static_cast<uint8_t>(value >> 8), static_cast<uint8_t>(value)};
}

// Decodes a big-endian 32-bit value.
inline uint32_t LoadBigEndian32(const BigEndian32& data) {
  return (static_cast<uint32_t>(data[0]) << 24) |
         (static_cast<uint32_t>(data[1]) << 16) |
         (static_cast<uint32_t>(data[2]) << 8) |
         (static_cast<uint32_t>(data[3]));
}

// Copies the first four bytes of `data` into a `BigEndian32`.
//
// Returns std::nullopt if `data` is shorter than four bytes, so callers do
// not need pointer arithmetic on the input buffer.
inline std::optional<BigEndian32> BigEndian32FromBytes(absl::string_view data) {
  if (data.size() < sizeof(uint32_t)) {
    return std::nullopt;
  }
  BigEndian32 result;
  std::memcpy(result.data(), data.data(), result.size());
  return result;
}

// Returns a string view over the bytes of `bytes`. The returned view refers to
// `bytes` and must not outlive it.
inline absl::string_view BigEndian32AsStringView(const BigEndian32& bytes) {
  return absl::string_view(reinterpret_cast<const char*>(bytes.data()),
                           bytes.size());
}

}  // namespace internal
}  // namespace tink
}  // namespace crypto

#endif  // TINK_INTERNAL_ENDIAN_H_
