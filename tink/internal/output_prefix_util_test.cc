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

#include "tink/internal/output_prefix_util.h"

#include <cstdint>
#include <optional>
#include <string>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/strings/string_view.h"

namespace crypto {
namespace tink {
namespace internal {
namespace {

using ::testing::Eq;
using ::testing::FieldsAre;
using ::testing::Optional;

TEST(OutputPrefixUtil, ComputeOutputPrefix) {
  EXPECT_THAT(ComputeOutputPrefix(0, 1),
              Eq(std::string("\x00\x00\x00\x00\x01", 5)));
  EXPECT_THAT(ComputeOutputPrefix(1, 1),
              Eq(std::string("\x01\x00\x00\x00\x01", 5)));
  EXPECT_THAT(ComputeOutputPrefix(0, 0x01020304),
              Eq(std::string("\x00\x01\x02\x03\x04", 5)));
  EXPECT_THAT(ComputeOutputPrefix(1, 0x01020304),
              Eq(std::string("\x01\x01\x02\x03\x04", 5)));
}

TEST(OutputPrefixUtil, ParseOutputPrefix) {
  EXPECT_THAT(ParseOutputPrefix(ComputeOutputPrefix(0, 1)),
              Optional(FieldsAre(0, 1u)));
  EXPECT_THAT(ParseOutputPrefix(ComputeOutputPrefix(1, 0x01020304) + "payload"),
              Optional(FieldsAre(1, 0x01020304u)));
  EXPECT_THAT(
      ParseOutputPrefix(absl::string_view("\xff\xfe\x80\x00\x01", 5)),
      Optional(FieldsAre(uint8_t{0xff}, uint32_t{0xfe800001})));
}

TEST(OutputPrefixUtil, ParseOutputPrefixTooShort) {
  EXPECT_THAT(ParseOutputPrefix(""), Eq(std::nullopt));
  EXPECT_THAT(ParseOutputPrefix("\x01\x02\x03\x04"), Eq(std::nullopt));
}

}  // namespace
}  // namespace internal
}  // namespace tink
}  // namespace crypto
