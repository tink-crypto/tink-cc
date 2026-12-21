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

#include "tink/internal/endian.h"

#include <cstdint>

#include "absl/strings/string_view.h"
#include "gmock/gmock.h"
#include "gtest/gtest.h"

namespace crypto {
namespace tink {
namespace internal {
namespace {

using ::testing::ElementsAre;
using ::testing::IsFalse;
using ::testing::IsTrue;

TEST(EndianTest, LoadBigEndian32) {
  EXPECT_EQ(LoadBigEndian32(BigEndian32{0x01, 0x02, 0x03, 0x04}), 0x01020304);
  EXPECT_EQ(LoadBigEndian32(BigEndian32{0x00, 0x00, 0x00, 0x00}), 0x00000000);
  EXPECT_EQ(LoadBigEndian32(BigEndian32{0xff, 0xff, 0xff, 0xff}), 0xffffffff);
}

TEST(EndianTest, EncodeBigEndian32) {
  EXPECT_THAT(EncodeBigEndian32(0x01020304),
              ElementsAre(0x01, 0x02, 0x03, 0x04));
  EXPECT_THAT(EncodeBigEndian32(0), ElementsAre(0x00, 0x00, 0x00, 0x00));
  EXPECT_THAT(EncodeBigEndian32(0xffffffff),
              ElementsAre(0xff, 0xff, 0xff, 0xff));
}

TEST(EndianTest, EncodeThenLoadRoundTrips) {
  for (uint32_t value : {0u, 1u, 0x7fffffffu, 0x80000000u, 0xffffffffu}) {
    EXPECT_EQ(LoadBigEndian32(EncodeBigEndian32(value)), value);
  }
}

TEST(EndianTest, BigEndian32AsStringViewHasFourBytes) {
  const BigEndian32 encoded = EncodeBigEndian32(0x01020304);
  const absl::string_view view = BigEndian32AsStringView(encoded);
  EXPECT_EQ(view.size(), 4);
  EXPECT_EQ(view, absl::string_view("\x01\x02\x03\x04", 4));
}

TEST(EndianTest, BigEndian32FromBytesAcceptsExactlyFourBytes) {
  const auto encoded =
      BigEndian32FromBytes(absl::string_view("\x01\x02\x03\x04", 4));
  ASSERT_THAT(encoded.has_value(), IsTrue());
  EXPECT_EQ(LoadBigEndian32(*encoded), 0x01020304);
}

TEST(EndianTest, BigEndian32FromBytesUsesOnlyLeadingFourBytes) {
  const auto encoded =
      BigEndian32FromBytes(absl::string_view("\x01\x02\x03\x04\x05\x06", 6));
  ASSERT_THAT(encoded.has_value(), IsTrue());
  EXPECT_EQ(LoadBigEndian32(*encoded), 0x01020304);
}

TEST(EndianTest, BigEndian32FromBytesRejectsShortInput) {
  // The raw-pointer API this replaced could not detect a short buffer; the
  // caller had to check the length. The new API reports it instead.
  EXPECT_THAT(BigEndian32FromBytes("").has_value(), IsFalse());
  EXPECT_THAT(BigEndian32FromBytes("\x01").has_value(), IsFalse());
  EXPECT_THAT(BigEndian32FromBytes("\x01\x02").has_value(), IsFalse());
  EXPECT_THAT(BigEndian32FromBytes("\x01\x02\x03").has_value(), IsFalse());
}

}  // namespace
}  // namespace internal
}  // namespace tink
}  // namespace crypto
