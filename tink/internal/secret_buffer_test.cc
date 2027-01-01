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

#include "tink/internal/secret_buffer.h"

#include <cstddef>
#include <cstdint>
#include <limits>
#include <string>
#include <utility>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/strings/string_view.h"
#include "absl/types/span.h"
#include "tink/secret_data.h"
#include "tink/util/test_util.h"

namespace crypto {
namespace tink {
namespace internal {
namespace {

using testing::Eq;
using testing::HasSubstr;
using testing::IsFalse;
using testing::IsTrue;

TEST(SecretBufferTest, ResizeAndSize) {
  SecretBuffer buffer;
  EXPECT_THAT(buffer.size(), Eq(0));
  buffer.resize(10);
  EXPECT_THAT(buffer.size(), Eq(10));
}

TEST(SecretBufferTest, Empty) {
  SecretBuffer buffer;
  EXPECT_THAT(buffer.empty(), Eq(true));
  buffer.resize(10);
  EXPECT_THAT(buffer.empty(), Eq(false));
}

TEST(SecretBufferTest, Clear) {
  SecretBuffer buffer("some data");
  EXPECT_THAT(buffer.empty(), IsFalse());
  buffer.clear();
  EXPECT_THAT(buffer.empty(), IsTrue());
  EXPECT_THAT(buffer.capacity(), Eq(0));
  EXPECT_THAT(buffer.size(), Eq(0));
}

TEST(SecretBufferTest, Capacity) {
  absl::string_view data = "some data";
  SecretBuffer buffer(data);
  EXPECT_THAT(buffer.capacity(), Eq(data.size()));
  buffer.resize(100);
  EXPECT_THAT(buffer.capacity(), Eq(100));

  SecretBuffer buffer2;
  buffer2.reserve(100);
  EXPECT_THAT(buffer2.capacity(), Eq(100));
}

TEST(SecretBufferTest, ConstructorWithSizeAndVal) {
  SecretBuffer buffer(100, 0x99);
  EXPECT_THAT(buffer.size(), Eq(100));
  for (size_t i = 0; i < buffer.size(); ++i) {
    EXPECT_THAT(buffer[i], Eq(0x99)) << i;
  }
}

TEST(SecretBufferTest, WriteAndReadWithAllMethods) {
  SecretBuffer buffer;
  buffer.resize(100);
  for (int i = 0; i < 100; ++i) {
    buffer[i] = static_cast<uint8_t>((11 * i + 17) % 256);
  }
  for (int i = 0; i < 100; ++i) {
    EXPECT_THAT(buffer[i], Eq(static_cast<uint8_t>((11 * i + 17) % 256)));
    EXPECT_THAT(*(buffer.data() + i),
                Eq(static_cast<uint8_t>((11 * i + 17) % 256)));
  }
}

TEST(SecretBufferTest, WriteWithData) {
  SecretBuffer buffer;
  buffer.resize(100);
  for (int i = 0; i < 100; ++i) {
    *(buffer.data() + i) = static_cast<uint8_t>((11 * i + 17) % 256);
  }
  for (int i = 0; i < 100; ++i) {
    EXPECT_THAT(buffer[i], Eq(static_cast<uint8_t>((11 * i + 17) % 256)));
  }
}

TEST(SecretBufferTest, StringViewAccessor) {
  SecretBuffer buffer;
  buffer.resize(30);
  for (int i = 0; i < 30; ++i) {
    *(buffer.data() + i) = static_cast<uint8_t>((11 * i + 17) % 256);
  }
  EXPECT_THAT(
      test::HexEncode(buffer.AsStringView()),
      Eq("111c27323d48535e69747f8a95a0abb6c1ccd7e2edf8030e19242f3a4550"));
}

TEST(SecretBufferTest, StringViewConstructor) {
  std::string data = "Some data to construct a secret buffer";
  SecretBuffer buffer(data);
  EXPECT_THAT(buffer.size(), Eq(data.size()));
  EXPECT_THAT(buffer.AsStringView(), Eq(data));
}

TEST(SecretBufferTest, SpanConstructor) {
  std::string data = "Some data to construct a secret buffer";
  SecretBuffer buffer(absl::Span<const uint8_t>(
      reinterpret_cast<uint8_t*>(data.data()), data.size()));
  EXPECT_THAT(buffer.size(), Eq(data.size()));
  EXPECT_THAT(buffer.AsStringView(), Eq(data));
}

TEST(SecretBufferTest, EqualityForEqualObjects) {
  SecretBuffer buffer1("some data");
  SecretBuffer buffer2("some data");
  EXPECT_THAT(buffer1 == buffer2, IsTrue());
  EXPECT_THAT(buffer1 != buffer2, IsFalse());
}

TEST(SecretBufferTest, EqualityForNonEqualObjects) {
  SecretBuffer buffer1("some data1");
  SecretBuffer buffer2("some data2");
  SecretBuffer buffer3("s");
  EXPECT_THAT(buffer1 == buffer2, IsFalse());
  EXPECT_THAT(buffer1 == buffer3, IsFalse());
  EXPECT_THAT(buffer1 != buffer2, IsTrue());
  EXPECT_THAT(buffer1 != buffer3, IsTrue());
}

TEST(SecretBufferTest, CopyConstructor) {
  SecretBuffer buffer1("some data");
  SecretBuffer buffer2(buffer1);
  EXPECT_THAT(buffer1, Eq(SecretBuffer("some data")));
  EXPECT_THAT(buffer2, Eq(SecretBuffer("some data")));
}

TEST(SecretBufferTest, CopyAssignment) {
  SecretBuffer buffer1("some data");
  SecretBuffer buffer2;
  buffer2 = buffer1;
  EXPECT_THAT(buffer1, Eq(SecretBuffer("some data")));
  EXPECT_THAT(buffer2, Eq(SecretBuffer("some data")));
}

TEST(SecretBufferTest, MoveConstructor) {
  SecretBuffer buffer1("some data");
  SecretBuffer buffer2(std::move(buffer1));
  // NOLINTNEXTLINE(bugprone-use-after-move)
  EXPECT_THAT(buffer1.size(), Eq(0));
  EXPECT_THAT(buffer2, Eq(SecretBuffer("some data")));
}

TEST(SecretBufferTest, MoveAssignment) {
  SecretBuffer buffer1("some data");
  SecretBuffer buffer2;
  buffer2 = std::move(buffer1);
  // NOLINTNEXTLINE(bugprone-use-after-move)
  EXPECT_THAT(buffer1.size(), Eq(0));
  EXPECT_THAT(buffer2, Eq(SecretBuffer("some data")));
}

TEST(SecretBufferTest, Swap) {
  SecretBuffer buffer1("some data1");
  SecretBuffer buffer2("some data2");
  buffer1.swap(buffer2);
  EXPECT_THAT(buffer1, Eq(SecretBuffer("some data2")));
  EXPECT_THAT(buffer2.AsStringView(), Eq("some data1"));
}

TEST(SecretBufferTest, SwapWithEmpty) {
  SecretBuffer buffer1("some data");
  SecretBuffer buffer2;
  buffer1.swap(buffer2);
  EXPECT_THAT(buffer1.AsStringView(), Eq(""));
  EXPECT_THAT(buffer2.AsStringView(), Eq("some data"));
  buffer1.swap(buffer2);
  EXPECT_THAT(buffer1.AsStringView(), Eq("some data"));
  EXPECT_THAT(buffer2.AsStringView(), Eq(""));
}

TEST(SecretBufferTest, Append) {
  SecretBuffer buffer1("some data;");
  SecretBuffer buffer2("some other data;");
  buffer1.append(buffer2);
  EXPECT_THAT(buffer1, Eq(SecretBuffer("some data;some other data;")));
}

TEST(SecretBufferTest, AppendWithEmpty) {
  SecretBuffer buffer1("some data;");
  SecretBuffer buffer2;
  buffer1.append(buffer2);
  EXPECT_THAT(buffer1, Eq(SecretBuffer("some data;")));
}

TEST(SecretBufferTest, AppendWithEmpty2) {
  SecretBuffer buffer1;
  SecretBuffer buffer2("some data;");
  buffer1.append(buffer2);
  EXPECT_THAT(buffer1, Eq(SecretBuffer("some data;")));
}

TEST(SecretBufferTest, AppendStringView) {
  SecretBuffer buffer1("some data;");
  SecretBuffer buffer2("some other data;");
  buffer1.append(buffer2.AsStringView());
  EXPECT_THAT(buffer1, Eq(SecretBuffer("some data;some other data;")));
}

TEST(SecretBufferTest, AppendStringViewWithEmpty) {
  SecretBuffer buffer1("some data;");
  SecretBuffer buffer2;
  buffer1.append(buffer2.AsStringView());
  EXPECT_THAT(buffer1, Eq(SecretBuffer("some data;")));
}

TEST(SecretBufferTest, AppendStringViewWithEmpty2) {
  SecretBuffer buffer1;
  SecretBuffer buffer2("some data;");
  buffer1.append(buffer2.AsStringView());
  EXPECT_THAT(buffer1, Eq(SecretBuffer("some data;")));
}

TEST(SecretBufferTest, AppendWithSecretData) {
  SecretBuffer buffer1("some data;");
  SecretData data("some other data;");
  buffer1.append(data);
  EXPECT_THAT(buffer1, Eq(SecretBuffer("some data;some other data;")));
}

TEST(SecretBufferTest, SubstrConstRef) {
  constexpr absl::string_view kData = "Some arbitrary data";
  SecretBuffer buffer(kData);
  for (size_t start = 0; start <= kData.size(); ++start) {
    for (size_t num = 0; num <= kData.size(); ++num) {
      EXPECT_THAT(buffer.substr(start, num),
                  Eq(SecretBuffer(kData.substr(start, num))))
          << "substr(" << start << ", " << num << ")";
    }
  }
}

TEST(SecretBufferTest, SubstrRvalueRef) {
  constexpr absl::string_view kData = "Some arbitrary data";
  SecretBuffer buffer(kData);
  for (size_t start = 0; start <= kData.size(); ++start) {
    for (size_t num = 0; num <= kData.size(); ++num) {
      SecretBuffer tmp_buffer = buffer;
      EXPECT_THAT(std::move(tmp_buffer).substr(start, num),
                  Eq(SecretBuffer(kData.substr(start, num))))
          << "substr(" << start << ", " << num << ")";
    }
  }
}

TEST(SecretBufferTest, ZeroSizeConstructor) {
  SecretBuffer buffer(0);
  EXPECT_THAT(buffer.empty(), IsTrue());
  EXPECT_THAT(buffer.size(), Eq(0));
  EXPECT_THAT(buffer.capacity(), Eq(0));
  EXPECT_THAT(buffer.data(), Eq(nullptr));
  EXPECT_THAT(buffer.AsStringView(), Eq(""));

  SecretBuffer buffer_with_value(0, 0x42);
  EXPECT_THAT(buffer_with_value.empty(), IsTrue());
  EXPECT_THAT(buffer_with_value.size(), Eq(0));
  EXPECT_THAT(buffer_with_value.data(), Eq(nullptr));
}

TEST(SecretBufferTest, AppendSelfSpanTriggersReallocationSafely) {
  SecretBuffer buffer("some secret data");
  ASSERT_THAT(buffer.capacity(), Eq(buffer.size()));
  buffer.append(buffer);
  EXPECT_THAT(buffer.AsStringView(), Eq("some secret datasome secret data"));

  // Append self again when capacity already matches size.
  buffer.append(absl::MakeConstSpan(buffer.data(), buffer.size()));
  EXPECT_THAT(
      buffer.AsStringView(),
      Eq("some secret datasome secret datasome secret datasome secret data"));
}

TEST(SecretBufferTest, AppendSelfStringViewTriggersReallocationSafely) {
  SecretBuffer buffer("some secret data");
  ASSERT_THAT(buffer.capacity(), Eq(buffer.size()));
  buffer.append(buffer.AsStringView());
  EXPECT_THAT(buffer.AsStringView(), Eq("some secret datasome secret data"));
}

TEST(SecretBufferTest, AppendAliasedSubspanAndSubview) {
  SecretBuffer buffer("0123456789");
  // Middle subspan requiring reallocation.
  buffer.append(absl::MakeConstSpan(buffer.data() + 2, 5));
  EXPECT_THAT(buffer.AsStringView(), Eq("012345678923456"));

  // Suffix subview requiring reallocation.
  buffer.append(buffer.AsStringView().substr(10, 5));
  EXPECT_THAT(buffer.AsStringView(), Eq("01234567892345623456"));

  // Aliased append without reallocation.
  buffer.reserve(100);
  const uint8_t* ptr_before = buffer.data();
  buffer.append(buffer.AsStringView().substr(0, 4));
  EXPECT_THAT(buffer.data(), Eq(ptr_before));
  EXPECT_THAT(buffer.AsStringView(), Eq("012345678923456234560123"));

  // Aliased empty subviews (beginning, middle, end) are no-ops.
  buffer.append(buffer.AsStringView().substr(0, 0));
  buffer.append(buffer.AsStringView().substr(5, 0));
  buffer.append(buffer.AsStringView().substr(buffer.size(), 0));
  EXPECT_THAT(buffer.AsStringView(), Eq("012345678923456234560123"));
}

TEST(SecretBufferDeathTest, AppendSpanSizeOverflow) {
  SecretBuffer buffer("abc");
  EXPECT_DEATH(buffer.append(absl::Span<const uint8_t>(
                   buffer.data(), std::numeric_limits<size_t>::max() - 1)),
               HasSubstr("SecretBuffer::append size overflow"));
}

TEST(SecretBufferDeathTest, AppendStringViewSizeOverflow) {
  SecretBuffer buffer("abc");
  EXPECT_DEATH(buffer.append(absl::string_view(
                   reinterpret_cast<const char*>(buffer.data()),
                   std::numeric_limits<size_t>::max())),
               HasSubstr("SecretBuffer::append size overflow"));
}

TEST(SecretBufferDeathTest, AppendAliasedOutOfBoundsSpan) {
  SecretBuffer buffer("abc");
  buffer.reserve(16);
  EXPECT_DEATH(buffer.append(absl::Span<const uint8_t>(buffer.data() + 1, 5)),
               HasSubstr("SecretBuffer::append aliased span out of bounds"));
  EXPECT_DEATH(buffer.append(absl::Span<const uint8_t>(buffer.data() + 4, 2)),
               HasSubstr("SecretBuffer::append aliased span out of bounds"));
  EXPECT_DEATH(buffer.append(absl::Span<const uint8_t>(buffer.data() + 16, 4)),
               HasSubstr("SecretBuffer::append aliased span out of bounds"));
}

TEST(SecretBufferTest, ResizeShrinkZeroesDiscardedBytes) {
  SecretBuffer buffer("secret_payload_1234567890");
  const uint8_t* raw_ptr = buffer.data();
  const size_t old_size = buffer.size();

  buffer.resize(6);
  ASSERT_THAT(buffer.data(), Eq(raw_ptr));
  EXPECT_THAT(buffer.AsStringView(), Eq("secret"));
  for (size_t i = 6; i < old_size; ++i) {
    EXPECT_THAT(raw_ptr[i], Eq(0)) << "byte at index " << i;
  }

  buffer.resize(0);
  ASSERT_THAT(buffer.data(), Eq(raw_ptr));
  EXPECT_THAT(buffer.empty(), IsTrue());
  for (size_t i = 0; i < old_size; ++i) {
    EXPECT_THAT(raw_ptr[i], Eq(0)) << "byte at index " << i;
  }
}

TEST(SecretBufferTest, CopyAssignShorterOrEmptyZeroesDiscardedBytes) {
  SecretBuffer buffer("long_secret_key_material");
  const uint8_t* raw_ptr = buffer.data();
  const size_t old_size = buffer.size();

  const SecretBuffer shorter("short");
  buffer = shorter;
  ASSERT_THAT(buffer.data(), Eq(raw_ptr));
  EXPECT_THAT(buffer.AsStringView(), Eq("short"));
  for (size_t i = 5; i < old_size; ++i) {
    EXPECT_THAT(raw_ptr[i], Eq(0)) << "byte at index " << i;
  }

  const SecretBuffer& self_ref = buffer;
  buffer = self_ref;
  EXPECT_THAT(buffer.AsStringView(), Eq("short"));

  const SecretBuffer empty;
  buffer = empty;
  ASSERT_THAT(buffer.data(), Eq(raw_ptr));
  EXPECT_THAT(buffer.empty(), IsTrue());
  for (size_t i = 0; i < old_size; ++i) {
    EXPECT_THAT(raw_ptr[i], Eq(0)) << "byte at index " << i;
  }
}

TEST(SecretBufferTest, SubstrRvalueZeroesDiscardedBytes) {
  SecretBuffer buffer("0123456789abcdef");
  const size_t old_size = buffer.size();

  SecretBuffer sub = std::move(buffer).substr(4, 4);
  EXPECT_THAT(sub.AsStringView(), Eq("4567"));
  ASSERT_THAT(sub.capacity(), Eq(old_size));
  const uint8_t* raw_ptr = sub.data();
  for (size_t i = 4; i < old_size; ++i) {
    EXPECT_THAT(raw_ptr[i], Eq(0)) << "byte at index " << i;
  }

  SecretBuffer empty_sub = std::move(sub).substr(2, 0);
  EXPECT_THAT(empty_sub.empty(), IsTrue());
  ASSERT_THAT(empty_sub.data(), Eq(raw_ptr));
  for (size_t i = 0; i < old_size; ++i) {
    EXPECT_THAT(raw_ptr[i], Eq(0)) << "byte at index " << i;
  }
}

TEST(SecretBufferTest, MoveAssignmentClearsOldStorageAndEmptiesSource) {
  SecretBuffer dst("old_secret_data");
  SecretBuffer src("new_secret");
  dst = std::move(src);
  EXPECT_THAT(dst.AsStringView(), Eq("new_secret"));
  // NOLINTNEXTLINE(bugprone-use-after-move)
  EXPECT_THAT(src.empty(), IsTrue());
  // NOLINTNEXTLINE(bugprone-use-after-move)
  EXPECT_THAT(src.capacity(), Eq(0));
  // NOLINTNEXTLINE(bugprone-use-after-move)
  EXPECT_THAT(src.data(), Eq(nullptr));

  // Self move-assignment preserves contents.
  SecretBuffer& dst_ref = dst;
  dst = std::move(dst_ref);
  EXPECT_THAT(dst.AsStringView(), Eq("new_secret"));
}

TEST(SecretBufferTest, EmptyAndNullInputOperationsAreSafe) {
  SecretBuffer empty_sv(absl::string_view{});
  EXPECT_THAT(empty_sv.empty(), IsTrue());
  EXPECT_THAT(empty_sv.data(), Eq(nullptr));

  SecretBuffer empty_span(absl::Span<const uint8_t>{});
  EXPECT_THAT(empty_span.empty(), IsTrue());
  EXPECT_THAT(empty_span.data(), Eq(nullptr));
  EXPECT_THAT(empty_sv == empty_span, IsTrue());

  SecretBuffer copy_empty(empty_sv);
  EXPECT_THAT(copy_empty.empty(), IsTrue());
  EXPECT_THAT(copy_empty.data(), Eq(nullptr));

  SecretBuffer assigned;
  assigned = empty_sv;
  EXPECT_THAT(assigned.empty(), IsTrue());
  EXPECT_THAT(assigned.data(), Eq(nullptr));

  empty_sv.append(absl::string_view{});
  empty_sv.append(absl::Span<const uint8_t>{});
  EXPECT_THAT(empty_sv.empty(), IsTrue());

  SecretBuffer sub = std::move(empty_sv).substr(0, 0);
  EXPECT_THAT(sub.empty(), IsTrue());

  // Reallocating a reserved-but-empty buffer does not copy from size 0.
  SecretBuffer reserved;
  reserved.reserve(8);
  reserved.reserve(32);
  EXPECT_THAT(reserved.empty(), IsTrue());
  EXPECT_THAT(reserved.capacity(), Eq(32));
}

TEST(SecretBufferTest, SecretDataCopyAssignShorterOrEmptyPreservesCrc) {
  SecretData data("long_secret_key_material");
  const uint8_t* raw_ptr = data.data();
  const size_t old_size = data.size();

  const SecretData shorter("short");
  data = shorter;
  EXPECT_THAT(data.AsStringView(), Eq("short"));
  EXPECT_THAT(data.ValidateCrc32c().ok(), IsTrue());
  EXPECT_THAT(data == shorter, IsTrue());
  ASSERT_THAT(data.data(), Eq(raw_ptr));
  // Bytes past the new payload + 4-byte CRC32C slot are zeroed.
  for (size_t i = shorter.size() + sizeof(uint32_t);
       i < old_size + sizeof(uint32_t); ++i) {
    EXPECT_THAT(raw_ptr[i], Eq(0)) << "byte at index " << i;
  }

  const SecretData empty;
  data = empty;
  EXPECT_THAT(data.empty(), IsTrue());
  EXPECT_THAT(data.ValidateCrc32c().ok(), IsTrue());
  for (size_t i = 0; i < old_size + sizeof(uint32_t); ++i) {
    EXPECT_THAT(raw_ptr[i], Eq(0)) << "byte at index " << i;
  }
}

}  // namespace
}  // namespace internal
}  // namespace tink
}  // namespace crypto
