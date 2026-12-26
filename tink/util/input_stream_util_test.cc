// Copyright 2019 Google LLC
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

#include "tink/util/input_stream_util.h"

#include <cstdint>
#include <memory>
#include <sstream>
#include <string>
#include <utility>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/memory/memory.h"
#include "absl/status/status.h"
#include "absl/status/status_matchers.h"
#include "absl/status/statusor.h"
#include "tink/input_stream.h"
#include "tink/secret_data.h"
#include "tink/util/istream_input_stream.h"
#include "tink/util/status.h"
#include "tink/util/test_matchers.h"

namespace crypto {
namespace tink {

namespace {

using ::absl_testing::IsOk;
using ::absl_testing::StatusIs;
using ::crypto::tink::util::IstreamInputStream;
using ::testing::Eq;

TEST(ReadBytesTest, ReadExact) {
  const std::string content = "Some content";
  IstreamInputStream input_stream{std::make_unique<std::stringstream>(content)};
  auto text_or = ReadBytesFromStream(content.size(), &input_stream);
  ASSERT_THAT(text_or, IsOk());
  std::string text = std::move(text_or).value();
  EXPECT_THAT(text, Eq(content));
}

TEST(ReadBytesTest, ShortRead) {
  IstreamInputStream input_stream{
      std::make_unique<std::stringstream>("Some content")};
  auto text_or = ReadBytesFromStream(100, &input_stream);
  EXPECT_THAT(text_or.status(), StatusIs(absl::StatusCode::kOutOfRange));
}

TEST(ReadBytesTest, ReadLess) {
  IstreamInputStream input_stream{
      std::make_unique<std::stringstream>("0123456789abcdefghijklmnop")};
  auto text_or = ReadBytesFromStream(7, &input_stream);
  ASSERT_THAT(text_or, IsOk());
  EXPECT_THAT(text_or.value(), Eq("0123456"));
}

TEST(ReadBytesTest, ReadTwice) {
  IstreamInputStream input_stream{
      std::make_unique<std::stringstream>("0123456789abcdefghijklmnop")};
  auto text_or = ReadBytesFromStream(7, &input_stream);
  ASSERT_THAT(text_or, IsOk());
  EXPECT_THAT(text_or.value(), Eq("0123456"));

  text_or = ReadBytesFromStream(5, &input_stream);
  ASSERT_THAT(text_or, IsOk());
  EXPECT_THAT(text_or.value(), Eq("789ab"));
}

TEST(ReadBytesTest, ReadMoreThanBlockSize) {
  // Use a block size of 4 such that ReadAtMost has to call the input multiple
  // times.
  IstreamInputStream input_stream{
      std::make_unique<std::stringstream>("0123456789abcdefghijklmnop"), 4};
  auto text_or = ReadBytesFromStream(11, &input_stream);
  ASSERT_THAT(text_or, IsOk());
  EXPECT_THAT(text_or.value(), Eq("0123456789a"));

  text_or = ReadBytesFromStream(5, &input_stream);
  ASSERT_THAT(text_or, IsOk());
  EXPECT_THAT(text_or.value(), Eq("bcdef"));
}

TEST(ReadBytesTest, Request0) {
  IstreamInputStream input_stream(
      std::make_unique<std::stringstream>("012345678"));
  auto text_or = ReadBytesFromStream(4, &input_stream);
  ASSERT_THAT(text_or, IsOk());
  EXPECT_THAT(text_or.value(), Eq("0123"));
  text_or = ReadBytesFromStream(0, &input_stream);
  ASSERT_THAT(text_or, IsOk());
  EXPECT_THAT(text_or.value(), Eq(""));
  text_or = ReadBytesFromStream(5, &input_stream);
  ASSERT_THAT(text_or, IsOk());
  EXPECT_THAT(text_or.value(), Eq("45678"));
  text_or = ReadBytesFromStream(0, &input_stream);
  ASSERT_THAT(text_or, IsOk());
  EXPECT_THAT(text_or.value(), Eq(""));
}

TEST(ReadBytesTest, RequestNegative) {
  IstreamInputStream input_stream(
      std::make_unique<std::stringstream>("012345678"));
  auto text_or = ReadBytesFromStream(-1, &input_stream);
  ASSERT_THAT(text_or, IsOk());
  EXPECT_THAT(text_or.value(), Eq(""));
}

TEST(ReadBytesTest, EmptyInput) {
  IstreamInputStream input_stream(std::make_unique<std::stringstream>(""));
  auto text_or = ReadBytesFromStream(0, &input_stream);
  ASSERT_THAT(text_or, IsOk());
  EXPECT_THAT(text_or.value(), Eq(""));
  text_or = ReadBytesFromStream(1, &input_stream);
  EXPECT_THAT(text_or.status(), StatusIs(absl::StatusCode::kOutOfRange));
}

TEST(ReadSecretBytesTest, ReadExact) {
  const std::string content = "Some content";
  IstreamInputStream input_stream{std::make_unique<std::stringstream>(content)};
  auto text_or = ReadSecretBytesFromStream(content.size(), &input_stream);
  ASSERT_THAT(text_or, IsOk());
  std::string text(text_or->AsStringView());
  EXPECT_THAT(text, Eq(content));
}

TEST(ReadSecretBytesTest, ShortRead) {
  IstreamInputStream input_stream{
      std::make_unique<std::stringstream>("Some content")};
  auto text_or = ReadSecretBytesFromStream(100, &input_stream);
  EXPECT_THAT(text_or.status(), StatusIs(absl::StatusCode::kOutOfRange));
}

TEST(ReadSecretBytesTest, ReadLess) {
  IstreamInputStream input_stream{
      std::make_unique<std::stringstream>("0123456789abcdefghijklmnop")};
  auto text_or = ReadSecretBytesFromStream(7, &input_stream);
  ASSERT_THAT(text_or, IsOk());
  std::string text(text_or->AsStringView());
  EXPECT_THAT(text, Eq("0123456"));
}

TEST(ReadSecretBytesTest, ReadTwice) {
  IstreamInputStream input_stream{
      std::make_unique<std::stringstream>("0123456789abcdefghijklmnop")};
  auto text_or = ReadSecretBytesFromStream(7, &input_stream);
  ASSERT_THAT(text_or, IsOk());
  std::string text(text_or->AsStringView());
  EXPECT_THAT(text, Eq("0123456"));

  text_or = ReadSecretBytesFromStream(5, &input_stream);
  ASSERT_THAT(text_or, IsOk());
  text = std::string(text_or->AsStringView());
  EXPECT_THAT(text, Eq("789ab"));
}

TEST(ReadSecretBytesTest, ReadMoreThanBlockSize) {
  // Use a block size of 4 such that ReadAtMost has to call the input multiple
  // times.
  IstreamInputStream input_stream{
      std::make_unique<std::stringstream>("0123456789abcdefghijklmnop"), 4};
  auto text_or = ReadSecretBytesFromStream(11, &input_stream);
  ASSERT_THAT(text_or, IsOk());
  std::string text(text_or->AsStringView());
  EXPECT_THAT(text, Eq("0123456789a"));

  text_or = ReadSecretBytesFromStream(5, &input_stream);
  ASSERT_THAT(text_or, IsOk());
  text = std::string(text_or->AsStringView());
  EXPECT_THAT(text, Eq("bcdef"));
}

TEST(ReadSecretBytesTest, Request0) {
  IstreamInputStream input_stream(
      std::make_unique<std::stringstream>("012345678"));
  auto text_or = ReadSecretBytesFromStream(4, &input_stream);
  ASSERT_THAT(text_or, IsOk());
  std::string text(text_or->AsStringView());
  EXPECT_THAT(text, Eq("0123"));
  text_or = ReadSecretBytesFromStream(0, &input_stream);
  ASSERT_THAT(text_or, IsOk());
  text = std::string(text_or->AsStringView());
  EXPECT_THAT(text, Eq(""));
  text_or = ReadSecretBytesFromStream(5, &input_stream);
  ASSERT_THAT(text_or, IsOk());
  text = std::string(text_or->AsStringView());
  EXPECT_THAT(text, Eq("45678"));
  text_or = ReadSecretBytesFromStream(0, &input_stream);
  ASSERT_THAT(text_or, IsOk());
  text = std::string(text_or->AsStringView());
  EXPECT_THAT(text, Eq(""));
}

TEST(ReadSecretBytesTest, RequestNegative) {
  IstreamInputStream input_stream(
      std::make_unique<std::stringstream>("012345678"));
  auto text_or = ReadSecretBytesFromStream(-1, &input_stream);
  ASSERT_THAT(text_or, IsOk());
  std::string text(text_or->AsStringView());
  EXPECT_THAT(text, Eq(""));
}

TEST(ReadSecretBytesTest, EmptyInput) {
  IstreamInputStream input_stream(std::make_unique<std::stringstream>(""));
  auto text_or = ReadSecretBytesFromStream(0, &input_stream);
  ASSERT_THAT(text_or, IsOk());
  std::string text(text_or->AsStringView());
  EXPECT_THAT(text, Eq(""));
  text_or = ReadSecretBytesFromStream(1, &input_stream);
  EXPECT_THAT(text_or.status(), StatusIs(absl::StatusCode::kOutOfRange));
}

class MalformedInputStream : public InputStream {
 public:
  MalformedInputStream(int return_size, const void* return_ptr)
      : return_size_(return_size), return_ptr_(return_ptr) {}

  absl::StatusOr<int> Next(const void** data) override {
    *data = return_ptr_;
    return return_size_;
  }
  void BackUp(int /*count*/) override {}
  int64_t Position() const override { return 0; }

 private:
  int return_size_;
  const void* return_ptr_;
};

class ZeroChunkThenDataInputStream : public InputStream {
 public:
  explicit ZeroChunkThenDataInputStream(std::string data)
      : data_(std::move(data)) {}

  absl::StatusOr<int> Next(const void** data) override {
    if (calls_ < 2) {
      ++calls_;
      *data = nullptr;
      return 0;
    }
    if (returned_data_) {
      return absl::OutOfRangeError("EOF");
    }
    returned_data_ = true;
    *data = data_.data();
    return static_cast<int>(data_.size());
  }
  void BackUp(int /*count*/) override {}
  int64_t Position() const override { return 0; }

 private:
  std::string data_;
  int calls_ = 0;
  bool returned_data_ = false;
};

TEST(ReadBytesTest, NullInputStreamFails) {
  EXPECT_THAT(ReadBytesFromStream(10, nullptr).status(),
              StatusIs(absl::StatusCode::kInvalidArgument));
  EXPECT_THAT(ReadBytesFromStream(0, nullptr).status(),
              StatusIs(absl::StatusCode::kInvalidArgument));
  EXPECT_THAT(ReadSecretBytesFromStream(10, nullptr).status(),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST(ReadBytesTest, NegativeChunkSizeFromStreamFailsCleanly) {
  static constexpr char kBuf[] = "abcd";
  MalformedInputStream neg_stream(/*return_size=*/-5, kBuf);
  EXPECT_THAT(ReadBytesFromStream(4, &neg_stream).status(),
              StatusIs(absl::StatusCode::kInternal));
  EXPECT_THAT(ReadSecretBytesFromStream(4, &neg_stream).status(),
              StatusIs(absl::StatusCode::kInternal));
}

TEST(ReadBytesTest, NullBufferWithPositiveSizeFailsCleanly) {
  MalformedInputStream null_buf_stream(/*return_size=*/4, nullptr);
  EXPECT_THAT(ReadBytesFromStream(4, &null_buf_stream).status(),
              StatusIs(absl::StatusCode::kInternal));
  EXPECT_THAT(ReadSecretBytesFromStream(4, &null_buf_stream).status(),
              StatusIs(absl::StatusCode::kInternal));
}

TEST(ReadBytesTest, ZeroSizedChunksAreSkippedSafely) {
  ZeroChunkThenDataInputStream stream("hello");
  auto text_or = ReadBytesFromStream(5, &stream);
  ASSERT_THAT(text_or, IsOk());
  EXPECT_THAT(*text_or, Eq("hello"));

  ZeroChunkThenDataInputStream secret_stream("secret");
  auto secret_or = ReadSecretBytesFromStream(6, &secret_stream);
  ASSERT_THAT(secret_or, IsOk());
  EXPECT_THAT(secret_or->AsStringView(), Eq("secret"));
}

}  // namespace
}  // namespace tink
}  // namespace crypto
