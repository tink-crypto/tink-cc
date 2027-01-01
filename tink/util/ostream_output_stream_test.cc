// Copyright 2018 Google LLC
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

#include "tink/util/ostream_output_stream.h"

#include <algorithm>
#include <cstddef>
#include <cstring>
#include <fstream>
#include <iostream>
#include <memory>
#include <ostream>
#include <sstream>
#include <streambuf>
#include <string>
#include <utility>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/status/status.h"
#include "absl/status/status_matchers.h"
#include "absl/strings/str_cat.h"
#include "absl/strings/string_view.h"
#include "tink/internal/test_file_util.h"
#include "tink/subtle/random.h"

namespace crypto {
namespace tink {
namespace {

using ::absl_testing::IsOk;
using ::absl_testing::StatusIs;

// Creates a new test ostream which will write to the file 'filename'.
std::unique_ptr<std::ostream> GetTestOstream(absl::string_view filename) {
  std::string full_filename = absl::StrCat(testing::TempDir(), "/", filename);
  auto test_ostream =
      std::make_unique<std::ofstream>(full_filename, std::ofstream::binary);
  return std::move(test_ostream);
}

// Writes 'contents' to the specified 'output_stream', and closes the stream.
// Returns the status of output_stream->Close()-operation, or a non-OK status
// of a prior output_stream->Next()-operation, if any.
absl::Status WriteToStream(util::OstreamOutputStream* output_stream,
                           absl::string_view contents) {
  void* buffer;
  int pos = 0;
  int remaining = contents.length();
  int available_space = 0;
  int available_bytes = 0;
  while (remaining > 0) {
    auto next_result = output_stream->Next(&buffer);
    if (!next_result.ok()) return next_result.status();
    available_space = next_result.value();
    available_bytes = std::min(available_space, remaining);
    memcpy(buffer, contents.data() + pos, available_bytes);
    remaining -= available_bytes;
    pos += available_bytes;
  }
  if (available_space > available_bytes) {
    output_stream->BackUp(available_space - available_bytes);
  }
  return output_stream->Close();
}

class OstreamOutputStreamTest : public ::testing::Test {
};

TEST_F(OstreamOutputStreamTest, WritingStreams) {
  for (size_t stream_size : {0, 10, 100, 1000, 10000, 100000, 1000000}) {
    SCOPED_TRACE(absl::StrCat("stream_size = ", stream_size));
    std::string stream_contents = subtle::Random::GetRandomBytes(stream_size);
    std::string filename = absl::StrCat(
        stream_size, internal::GetTestFileNamePrefix(), "_file.bin");
    auto output = GetTestOstream(filename);
    auto output_stream =
        std::make_unique<util::OstreamOutputStream>(std::move(output));
    auto status = WriteToStream(output_stream.get(), stream_contents);
    ASSERT_THAT(status, IsOk());
    std::string ostream_contents = internal::ReadTestFile(filename);
    EXPECT_EQ(stream_size, ostream_contents.size());
    EXPECT_EQ(stream_contents, ostream_contents);
  }
}

TEST_F(OstreamOutputStreamTest, CustomBufferSizes) {
  int stream_size = 1024 * 1024;
  std::string stream_contents = subtle::Random::GetRandomBytes(stream_size);
  for (int buffer_size : {1, 10, 100, 1000, 10000, 100000, 1000000}) {
    SCOPED_TRACE(absl::StrCat("buffer_size = ", buffer_size));
    std::string filename = absl::StrCat(
        buffer_size, internal::GetTestFileNamePrefix(), "_file.bin");
    auto output = GetTestOstream(filename);
    auto output_stream = std::make_unique<util::OstreamOutputStream>(
        std::move(output), buffer_size);
    void* buffer;
    auto next_result = output_stream->Next(&buffer);
    ASSERT_THAT(next_result, IsOk());
    EXPECT_EQ(buffer_size, next_result.value());
    output_stream->BackUp(buffer_size);
    auto status = WriteToStream(output_stream.get(), stream_contents);
    ASSERT_THAT(status, IsOk());
    std::string ostream_contents = internal::ReadTestFile(filename);
    EXPECT_EQ(stream_size, ostream_contents.size());
    EXPECT_EQ(stream_contents, ostream_contents);
  }
}

TEST_F(OstreamOutputStreamTest, BackupAndPosition) {
  int stream_size = 1024 * 1024;
  int buffer_size = 1234;
  void* buffer;
  std::string stream_contents = subtle::Random::GetRandomBytes(stream_size);
  std::string filename =
      absl::StrCat(buffer_size, internal::GetTestFileNamePrefix(), "_file.bin");
  auto output = GetTestOstream(filename);

  // Prepare the stream and do the first call to Next().
  auto output_stream = std::make_unique<util::OstreamOutputStream>(
      std::move(output), buffer_size);
  EXPECT_EQ(0, output_stream->Position());
  auto next_result = output_stream->Next(&buffer);
  ASSERT_THAT(next_result, IsOk());
  EXPECT_EQ(buffer_size, next_result.value());
  EXPECT_EQ(buffer_size, output_stream->Position());
  std::memcpy(buffer, stream_contents.data(), buffer_size);

  // BackUp several times, but in total fewer bytes than returned by Next().
  int total_backup_size = 0;
  for (int backup_size : {0, 1, 5, 0, 10, 100, -42, 400, 20, -100}) {
    SCOPED_TRACE(absl::StrCat("backup_size = ", backup_size));
    output_stream->BackUp(backup_size);
    total_backup_size += std::max(backup_size, 0);
    EXPECT_EQ(buffer_size - total_backup_size, output_stream->Position());
  }
  EXPECT_LT(total_backup_size, next_result.value());

  // Call Next(), it should succeed.
  next_result = output_stream->Next(&buffer);
  ASSERT_THAT(next_result, IsOk());

  // BackUp() some bytes, again fewer than returned by Next().
  total_backup_size = 0;
  for (int backup_size : {0, 72, -94, 37, 82}) {
    SCOPED_TRACE(absl::StrCat("backup_size = ", backup_size));
    output_stream->BackUp(backup_size);
    total_backup_size += std::max(0, backup_size);
    EXPECT_EQ(buffer_size - total_backup_size, output_stream->Position());
  }
  EXPECT_LT(total_backup_size, next_result.value());

  // Call Next(), it should succeed;
  next_result = output_stream->Next(&buffer);
  ASSERT_THAT(next_result, IsOk());

  // Call Next() again, it should return a full block.
  auto prev_position = output_stream->Position();
  next_result = output_stream->Next(&buffer);
  ASSERT_THAT(next_result, IsOk());
  EXPECT_EQ(buffer_size, next_result.value());
  EXPECT_EQ(prev_position + buffer_size, output_stream->Position());
  std::memcpy(buffer, stream_contents.data() + buffer_size, buffer_size);

  // BackUp a few times, with total over the returned buffer_size.
  total_backup_size = 0;
  for (int backup_size :
           {0, 72, -100, buffer_size / 2, 200, -25, buffer_size / 2, 42}) {
    SCOPED_TRACE(absl::StrCat("backup_size = ", backup_size));
    output_stream->BackUp(backup_size);
    total_backup_size = std::min(buffer_size,
                                 total_backup_size + std::max(backup_size, 0));
    EXPECT_EQ(prev_position + buffer_size - total_backup_size,
              output_stream->Position());
  }
  EXPECT_EQ(total_backup_size, buffer_size);
  EXPECT_EQ(prev_position, output_stream->Position());

  // Call Next() again, it should return a full block.
  next_result = output_stream->Next(&buffer);
  ASSERT_THAT(next_result, IsOk());
  EXPECT_EQ(buffer_size, next_result.value());
  EXPECT_EQ(prev_position + buffer_size, output_stream->Position());
  std::memcpy(buffer, stream_contents.data() + buffer_size, buffer_size);

  // Write the remaining stream contents to stream.
  auto status = WriteToStream(
      output_stream.get(), stream_contents.substr(output_stream->Position()));
  ASSERT_THAT(status, IsOk());
  std::string ostream_contents = internal::ReadTestFile(filename);
  EXPECT_EQ(stream_size, ostream_contents.size());
  EXPECT_EQ(stream_contents, ostream_contents);
}

TEST_F(OstreamOutputStreamTest, NextReturnsErrorWhenStreambufWriteFails) {
  auto unopened_output = std::make_unique<std::ofstream>();
  util::OstreamOutputStream output_stream(std::move(unopened_output),
                                          /*buffer_size=*/16);
  void* buffer = nullptr;
  ASSERT_THAT(output_stream.Next(&buffer), IsOk());
  EXPECT_THAT(output_stream.Next(&buffer),
              StatusIs(absl::StatusCode::kInternal));
}

TEST_F(OstreamOutputStreamTest, NullOstreamFails) {
  util::OstreamOutputStream output_stream(/*output=*/nullptr);
  void* buffer = nullptr;
  EXPECT_THAT(output_stream.Next(&buffer),
              StatusIs(absl::StatusCode::kInvalidArgument));
  EXPECT_THAT(output_stream.Close(),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST_F(OstreamOutputStreamTest, OstreamWithoutStreambufFails) {
  util::OstreamOutputStream output_stream(
      std::make_unique<std::ostream>(/*sb=*/nullptr));
  void* buffer = nullptr;
  EXPECT_THAT(output_stream.Next(&buffer),
              StatusIs(absl::StatusCode::kInvalidArgument));
  EXPECT_THAT(output_stream.Close(),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST_F(OstreamOutputStreamTest, NextFailsIfDataIsNull) {
  auto ss = std::make_unique<std::stringstream>();
  std::stringbuf* buf = ss->rdbuf();
  util::OstreamOutputStream output_stream(std::move(ss), /*buffer_size=*/16);
  EXPECT_THAT(output_stream.Next(nullptr),
              StatusIs(absl::StatusCode::kInvalidArgument));
  // Stream remains usable after rejecting a null data pointer.
  EXPECT_THAT(WriteToStream(&output_stream, "hello world"), IsOk());
  EXPECT_EQ(buf->str(), "hello world");
}

class PartialWriteStreambuf : public std::streambuf {
 public:
  explicit PartialWriteStreambuf(std::streamsize max_chunk)
      : max_chunk_(max_chunk) {}

  const std::string& data() const { return data_; }

 protected:
  std::streamsize xsputn(const char* s, std::streamsize n) override {
    std::streamsize to_write = std::min(n, max_chunk_);
    data_.append(s, static_cast<size_t>(to_write));
    return to_write;
  }

  int_type overflow(int_type ch) override {
    if (ch != traits_type::eof()) {
      data_.push_back(static_cast<char>(ch));
    }
    return ch;
  }

 private:
  std::streamsize max_chunk_;
  std::string data_;
};

TEST_F(OstreamOutputStreamTest,
       PartialStreambufWriteShiftsRemainingBufferCorrectly) {
  PartialWriteStreambuf partial_buf(/*max_chunk=*/7);
  auto stream = std::make_unique<std::ostream>(&partial_buf);
  util::OstreamOutputStream output_stream(std::move(stream),
                                          /*buffer_size=*/16);
  std::string expected = subtle::Random::GetRandomBytes(100);
  ASSERT_THAT(WriteToStream(&output_stream, expected), IsOk());
  EXPECT_EQ(partial_buf.data(), expected);
}

TEST_F(OstreamOutputStreamTest, CloseFailsWhenStreambufMakesNoProgress) {
  PartialWriteStreambuf stalled_buf(/*max_chunk=*/0);
  auto stream = std::make_unique<std::ostream>(&stalled_buf);
  util::OstreamOutputStream output_stream(std::move(stream),
                                          /*buffer_size=*/16);
  void* buffer = nullptr;
  ASSERT_THAT(output_stream.Next(&buffer), IsOk());
  std::memset(buffer, 'a', 16);
  EXPECT_THAT(output_stream.Close(), StatusIs(absl::StatusCode::kInternal));
  EXPECT_TRUE(stalled_buf.data().empty());
}

}  // namespace
}  // namespace tink
}  // namespace crypto
