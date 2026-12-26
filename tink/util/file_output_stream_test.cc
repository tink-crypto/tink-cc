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

#include "tink/util/file_output_stream.h"

#include <fcntl.h>
#include <sys/types.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstddef>
#include <cstring>
#include <memory>
#include <string>
#include <thread>  // NOLINT(build/c++11)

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

// Opens test file `filename` and returns a file descriptor to it.
absl::StatusOr<int> OpenTestFileToWrite(absl::string_view filename) {
  std::string full_filename = absl::StrCat(testing::TempDir(), "/", filename);
  mode_t mode = S_IWUSR | S_IRUSR | S_IRGRP | S_IROTH;
  int fd = open(full_filename.c_str(), O_WRONLY | O_CREAT | O_TRUNC, mode);
  if (fd == -1) {
    return absl::Status(absl::StatusCode::kInternal,
                        absl::StrCat("Cannot open file ", full_filename,
                                     " error: ", std::strerror(errno)));
  }
  return fd;
}

// Writes 'contents' the specified 'output_stream', and closes the stream.
// Returns the status of output_stream->Close()-operation, or a non-OK status
// of a prior output_stream->Next()-operation, if any.
absl::Status WriteToStream(util::FileOutputStream* output_stream,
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

class FileOutputStreamTest : public ::testing::Test {
};

TEST_F(FileOutputStreamTest, WritingStreams) {
  for (auto stream_size : {0, 10, 100, 1000, 10000, 100000, 1000000}) {
    SCOPED_TRACE(absl::StrCat("stream_size = ", stream_size));
    std::string stream_contents = subtle::Random::GetRandomBytes(stream_size);
    std::string filename = absl::StrCat(
        stream_size, internal::GetTestFileNamePrefix(), "_test.bin");
    ASSERT_THAT(internal::CreateTestFile(filename, stream_contents), IsOk());
    absl::StatusOr<int> output_fd = OpenTestFileToWrite(filename);
    ASSERT_THAT(output_fd.status(), IsOk());
    auto output_stream = std::make_unique<util::FileOutputStream>(*output_fd);
    auto status = WriteToStream(output_stream.get(), stream_contents);
    ASSERT_THAT(status, IsOk());
    std::string file_contents = internal::ReadTestFile(filename);
    EXPECT_EQ(stream_size, file_contents.size());
    EXPECT_EQ(stream_contents, file_contents);
  }
}

TEST_F(FileOutputStreamTest, CustomBufferSizes) {
  int stream_size = 1024 * 1024;
  std::string stream_contents = subtle::Random::GetRandomBytes(stream_size);
  for (auto buffer_size : {1, 10, 100, 1000, 10000, 100000, 1000000}) {
    SCOPED_TRACE(absl::StrCat("buffer_size = ", buffer_size));
    std::string filename = absl::StrCat(
        buffer_size, internal::GetTestFileNamePrefix(), "_test.bin");
    ASSERT_THAT(internal::CreateTestFile(filename, stream_contents), IsOk());
    absl::StatusOr<int> output_fd = OpenTestFileToWrite(filename);
    ASSERT_THAT(output_fd.status(), IsOk());
    auto output_stream =
        std::make_unique<util::FileOutputStream>(*output_fd, buffer_size);
    void* buffer;
    auto next_result = output_stream->Next(&buffer);
    ASSERT_THAT(next_result, IsOk());
    EXPECT_EQ(buffer_size, next_result.value());
    output_stream->BackUp(buffer_size);
    auto status = WriteToStream(output_stream.get(), stream_contents);
    ASSERT_THAT(status, IsOk());
    std::string file_contents = internal::ReadTestFile(filename);
    EXPECT_EQ(stream_size, file_contents.size());
    EXPECT_EQ(stream_contents, file_contents);
  }
}


TEST_F(FileOutputStreamTest, BackupAndPosition) {
  int stream_size = 1024 * 1024;
  int buffer_size = 1234;
  void* buffer;
  std::string stream_contents = subtle::Random::GetRandomBytes(stream_size);
  std::string filename =
      absl::StrCat(buffer_size, internal::GetTestFileNamePrefix(), "_test.bin");
  ASSERT_THAT(internal::CreateTestFile(filename, stream_contents), IsOk());
  absl::StatusOr<int> output_fd = OpenTestFileToWrite(filename);
  ASSERT_THAT(output_fd.status(), IsOk());

  // Prepare the stream and do the first call to Next().
  auto output_stream =
      std::make_unique<util::FileOutputStream>(*output_fd, buffer_size);
  EXPECT_EQ(0, output_stream->Position());
  auto next_result = output_stream->Next(&buffer);
  ASSERT_THAT(next_result, IsOk());
  EXPECT_EQ(buffer_size, next_result.value());
  EXPECT_EQ(buffer_size, output_stream->Position());
  std::memcpy(buffer, stream_contents.data(), buffer_size);

  // BackUp several times, but in total fewer bytes than returned by Next().
  int total_backup_size = 0;
  for (auto backup_size : {0, 1, 5, 0, 10, 100, -42, 400, 20, -100}) {
    SCOPED_TRACE(absl::StrCat("backup_size = ", backup_size));
    output_stream->BackUp(backup_size);
    total_backup_size += std::max(0, backup_size);
    EXPECT_EQ(buffer_size - total_backup_size, output_stream->Position());
  }
  EXPECT_LT(total_backup_size, next_result.value());

  // Call Next(), it should succeed.
  next_result = output_stream->Next(&buffer);
  ASSERT_THAT(next_result, IsOk());

  // BackUp() some bytes, again fewer than returned by Next().
  total_backup_size = 0;
  for (auto backup_size : {0, 72, -94, 37, 82}) {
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
  for (auto backup_size :
           {0, 72, -100, buffer_size / 2, 200, -25, buffer_size / 2, 42}) {
    SCOPED_TRACE(absl::StrCat("backup_size = ", backup_size));
    output_stream->BackUp(backup_size);
    total_backup_size = std::min(buffer_size,
                                 total_backup_size + std::max(0, backup_size));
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
  std::string file_contents = internal::ReadTestFile(filename);
  EXPECT_EQ(stream_size, file_contents.size());
  EXPECT_EQ(stream_contents, file_contents);
}

TEST_F(FileOutputStreamTest, CloseClosesFdAfterWriteErrorInNext) {
  std::string filename =
      absl::StrCat(internal::GetTestFileNamePrefix(), "_readonly_next.bin");
  ASSERT_THAT(internal::CreateTestFile(filename, ""), IsOk());
  std::string full_filename = absl::StrCat(testing::TempDir(), "/", filename);
  int fd = open(full_filename.c_str(), O_RDONLY);
  ASSERT_GE(fd, 0);

  {
    util::FileOutputStream output_stream(fd, /*buffer_size=*/16);
    void* buffer = nullptr;
    ASSERT_THAT(output_stream.Next(&buffer), IsOk());
    // Second Next() flushes the buffer to the read-only fd, which fails.
    EXPECT_THAT(output_stream.Next(&buffer),
                StatusIs(absl::StatusCode::kInternal));
  }

  EXPECT_EQ(fcntl(fd, F_GETFD), -1);
  EXPECT_EQ(errno, EBADF);
}

TEST_F(FileOutputStreamTest, CloseClosesFdAfterFlushError) {
  std::string filename =
      absl::StrCat(internal::GetTestFileNamePrefix(), "_readonly_close.bin");
  ASSERT_THAT(internal::CreateTestFile(filename, ""), IsOk());
  std::string full_filename = absl::StrCat(testing::TempDir(), "/", filename);
  int fd = open(full_filename.c_str(), O_RDONLY);
  ASSERT_GE(fd, 0);

  util::FileOutputStream output_stream(fd, /*buffer_size=*/16);
  void* buffer = nullptr;
  ASSERT_THAT(output_stream.Next(&buffer), IsOk());
  EXPECT_THAT(output_stream.Close(), StatusIs(absl::StatusCode::kInternal));

  EXPECT_EQ(fcntl(fd, F_GETFD), -1);
  EXPECT_EQ(errno, EBADF);
}

TEST_F(FileOutputStreamTest, NextFailsIfDataIsNull) {
  std::string filename =
      absl::StrCat(internal::GetTestFileNamePrefix(), "_null_data.bin");
  ASSERT_THAT(internal::CreateTestFile(filename, ""), IsOk());
  absl::StatusOr<int> output_fd = OpenTestFileToWrite(filename);
  ASSERT_THAT(output_fd, IsOk());

  util::FileOutputStream output_stream(*output_fd, /*buffer_size=*/16);
  EXPECT_THAT(output_stream.Next(nullptr).status(),
              StatusIs(absl::StatusCode::kInvalidArgument));
  // Stream remains usable after rejecting a null data pointer.
  EXPECT_THAT(WriteToStream(&output_stream, "hello world"), IsOk());
  EXPECT_EQ(internal::ReadTestFile(filename), "hello world");
}

TEST_F(FileOutputStreamTest, PartialWriteShiftsRemainingBufferCorrectly) {
  int pipe_fds[2] = {-1, -1};
  ASSERT_EQ(pipe(pipe_fds), 0);
  int flags = fcntl(pipe_fds[1], F_GETFL, 0);
  ASSERT_NE(flags, -1);
  ASSERT_EQ(fcntl(pipe_fds[1], F_SETFL, flags | O_NONBLOCK), 0);

  // Use a buffer larger than a typical 64 KiB pipe buffer so a single
  // non-blocking write() only writes a prefix and exercises the buffer shift.
  constexpr int kBufferSize = 256 * 1024;
  std::string payload = subtle::Random::GetRandomBytes(kBufferSize + 1024);

  util::FileOutputStream output_stream(pipe_fds[1], kBufferSize);
  void* buffer = nullptr;
  ASSERT_THAT(output_stream.Next(&buffer), IsOk());
  std::memcpy(buffer, payload.data(), kBufferSize);

  // Next() triggers a non-blocking write of kBufferSize bytes into the pipe,
  // producing a partial write that shifts the unwritten suffix in buffer_.
  absl::StatusOr<int> next_result = output_stream.Next(&buffer);
  ASSERT_THAT(next_result, IsOk());
  int first_written = *next_result;
  ASSERT_GT(first_written, 0);
  int tail_to_write = std::min(first_written, 1024);
  std::memcpy(buffer, payload.data() + kBufferSize, tail_to_write);
  if (first_written > tail_to_write) {
    output_stream.BackUp(first_written - tail_to_write);
  }

  // Restore blocking mode on the write end and drain the read end concurrently
  // while Close() flushes the shifted remainder.
  ASSERT_EQ(fcntl(pipe_fds[1], F_SETFL, flags), 0);
  std::string read_back;
  std::thread reader([&]() {
    char chunk[4096];
    while (true) {
      ssize_t n = read(pipe_fds[0], chunk, sizeof(chunk));
      if (n < 0 && errno == EINTR) continue;
      if (n <= 0) break;
      read_back.append(chunk, static_cast<size_t>(n));
    }
    close(pipe_fds[0]);
  });

  absl::Status close_status = output_stream.Close();
  reader.join();
  ASSERT_THAT(close_status, IsOk());
  EXPECT_EQ(read_back, payload.substr(0, kBufferSize + tail_to_write));
}

}  // namespace
}  // namespace tink
}  // namespace crypto
