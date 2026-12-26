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

#include "tink/util/file_input_stream.h"

#include <sys/types.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstddef>
#include <cstdint>

#include "absl/status/status.h"
#include "absl/types/span.h"
#include "tink/util/errors.h"
#include "tink/util/status.h"
#include "tink/util/statusor.h"

namespace crypto {
namespace tink {
namespace util {
namespace {

constexpr int kDefaultBufferSize = 128 * 1024;

// Attempts to read 'count' bytes of data from file descriptor fd
// to 'buf' while ignoring EINTR.
ssize_t read_ignoring_eintr(int fd, void* buf, size_t count) {
  ssize_t result;
  do {
    result = read(fd, buf, count);
  } while (result < 0 && errno == EINTR);
  return result;
}

}  // anonymous namespace

FileInputStream::FileInputStream(int file_descriptor, int buffer_size)
    : status_(absl::OkStatus()),
      fd_(file_descriptor),
      buffer_(buffer_size > 0 ? buffer_size : kDefaultBufferSize) {}

absl::StatusOr<int> FileInputStream::Next(const void** data) {
  if (data == nullptr) {
    return absl::Status(absl::StatusCode::kInvalidArgument,
                        "Data pointer must not be nullptr");
  }
  if (!status_.ok()) return status_;
  if (count_backedup_ > 0) {  // Return the backed-up bytes.
    buffer_offset_ = buffer_offset_ + (count_in_buffer_ - count_backedup_);
    count_in_buffer_ = count_backedup_;
    count_backedup_ = 0;
    *data = absl::MakeConstSpan(buffer_).subspan(buffer_offset_).data();
    position_ = position_ + count_in_buffer_;
    return count_in_buffer_;
  }
  // Read new bytes to buffer_.
  ssize_t read_result =
      read_ignoring_eintr(fd_, buffer_.data(), buffer_.size());
  if (read_result <= 0) {  // EOF or an I/O error.
    if (read_result == 0) {
      status_ = absl::Status(absl::StatusCode::kOutOfRange, "EOF");
    } else {
      status_ = ToStatusF(absl::StatusCode::kInternal, "I/O error: %d", errno);
    }
    return status_;
  }
  if (static_cast<size_t>(read_result) > buffer_.size()) {
    status_ =
        absl::Status(absl::StatusCode::kInternal,
                     "I/O error: read returned more bytes than requested");
    return status_;
  }
  buffer_offset_ = 0;
  count_backedup_ = 0;
  count_in_buffer_ = static_cast<int>(read_result);
  position_ = position_ + count_in_buffer_;
  *data = buffer_.data();
  return count_in_buffer_;
}

void FileInputStream::BackUp(int count) {
  if (!status_.ok() || count < 1 || count_backedup_ == count_in_buffer_) return;
  int actual_count = std::min(count, count_in_buffer_ - count_backedup_);
  count_backedup_ = count_backedup_ + actual_count;
  position_ = position_ - actual_count;
}

FileInputStream::~FileInputStream() {
  if (fd_ >= 0) {
    close(fd_);
  }
}

int64_t FileInputStream::Position() const { return position_; }

}  // namespace util
}  // namespace tink
}  // namespace crypto
