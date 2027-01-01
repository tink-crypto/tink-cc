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

#include "tink/util/file_random_access_stream.h"

#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <limits>

#include "absl/status/status.h"
#include "absl/status/statusor.h"
#include "tink/random_access_stream.h"
#include "tink/util/buffer.h"
#include "tink/util/errors.h"
#include "tink/util/status.h"
#include "tink/util/statusor.h"

namespace crypto {
namespace tink {
namespace util {
namespace {

// Attempts to read up to `count` bytes from file descriptor `fd` at `offset`
// into `buf` while retrying on EINTR.
ssize_t pread_ignoring_eintr(int fd, void* buf, size_t count, off_t offset) {
  ssize_t result;
  do {
    result = pread(fd, buf, count, offset);
  } while (result < 0 && errno == EINTR);
  return result;
}

}  // namespace

FileRandomAccessStream::FileRandomAccessStream(int file_descriptor) {
  fd_ = file_descriptor;
}

absl::Status FileRandomAccessStream::PRead(int64_t position, int count,
                                           Buffer* dest_buffer) {
  if (dest_buffer == nullptr) {
    return absl::Status(absl::StatusCode::kInvalidArgument,
                        "dest_buffer must be non-null");
  }
  if (count <= 0) {
    return absl::Status(absl::StatusCode::kInvalidArgument,
                        "count must be positive");
  }
  if (count > dest_buffer->allocated_size()) {
    return absl::Status(absl::StatusCode::kInvalidArgument, "buffer too small");
  }
  if (position < 0) {
    return absl::Status(absl::StatusCode::kInvalidArgument,
                        "position cannot be negative");
  }
  if (position > std::numeric_limits<off_t>::max()) {
    return absl::Status(absl::StatusCode::kInvalidArgument,
                        "position exceeds maximum supported file offset");
  }
  absl::Status status = dest_buffer->set_size(count);
  if (!status.ok()) return status;
  ssize_t read_count = pread_ignoring_eintr(fd_, dest_buffer->get_mem_block(),
                                            static_cast<size_t>(count),
                                            static_cast<off_t>(position));
  if (read_count == 0) {
    dest_buffer->set_size(0).IgnoreError();
    return absl::Status(absl::StatusCode::kOutOfRange, "EOF");
  }
  if (read_count < 0) {
    dest_buffer->set_size(0).IgnoreError();
    return ToStatusF(absl::StatusCode::kUnknown, "I/O error: %d", errno);
  }
  if (read_count > count) {
    dest_buffer->set_size(0).IgnoreError();
    return absl::Status(absl::StatusCode::kInternal,
                        "I/O error: pread returned more bytes than requested");
  }
  status = dest_buffer->set_size(static_cast<int>(read_count));
  if (!status.ok()) return status;
  return absl::OkStatus();
}

FileRandomAccessStream::~FileRandomAccessStream() {
  if (fd_ >= 0) {
    close(fd_);
  }
}

absl::StatusOr<int64_t> FileRandomAccessStream::size() {
  struct stat s;
  if (fstat(fd_, &s) == -1) {
    return absl::Status(absl::StatusCode::kUnavailable, "size unavailable");
  } else {
    return s.st_size;
  }
}

}  // namespace util
}  // namespace tink
}  // namespace crypto
