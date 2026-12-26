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
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <ios>
#include <memory>
#include <ostream>
#include <utility>

#include "absl/status/status.h"
#include "absl/types/span.h"
#include "tink/output_stream.h"
#include "tink/util/errors.h"
#include "tink/util/status.h"
#include "tink/util/statusor.h"

namespace crypto {
namespace tink {
namespace util {

OstreamOutputStream::OstreamOutputStream(std::unique_ptr<std::ostream> output,
                                         int buffer_size) :
    buffer_size_(buffer_size > 0 ? buffer_size : 128 * 1024) {  // 128 KB
  output_ = std::move(output);
  count_in_buffer_ = 0;
  count_backedup_ = 0;
  position_ = 0;
  buffer_offset_ = 0;
  status_ = absl::OkStatus();
  if (output_ == nullptr || output_->rdbuf() == nullptr) {
    // All subsequent operations fail with this status, without dereferencing
    // `output_`.
    status_ = absl::InvalidArgumentError(
        "OstreamOutputStream requires a non-null ostream with a stream buffer");
  }
}

absl::StatusOr<int> OstreamOutputStream::Next(void** data) {
  if (data == nullptr) {
    return absl::Status(absl::StatusCode::kInvalidArgument,
                        "Data pointer must not be nullptr");
  }
  if (!status_.ok()) return status_;

  if (buffer_.empty()) {  // possible only at the first call to Next()
    buffer_.resize(buffer_size_);
    *data = buffer_.data();
    count_in_buffer_ = buffer_size_;
    position_ = buffer_size_;
    return buffer_size_;
  }

  // If some space was backed up, return it first.
  if (count_backedup_ > 0) {
    position_ = position_ + count_backedup_;
    buffer_offset_ = count_in_buffer_;
    count_in_buffer_ = count_in_buffer_ + count_backedup_;
    int backedup = count_backedup_;
    count_backedup_ = 0;
    *data = absl::MakeSpan(buffer_).subspan(buffer_offset_).data();
    return backedup;
  }

  // No space was backed up, so count_in_buffer_ == buffer_size_ holds here.
  // Write the data from the buffer, and return available space in buffer_.
  // The available space might not span the entire buffer_, as writing
  // may succeed only for a prefix of buffer_ -- in this case the data still
  // to be written is shifted in buffer_ and the remaining space is returned.
  std::streamsize write_result = output_->rdbuf()->sputn(
      reinterpret_cast<char*>(buffer_.data()), buffer_.size());
  if (write_result <= 0) {  // No data written or an I/O error occurred.
    status_ = absl::Status(absl::StatusCode::kInternal, "I/O error upon write");
    return status_;
  }
  if (static_cast<size_t>(write_result) > buffer_.size()) {
    status_ =
        absl::Status(absl::StatusCode::kInternal,
                     "I/O error: write returned more bytes than requested");
    return status_;
  }
  // Some data was written, so we can return some portion of buffer_.
  const int written = static_cast<int>(write_result);
  position_ = position_ + written;
  count_in_buffer_ = buffer_size_;
  count_backedup_ = 0;
  buffer_offset_ = buffer_size_ - written;
  absl::Span<uint8_t> buffer_span = absl::MakeSpan(buffer_);
  *data = buffer_span.subspan(buffer_offset_).data();
  if (written < buffer_size_) {
    // Only part of the data was written, shift the remaining data to the front
    // of buffer_. `std::copy` is well-defined here because the destination
    // begins before the source range.
    absl::Span<const uint8_t> remaining =
        buffer_span.subspan(written, buffer_offset_);
    std::copy(remaining.begin(), remaining.end(), buffer_span.begin());
  }
  return written;
}

void OstreamOutputStream::BackUp(int count) {
  if (!status_.ok() || count < 1 || count_in_buffer_ == 0) return;
  int curr_buffer_size = buffer_size_ - buffer_offset_;
  int actual_count = std::min(count, curr_buffer_size - count_backedup_);
  count_backedup_ += actual_count;
  count_in_buffer_ -= actual_count;
  position_ -= actual_count;
}

OstreamOutputStream::~OstreamOutputStream() {
  Close().IgnoreError();
}

absl::Status OstreamOutputStream::Close() {
  if (!status_.ok()) return status_;
  if (count_in_buffer_ > 0) {
    if (!output_->good()) {
      status_ =
          absl::Status(absl::StatusCode::kInternal, "I/O error upon write");
      return status_;
    }
    // Try to write the remaining bytes, handling partial writes cleanly.
    absl::Span<const uint8_t> remaining =
        absl::MakeConstSpan(buffer_).subspan(0, count_in_buffer_);
    while (!remaining.empty()) {
      std::streamsize write_result = output_->rdbuf()->sputn(
          reinterpret_cast<const char*>(remaining.data()), remaining.size());
      if (write_result <= 0) {  // No progress or an I/O error occurred.
        status_ =
            absl::Status(absl::StatusCode::kInternal, "I/O error upon write");
        return status_;
      }
      if (static_cast<size_t>(write_result) > remaining.size()) {
        status_ =
            absl::Status(absl::StatusCode::kInternal,
                         "I/O error: write returned more bytes than requested");
        return status_;
      }
      remaining.remove_prefix(static_cast<size_t>(write_result));
    }
  }
  output_->flush();
  if (!output_->good()) {
    status_ = ToStatusF(absl::StatusCode::kInternal,
                        "I/O error upon flushing: %d", errno);
    return status_;
  }
  status_ =
      absl::Status(absl::StatusCode::kFailedPrecondition, "Stream closed");
  return absl::OkStatus();
}

int64_t OstreamOutputStream::Position() const {
  return position_;
}

}  // namespace util
}  // namespace tink
}  // namespace crypto
