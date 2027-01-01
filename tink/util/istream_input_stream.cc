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

#include "tink/util/istream_input_stream.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <ios>
#include <istream>
#include <memory>
#include <utility>

#include "absl/status/status.h"
#include "absl/types/span.h"
#include "tink/util/status.h"
#include "tink/util/statusor.h"

namespace crypto {
namespace tink {
namespace util {

IstreamInputStream::IstreamInputStream(std::unique_ptr<std::istream> input,
                                       int buffer_size) :
    buffer_size_(buffer_size > 0 ? buffer_size : 128 * 1024) {  // 128 KB
  input_ = std::move(input);
  count_in_buffer_ = 0;
  count_backedup_ = 0;
  position_ = 0;
  buffer_offset_ = 0;
  status_ = absl::OkStatus();
  if (input_ == nullptr || input_->rdbuf() == nullptr) {
    // All subsequent operations fail with this status, without dereferencing
    // `input_`.
    status_ = absl::InvalidArgumentError(
        "IstreamInputStream requires a non-null istream with a stream buffer");
    return;
  }
  buffer_.resize(buffer_size_);
}

absl::StatusOr<int> IstreamInputStream::Next(const void** data) {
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
  input_->read(reinterpret_cast<char*>(buffer_.data()), buffer_.size());
  std::streamsize count_read = input_->gcount();
  if (count_read < 0 || static_cast<size_t>(count_read) > buffer_.size()) {
    status_ = absl::Status(absl::StatusCode::kInternal,
                           "I/O error: unexpected read count");
    return status_;
  }
  if (count_read == 0) {  // Could not read bytes, EOF or an I/O error.
    if (input_->good()) {
      *data = buffer_.data();
      return 0;  // No bytes could be read.
    }
    // If !good(), distinguish EOF from other failures.
    if (input_->eof()) {
      status_ = absl::Status(absl::StatusCode::kOutOfRange, "EOF");
    } else {
      status_ = absl::Status(absl::StatusCode::kInternal,
                             "I/O error: failed to read from input stream");
    }
    return status_;
  }
  buffer_offset_ = 0;
  count_backedup_ = 0;
  count_in_buffer_ = static_cast<int>(count_read);
  position_ = position_ + count_in_buffer_;
  *data = buffer_.data();
  return count_in_buffer_;
}

void IstreamInputStream::BackUp(int count) {
  if (!status_.ok() || count < 1 || count_backedup_ == count_in_buffer_) return;
  int actual_count = std::min(count, count_in_buffer_ - count_backedup_);
  count_backedup_ = count_backedup_ + actual_count;
  position_ = position_ - actual_count;
}

IstreamInputStream::~IstreamInputStream() = default;

int64_t IstreamInputStream::Position() const {
  return position_;
}

}  // namespace util
}  // namespace tink
}  // namespace crypto
