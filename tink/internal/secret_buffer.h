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

#ifndef TINK_INTERNAL_SECRET_BUFFER_H_
#define TINK_INTERNAL_SECRET_BUFFER_H_

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <functional>
#include <limits>
#include <utility>

#include "absl/log/absl_check.h"
#include "absl/strings/string_view.h"
#include "absl/types/span.h"
#include "tink/internal/safe_stringops.h"
#include "tink/internal/sanitizing_allocator.h"

namespace crypto {
namespace tink {

class SecretData;

namespace internal {

// SecretBuffer stores data which can be mutated and should not be leaked in
// core dumps. Within Google, we achieve this by hooking into core dump
// collection. In OSS Tink, SecretBuffer overwrites the memory contents when the
// destructor is invoked.
class SecretBuffer {
 public:
  SecretBuffer() = default;
  SecretBuffer(const SecretBuffer& other) { *this = other; }
  SecretBuffer(SecretBuffer&& other) noexcept { *this = std::move(other); }
  SecretBuffer& operator=(const SecretBuffer& other) {
    if (this != &other) {
      if (other.size_ > 0) {
        reserve(other.size_);
        ::crypto::tink::internal::SafeMemCopy(data_, other.data_, other.size_);
      }
      if (other.size_ < size_) {
        // Zero discarded secret bytes and any trailing CRC32C slot left by
        // SecretData so stale material does not linger in live heap memory.
        ZeroBytes(data_ + other.size_,
                  (size_ - other.size_) + sizeof(uint32_t));
      }
      size_ = other.size_;
    }
    return *this;
  }
  SecretBuffer& operator=(SecretBuffer&& other) noexcept {
    if (this != &other) {
      clear();
      swap(other);
    }
    return *this;
  }

  explicit SecretBuffer(size_t size, uint8_t value = 0) {
    if (size > 0) {
      reserve(size);
      memset(data_, value, size);
      size_ = size;
    }
  }

  explicit SecretBuffer(absl::string_view in) {
    if (!in.empty()) {
      reserve(in.size());
      SafeMemCopy(data_, in.data(), in.size());
      size_ = in.size();
    }
  }

  explicit SecretBuffer(absl::Span<const uint8_t> in) {
    if (!in.empty()) {
      reserve(in.size());
      SafeMemCopy(data_, in.data(), in.size());
      size_ = in.size();
    }
  }

  ~SecretBuffer() {
    if (data_ != nullptr) {
      crypto::tink::util::internal::SanitizingAllocator<uint8_t>().deallocate(
          data_, buffer_size());
    }
  }

  uint8_t& operator[](size_t pos) {
    ABSL_CHECK(pos < size_) << "SecretBuffer::operator[] pos out of bounds";
    return data_[pos];
  }

  const uint8_t& operator[](size_t pos) const {
    ABSL_CHECK(pos < size_) << "SecretBuffer::operator[] pos out of bounds";
    return data_[pos];
  }

  uint8_t* data() { return data_; }
  const uint8_t* data() const { return data_; }

  absl::string_view AsStringView() const {
    return absl::string_view(reinterpret_cast<const char*>(data_), size());
  }

  size_t size() const { return size_; }
  bool empty() const { return size() == 0; }
  size_t capacity() const { return capacity_; }
  void clear() { SecretBuffer().swap(*this); }

  void resize(size_t size, uint8_t val = 0) {
    if (size > size_) {
      reserve(size);
      memset(data_ + size_, val, size - size_);
    } else if (size < size_) {
      // Zero discarded secret bytes and any trailing CRC32C slot so stale
      // material does not linger in live heap memory before deallocation.
      ZeroBytes(data_ + size, (size_ - size) + sizeof(uint32_t));
    }
    size_ = size;
  }

  void reserve(size_t new_cap) {
    if (new_cap <= capacity_) {
      return;
    }
    // Add 4 extra bytes to store the CRC32C of the data. This is going to be
    // populated in SecretData.
    ABSL_CHECK_LE(new_cap,
                  std::numeric_limits<size_t>::max() - sizeof(uint32_t))
        << "SecretBuffer::reserve new_cap out of bounds";
    uint8_t* new_data =
        crypto::tink::util::internal::SanitizingAllocator<uint8_t>().allocate(
            new_cap + sizeof(uint32_t));
    ABSL_CHECK(new_data != nullptr);
    if (data_ != nullptr) {
      if (size_ > 0) {
        ::crypto::tink::internal::SafeMemCopy(new_data, data_, size_);
      }
      crypto::tink::util::internal::SanitizingAllocator<uint8_t>().deallocate(
          data_, buffer_size());
    }
    data_ = new_data;
    capacity_ = new_cap;
  }

  void swap(SecretBuffer& other) noexcept {
    using std::swap;
    swap(data_, other.data_);
    swap(size_, other.size_);
    swap(capacity_, other.capacity_);
  }

  SecretBuffer& append(absl::Span<const uint8_t> other) {
    if (other.empty()) {
      return *this;
    }
    ABSL_CHECK_LE(other.size(), std::numeric_limits<size_t>::max() - size_)
        << "SecretBuffer::append size overflow";
    const uint8_t* src = other.data();
    // Detect spans aliasing this buffer's allocation so reallocation in
    // `reserve()` does not invalidate `src` (use-after-free).
    const bool is_aliased =
        data_ != nullptr && std::greater_equal<const uint8_t*>{}(src, data_) &&
        std::less<const uint8_t*>{}(src, data_ + buffer_size());
    if (is_aliased) {
      const size_t offset = static_cast<size_t>(src - data_);
      ABSL_CHECK(offset <= size_ && other.size() <= size_ - offset)
          << "SecretBuffer::append aliased span out of bounds";
      reserve(size_ + other.size());
      crypto::tink::internal::SafeMemMove(data_ + size_, data_ + offset,
                                          other.size());
    } else {
      reserve(size_ + other.size());
      crypto::tink::internal::SafeMemCopy(data_ + size_, src, other.size());
    }
    size_ += other.size();
    return *this;
  }

  SecretBuffer& append(absl::string_view other) {
    return append(absl::Span<const uint8_t>(
        reinterpret_cast<const uint8_t*>(other.data()), other.size()));
  }

  SecretBuffer substr(
      size_t pos, size_t count = std::numeric_limits<size_t>::max()) const& {
    ABSL_CHECK(pos <= size());
    count = std::min(count, size() - pos);
    return SecretBuffer(AsStringView().substr(pos, count));
  }

  SecretBuffer substr(size_t pos,
                      size_t count = std::numeric_limits<size_t>::max()) && {
    ABSL_CHECK(pos <= size());
    count = std::min(count, size() - pos);
    SecretBuffer result;
    result.swap(*this);
    if (pos != 0 && count > 0) {
      crypto::tink::internal::SafeMemMove(result.data(), result.data() + pos,
                                          count);
    }
    result.resize(count);
    return result;
  }

  bool operator==(const SecretBuffer& other) const {
    if (size() != other.size()) {
      return false;
    }
    if (empty()) {
      return true;
    }
    return SafeCryptoMemEquals(data(), other.data(), size());
  }

  bool operator!=(const SecretBuffer& other) const { return !(*this == other); }

 private:
  friend class ::crypto::tink::SecretData;

  static void ZeroBytes(uint8_t* ptr, size_t len) {
    volatile uint8_t* volatile_ptr = ptr;
    for (size_t i = 0; i < len; ++i) {
      volatile_ptr[i] = 0;
    }
  }

  size_t buffer_size() const { return capacity_ + sizeof(uint32_t); }

  // Pointer to a buffer of size `buffer_size()`.
  uint8_t* data_ = nullptr;
  size_t size_ = 0;
  size_t capacity_ = 0;
};

}  // namespace internal
}  // namespace tink
}  // namespace crypto

#endif  // TINK_INTERNAL_SECRET_BUFFER_H_
