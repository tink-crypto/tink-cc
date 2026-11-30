// Copyright 2021 Google LLC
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
#ifndef TINK_AEAD_INTERNAL_AEAD_FROM_ZERO_COPY_H_
#define TINK_AEAD_INTERNAL_AEAD_FROM_ZERO_COPY_H_

#include <memory>
#include <string>
#include <utility>

#include "absl/memory/memory.h"
#include "absl/status/status.h"
#include "absl/strings/string_view.h"
#include "tink/aead.h"
#include "tink/aead/internal/zero_copy_aead.h"
#include "tink/rtti.h"
#include "tink/subtle/subtle_util.h"
#include "tink/util/status.h"
#include "tink/util/statusor.h"

namespace crypto {
namespace tink {
namespace internal {

// Aead cipher form a zero-copy one. Given a zero-copy AEAD implementation e.g.,
// FooAeadZeroCopy, one can simply have:
//
// std::unique_ptr<Aead> aead =
//   std::make_unique<AeadFromZeroCopy>(std::move(zero_copy_aead));
//
// This can also be used as a base class to provide an `Aead` interface; in that
// case, do _not_ implement encryption and decryption in the subclass, but in a
// separate `ZeroCopyAead`-derived class that is to be passed to the inherited
// constructor.
class AeadFromZeroCopy : public Aead {
 public:
  explicit AeadFromZeroCopy(std::unique_ptr<ZeroCopyAead> aead)
      : aead_(std::move(aead)) {}

  absl::StatusOr<std::string> Encrypt(
      absl::string_view plaintext,
      absl::string_view associated_data) const override;

  absl::StatusOr<std::string> Decrypt(
      absl::string_view ciphertext,
      absl::string_view associated_data) const override;

  friend const ZeroCopyAead* MaybeZeroCopyFromAead(const Aead& aead);

 private:
  TINK_INTERNAL_RTTI_ADD_METHODS_DERIVED(Aead);
  TINK_INTERNAL_RTTI_SET_TYPE_ID(73);

  const std::unique_ptr<ZeroCopyAead> aead_;
};

// Returns the underlying zero-copy AEAD for a given AEAD, or nullptr if there
// is none due to the AEAD not being an `AeadFromZeroCopy` .This allows
// callers to encrypt directly into a preallocated buffer.
const ZeroCopyAead* MaybeZeroCopyFromAead(const Aead& aead);

}  // namespace internal
}  // namespace tink
}  // namespace crypto

#endif  // TINK_AEAD_INTERNAL_AEAD_FROM_ZERO_COPY_H_
