// Copyright 2020 Google LLC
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

#include "tink/aead/cord_aead_wrapper.h"

#include <memory>
#include <optional>
#include <string>
#include <utility>

#include "absl/base/attributes.h"
#include "absl/status/status.h"
#include "absl/status/statusor.h"
#include "absl/strings/cord.h"
#include "tink/aead/cord_aead.h"
#include "tink/aead/internal/full_cord_aead_adapter.h"
#include "tink/crypto_format.h"
#include "tink/internal/primitive_set.h"

namespace crypto {
namespace tink {

namespace {

absl::Status Validate(internal::PrimitiveSet<CordAead>* aead_set) {
  if (aead_set == nullptr) {
    return absl::Status(absl::StatusCode::kInternal,
                        "aead_set must be non-NULL");
  }
  if (aead_set->get_primary() == nullptr) {
    return absl::Status(absl::StatusCode::kInvalidArgument,
                        "aead_set has no primary");
  }
  for (const auto* entry : aead_set->get_all()) {
    if (!entry->has_primitive() && !entry->has_full_primitive()) {
      return absl::Status(
          absl::StatusCode::kInvalidArgument,
          "aead_set contains an entry without a primitive or full_primitive");
    }
  }
  return absl::OkStatus();
}

// Returns the full primitive for `aead_entry`, constructing a
// `FullCordAeadAdapter` in `full_aead_storage` if needed. The returned
// reference may refer to `aead_entry` or `full_aead_storage`, which must both
// outlive it.
const CordAead& GetFullPrimitive(
    const internal::PrimitiveSet<CordAead>::Entry<CordAead>& aead_entry
        ABSL_ATTRIBUTE_LIFETIME_BOUND,
    std::optional<internal::FullCordAeadAdapter>& full_aead_storage
        ABSL_ATTRIBUTE_LIFETIME_BOUND) {
  if (aead_entry.has_full_primitive()) {
    return aead_entry.get_full_primitive();
  }
  if (aead_entry.get_identifier().empty()) {
    return aead_entry.get_primitive();
  }
  return full_aead_storage.emplace(&aead_entry.get_primitive(),
                                   aead_entry.get_identifier());
}

class CordAeadSetWrapper : public CordAead {
 public:
  explicit CordAeadSetWrapper(
      std::unique_ptr<internal::PrimitiveSet<CordAead>> aead_set)
      : aead_set_(std::move(aead_set)) {}

  absl::StatusOr<absl::Cord> Encrypt(absl::Cord plaintext,
                                     absl::Cord associated_data) const override;

  absl::StatusOr<absl::Cord> Decrypt(absl::Cord ciphertext,
                                     absl::Cord associated_data) const override;

  ~CordAeadSetWrapper() override = default;

 private:
  std::unique_ptr<internal::PrimitiveSet<CordAead>> aead_set_;
};

absl::StatusOr<absl::Cord> CordAeadSetWrapper::Encrypt(
    absl::Cord plaintext, absl::Cord associated_data) const {
  const internal::PrimitiveSet<CordAead>::Entry<CordAead>* primary =
      aead_set_->get_primary();
  std::optional<internal::FullCordAeadAdapter> full_aead_storage;
  return GetFullPrimitive(*primary, full_aead_storage)
      .Encrypt(std::move(plaintext), std::move(associated_data));
}

absl::StatusOr<absl::Cord> CordAeadSetWrapper::Decrypt(
    absl::Cord ciphertext, absl::Cord associated_data) const {
  if (ciphertext.size() > CryptoFormat::kNonRawPrefixSize) {
    std::string key_id =
        std::string(ciphertext.Subcord(0, CryptoFormat::kNonRawPrefixSize));
    if (absl::StatusOr<const internal::PrimitiveSet<CordAead>::Primitives*>
            primitives = aead_set_->get_primitives(key_id);
        primitives.ok()) {
      for (const auto& aead_entry : **primitives) {
        std::optional<internal::FullCordAeadAdapter> full_aead_storage;
        if (absl::StatusOr<absl::Cord> plaintext =
                GetFullPrimitive(*aead_entry, full_aead_storage)
                    .Decrypt(ciphertext, associated_data);
            plaintext.ok()) {
          return plaintext;
        }
      }
    }
  }

  // No matching key succeeded with decryption, try all RAW keys.
  if (absl::StatusOr<const internal::PrimitiveSet<CordAead>::Primitives*>
          raw_primitives = aead_set_->get_raw_primitives();
      raw_primitives.ok()) {
    for (const auto& aead_entry : **raw_primitives) {
      std::optional<internal::FullCordAeadAdapter> full_aead_storage;
      if (absl::StatusOr<absl::Cord> plaintext =
              GetFullPrimitive(*aead_entry, full_aead_storage)
                  .Decrypt(ciphertext, associated_data);
          plaintext.ok()) {
        return plaintext;
      }
    }
  }
  return absl::Status(absl::StatusCode::kInvalidArgument, "decryption failed");
}
}  // anonymous namespace

absl::StatusOr<std::unique_ptr<CordAead>> CordAeadWrapper::Wrap(
    std::unique_ptr<internal::PrimitiveSet<CordAead>> aead_set) const {
  absl::Status status = Validate(aead_set.get());
  if (!status.ok()) return status;
  std::unique_ptr<CordAead> aead(new CordAeadSetWrapper(std::move(aead_set)));
  return std::move(aead);
}

}  // namespace tink
}  // namespace crypto
