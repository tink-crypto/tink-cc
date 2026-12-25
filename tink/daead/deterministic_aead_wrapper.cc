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

#include "tink/daead/deterministic_aead_wrapper.h"

#include <memory>
#include <optional>
#include <string>
#include <utility>

#include "absl/base/attributes.h"
#include "absl/memory/memory.h"
#include "absl/status/status.h"
#include "absl/status/statusor.h"
#include "absl/strings/string_view.h"
#include "tink/crypto_format.h"
#include "tink/daead/internal/full_deterministic_aead_adapter.h"
#include "tink/deterministic_aead.h"
#include "tink/internal/monitoring.h"
#include "tink/internal/monitoring_util.h"
#include "tink/internal/primitive_set.h"
#include "tink/internal/registry_impl.h"
#include "tink/internal/util.h"

namespace crypto {
namespace tink {

namespace {

constexpr absl::string_view kPrimitive = "daead";
constexpr absl::string_view kEncryptApi = "encrypt";
constexpr absl::string_view kDecryptApi = "decrypt";

absl::Status Validate(internal::PrimitiveSet<DeterministicAead>* daead_set) {
  if (daead_set == nullptr) {
    return absl::Status(absl::StatusCode::kInternal,
                        "daead_set must be non-NULL");
  }
  for (const auto& entry : daead_set->get_all()) {
    if (!entry->has_primitive() && !entry->has_full_primitive()) {
      return absl::Status(
          absl::StatusCode::kInvalidArgument,
          "daead_set contains an entry without a primitive or full_primitive");
    }
  }
  if (daead_set->get_primary() == nullptr) {
    return absl::Status(absl::StatusCode::kInvalidArgument,
                        "daead_set has no primary");
  }
  return absl::OkStatus();
}

class  DeterministicAeadSetWrapper : public DeterministicAead {
 public:
  explicit DeterministicAeadSetWrapper(
      std::unique_ptr<internal::PrimitiveSet<DeterministicAead>> daead_set,
      std::unique_ptr<internal::MonitoringClient> monitoring_encryption_client =
          nullptr,
      std::unique_ptr<internal::MonitoringClient> monitoring_decryption_client =
          nullptr)
      : daead_set_(std::move(daead_set)),
        monitoring_encryption_client_(std::move(monitoring_encryption_client)),
        monitoring_decryption_client_(std::move(monitoring_decryption_client)) {
  }

  absl::StatusOr<std::string> EncryptDeterministically(
      absl::string_view plaintext,
      absl::string_view associated_data) const override;

  absl::StatusOr<std::string> DecryptDeterministically(
      absl::string_view ciphertext,
      absl::string_view associated_data) const override;

  ~DeterministicAeadSetWrapper() override = default;

 private:
  std::unique_ptr<internal::PrimitiveSet<DeterministicAead>> daead_set_;
  std::unique_ptr<internal::MonitoringClient> monitoring_encryption_client_;
  std::unique_ptr<internal::MonitoringClient> monitoring_decryption_client_;
};

// Returns the full primitive for `daead_entry`, constructing a
// `FullDeterministicAeadAdapter` in `full_daead_storage` if needed. The
// returned reference may refer to `daead_entry` or `full_daead_storage`, which
// must both outlive it.
const DeterministicAead& GetFullPrimitive(
    const internal::PrimitiveSet<DeterministicAead>::Entry<DeterministicAead>&
        daead_entry ABSL_ATTRIBUTE_LIFETIME_BOUND,
    std::optional<internal::FullDeterministicAeadAdapter>& full_daead_storage
        ABSL_ATTRIBUTE_LIFETIME_BOUND) {
  if (daead_entry.has_full_primitive()) {
    return daead_entry.get_full_primitive();
  }
  if (daead_entry.get_identifier().empty()) {
    return daead_entry.get_primitive();
  }
  return full_daead_storage.emplace(&daead_entry.get_primitive(),
                                    daead_entry.get_identifier());
}

absl::StatusOr<std::string>
DeterministicAeadSetWrapper::EncryptDeterministically(
    absl::string_view plaintext, absl::string_view associated_data) const {
  // BoringSSL expects a non-null pointer for plaintext and associated_data,
  // regardless of whether the size is 0.
  plaintext = internal::EnsureStringNonNull(plaintext);
  associated_data = internal::EnsureStringNonNull(associated_data);

  auto* primary = daead_set_->get_primary();
  std::optional<internal::FullDeterministicAeadAdapter> full_daead_storage;
  const DeterministicAead& encrypt_primitive =
      GetFullPrimitive(*primary, full_daead_storage);

  absl::StatusOr<std::string> encrypt_result =
      encrypt_primitive.EncryptDeterministically(plaintext, associated_data);
  if (!encrypt_result.ok()) {
    if (monitoring_encryption_client_ != nullptr) {
      monitoring_encryption_client_->LogFailure();
    }
    return encrypt_result.status();
  }
  if (monitoring_encryption_client_ != nullptr) {
    monitoring_encryption_client_->Log(primary->get_key_id(), plaintext.size());
  }
  return encrypt_result;
}

absl::StatusOr<std::string>
DeterministicAeadSetWrapper::DecryptDeterministically(
    absl::string_view ciphertext, absl::string_view associated_data) const {
  // BoringSSL expects a non-null pointer for ciphertext and associated_data,
  // regardless of whether the size is 0.
  ciphertext = internal::EnsureStringNonNull(ciphertext);
  associated_data = internal::EnsureStringNonNull(associated_data);

  if (ciphertext.length() > CryptoFormat::kNonRawPrefixSize) {
    absl::string_view key_id =
        ciphertext.substr(0, CryptoFormat::kNonRawPrefixSize);
    auto primitives_result = daead_set_->get_primitives(key_id);
    if (primitives_result.ok()) {
      for (const auto& daead_entry : *(primitives_result.value())) {
        std::optional<internal::FullDeterministicAeadAdapter>
            full_daead_storage;
        const DeterministicAead& decrypt_primitive =
            GetFullPrimitive(*daead_entry, full_daead_storage);

        auto decrypt_result = decrypt_primitive.DecryptDeterministically(
            ciphertext, associated_data);
        if (decrypt_result.ok()) {
          if (monitoring_decryption_client_ != nullptr) {
            monitoring_decryption_client_->Log(daead_entry->get_key_id(),
                                               ciphertext.size());
          }
          return std::move(decrypt_result.value());
        }
      }
    }
  }

  // No matching key succeeded with decryption, try all RAW keys.
  auto raw_primitives_result = daead_set_->get_raw_primitives();
  if (raw_primitives_result.ok()) {
    for (const auto& daead_entry : *(raw_primitives_result.value())) {
      std::optional<internal::FullDeterministicAeadAdapter> full_daead_storage;
      const DeterministicAead& decrypt_primitive =
          GetFullPrimitive(*daead_entry, full_daead_storage);
      auto decrypt_result = decrypt_primitive.DecryptDeterministically(
          ciphertext, associated_data);
      if (decrypt_result.ok()) {
        if (monitoring_decryption_client_ != nullptr) {
          monitoring_decryption_client_->Log(daead_entry->get_key_id(),
                                             ciphertext.size());
        }
        return std::move(decrypt_result.value());
      }
    }
  }
  if (monitoring_decryption_client_ != nullptr) {
    monitoring_decryption_client_->LogFailure();
  }
  return absl::Status(absl::StatusCode::kInvalidArgument, "decryption failed");
}

}  // anonymous namespace

absl::StatusOr<std::unique_ptr<DeterministicAead>>
DeterministicAeadWrapper::Wrap(
    std::unique_ptr<internal::PrimitiveSet<DeterministicAead>>
        primitive_set) const {
  absl::Status status = Validate(primitive_set.get());
  if (!status.ok()) return status;

  internal::MonitoringClientFactory* const monitoring_factory =
      internal::RegistryImpl::GlobalInstance().GetMonitoringClientFactory();

  // Monitoring is not enabled. Create a wrapper without monitoring clients.
  if (monitoring_factory == nullptr) {
    return {std::make_unique<DeterministicAeadSetWrapper>(
        std::move(primitive_set))};
  }

  absl::StatusOr<internal::MonitoringKeySetInfo> keyset_info =
      internal::MonitoringKeySetInfoFromPrimitiveSet(*primitive_set);
  if (!keyset_info.ok()) {
    return keyset_info.status();
  }

  absl::StatusOr<std::unique_ptr<internal::MonitoringClient>>
      monitoring_encryption_client = monitoring_factory->New(
          internal::MonitoringContext(kPrimitive, kEncryptApi, *keyset_info));
  if (!monitoring_encryption_client.ok()) {
    return monitoring_encryption_client.status();
  }

  absl::StatusOr<std::unique_ptr<internal::MonitoringClient>>
      monitoring_decryption_client = monitoring_factory->New(
          internal::MonitoringContext(kPrimitive, kDecryptApi, *keyset_info));
  if (!monitoring_decryption_client.ok()) {
    return monitoring_decryption_client.status();
  }

  return {std::make_unique<DeterministicAeadSetWrapper>(
      std::move(primitive_set), *std::move(monitoring_encryption_client),
      *std::move(monitoring_decryption_client))};
}

}  // namespace tink
}  // namespace crypto
