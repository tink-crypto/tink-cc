// Copyright 2017 Google Inc.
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

#include "tink/aead/aead_wrapper.h"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <utility>

#include "absl/algorithm/container.h"
#include "absl/status/status.h"
#include "absl/status/statusor.h"
#include "absl/strings/string_view.h"
#include "absl/types/span.h"
#include "tink/aead.h"
#include "tink/aead/internal/aead_from_zero_copy.h"
#include "tink/aead/internal/full_aead.h"
#include "tink/aead/internal/zero_copy_aead.h"
#include "tink/crypto_format.h"
#include "tink/internal/monitoring.h"
#include "tink/internal/monitoring_util.h"
#include "tink/internal/primitive_set.h"
#include "tink/internal/registry_impl.h"
#include "tink/internal/util.h"
#include "tink/subtle/subtle_util.h"

namespace crypto {
namespace tink {
namespace {

constexpr absl::string_view kPrimitive = "aead";
constexpr absl::string_view kEncryptApi = "encrypt";
constexpr absl::string_view kDecryptApi = "decrypt";

absl::Status Validate(internal::PrimitiveSet<Aead>* aead_set) {
  if (aead_set == nullptr) {
    return absl::Status(absl::StatusCode::kInternal,
                        "aead_set must be non-NULL");
  }
  for (const auto& entry : aead_set->get_all()) {
    if (!entry->has_primitive() && !entry->has_full_primitive()) {
      return absl::Status(
          absl::StatusCode::kInvalidArgument,
          "aead_set contains an entry without a primitive or full_primitive");
    }
  }
  if (aead_set->get_primary() == nullptr) {
    return absl::Status(absl::StatusCode::kInvalidArgument,
                        "aead_set has no primary");
  }
  return absl::OkStatus();
}

// The actual wrapper.
class AeadSetWrapper : public Aead {
 public:
  explicit AeadSetWrapper(
      std::unique_ptr<internal::PrimitiveSet<Aead>> aead_set,
      std::unique_ptr<internal::MonitoringClient> monitoring_encryption_client =
          nullptr,
      std::unique_ptr<internal::MonitoringClient> monitoring_decryption_client =
          nullptr)
      : aead_set_(std::move(aead_set)),
        monitoring_encryption_client_(std::move(monitoring_encryption_client)),
        monitoring_decryption_client_(std::move(monitoring_decryption_client)) {
  }

  absl::StatusOr<std::string> Encrypt(
      absl::string_view plaintext,
      absl::string_view associated_data) const override;

  absl::StatusOr<std::string> Decrypt(
      absl::string_view ciphertext,
      absl::string_view associated_data) const override;

  ~AeadSetWrapper() override = default;

 private:
  std::unique_ptr<internal::PrimitiveSet<Aead>> aead_set_;
  std::unique_ptr<internal::MonitoringClient> monitoring_encryption_client_;
  std::unique_ptr<internal::MonitoringClient> monitoring_decryption_client_;
};

const Aead& GetFullPrimitive(
    const internal::PrimitiveSet<Aead>::Entry<Aead>& aead_entry,
    std::optional<internal::FullAead>* full_aead_storage) {
  if (aead_entry.has_full_primitive()) {
    return aead_entry.get_full_primitive();
  }
  if (aead_entry.get_identifier().empty()) {
    return aead_entry.get_primitive();
  }
  return full_aead_storage->emplace(&aead_entry.get_primitive(),
                                    aead_entry.get_identifier());
}

absl::StatusOr<std::string> AeadSetWrapper::Encrypt(
    absl::string_view plaintext, absl::string_view associated_data) const {
  associated_data = internal::EnsureStringNonNull(associated_data);
  const internal::PrimitiveSet<Aead>::Entry<Aead>* primary =
      aead_set_->get_primary();

  if (!primary->has_full_primitive()) {
    if (const internal::ZeroCopyAead* zero_copy_primitive =
            internal::MaybeZeroCopyFromAead(primary->get_primitive());
        zero_copy_primitive != nullptr) {
      const std::string& output_prefix = primary->get_identifier();
      const size_t prefix_size = output_prefix.size();
      const int64_t max_raw_ciphertext_size =
          zero_copy_primitive->MaxEncryptionSize(plaintext.size());
      std::string ciphertext;
      subtle::ResizeStringUninitialized(&ciphertext,
                                        prefix_size + max_raw_ciphertext_size);
      absl::c_copy(output_prefix, ciphertext.begin());
      absl::StatusOr<int64_t> raw_ciphertext_size =
          zero_copy_primitive->Encrypt(
              plaintext, associated_data,
              absl::MakeSpan(ciphertext).subspan(prefix_size));
      if (!raw_ciphertext_size.ok()) {
        if (monitoring_encryption_client_ != nullptr) {
          monitoring_encryption_client_->LogFailure();
        }
        return raw_ciphertext_size.status();
      }
      ciphertext.resize(prefix_size + *raw_ciphertext_size);
      if (monitoring_encryption_client_ != nullptr) {
        monitoring_encryption_client_->Log(primary->get_key_id(),
                                           plaintext.size());
      }
      return ciphertext;
    }
  }

  std::optional<internal::FullAead> full_aead_storage;
  const Aead& encrypt_primitive =
      GetFullPrimitive(*primary, &full_aead_storage);
  absl::StatusOr<std::string> ciphertext =
      encrypt_primitive.Encrypt(plaintext, associated_data);
  if (!ciphertext.ok()) {
    if (monitoring_encryption_client_ != nullptr) {
      monitoring_encryption_client_->LogFailure();
    }
    return ciphertext.status();
  }
  if (monitoring_encryption_client_ != nullptr) {
    monitoring_encryption_client_->Log(primary->get_key_id(), plaintext.size());
  }
  return ciphertext;
}

absl::StatusOr<std::string> AeadSetWrapper::Decrypt(
    absl::string_view ciphertext, absl::string_view associated_data) const {
  // BoringSSL expects a non-null pointer for plaintext and associated_data,
  // regardless of whether the size is 0.
  associated_data = internal::EnsureStringNonNull(associated_data);

  if (ciphertext.length() > CryptoFormat::kNonRawPrefixSize) {
    absl::string_view key_id =
        ciphertext.substr(0, CryptoFormat::kNonRawPrefixSize);
    absl::StatusOr<const internal::PrimitiveSet<Aead>::Primitives*> primitives =
        aead_set_->get_primitives(key_id);
    if (primitives.ok()) {
      for (const std::unique_ptr<internal::PrimitiveSet<Aead>::Entry<Aead>>&
               aead_entry : **primitives) {
        std::optional<internal::FullAead> full_aead_storage;
        const Aead& decrypt_primitive =
            GetFullPrimitive(*aead_entry, &full_aead_storage);
        absl::StatusOr<std::string> plaintext =
            decrypt_primitive.Decrypt(ciphertext, associated_data);
        if (plaintext.ok()) {
          if (monitoring_decryption_client_ != nullptr) {
            monitoring_decryption_client_->Log(aead_entry->get_key_id(),
                                               ciphertext.size());
          }
          return plaintext;
        }
      }
    }
  }

  // No matching key succeeded with decryption, try all RAW keys.
  absl::StatusOr<const internal::PrimitiveSet<Aead>::Primitives*>
      raw_primitives = aead_set_->get_raw_primitives();
  if (raw_primitives.ok()) {
    for (const std::unique_ptr<internal::PrimitiveSet<Aead>::Entry<Aead>>&
             aead_entry : **raw_primitives) {
      std::optional<internal::FullAead> full_aead_storage;
      const Aead& decrypt_primitive =
          GetFullPrimitive(*aead_entry, &full_aead_storage);
      absl::StatusOr<std::string> plaintext =
          decrypt_primitive.Decrypt(ciphertext, associated_data);
      if (plaintext.ok()) {
        if (monitoring_decryption_client_ != nullptr) {
          monitoring_decryption_client_->Log(aead_entry->get_key_id(),
                                             ciphertext.size());
        }
        return plaintext;
      }
    }
  }
  if (monitoring_decryption_client_ != nullptr) {
    monitoring_decryption_client_->LogFailure();
  }
  return absl::Status(absl::StatusCode::kInvalidArgument, "decryption failed");
}

}  // namespace

absl::StatusOr<std::unique_ptr<Aead>> AeadWrapper::Wrap(
    std::unique_ptr<internal::PrimitiveSet<Aead>> aead_set) const {
  absl::Status status = Validate(aead_set.get());
  if (!status.ok()) {
    return status;
  }

  internal::MonitoringClientFactory* const monitoring_factory =
      internal::RegistryImpl::GlobalInstance().GetMonitoringClientFactory();

  // Monitoring is not enabled. Create a wrapper without monitoring clients.
  if (monitoring_factory == nullptr) {
    return {std::make_unique<AeadSetWrapper>(std::move(aead_set))};
  }

  absl::StatusOr<internal::MonitoringKeySetInfo> keyset_info =
      internal::MonitoringKeySetInfoFromPrimitiveSet(*aead_set);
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

  return {std::make_unique<AeadSetWrapper>(
      std::move(aead_set), *std::move(monitoring_encryption_client),
      *std::move(monitoring_decryption_client))};
}

}  // namespace tink
}  // namespace crypto
