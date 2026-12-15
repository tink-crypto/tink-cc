// Copyright 2022 Google LLC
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

#include "tink/mac/internal/chunked_mac_wrapper.h"

#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "absl/base/attributes.h"
#include "absl/status/status.h"
#include "absl/status/statusor.h"
#include "absl/strings/str_cat.h"
#include "absl/strings/string_view.h"
#include "tink/chunked_mac.h"
#include "tink/crypto_format.h"
#include "tink/internal/primitive_set.h"
#include "tink/internal/util.h"
#include "tink/mac/internal/full_chunked_mac_adapter.h"
#include "proto/tink.pb.h"

namespace crypto {
namespace tink {
namespace internal {
namespace {

using ::google::crypto::tink::OutputPrefixType;

class ChunkedMacComputationSetWrapper : public ChunkedMacComputation {
 public:
  explicit ChunkedMacComputationSetWrapper(
      std::unique_ptr<ChunkedMacComputation> computation,
      absl::string_view tag_prefix, OutputPrefixType output_prefix_type)
      : computation_(std::move(computation)),
        tag_prefix_(tag_prefix),
        output_prefix_type_(output_prefix_type) {}

  absl::Status Update(absl::string_view data) override;

  absl::StatusOr<std::string> ComputeMac() override;

 private:
  const std::unique_ptr<ChunkedMacComputation> computation_;
  const std::string tag_prefix_;
  const OutputPrefixType output_prefix_type_;
};

absl::Status ChunkedMacComputationSetWrapper::Update(absl::string_view data) {
  return computation_->Update(data);
}

absl::StatusOr<std::string> ChunkedMacComputationSetWrapper::ComputeMac() {
  if (output_prefix_type_ == OutputPrefixType::LEGACY) {
    absl::Status append_status = computation_->Update(std::string("\x00", 1));
    if (!append_status.ok()) return append_status;
  }
  absl::StatusOr<std::string> raw_tag = computation_->ComputeMac();
  if (!raw_tag.ok()) return raw_tag.status();
  return absl::StrCat(tag_prefix_, *raw_tag);
}

class ChunkedMacVerificationSetWrapper : public ChunkedMacVerification {
 public:
  explicit ChunkedMacVerificationSetWrapper(
      std::unique_ptr<std::vector<std::unique_ptr<ChunkedMacVerification>>>
          verifications)
      : verifications_(std::move(verifications)) {}

  absl::Status Update(absl::string_view data) override;

  absl::Status VerifyMac() override;

 private:
  const std::unique_ptr<std::vector<std::unique_ptr<ChunkedMacVerification>>>
      verifications_;
};

absl::Status ChunkedMacVerificationSetWrapper::Update(absl::string_view data) {
  absl::Status status =
      absl::Status(absl::StatusCode::kUnknown, "Update failed.");
  for (auto& verification : *verifications_) {
    absl::Status individual_update_status = verification->Update(data);
    if (individual_update_status.ok()) {
      // At least one update succeeded.
      status = absl::OkStatus();
    }
  }
  return status;
}

absl::Status ChunkedMacVerificationSetWrapper::VerifyMac() {
  for (auto& verification : *verifications_) {
    absl::Status status = verification->VerifyMac();
    if (status.ok()) {
      // One of the verifications succeeded.
      return status;
    }
  }
  return absl::Status(absl::StatusCode::kUnknown, "Verification failed.");
}

class ChunkedMacSetWrapper : public ChunkedMac {
 public:
  explicit ChunkedMacSetWrapper(
      std::unique_ptr<PrimitiveSet<ChunkedMac>> mac_set)
      : mac_set_(std::move(mac_set)) {}

  absl::StatusOr<std::unique_ptr<ChunkedMacComputation>> CreateComputation()
      const override;

  absl::StatusOr<std::unique_ptr<ChunkedMacVerification>> CreateVerification(
      absl::string_view tag) const override;

  ~ChunkedMacSetWrapper() override = default;

 private:
  std::unique_ptr<PrimitiveSet<ChunkedMac>> mac_set_;
};

absl::Status Validate(PrimitiveSet<ChunkedMac>* mac_set) {
  if (mac_set == nullptr) {
    return absl::Status(absl::StatusCode::kInternal,
                        "mac_set must be non-NULL");
  }
  if (mac_set->get_primary() == nullptr) {
    return absl::Status(absl::StatusCode::kInvalidArgument,
                        "mac_set has no primary");
  }
  for (const auto* entry : mac_set->get_all()) {
    if (!entry->has_primitive()) {
      return absl::Status(absl::StatusCode::kInvalidArgument,
                          "mac_set contains an entry without a primitive");
    }
  }
  return absl::OkStatus();
}

// Returns the full primitive for `mac_entry`, constructing a
// `FullChunkedMacAdapter` in `full_mac_storage` if needed. The returned
// reference may refer to `mac_entry` or `full_mac_storage`, which must both
// outlive it.
const ChunkedMac& GetFullPrimitive(
    const PrimitiveSet<ChunkedMac>::Entry<ChunkedMac>& mac_entry
        ABSL_ATTRIBUTE_LIFETIME_BOUND,
    std::optional<FullChunkedMacAdapter>& full_mac_storage
        ABSL_ATTRIBUTE_LIFETIME_BOUND) {
  if (mac_entry.has_full_primitive()) {
    return mac_entry.get_full_primitive();
  }
  if (mac_entry.get_identifier().empty()) {
    return mac_entry.get_primitive();
  }
  std::string message_suffix =
      mac_entry.get_output_prefix_type() == OutputPrefixType::LEGACY
          ? std::string(1, CryptoFormat::kLegacyStartByte)
          : "";
  return full_mac_storage.emplace(&mac_entry.get_primitive(),
                                  mac_entry.get_identifier(),
                                  std::move(message_suffix));
}

absl::StatusOr<std::unique_ptr<ChunkedMacComputation>>
ChunkedMacSetWrapper::CreateComputation() const {
  const PrimitiveSet<ChunkedMac>::Entry<ChunkedMac>* primary =
      mac_set_->get_primary();
  absl::StatusOr<std::unique_ptr<ChunkedMacComputation>> computation =
      primary->get_primitive().CreateComputation();
  if (!computation.ok()) return computation.status();
  return {std::make_unique<ChunkedMacComputationSetWrapper>(
      *std::move(computation), primary->get_identifier(),
      primary->get_output_prefix_type())};
}

absl::StatusOr<std::unique_ptr<ChunkedMacVerification>>
ChunkedMacSetWrapper::CreateVerification(absl::string_view tag) const {
  tag = internal::EnsureStringNonNull(tag);

  auto verifications =
      std::make_unique<std::vector<std::unique_ptr<ChunkedMacVerification>>>();

  // Create verifications for all non-RAW keys with matching identifiers.
  if (tag.length() > CryptoFormat::kNonRawPrefixSize) {
    absl::string_view key_id = tag.substr(0, CryptoFormat::kNonRawPrefixSize);
    auto primitives_result = mac_set_->get_primitives(key_id);
    if (primitives_result.ok()) {
      for (const auto& mac_entry : *(primitives_result.value())) {
        std::optional<FullChunkedMacAdapter> full_mac_storage;
        const ChunkedMac& verify_primitive =
            GetFullPrimitive(*mac_entry, full_mac_storage);
        absl::StatusOr<std::unique_ptr<ChunkedMacVerification>> verification =
            verify_primitive.CreateVerification(tag);
        if (verification.ok()) {
          verifications->push_back(*std::move(verification));
        }
      }
    }
  }

  // Create verifications for all RAW keys.
  auto raw_primitives_result = mac_set_->get_raw_primitives();
  if (raw_primitives_result.ok()) {
    for (const auto& mac_entry : *(raw_primitives_result.value())) {
      std::optional<FullChunkedMacAdapter> full_mac_storage;
      const ChunkedMac& verify_primitive =
          GetFullPrimitive(*mac_entry, full_mac_storage);
      absl::StatusOr<std::unique_ptr<ChunkedMacVerification>> verification =
          verify_primitive.CreateVerification(tag);
      if (verification.ok()) {
        verifications->push_back(*std::move(verification));
      }
    }
  }

  return {std::make_unique<ChunkedMacVerificationSetWrapper>(
      std::move(verifications))};
}

}  // namespace

absl::StatusOr<std::unique_ptr<ChunkedMac>> ChunkedMacWrapper::Wrap(
    std::unique_ptr<PrimitiveSet<ChunkedMac>> mac_set) const {
  absl::Status status = Validate(mac_set.get());
  if (!status.ok()) return status;
  return {std::make_unique<ChunkedMacSetWrapper>(std::move(mac_set))};
}

}  // namespace internal
}  // namespace tink
}  // namespace crypto
