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

#include "tink/signature/public_key_sign_wrapper.h"

#include <memory>
#include <optional>
#include <string>
#include <utility>

#include "absl/base/attributes.h"
#include "absl/status/status.h"
#include "absl/status/statusor.h"
#include "absl/strings/string_view.h"
#include "tink/crypto_format.h"
#include "tink/internal/monitoring.h"
#include "tink/internal/monitoring_context.h"
#include "tink/internal/monitoring_key_set_info.h"
#include "tink/internal/monitoring_util.h"
#include "tink/internal/primitive_set.h"
#include "tink/internal/registry_impl.h"
#include "tink/internal/util.h"
#include "tink/public_key_sign.h"
#include "tink/signature/internal/full_public_key_sign_adapter.h"
#include "proto/tink.pb.h"

namespace crypto {
namespace tink {

using ::google::crypto::tink::OutputPrefixType;

namespace {

constexpr absl::string_view kPrimitive = "public_key_sign";
constexpr absl::string_view kSignApi = "sign";

absl::Status Validate(
    internal::PrimitiveSet<PublicKeySign>* public_key_sign_set) {
  if (public_key_sign_set == nullptr) {
    return absl::Status(absl::StatusCode::kInternal,
                        "public_key_sign_set must be non-NULL");
  }
  if (public_key_sign_set->get_primary() == nullptr) {
    return absl::Status(absl::StatusCode::kInvalidArgument,
                        "public_key_sign_set has no primary");
  }
  for (const auto* entry : public_key_sign_set->get_all()) {
    if (!entry->has_primitive() && !entry->has_full_primitive()) {
      return absl::Status(absl::StatusCode::kInvalidArgument,
                          "public_key_sign_set contains an entry without a "
                          "primitive or full_primitive");
    }
  }
  return absl::OkStatus();
}

// Returns the full primitive for `entry`, constructing a
// `FullPublicKeySignAdapter` in `full_sign_storage` if needed. The returned
// reference may refer to `entry` or `full_sign_storage`, which must both
// outlive it.
const PublicKeySign& GetFullPrimitive(
    const internal::PrimitiveSet<PublicKeySign>::Entry<PublicKeySign>& entry
        ABSL_ATTRIBUTE_LIFETIME_BOUND,
    std::optional<internal::FullPublicKeySignAdapter>& full_sign_storage
        ABSL_ATTRIBUTE_LIFETIME_BOUND) {
  if (entry.has_full_primitive()) {
    return entry.get_full_primitive();
  }
  if (entry.get_identifier().empty()) {
    return entry.get_primitive();
  }
  std::string message_suffix =
      entry.get_output_prefix_type() == OutputPrefixType::LEGACY
          ? std::string(1, CryptoFormat::kLegacyStartByte)
          : "";
  return full_sign_storage.emplace(&entry.get_primitive(),
                                   entry.get_identifier(),
                                   std::move(message_suffix));
}

class PublicKeySignSetWrapper : public PublicKeySign {
 public:
  explicit PublicKeySignSetWrapper(
      std::unique_ptr<internal::PrimitiveSet<PublicKeySign>>
          public_key_sign_set,
      std::unique_ptr<internal::MonitoringClient> monitoring_sign_client =
          nullptr)
      : public_key_sign_set_(std::move(public_key_sign_set)),
        monitoring_sign_client_(std::move(monitoring_sign_client)) {}

  absl::StatusOr<std::string> Sign(absl::string_view data) const override;

  ~PublicKeySignSetWrapper() override = default;

 private:
  std::unique_ptr<internal::PrimitiveSet<PublicKeySign>> public_key_sign_set_;
  std::unique_ptr<internal::MonitoringClient> monitoring_sign_client_;
};

absl::StatusOr<std::string> PublicKeySignSetWrapper::Sign(
    absl::string_view data) const {
  // BoringSSL expects a non-null pointer for data,
  // regardless of whether the size is 0.
  data = internal::EnsureStringNonNull(data);

  const internal::PrimitiveSet<PublicKeySign>::Entry<PublicKeySign>* primary =
      public_key_sign_set_->get_primary();
  std::optional<internal::FullPublicKeySignAdapter> full_sign_storage;
  const PublicKeySign& sign_primitive =
      GetFullPrimitive(*primary, full_sign_storage);
  absl::StatusOr<std::string> sign_result = sign_primitive.Sign(data);
  if (!sign_result.ok()) {
    if (monitoring_sign_client_ != nullptr) {
      monitoring_sign_client_->LogFailure();
    }
    return sign_result.status();
  }
  if (monitoring_sign_client_ != nullptr) {
    monitoring_sign_client_->Log(primary->get_key_id(), data.size());
  }
  return sign_result;
}

}  // anonymous namespace

absl::StatusOr<std::unique_ptr<PublicKeySign>> PublicKeySignWrapper::Wrap(
    std::unique_ptr<internal::PrimitiveSet<PublicKeySign>> primitive_set)
    const {
  absl::Status status = Validate(primitive_set.get());
  if (!status.ok()) return status;

  internal::MonitoringClientFactory* const monitoring_factory =
      internal::RegistryImpl::GlobalInstance().GetMonitoringClientFactory();

  // Monitoring is not enabled. Create a wrapper without monitoring clients.
  if (monitoring_factory == nullptr) {
    return {
        std::make_unique<PublicKeySignSetWrapper>(std::move(primitive_set))};
  }

  absl::StatusOr<internal::MonitoringKeySetInfo> keyset_info =
      internal::MonitoringKeySetInfoFromPrimitiveSet(*primitive_set);
  if (!keyset_info.ok()) {
    return keyset_info.status();
  }

  absl::StatusOr<std::unique_ptr<internal::MonitoringClient>>
      monitoring_sign_client = monitoring_factory->New(
          internal::MonitoringContext(kPrimitive, kSignApi, *keyset_info));
  if (!monitoring_sign_client.ok()) {
    return monitoring_sign_client.status();
  }

  return {std::make_unique<PublicKeySignSetWrapper>(
      std::move(primitive_set), *std::move(monitoring_sign_client))};
}

}  // namespace tink
}  // namespace crypto
