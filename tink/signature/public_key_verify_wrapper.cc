// Copyright 2017 Google LLC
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

#include "tink/signature/public_key_verify_wrapper.h"

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "absl/base/attributes.h"
#include "absl/base/optimization.h"
#include "absl/memory/memory.h"
#include "absl/status/status.h"
#include "absl/status/status_macros.h"
#include "absl/status/statusor.h"
#include "absl/strings/string_view.h"
#include "absl/types/span.h"
#include "tink/crypto_format.h"
#include "tink/internal/monitoring.h"
#include "tink/internal/monitoring_context.h"
#include "tink/internal/monitoring_key_set_info.h"
#include "tink/internal/monitoring_util.h"
#include "tink/internal/output_prefix_util.h"
#include "tink/internal/primitive_set.h"
#include "tink/internal/registry_impl.h"
#include "tink/internal/util.h"
#include "tink/public_key_verify.h"
#include "tink/signature/internal/full_public_key_verify_adapter.h"
#include "proto/tink.pb.h"

namespace crypto {
namespace tink {

namespace {

constexpr absl::string_view kPrimitive = "public_key_verify";
constexpr absl::string_view kVerifyApi = "verify";

using ::google::crypto::tink::OutputPrefixType;

absl::Status Validate(
    internal::PrimitiveSet<PublicKeyVerify>* public_key_verify_set) {
  if (public_key_verify_set == nullptr) {
    return absl::Status(absl::StatusCode::kInternal,
                        "public_key_verify_set must be non-NULL");
  }
  if (public_key_verify_set->get_primary() == nullptr) {
    return absl::Status(absl::StatusCode::kInvalidArgument,
                        "public_key_verify_set has no primary");
  }
  for (const auto* entry : public_key_verify_set->get_all()) {
    if (!entry->has_primitive() && !entry->has_full_primitive()) {
      return absl::Status(absl::StatusCode::kInvalidArgument,
                          "public_key_verify_set contains an entry without a "
                          "primitive or full_primitive");
    }
  }
  return absl::OkStatus();
}

// Compact output prefix and primitive representation format used to keep each
// entry at 16 bytes instead of heap-allocating a wrapper adapter or storing a
// separate 5-byte prefix copy alongside the key ID.
enum class PrefixKind : uint8_t {
  kRaw,
  kTink,
  kCrunchy,
  kLegacy,
  kFullTink,
  kFullCrunchy,
  kFullLegacy,
};

absl::StatusOr<PrefixKind> PrefixKindFromOutputPrefixType(OutputPrefixType type,
                                                          bool is_full) {
  switch (type) {
    case OutputPrefixType::TINK:
      return is_full ? PrefixKind::kFullTink : PrefixKind::kTink;
    case OutputPrefixType::CRUNCHY:
      return is_full ? PrefixKind::kFullCrunchy : PrefixKind::kCrunchy;
    case OutputPrefixType::LEGACY:
      return is_full ? PrefixKind::kFullLegacy : PrefixKind::kLegacy;
    case OutputPrefixType::RAW:
    case OutputPrefixType::WITH_ID_REQUIREMENT:
      // Keys with an ID requirement carry no wrapper prefix and verify as raw;
      // full unprefixed primitives likewise take `(signature, data)` verbatim.
      return PrefixKind::kRaw;
    default:
      return absl::Status(absl::StatusCode::kInvalidArgument,
                          "Unsupported OutputPrefixType.");
  }
}

struct VerifyEntry {
  std::unique_ptr<PublicKeyVerify> primitive;
  uint32_t key_id;
  PrefixKind prefix_kind;
};
static_assert(sizeof(VerifyEntry) <= 16);

// Returns a full `PublicKeyVerify` primitive for `entry`, constructing a
// `FullPublicKeyVerifyAdapter` in `full_verify_storage` if `entry` holds a raw
// primitive. The returned reference may refer to `entry` or
// `full_verify_storage`, which must both outlive it.
const PublicKeyVerify& GetFullPrimitive(
    const VerifyEntry& entry ABSL_ATTRIBUTE_LIFETIME_BOUND,
    std::optional<internal::FullPublicKeyVerifyAdapter>& full_verify_storage
        ABSL_ATTRIBUTE_LIFETIME_BOUND) {
  switch (entry.prefix_kind) {
    case PrefixKind::kRaw:
    case PrefixKind::kFullTink:
    case PrefixKind::kFullCrunchy:
    case PrefixKind::kFullLegacy:
      return *entry.primitive;
    case PrefixKind::kTink:
      return full_verify_storage.emplace(
          entry.primitive.get(),
          internal::ComputeOutputPrefix(CryptoFormat::kTinkStartByte,
                                        static_cast<int>(entry.key_id)));
    case PrefixKind::kCrunchy:
      return full_verify_storage.emplace(
          entry.primitive.get(),
          internal::ComputeOutputPrefix(CryptoFormat::kLegacyStartByte,
                                        static_cast<int>(entry.key_id)));
    case PrefixKind::kLegacy:
      return full_verify_storage.emplace(
          entry.primitive.get(),
          internal::ComputeOutputPrefix(CryptoFormat::kLegacyStartByte,
                                        static_cast<int>(entry.key_id)),
          std::string(1, CryptoFormat::kLegacyStartByte));
  }
  ABSL_UNREACHABLE();
}

// Returns whether a parsed 5-byte signature prefix matches the expected prefix
// for a non-raw entry.
bool MatchesPrefix(const VerifyEntry& entry,
                   const internal::OutputPrefix& prefix) {
  switch (entry.prefix_kind) {
    case PrefixKind::kTink:
    case PrefixKind::kFullTink:
      return prefix.prefix_byte == CryptoFormat::kTinkStartByte &&
             entry.key_id == prefix.key_id;
    case PrefixKind::kCrunchy:
    case PrefixKind::kLegacy:
    case PrefixKind::kFullCrunchy:
    case PrefixKind::kFullLegacy:
      return prefix.prefix_byte == CryptoFormat::kLegacyStartByte &&
             entry.key_id == prefix.key_id;
    case PrefixKind::kRaw:
      return false;
  }
  ABSL_UNREACHABLE();
}

// Verifies a signature against the given entries, checking prefixed keys before
// falling back to raw keys. Rejects signatures of 5 bytes or fewer and reports
// outcomes to the optional monitoring client when non-null.
absl::Status VerifyEntries(absl::Span<const VerifyEntry> entries,
                           absl::string_view signature, absl::string_view data,
                           internal::MonitoringClient* monitoring_client) {
  // BoringSSL expects a non-null pointer for data,
  // regardless of whether the size is 0.
  data = internal::EnsureStringNonNull(data);
  signature = internal::EnsureStringNonNull(signature);

  // Decode the 5-byte non-raw prefix once up front instead of comparing byte
  // slices per entry.
  const std::optional<internal::OutputPrefix> sig_prefix =
      internal::ParseOutputPrefix(signature);
  if (!sig_prefix.has_value() ||
      signature.length() <= CryptoFormat::kNonRawPrefixSize) {
    // This also rejects raw signatures with size of 4 bytes or fewer.
    // We're not aware of any schemes that output signatures that small.
    return absl::Status(absl::StatusCode::kInvalidArgument,
                        "Signature too short.");
  }

  // 1. Try matching non-RAW prefix keys.
  for (const VerifyEntry& entry : entries) {
    if (!MatchesPrefix(entry, *sig_prefix)) {
      continue;
    }
    std::optional<internal::FullPublicKeyVerifyAdapter> full_verify_storage;
    const PublicKeyVerify& verify_primitive =
        GetFullPrimitive(entry, full_verify_storage);
    if (verify_primitive.Verify(signature, data).ok()) {
      if (monitoring_client != nullptr) {
        monitoring_client->Log(entry.key_id, data.size());
      }
      return absl::OkStatus();
    }
  }

  // 2. No matching key succeeded with verification, try all RAW keys.
  for (const VerifyEntry& entry : entries) {
    if (entry.prefix_kind == PrefixKind::kRaw) {
      std::optional<internal::FullPublicKeyVerifyAdapter> full_verify_storage;
      const PublicKeyVerify& verify_primitive =
          GetFullPrimitive(entry, full_verify_storage);
      if (verify_primitive.Verify(signature, data).ok()) {
        if (monitoring_client != nullptr) {
          monitoring_client->Log(entry.key_id, data.size());
        }
        return absl::OkStatus();
      }
    }
  }
  if (monitoring_client != nullptr) {
    monitoring_client->LogFailure();
  }
  return absl::Status(absl::StatusCode::kInvalidArgument, "Invalid signature.");
}

class PublicKeyVerifySetWrapper : public PublicKeyVerify {
 public:
  explicit PublicKeyVerifySetWrapper(std::vector<VerifyEntry> entries,
                                     std::unique_ptr<internal::MonitoringClient>
                                         monitoring_verify_client = nullptr)
      : entries_(std::move(entries)),
        monitoring_verify_client_(std::move(monitoring_verify_client)) {}

  absl::Status Verify(absl::string_view signature,
                      absl::string_view data) const override {
    return VerifyEntries(entries_, signature, data,
                         monitoring_verify_client_.get());
  }

  ~PublicKeyVerifySetWrapper() override = default;

 private:
  std::vector<VerifyEntry> entries_;
  std::unique_ptr<internal::MonitoringClient> monitoring_verify_client_;
};

absl::StatusOr<VerifyEntry> ToVerifyEntry(
    std::unique_ptr<
        internal::PrimitiveSet<PublicKeyVerify>::Entry<PublicKeyVerify>>
        entry) {
  const bool is_full = entry->has_full_primitive();
  ABSL_ASSIGN_OR_RETURN(
      PrefixKind prefix_kind,
      PrefixKindFromOutputPrefixType(entry->get_output_prefix_type(), is_full));
  return VerifyEntry{
      is_full ? entry->ReleaseFullPrimitive() : entry->ReleasePrimitive(),
      entry->get_key_id(),
      prefix_kind,
  };
}

absl::StatusOr<std::vector<VerifyEntry>> UnpackPrimitives(
    internal::PrimitiveSet<PublicKeyVerify>::Primitives set_entries) {
  std::vector<VerifyEntry> entries;
  entries.reserve(set_entries.size());
  for (auto& entry : set_entries) {
    ABSL_ASSIGN_OR_RETURN(VerifyEntry verify_entry,
                          ToVerifyEntry(std::move(entry)));
    entries.push_back(std::move(verify_entry));
  }
  return entries;
}

}  // anonymous namespace

absl::StatusOr<std::unique_ptr<PublicKeyVerify>> PublicKeyVerifyWrapper::Wrap(
    std::unique_ptr<internal::PrimitiveSet<PublicKeyVerify>>
        public_key_verify_set) const {
  absl::Status status = Validate(public_key_verify_set.get());
  if (!status.ok()) return status;

  internal::MonitoringClientFactory* const monitoring_factory =
      internal::RegistryImpl::GlobalInstance().GetMonitoringClientFactory();

  // Monitoring is not enabled. Create a wrapper without monitoring clients.
  if (monitoring_factory == nullptr) {
    ABSL_ASSIGN_OR_RETURN(
        std::vector<VerifyEntry> entries,
        UnpackPrimitives(public_key_verify_set->ReleaseAllEntries()));
    return {std::make_unique<PublicKeyVerifySetWrapper>(std::move(entries))};
  }

  absl::StatusOr<internal::MonitoringKeySetInfo> keyset_info =
      internal::MonitoringKeySetInfoFromPrimitiveSet(*public_key_verify_set);
  if (!keyset_info.ok()) {
    return keyset_info.status();
  }

  absl::StatusOr<std::unique_ptr<internal::MonitoringClient>>
      monitoring_verify_client = monitoring_factory->New(
          internal::MonitoringContext(kPrimitive, kVerifyApi, *keyset_info));
  if (!monitoring_verify_client.ok()) {
    return monitoring_verify_client.status();
  }

  ABSL_ASSIGN_OR_RETURN(
      std::vector<VerifyEntry> entries,
      UnpackPrimitives(public_key_verify_set->ReleaseAllEntries()));
  return {std::make_unique<PublicKeyVerifySetWrapper>(
      std::move(entries), *std::move(monitoring_verify_client))};
}

}  // namespace tink
}  // namespace crypto
