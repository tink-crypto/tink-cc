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
#ifndef TINK_INTERNAL_MONITORING_KEY_SET_INFO_H_
#define TINK_INTERNAL_MONITORING_KEY_SET_INFO_H_

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "absl/base/attributes.h"
#include "absl/container/flat_hash_map.h"
#include "absl/strings/string_view.h"
#include "tink/internal/key_status_util.h"
#include "tink/key_status.h"

namespace crypto::tink::internal {

// Immutable representation of a KeySet in a certain point in time for the
// purpose of monitoring operations involving cryptographic keys.
class MonitoringKeySetInfo {
 public:
  // Non-owning view of a KeySet entry.
  // When returned from `GetEntry()`, must not outlive the
  // `MonitoringKeySetInfo` it was obtained from.
  class EntryView {
   public:
    EntryView(KeyStatus status, uint32_t key_id, absl::string_view key_type,
              absl::string_view key_prefix)
        : status_(status),
          key_id_(key_id),
          key_type_(key_type),
          key_prefix_(key_prefix) {}

    // Returns the status of this entry.
    std::string GetStatus() const { return internal::ToKeyStatusName(status_); }
    // Returns the ID of the entry within the keyset.
    uint32_t GetKeyId() const { return key_id_; }
    // Returns the key type.
    absl::string_view GetKeyType() const { return key_type_; }
    // Returns the key prefix.
    absl::string_view GetKeyPrefix() const { return key_prefix_; }

   private:
    friend class MonitoringKeySetInfo;

    KeyStatus status_;
    uint32_t key_id_;
    absl::string_view key_type_;
    absl::string_view key_prefix_;
  };

  // Constructs a MonitoringKeySetInfo object with the given
  // `keyset_annotations`, `keyset_entries` and primary key ID `primary_key_id`.
  MonitoringKeySetInfo(
      const absl::flat_hash_map<std::string, std::string>& keyset_annotations,
      const std::vector<EntryView>& keyset_entries, uint32_t primary_key_id);

  MonitoringKeySetInfo(MonitoringKeySetInfo&& other) = default;
  MonitoringKeySetInfo& operator=(MonitoringKeySetInfo&& other) = default;
  MonitoringKeySetInfo(const MonitoringKeySetInfo& other) = default;
  MonitoringKeySetInfo& operator=(const MonitoringKeySetInfo& other) = default;

  // Returns a const reference to the annotations of this keyset.
  const absl::flat_hash_map<std::string, std::string>& GetAnnotations() const {
    return keyset_annotations_;
  }
  // Returns the number of entries in this keyset.
  size_t NumEntries() const { return keyset_entries_.size(); }
  // Returns a non-owning view of the entry at `index`.
  EntryView GetEntry(size_t index) const ABSL_ATTRIBUTE_LIFETIME_BOUND;
  // Returns the ID of the primary key in this keyset.
  uint32_t GetPrimaryKeyId() const { return primary_key_id_; }

 private:
  struct CompactEntry {
    uint32_t key_id;
    uint16_t key_type_index;
    uint8_t key_prefix_index;
    uint8_t status;
  };
  static_assert(sizeof(CompactEntry) == 8);

  // Interns `value` in `interned_strings_` and returns its index.
  size_t InternString(absl::string_view value);

  // Annotations of this keyset in the form 'key' -> 'value'.
  absl::flat_hash_map<std::string, std::string> keyset_annotations_;
  // Deduplicated key type and output prefix strings referenced by
  // `keyset_entries_`.
  std::vector<std::string> interned_strings_;
  std::vector<CompactEntry> keyset_entries_;
  uint32_t primary_key_id_;
};

}  // namespace crypto::tink::internal

#endif  // TINK_INTERNAL_MONITORING_KEY_SET_INFO_H_
