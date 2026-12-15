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
#include "tink/internal/monitoring_key_set_info.h"

#include <cstddef>
#include <cstdint>
#include <limits>
#include <string>
#include <vector>

#include "absl/container/flat_hash_map.h"
#include "absl/log/absl_check.h"
#include "absl/strings/string_view.h"
#include "tink/key_status.h"

namespace crypto::tink::internal {

static_assert(
    static_cast<int>(
        KeyStatus::kDoNotUseInsteadUseDefaultWhenWritingSwitchStatements) <=
    std::numeric_limits<uint8_t>::max());

MonitoringKeySetInfo::MonitoringKeySetInfo(
    const absl::flat_hash_map<std::string, std::string>& keyset_annotations,
    const std::vector<EntryView>& keyset_entries, uint32_t primary_key_id)
    : keyset_annotations_(keyset_annotations), primary_key_id_(primary_key_id) {
  keyset_entries_.reserve(keyset_entries.size());
  // Intern key prefixes first so their indices stay compact even when a
  // keyset contains many distinct key types.
  for (const EntryView& entry : keyset_entries) {
    InternString(entry.key_prefix_);
  }
  for (const EntryView& entry : keyset_entries) {
    const size_t key_type_index = InternString(entry.key_type_);
    const size_t key_prefix_index = InternString(entry.key_prefix_);
    const int status_value = static_cast<int>(entry.status_);
    ABSL_CHECK_LE(key_type_index, std::numeric_limits<uint16_t>::max());
    ABSL_CHECK_LE(key_prefix_index, std::numeric_limits<uint8_t>::max());
    ABSL_CHECK_GE(status_value, 0);
    ABSL_CHECK_LE(status_value, std::numeric_limits<uint8_t>::max());
    keyset_entries_.push_back(CompactEntry{
        entry.key_id_,
        static_cast<uint16_t>(key_type_index),
        static_cast<uint8_t>(key_prefix_index),
        static_cast<uint8_t>(status_value),
    });
  }
  interned_strings_.shrink_to_fit();
}

MonitoringKeySetInfo::EntryView MonitoringKeySetInfo::GetEntry(
    size_t index) const {
  ABSL_CHECK_LT(index, keyset_entries_.size());
  const CompactEntry& entry = keyset_entries_[index];
  return EntryView(static_cast<KeyStatus>(entry.status), entry.key_id,
                   interned_strings_[entry.key_type_index],
                   interned_strings_[entry.key_prefix_index]);
}

size_t MonitoringKeySetInfo::InternString(absl::string_view value) {
  for (size_t i = 0; i < interned_strings_.size(); ++i) {
    if (interned_strings_[i] == value) {
      return i;
    }
  }
  interned_strings_.emplace_back(value);
  return interned_strings_.size() - 1;
}

}  // namespace crypto::tink::internal
