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
#include <optional>
#include <string>
#include <vector>

#include "gtest/gtest.h"
#include "tink/key_status.h"

namespace crypto::tink::internal {

bool operator==(const MonitoringKeySetInfo::EntryView& lhs,
                const MonitoringKeySetInfo::EntryView& rhs) {
  return lhs.GetStatus() == rhs.GetStatus() &&
         lhs.GetKeyId() == rhs.GetKeyId() &&
         lhs.GetKeyType() == rhs.GetKeyType() &&
         lhs.GetKeyPrefix() == rhs.GetKeyPrefix();
}

bool operator!=(const MonitoringKeySetInfo::EntryView& lhs,
                const MonitoringKeySetInfo::EntryView& rhs) {
  return !(lhs == rhs);
}

namespace {

std::vector<MonitoringKeySetInfo::EntryView> CollectEntries(
    const MonitoringKeySetInfo& info) {
  std::vector<MonitoringKeySetInfo::EntryView> entries;
  entries.reserve(info.NumEntries());
  for (size_t i = 0; i < info.NumEntries(); ++i) {
    entries.push_back(info.GetEntry(i));
  }
  return entries;
}

TEST(MonitoringKeySetInfoTest, CanCopyAndAssign) {
  MonitoringKeySetInfo info({{"key1", "value1"}, {"key2", "value2"}},
                            {MonitoringKeySetInfo::EntryView(
                                 KeyStatus::kEnabled, 1, "type1", "prefix1"),
                             MonitoringKeySetInfo::EntryView(
                                 KeyStatus::kDisabled, 2, "type2", "prefix2")},
                            1);
  MonitoringKeySetInfo info_assigned({}, {}, 0);

  MonitoringKeySetInfo info_copy = info;
  info_assigned = info;

  EXPECT_EQ(info.GetAnnotations(), info_copy.GetAnnotations());
  EXPECT_EQ(CollectEntries(info), CollectEntries(info_copy));
  EXPECT_EQ(info.GetPrimaryKeyId(), info_copy.GetPrimaryKeyId());
  EXPECT_EQ(info_assigned.GetAnnotations(), info.GetAnnotations());
  EXPECT_EQ(CollectEntries(info_assigned), CollectEntries(info));
  EXPECT_EQ(info_assigned.GetPrimaryKeyId(), info.GetPrimaryKeyId());
}

TEST(MonitoringKeySetInfoTest, EntryViewAndDeduplicatedStrings) {
  MonitoringKeySetInfo info(
      {{"key1", "value1"}},
      {MonitoringKeySetInfo::EntryView(KeyStatus::kEnabled, 1,
                                       "tink.EcdsaPublicKey", "TINK"),
       MonitoringKeySetInfo::EntryView(KeyStatus::kDisabled, 2,
                                       "tink.EcdsaPublicKey", "TINK"),
       MonitoringKeySetInfo::EntryView(KeyStatus::kDestroyed, 3,
                                       "tink.RsaSsaPkcs1PublicKey", "RAW")},
      1);

  ASSERT_EQ(info.NumEntries(), 3);
  EXPECT_EQ(info.GetEntry(0).GetStatus(), "ENABLED");
  EXPECT_EQ(info.GetEntry(0).GetKeyId(), 1);
  EXPECT_EQ(info.GetEntry(0).GetKeyType(), "tink.EcdsaPublicKey");
  EXPECT_EQ(info.GetEntry(0).GetKeyPrefix(), "TINK");

  EXPECT_EQ(info.GetEntry(1).GetStatus(), "DISABLED");
  EXPECT_EQ(info.GetEntry(1).GetKeyId(), 2);
  EXPECT_EQ(info.GetEntry(1).GetKeyType(), "tink.EcdsaPublicKey");
  EXPECT_EQ(info.GetEntry(1).GetKeyPrefix(), "TINK");

  EXPECT_EQ(info.GetEntry(2).GetStatus(), "DESTROYED");
  EXPECT_EQ(info.GetEntry(2).GetKeyId(), 3);
  EXPECT_EQ(info.GetEntry(2).GetKeyType(), "tink.RsaSsaPkcs1PublicKey");
  EXPECT_EQ(info.GetEntry(2).GetKeyPrefix(), "RAW");
}

TEST(MonitoringKeySetInfoTest, OwnsCopiedEntryStrings) {
  std::optional<MonitoringKeySetInfo> info;
  {
    std::string key_type = "tink.RsaSsaPkcs1PublicKey";
    std::string key_prefix = "TINK";
    info = MonitoringKeySetInfo(
        {},
        {MonitoringKeySetInfo::EntryView(KeyStatus::kEnabled, 7, key_type,
                                         key_prefix)},
        7);
    key_type.assign(key_type.size(), 'x');
    key_prefix.assign(key_prefix.size(), 'y');
  }

  ASSERT_EQ(info->NumEntries(), 1);
  EXPECT_EQ(info->GetEntry(0).GetKeyType(), "tink.RsaSsaPkcs1PublicKey");
  EXPECT_EQ(info->GetEntry(0).GetKeyPrefix(), "TINK");
}

TEST(MonitoringKeySetInfoTest, PreInternsPrefixesBeforeManyKeyTypes) {
  std::vector<std::string> key_types;
  key_types.reserve(256);
  std::vector<MonitoringKeySetInfo::EntryView> entries;
  entries.reserve(257);
  for (uint32_t i = 0; i < 256; ++i) {
    key_types.push_back("tink.KeyType" + std::to_string(i));
    entries.emplace_back(KeyStatus::kEnabled, i, key_types.back(), "TINK");
  }
  entries.emplace_back(KeyStatus::kEnabled, 256, key_types[0], "RAW");

  MonitoringKeySetInfo info({}, entries, 0);
  ASSERT_EQ(info.NumEntries(), 257);
  EXPECT_EQ(info.GetEntry(0).GetKeyType(), "tink.KeyType0");
  EXPECT_EQ(info.GetEntry(0).GetKeyPrefix(), "TINK");
  EXPECT_EQ(info.GetEntry(256).GetKeyType(), "tink.KeyType0");
  EXPECT_EQ(info.GetEntry(256).GetKeyPrefix(), "RAW");
}

TEST(MonitoringKeySetInfoTest, DeduplicatesPrefixesAtLimit) {
  std::vector<std::string> prefixes;
  prefixes.reserve(256);
  std::vector<MonitoringKeySetInfo::EntryView> entries;
  entries.reserve(258);
  for (uint32_t i = 0; i < 256; ++i) {
    prefixes.push_back("PREFIX_" + std::to_string(i));
    entries.emplace_back(KeyStatus::kEnabled, i, "tink.EcdsaPublicKey",
                         prefixes.back());
  }
  entries.emplace_back(KeyStatus::kEnabled, 256, "tink.EcdsaPublicKey",
                       prefixes.front());
  entries.emplace_back(KeyStatus::kEnabled, 257, "tink.EcdsaPublicKey",
                       prefixes.back());

  MonitoringKeySetInfo info({}, entries, 0);
  ASSERT_EQ(info.NumEntries(), 258);
  EXPECT_EQ(info.GetEntry(256).GetKeyPrefix(), "PREFIX_0");
  EXPECT_EQ(info.GetEntry(257).GetKeyPrefix(), "PREFIX_255");
}

}  // namespace
}  // namespace crypto::tink::internal
