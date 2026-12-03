// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
////////////////////////////////////////////////////////////////////////////////

#include "tink/internal/keyset_handle_access.h"

#include <cstdint>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/container/flat_hash_map.h"
#include "absl/log/absl_check.h"
#include "absl/status/status_matchers.h"
#include "absl/status/statusor.h"
#include "tink/annotations.h"
#include "tink/internal/key_gen_configuration_impl.h"
#include "tink/internal/legacy_annotations.h"
#include "tink/internal/serialization_registry.h"
#include "tink/internal/testing/test_only_key.h"
#include "tink/internal/testing/test_only_key_managers.h"
#include "tink/key_gen_configuration.h"
#include "tink/keyset_handle.h"
#include "tink/rtti.h"
#include "tink/util/secret_proto.h"
#include "proto/tink.pb.h"

namespace crypto {
namespace tink {
namespace internal {
namespace {

using ::absl_testing::IsOk;
using ::google::crypto::tink::Keyset;
using ::testing::Eq;
using ::testing::Not;
using ::testing::Pair;
using ::testing::SizeIs;
using ::testing::UnorderedElementsAre;

// Returns a keyset with a single primary test-only key, and sets `key_id` to
// its ID.
//
// Uses a test-only key type because this test doesn't depend on a specific
// algorithm.
Keyset CreateKeyset(uint32_t& key_id) {
  KeyGenConfiguration key_gen_config;
  ABSL_CHECK_OK(internal::KeyGenConfigurationImpl::AddKeyTypeManager(
      std::make_unique<TestOnlyKeyTypeManager>(), key_gen_config));

  Keyset keyset;
  absl::StatusOr<uint32_t> id = KeysetHandleAccess::AddToKeyset(
      TestOnlyKeyTemplate(), /*as_primary=*/true, key_gen_config, &keyset);
  ABSL_CHECK_OK(id);
  key_id = *id;
  return keyset;
}

TEST(KeysetHandleAccessTest, AddToKeyset) {
  uint32_t key_id;
  Keyset keyset = CreateKeyset(key_id);

  ASSERT_THAT(keyset.key(), SizeIs(1));
  EXPECT_THAT(keyset.key(0).key_id(), Eq(key_id));
  EXPECT_THAT(keyset.primary_key_id(), Eq(key_id));
}

TEST(KeysetHandleAccessTest, AddToKeysetWithKeyCreator) {
  KeyGenConfiguration key_gen_config;
  absl::StatusOr<SerializationRegistry*> registry =
      KeyGenConfigurationImpl::GetSerializationRegistry(key_gen_config);
  ASSERT_THAT(registry, IsOk());
  ASSERT_THAT(RegisterTestOnlyProtoSerializationWithRegistry(**registry),
              IsOk());
  ASSERT_THAT(KeyGenConfigurationImpl::AddKeyCreator<TestOnlyParameters>(
                  CreateTestOnlyKey, key_gen_config),
              IsOk());

  Keyset keyset;
  absl::StatusOr<uint32_t> primary_id = KeysetHandleAccess::AddToKeyset(
      TestOnlyKeyTemplate(), /*as_primary=*/true, key_gen_config, &keyset);
  ASSERT_THAT(primary_id, IsOk());
  EXPECT_THAT(*primary_id, Not(Eq(0)));
  ASSERT_THAT(keyset.key(), SizeIs(1));
  EXPECT_THAT(keyset.key(0).key_id(), Eq(*primary_id));
  EXPECT_THAT(keyset.primary_key_id(), Eq(*primary_id));

  absl::StatusOr<uint32_t> secondary_id = KeysetHandleAccess::AddToKeyset(
      TestOnlyKeyTemplate(), /*as_primary=*/false, key_gen_config, &keyset);
  ASSERT_THAT(secondary_id, IsOk());
  EXPECT_THAT(*secondary_id, Not(Eq(0)));
  EXPECT_THAT(*secondary_id, Not(Eq(*primary_id)));
  ASSERT_THAT(keyset.key(), SizeIs(2));
  EXPECT_THAT(keyset.key(1).key_id(), Eq(*secondary_id));
  EXPECT_THAT(keyset.primary_key_id(), Eq(*primary_id));

  absl::StatusOr<uint32_t> new_primary_id = KeysetHandleAccess::AddToKeyset(
      TestOnlyKeyTemplate(), /*as_primary=*/true, key_gen_config, &keyset);
  ASSERT_THAT(new_primary_id, IsOk());
  EXPECT_THAT(*new_primary_id, Not(Eq(0)));
  EXPECT_THAT(*new_primary_id, Not(Eq(*primary_id)));
  EXPECT_THAT(*new_primary_id, Not(Eq(*secondary_id)));
  ASSERT_THAT(keyset.key(), SizeIs(3));
  EXPECT_THAT(keyset.key(2).key_id(), Eq(*new_primary_id));
  EXPECT_THAT(keyset.primary_key_id(), Eq(*new_primary_id));
}

TEST(KeysetHandleAccessTest, CreateAndGetKeyset) {
  uint32_t key_id;
  Keyset keyset = CreateKeyset(key_id);

  KeysetHandle handle =
      KeysetHandleAccess::Create(util::SecretProto<Keyset>(keyset));

  ASSERT_THAT(handle.size(), Eq(1));
  EXPECT_THAT(handle[0].GetId(), Eq(key_id));
  EXPECT_TRUE(handle[0].IsPrimary());
  const Keyset& handle_keyset = KeysetHandleAccess::GetKeyset(handle);
  EXPECT_THAT(handle_keyset.SerializeAsString(),
              Eq(keyset.SerializeAsString()));
}

TEST(KeysetHandleAccessTest, GetEntriesFromKeysetAndCreateWithEntries) {
  uint32_t key_id;
  Keyset keyset = CreateKeyset(key_id);

  absl::StatusOr<std::vector<std::shared_ptr<const KeysetHandle::Entry>>>
      entries = KeysetHandleAccess::GetEntriesFromKeyset(keyset);
  ASSERT_THAT(entries, IsOk());
  ASSERT_THAT(*entries, SizeIs(1));
  EXPECT_THAT((*entries)[0]->GetId(), Eq(key_id));
  EXPECT_TRUE((*entries)[0]->IsPrimary());

  KeysetHandle handle = KeysetHandleAccess::Create(
      util::SecretProto<Keyset>(keyset), *std::move(entries));

  ASSERT_THAT(handle.size(), Eq(1));
  EXPECT_THAT(handle[0].GetId(), Eq(key_id));
  EXPECT_TRUE(handle[0].IsPrimary());
}

TEST(KeysetHandleAccessTest, CreateWithEntriesAndAnnotations) {
  uint32_t key_id;
  Keyset keyset = CreateKeyset(key_id);
  absl::StatusOr<std::vector<std::shared_ptr<const KeysetHandle::Entry>>>
      entries = KeysetHandleAccess::GetEntriesFromKeyset(keyset);
  ASSERT_THAT(entries, IsOk());
  absl::flat_hash_map<TypeIndex, std::unique_ptr<Annotations>> annotations;
  annotations[GetStaticTypeIndex<LegacyAnnotations>()] =
      std::make_unique<LegacyAnnotations>(
          absl::flat_hash_map<std::string, std::string>{{"key", "value"}});

  KeysetHandle handle =
      KeysetHandleAccess::Create(util::SecretProto<Keyset>(keyset),
                                 *std::move(entries), std::move(annotations));

  ASSERT_THAT(handle.size(), Eq(1));
  EXPECT_THAT(handle[0].GetId(), Eq(key_id));
  absl::StatusOr<const LegacyAnnotations&> handle_annotations =
      handle.GetAnnotations<LegacyAnnotations>();
  ASSERT_THAT(handle_annotations, IsOk());
  EXPECT_THAT(handle_annotations->GetMap(),
              UnorderedElementsAre(Pair("key", "value")));
}

}  // namespace
}  // namespace internal
}  // namespace tink
}  // namespace crypto
