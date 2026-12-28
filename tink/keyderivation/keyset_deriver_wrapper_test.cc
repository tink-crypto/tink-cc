// Copyright 2019 Google LLC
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
////////////////////////////////////////////////////////////////////////////////

#include "tink/keyderivation/keyset_deriver_wrapper.h"

#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/memory/memory.h"
#include "absl/status/status.h"
#include "absl/status/status_matchers.h"
#include "absl/strings/str_cat.h"
#include "absl/strings/string_view.h"
#include "tink/cleartext_keyset_handle.h"
#include "tink/insecure_secret_key_access.h"
#include "tink/internal/primitive_set.h"
#include "tink/keyderivation/keyset_deriver.h"
#include "tink/keyset_handle.h"
#include "tink/util/statusor.h"
#include "tink/util/test_matchers.h"
#include "tink/util/test_util.h"
#include "proto/tink.pb.h"

namespace crypto {
namespace tink {
namespace {

using ::absl_testing::IsOk;
using ::absl_testing::StatusIs;
using ::crypto::tink::internal::PrimitiveSet;
using ::google::crypto::tink::Keyset;
using ::google::crypto::tink::KeysetInfo;
using ::google::crypto::tink::KeyStatusType;
using ::google::crypto::tink::OutputPrefixType;
using ::testing::Eq;
using ::testing::HasSubstr;

TEST(KeysetDeriverWrapperTest, WrapNullptr) {
  EXPECT_THAT(KeysetDeriverWrapper().Wrap(nullptr).status(),
              StatusIs(absl::StatusCode::kInternal, HasSubstr("non-NULL")));
}

TEST(KeysetDeriverWrapperTest, WrapEmpty) {
  absl::StatusOr<PrimitiveSet<KeysetDeriver>> empty_deriver_set =
      PrimitiveSet<KeysetDeriver>::Builder().Build();
  ASSERT_THAT(empty_deriver_set, IsOk());
  EXPECT_THAT(
      KeysetDeriverWrapper()
          .Wrap(std::make_unique<PrimitiveSet<KeysetDeriver>>(
              *std::move(empty_deriver_set)))
          .status(),
      StatusIs(absl::StatusCode::kInvalidArgument, HasSubstr("no primary")));
}

TEST(KeysetDeriverWrapperTest, WrapNoPrimary) {
  PrimitiveSet<KeysetDeriver>::Builder deriver_set_builder;
  KeysetInfo::KeyInfo key_info;
  key_info.set_key_id(1234);
  key_info.set_status(KeyStatusType::ENABLED);
  key_info.set_output_prefix_type(OutputPrefixType::TINK);

  deriver_set_builder.AddPrimitive(
      std::make_unique<test::FakeKeysetDeriver>(""), key_info);
  absl::StatusOr<PrimitiveSet<KeysetDeriver>> deriver_set =
      std::move(deriver_set_builder).Build();
  ASSERT_THAT(deriver_set, IsOk());

  EXPECT_THAT(
      KeysetDeriverWrapper()
          .Wrap(std::make_unique<PrimitiveSet<KeysetDeriver>>(
              *std::move(deriver_set)))
          .status(),
      StatusIs(absl::StatusCode::kInvalidArgument, HasSubstr("no primary")));
}

TEST(KeysetDeriverWrapperTest, WrapSingle) {
  PrimitiveSet<KeysetDeriver>::Builder deriver_set_builder;
  KeysetInfo::KeyInfo key_info;
  key_info.set_key_id(1234);
  key_info.set_status(KeyStatusType::ENABLED);
  key_info.set_output_prefix_type(OutputPrefixType::TINK);
  key_info.set_type_url(
      "type.googleapis.com/google.crypto.tink.PrfBasedDeriverKey");

  deriver_set_builder.AddPrimaryPrimitive(
      std::make_unique<test::FakeKeysetDeriver>("wrap_single_key"), key_info);
  absl::StatusOr<PrimitiveSet<KeysetDeriver>> deriver_set =
      std::move(deriver_set_builder).Build();
  ASSERT_THAT(deriver_set, IsOk());

  auto wrapper_deriver_or = KeysetDeriverWrapper().Wrap(
      std::make_unique<PrimitiveSet<KeysetDeriver>>(*std::move(deriver_set)));

  ASSERT_THAT(wrapper_deriver_or, IsOk());

  auto derived_keyset_or =
      wrapper_deriver_or.value()->DeriveKeyset("wrap_single_salt");

  ASSERT_THAT(derived_keyset_or, IsOk());

  absl::StatusOr<Keyset> keyset = CleartextKeysetHandle::GetKeysetOrError(
      *derived_keyset_or.value(), InsecureSecretKeyAccess::Get());
  ASSERT_THAT(keyset, IsOk());

  EXPECT_THAT(keyset->primary_key_id(), Eq(1234));
  ASSERT_THAT(keyset->key_size(), Eq(1));
  EXPECT_THAT(keyset->key(0).key_data().type_url(),
              Eq("15:wrap_single_keywrap_single_salt"));
  EXPECT_THAT(keyset->key(0).status(), Eq(KeyStatusType::ENABLED));
  EXPECT_THAT(keyset->key(0).key_id(), Eq(1234));
  EXPECT_THAT(keyset->key(0).output_prefix_type(), Eq(OutputPrefixType::TINK));
}

TEST(KeysetDeriverWrapperTest, WrapMultiple) {
  PrimitiveSet<KeysetDeriver>::Builder pset_builder;
  std::vector<KeysetInfo::KeyInfo> key_infos;

  KeysetInfo::KeyInfo key_info;
  key_info.set_key_id(1010101);
  key_info.set_status(KeyStatusType::ENABLED);
  key_info.set_output_prefix_type(OutputPrefixType::RAW);
  key_info.set_type_url(
      "type.googleapis.com/google.crypto.tink.PrfBasedDeriverKey");
  pset_builder.AddPrimitive(std::make_unique<test::FakeKeysetDeriver>("k1"),
                            key_info);
  key_infos.push_back(key_info);

  key_info.set_key_id(2020202);
  key_info.set_status(KeyStatusType::ENABLED);
  key_info.set_output_prefix_type(OutputPrefixType::LEGACY);
  key_info.set_type_url(
      "type.googleapis.com/google.crypto.tink.PrfBasedDeriverKey");
  pset_builder.AddPrimaryPrimitive(
      std::make_unique<test::FakeKeysetDeriver>("k2"), key_info);
  key_infos.push_back(key_info);

  key_info.set_key_id(3030303);
  key_info.set_status(KeyStatusType::ENABLED);
  key_info.set_output_prefix_type(OutputPrefixType::TINK);
  key_info.set_type_url(
      "type.googleapis.com/google.crypto.tink.PrfBasedDeriverKey");
  pset_builder.AddPrimitive(std::make_unique<test::FakeKeysetDeriver>("k3"),
                            key_info);
  key_infos.push_back(key_info);

  absl::StatusOr<PrimitiveSet<KeysetDeriver>> pset =
      std::move(pset_builder).Build();
  ASSERT_THAT(pset, IsOk());

  absl::StatusOr<std::unique_ptr<KeysetDeriver>> wrapper_deriver =
      KeysetDeriverWrapper().Wrap(
          std::make_unique<PrimitiveSet<KeysetDeriver>>(*std::move(pset)));
  ASSERT_THAT(wrapper_deriver, IsOk());

  absl::StatusOr<std::unique_ptr<KeysetHandle>> derived_keyset =
      (*wrapper_deriver)->DeriveKeyset("salt");
  ASSERT_THAT(derived_keyset, IsOk());
  absl::StatusOr<Keyset> keyset = CleartextKeysetHandle::GetKeysetOrError(
      **derived_keyset, InsecureSecretKeyAccess::Get());
  ASSERT_THAT(keyset, IsOk());

  EXPECT_THAT(keyset->primary_key_id(), Eq(2020202));
  ASSERT_THAT(keyset->key_size(), Eq(3));

  for (int i = 0; i < keyset->key().size(); i++) {
    std::string type_url = absl::StrCat("2:k", i + 1, "salt");
    EXPECT_THAT(keyset->key(i).key_data().type_url(), Eq(type_url));

    Keyset::Key key = keyset->key(i);
    key_info = key_infos[i];
    EXPECT_THAT(key.status(), Eq(key_info.status()));
    EXPECT_THAT(key.key_id(), Eq(key_info.key_id()));
    EXPECT_THAT(key.output_prefix_type(), Eq(key_info.output_prefix_type()));
  }
}

TEST(KeysetDeriverWrapperTest, WrapFullPrimitive) {
  PrimitiveSet<KeysetDeriver>::Builder deriver_set_builder;
  KeysetInfo::KeyInfo key_info;
  key_info.set_key_id(1234);
  key_info.set_status(KeyStatusType::ENABLED);
  key_info.set_output_prefix_type(OutputPrefixType::TINK);
  key_info.set_type_url(
      "type.googleapis.com/google.crypto.tink.PrfBasedDeriverKey");

  deriver_set_builder.AddPrimaryPrimitive(
      /*primitive=*/nullptr,
      std::make_unique<test::FakeKeysetDeriver>("wrap_full_key"), key_info);
  absl::StatusOr<PrimitiveSet<KeysetDeriver>> deriver_set =
      std::move(deriver_set_builder).Build();
  ASSERT_THAT(deriver_set, IsOk());

  absl::StatusOr<std::unique_ptr<KeysetDeriver>> wrapper_deriver =
      KeysetDeriverWrapper().Wrap(std::make_unique<PrimitiveSet<KeysetDeriver>>(
          *std::move(deriver_set)));
  ASSERT_THAT(wrapper_deriver, IsOk());

  absl::StatusOr<std::unique_ptr<KeysetHandle>> derived_keyset =
      (*wrapper_deriver)->DeriveKeyset("wrap_full_salt");
  ASSERT_THAT(derived_keyset, IsOk());

  absl::StatusOr<Keyset> keyset = CleartextKeysetHandle::GetKeysetOrError(
      **derived_keyset, InsecureSecretKeyAccess::Get());
  ASSERT_THAT(keyset, IsOk());

  EXPECT_THAT(keyset->primary_key_id(), Eq(1234));
  ASSERT_THAT(keyset->key_size(), Eq(1));
  EXPECT_THAT(keyset->key(0).key_data().type_url(),
              Eq("13:wrap_full_keywrap_full_salt"));
  EXPECT_THAT(keyset->key(0).status(), Eq(KeyStatusType::ENABLED));
  EXPECT_THAT(keyset->key(0).key_id(), Eq(1234));
  EXPECT_THAT(keyset->key(0).output_prefix_type(), Eq(OutputPrefixType::TINK));
}

TEST(KeysetDeriverWrapperTest, WrapMixedAndPrefersFullPrimitive) {
  PrimitiveSet<KeysetDeriver>::Builder pset_builder;

  KeysetInfo::KeyInfo key_info;
  key_info.set_key_id(1010101);
  key_info.set_status(KeyStatusType::ENABLED);
  key_info.set_output_prefix_type(OutputPrefixType::RAW);
  key_info.set_type_url(
      "type.googleapis.com/google.crypto.tink.PrfBasedDeriverKey");
  pset_builder.AddPrimitive(std::make_unique<test::FakeKeysetDeriver>("legacy"),
                            key_info);

  key_info.set_key_id(2020202);
  key_info.set_output_prefix_type(OutputPrefixType::TINK);
  pset_builder.AddPrimaryPrimitive(
      /*primitive=*/nullptr,
      std::make_unique<test::FakeKeysetDeriver>("full_only"), key_info);

  key_info.set_key_id(3030303);
  key_info.set_output_prefix_type(OutputPrefixType::CRUNCHY);
  pset_builder.AddPrimitive(
      std::make_unique<test::FakeKeysetDeriver>("unused_legacy"),
      std::make_unique<test::FakeKeysetDeriver>("preferred_full"), key_info);

  absl::StatusOr<PrimitiveSet<KeysetDeriver>> pset =
      std::move(pset_builder).Build();
  ASSERT_THAT(pset, IsOk());

  absl::StatusOr<std::unique_ptr<KeysetDeriver>> wrapper_deriver =
      KeysetDeriverWrapper().Wrap(
          std::make_unique<PrimitiveSet<KeysetDeriver>>(*std::move(pset)));
  ASSERT_THAT(wrapper_deriver, IsOk());

  absl::StatusOr<std::unique_ptr<KeysetHandle>> derived_keyset =
      (*wrapper_deriver)->DeriveKeyset("salt");
  ASSERT_THAT(derived_keyset, IsOk());
  absl::StatusOr<Keyset> keyset = CleartextKeysetHandle::GetKeysetOrError(
      **derived_keyset, InsecureSecretKeyAccess::Get());
  ASSERT_THAT(keyset, IsOk());

  EXPECT_THAT(keyset->primary_key_id(), Eq(2020202));
  ASSERT_THAT(keyset->key_size(), Eq(3));
  EXPECT_THAT(keyset->key(0).key_data().type_url(), Eq("6:legacysalt"));
  EXPECT_THAT(keyset->key(1).key_data().type_url(), Eq("9:full_onlysalt"));
  EXPECT_THAT(keyset->key(2).key_data().type_url(),
              Eq("14:preferred_fullsalt"));
}

TEST(KeysetDeriverWrapperTest, WrapFailsWhenEntryHasNoPrimitive) {
  KeysetInfo::KeyInfo key_info;
  key_info.set_key_id(1010101);
  key_info.set_status(KeyStatusType::ENABLED);
  key_info.set_output_prefix_type(OutputPrefixType::TINK);

  PrimitiveSet<KeysetDeriver>::Builder builder;
  builder.AddPrimaryPrimitive(std::make_unique<test::FakeKeysetDeriver>("k1"),
                              key_info);
  absl::StatusOr<PrimitiveSet<KeysetDeriver>> built_set =
      std::move(builder).Build();
  ASSERT_THAT(built_set, IsOk());
  auto deriver_set =
      std::make_unique<PrimitiveSet<KeysetDeriver>>(*std::move(built_set));
  deriver_set->get_all()[0]->ReleasePrimitive();

  EXPECT_THAT(KeysetDeriverWrapper().Wrap(std::move(deriver_set)).status(),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

}  // namespace
}  // namespace tink
}  // namespace crypto
