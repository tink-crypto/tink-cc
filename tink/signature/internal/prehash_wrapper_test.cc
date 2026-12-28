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

#include "tink/signature/internal/prehash_wrapper.h"

#include <cstdint>
#include <memory>
#include <string>
#include <utility>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/algorithm/container.h"
#include "absl/status/status.h"
#include "absl/status/status_matchers.h"
#include "absl/status/statusor.h"
#include "absl/strings/str_cat.h"
#include "absl/strings/string_view.h"
#include "tink/internal/primitive_set.h"
#include "tink/signature/prehash.h"
#include "tink/util/test_util.h"
#include "proto/tink.pb.h"

namespace crypto {
namespace tink {
namespace internal {
namespace {

using ::absl_testing::IsOk;
using ::absl_testing::IsOkAndHolds;
using ::absl_testing::StatusIs;
using ::crypto::tink::test::HexDecodeOrDie;
using ::google::crypto::tink::KeysetInfo;
using ::google::crypto::tink::KeyStatusType;
using ::google::crypto::tink::OutputPrefixType;

TEST(PrehashWrapperTest, WrapNullPtr) {
  EXPECT_THAT(PrehashWrapper().Wrap(nullptr).status(),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST(PrehashWrapperTest, WrapEmpty) {
  absl::StatusOr<PrimitiveSet<Prehash>> empty_prehash_set =
      PrimitiveSet<Prehash>::Builder().Build();
  ASSERT_THAT(empty_prehash_set, IsOk());
  auto prehash_set =
      std::make_unique<PrimitiveSet<Prehash>>(*std::move(empty_prehash_set));
  EXPECT_THAT(PrehashWrapper().Wrap(std::move(prehash_set)).status(),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

class ReverseHash : public Prehash {
 public:
  absl::StatusOr<std::string> Compute(absl::string_view data) const override {
    std::string output = std::string(data);
    absl::c_reverse(output);
    return output;
  }
};

TEST(PrehashWrapperTest, WrapWithRawPrimitive) {
  KeysetInfo::KeyInfo* key_info;
  KeysetInfo keyset_info;

  key_info = keyset_info.add_key_info();
  key_info->set_output_prefix_type(OutputPrefixType::RAW);
  key_info->set_key_id(0x7b);
  key_info->set_status(KeyStatusType::ENABLED);

  PrimitiveSet<Prehash>::Builder prehash_set_builder;
  prehash_set_builder.AddPrimaryPrimitive(std::make_unique<ReverseHash>(),
                                          keyset_info.key_info(0));
  absl::StatusOr<PrimitiveSet<Prehash>> prehash_set =
      std::move(prehash_set_builder).Build();
  ASSERT_THAT(prehash_set, IsOk());

  absl::StatusOr<std::unique_ptr<Prehash>> prehash_set_primitive =
      PrehashWrapper().Wrap(
          std::make_unique<PrimitiveSet<Prehash>>(*std::move(prehash_set)));
  EXPECT_THAT(prehash_set_primitive.status(),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST(PrehashWrapperTest, WrapWithTinkPrimary) {
  KeysetInfo::KeyInfo* key_info;
  KeysetInfo keyset_info;

  key_info = keyset_info.add_key_info();
  key_info->set_output_prefix_type(OutputPrefixType::WITH_ID_REQUIREMENT);
  key_info->set_key_id(0x7b);
  key_info->set_status(KeyStatusType::ENABLED);

  key_info = keyset_info.add_key_info();
  key_info->set_output_prefix_type(OutputPrefixType::LEGACY);
  key_info->set_key_id(0x1c8);
  key_info->set_status(KeyStatusType::ENABLED);

  key_info = keyset_info.add_key_info();
  key_info->set_output_prefix_type(OutputPrefixType::TINK);
  key_info->set_key_id(0x315);
  key_info->set_status(KeyStatusType::ENABLED);

  PrimitiveSet<Prehash>::Builder prehash_set_builder;
  prehash_set_builder.AddPrimitive(std::make_unique<ReverseHash>(),
                                   keyset_info.key_info(0));
  prehash_set_builder.AddPrimitive(std::make_unique<ReverseHash>(),
                                   keyset_info.key_info(1));
  // Primary prehash primitive has key id 0x315 (from above).
  prehash_set_builder.AddPrimaryPrimitive(std::make_unique<ReverseHash>(),
                                          keyset_info.key_info(2));
  absl::StatusOr<PrimitiveSet<Prehash>> prehash_set =
      std::move(prehash_set_builder).Build();
  ASSERT_THAT(prehash_set, IsOk());

  absl::StatusOr<std::unique_ptr<Prehash>> prehash_set_primitive =
      PrehashWrapper().Wrap(
          std::make_unique<PrimitiveSet<Prehash>>(*std::move(prehash_set)));
  ASSERT_THAT(prehash_set_primitive, IsOk());

  // Expected prehash components (in order):
  //   1. Prehash start byte = 0xff
  //   2. Key id = 0x00000315
  //   3. Reversed input string
  EXPECT_THAT(
      (*prehash_set_primitive)->Compute("abcde"),
      IsOkAndHolds(absl::StrCat(HexDecodeOrDie("ff00000315"), "edcba")));
}

TEST(PrehashWrapperTest, WrapWithLegacyPrimary) {
  KeysetInfo::KeyInfo* key_info;
  KeysetInfo keyset_info;

  key_info = keyset_info.add_key_info();
  key_info->set_output_prefix_type(OutputPrefixType::WITH_ID_REQUIREMENT);
  key_info->set_key_id(0x7b);
  key_info->set_status(KeyStatusType::ENABLED);

  key_info = keyset_info.add_key_info();
  key_info->set_output_prefix_type(OutputPrefixType::LEGACY);
  key_info->set_key_id(0x1c8);
  key_info->set_status(KeyStatusType::ENABLED);

  key_info = keyset_info.add_key_info();
  key_info->set_output_prefix_type(OutputPrefixType::TINK);
  key_info->set_key_id(0x315);
  key_info->set_status(KeyStatusType::ENABLED);

  PrimitiveSet<Prehash>::Builder prehash_set_builder;
  prehash_set_builder.AddPrimitive(std::make_unique<ReverseHash>(),
                                   keyset_info.key_info(0));
  // Primary prehash primitive has key id 0x1c8 (from above).
  prehash_set_builder.AddPrimaryPrimitive(std::make_unique<ReverseHash>(),
                                          keyset_info.key_info(1));
  prehash_set_builder.AddPrimitive(std::make_unique<ReverseHash>(),
                                   keyset_info.key_info(2));
  absl::StatusOr<PrimitiveSet<Prehash>> prehash_set =
      std::move(prehash_set_builder).Build();
  ASSERT_THAT(prehash_set, IsOk());

  absl::StatusOr<std::unique_ptr<Prehash>> prehash_set_primitive =
      PrehashWrapper().Wrap(
          std::make_unique<PrimitiveSet<Prehash>>(*std::move(prehash_set)));
  ASSERT_THAT(prehash_set_primitive, IsOk());

  // Expected prehash components (in order):
  //   1. Prehash start byte = 0xff
  //   2. Key id = 0x000001c8
  //   3. Reversed input string (legacy keys append 0x00 byte to input)
  EXPECT_THAT((*prehash_set_primitive)->Compute("abcde"),
              IsOkAndHolds(absl::StrCat(HexDecodeOrDie("ff000001c8"),
                                        HexDecodeOrDie("00"), "edcba")));
}

TEST(PrehashWrapperTest, WrapWithWithIdRequirementPrimary) {
  KeysetInfo::KeyInfo* key_info;
  KeysetInfo keyset_info;

  key_info = keyset_info.add_key_info();
  key_info->set_output_prefix_type(OutputPrefixType::WITH_ID_REQUIREMENT);
  key_info->set_key_id(0x7b);
  key_info->set_status(KeyStatusType::ENABLED);

  key_info = keyset_info.add_key_info();
  key_info->set_output_prefix_type(OutputPrefixType::LEGACY);
  key_info->set_key_id(0x1c8);
  key_info->set_status(KeyStatusType::ENABLED);

  key_info = keyset_info.add_key_info();
  key_info->set_output_prefix_type(OutputPrefixType::TINK);
  key_info->set_key_id(0x315);
  key_info->set_status(KeyStatusType::ENABLED);

  PrimitiveSet<Prehash>::Builder prehash_set_builder;
  // Primary prehash primitive has key id 0x7b (from above).
  prehash_set_builder.AddPrimaryPrimitive(std::make_unique<ReverseHash>(),
                                          keyset_info.key_info(0));
  prehash_set_builder.AddPrimitive(std::make_unique<ReverseHash>(),
                                   keyset_info.key_info(1));
  prehash_set_builder.AddPrimitive(std::make_unique<ReverseHash>(),
                                   keyset_info.key_info(2));
  absl::StatusOr<PrimitiveSet<Prehash>> prehash_set =
      std::move(prehash_set_builder).Build();
  ASSERT_THAT(prehash_set, IsOk());

  absl::StatusOr<std::unique_ptr<Prehash>> prehash_set_primitive =
      PrehashWrapper().Wrap(
          std::make_unique<PrimitiveSet<Prehash>>(*std::move(prehash_set)));
  ASSERT_THAT(prehash_set_primitive, IsOk());

  // Expected prehash components (in order):
  //   1. Prehash start byte = 0xff
  //   2. Key id = 0x0000007b
  //   3. Reversed input string
  EXPECT_THAT(
      (*prehash_set_primitive)->Compute("abcde"),
      IsOkAndHolds(absl::StrCat(HexDecodeOrDie("ff0000007b"), "edcba")));
}

TEST(PrehashWrapperTest, WrapFailsWhenEntryHasNoPrimitive) {
  KeysetInfo::KeyInfo key_info;
  key_info.set_output_prefix_type(OutputPrefixType::TINK);
  key_info.set_key_id(0x7b);
  key_info.set_status(KeyStatusType::ENABLED);
  absl::StatusOr<PrimitiveSet<Prehash>> built_set =
      PrimitiveSet<Prehash>::Builder()
          .AddPrimaryPrimitive(std::make_unique<ReverseHash>(), key_info)
          .Build();
  ASSERT_THAT(built_set, IsOk());
  auto prehash_set =
      std::make_unique<PrimitiveSet<Prehash>>(*std::move(built_set));
  prehash_set->get_all()[0]->ReleasePrimitive();

  EXPECT_THAT(PrehashWrapper().Wrap(std::move(prehash_set)).status(),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

class FailingPrehash : public Prehash {
 public:
  absl::StatusOr<std::string> Compute(
      absl::string_view /*data*/) const override {
    return absl::InternalError("FailingPrehash");
  }
};

class FullPrehash : public Prehash {
 public:
  absl::StatusOr<std::string> Compute(absl::string_view data) const override {
    return absl::StrCat("full:", data);
  }
};

KeysetInfo::KeyInfo PopulateKeyInfo(uint32_t key_id,
                                    OutputPrefixType output_prefix_type) {
  KeysetInfo::KeyInfo key_info;
  key_info.set_output_prefix_type(output_prefix_type);
  key_info.set_key_id(key_id);
  key_info.set_status(KeyStatusType::ENABLED);
  return key_info;
}

TEST(PrehashWrapperTest, WrapWithRawFullPrimitiveFails) {
  PrimitiveSet<Prehash>::Builder builder;
  builder.AddPrimaryPrimitive(/*primitive=*/nullptr,
                              std::make_unique<FullPrehash>(),
                              PopulateKeyInfo(0x7b, OutputPrefixType::RAW));
  absl::StatusOr<PrimitiveSet<Prehash>> prehash_set = std::move(builder).Build();
  ASSERT_THAT(prehash_set, IsOk());

  EXPECT_THAT(PrehashWrapper()
                  .Wrap(std::make_unique<PrimitiveSet<Prehash>>(
                      *std::move(prehash_set)))
                  .status(),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST(PrehashWrapperTest, WrapFailsWhenPrimaryFullPrimitiveIsMissing) {
  PrimitiveSet<Prehash>::Builder builder;
  builder.AddPrimaryPrimitive(/*primitive=*/nullptr,
                              std::make_unique<FullPrehash>(),
                              PopulateKeyInfo(0x7b, OutputPrefixType::TINK));
  absl::StatusOr<PrimitiveSet<Prehash>> built_set = std::move(builder).Build();
  ASSERT_THAT(built_set, IsOk());
  auto prehash_set =
      std::make_unique<PrimitiveSet<Prehash>>(*std::move(built_set));
  prehash_set->get_all()[0]->ReleaseFullPrimitive();

  EXPECT_THAT(PrehashWrapper().Wrap(std::move(prehash_set)).status(),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST(PrehashWrapperTest, WrapFailsWhenNonPrimaryEntryHasNoPrimitive) {
  PrimitiveSet<Prehash>::Builder builder;
  builder.AddPrimaryPrimitive(std::make_unique<ReverseHash>(),
                              PopulateKeyInfo(0x7b, OutputPrefixType::TINK));
  builder.AddPrimitive(/*primitive=*/nullptr, std::make_unique<FullPrehash>(),
                       PopulateKeyInfo(0x1c8, OutputPrefixType::LEGACY));
  absl::StatusOr<PrimitiveSet<Prehash>> built_set = std::move(builder).Build();
  ASSERT_THAT(built_set, IsOk());
  auto prehash_set =
      std::make_unique<PrimitiveSet<Prehash>>(*std::move(built_set));
  prehash_set->get_all_in_keyset_order()[1]->ReleaseFullPrimitive();

  EXPECT_THAT(PrehashWrapper().Wrap(std::move(prehash_set)).status(),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST(PrehashWrapperTest, WrapWithOnlyFullPrimitive) {
  PrimitiveSet<Prehash>::Builder builder;
  builder.AddPrimitive(
      /*primitive=*/nullptr, std::make_unique<FullPrehash>(),
      PopulateKeyInfo(0x7b, OutputPrefixType::WITH_ID_REQUIREMENT));
  builder.AddPrimaryPrimitive(/*primitive=*/nullptr,
                              std::make_unique<FullPrehash>(),
                              PopulateKeyInfo(0x1c8, OutputPrefixType::LEGACY));
  absl::StatusOr<PrimitiveSet<Prehash>> prehash_set = std::move(builder).Build();
  ASSERT_THAT(prehash_set, IsOk());

  absl::StatusOr<std::unique_ptr<Prehash>> prehash = PrehashWrapper().Wrap(
      std::make_unique<PrimitiveSet<Prehash>>(*std::move(prehash_set)));
  ASSERT_THAT(prehash, IsOk());
  EXPECT_THAT((*prehash)->Compute("abcde"), IsOkAndHolds("full:abcde"));
  EXPECT_THAT((*prehash)->Compute(""), IsOkAndHolds("full:"));
}

TEST(PrehashWrapperTest, FullPrimitiveTakesPrecedenceOverLegacyPrimitive) {
  PrimitiveSet<Prehash>::Builder builder;
  builder.AddPrimitive(
      std::make_unique<ReverseHash>(),
      PopulateKeyInfo(0x7b, OutputPrefixType::WITH_ID_REQUIREMENT));
  builder.AddPrimaryPrimitive(std::make_unique<FailingPrehash>(),
                              std::make_unique<FullPrehash>(),
                              PopulateKeyInfo(0x315, OutputPrefixType::TINK));
  absl::StatusOr<PrimitiveSet<Prehash>> prehash_set = std::move(builder).Build();
  ASSERT_THAT(prehash_set, IsOk());

  absl::StatusOr<std::unique_ptr<Prehash>> prehash = PrehashWrapper().Wrap(
      std::make_unique<PrimitiveSet<Prehash>>(*std::move(prehash_set)));
  ASSERT_THAT(prehash, IsOk());
  EXPECT_THAT((*prehash)->Compute("abcde"), IsOkAndHolds("full:abcde"));
}

TEST(PrehashWrapperTest, LegacyPrimaryWithFullNonPrimaryUsesLegacyPath) {
  PrimitiveSet<Prehash>::Builder builder;
  builder.AddPrimitive(
      /*primitive=*/nullptr, std::make_unique<FullPrehash>(),
      PopulateKeyInfo(0x7b, OutputPrefixType::WITH_ID_REQUIREMENT));
  builder.AddPrimaryPrimitive(std::make_unique<ReverseHash>(),
                              PopulateKeyInfo(0x315, OutputPrefixType::TINK));
  absl::StatusOr<PrimitiveSet<Prehash>> prehash_set = std::move(builder).Build();
  ASSERT_THAT(prehash_set, IsOk());

  absl::StatusOr<std::unique_ptr<Prehash>> prehash = PrehashWrapper().Wrap(
      std::make_unique<PrimitiveSet<Prehash>>(*std::move(prehash_set)));
  ASSERT_THAT(prehash, IsOk());
  EXPECT_THAT(
      (*prehash)->Compute("abcde"),
      IsOkAndHolds(absl::StrCat(HexDecodeOrDie("ff00000315"), "edcba")));
}

}  // namespace
}  // namespace internal
}  // namespace tink
}  // namespace crypto
