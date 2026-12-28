// Copyright 2017 Google LLC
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

#include "tink/signature/public_key_sign_wrapper.h"

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <tuple>
#include <utility>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/base/optimization.h"
#include "absl/container/flat_hash_map.h"
#include "absl/log/absl_check.h"
#include "absl/status/status.h"
#include "absl/status/status_matchers.h"
#include "absl/status/statusor.h"
#include "absl/strings/str_cat.h"
#include "absl/strings/string_view.h"
#include "tink/crypto_format.h"
#include "tink/internal/fips_utils.h"
#include "tink/internal/monitoring.h"
#include "tink/internal/monitoring_client_mocks.h"
#include "tink/internal/primitive_set.h"
#include "tink/internal/registry_impl.h"
#include "tink/partial_key_access.h"
#include "tink/public_key_sign.h"
#include "tink/public_key_verify.h"
#include "tink/registry.h"
#include "tink/rtti.h"
#include "tink/signature/ed25519_parameters.h"
#include "tink/signature/ed25519_private_key.h"
#include "tink/signature/failing_signature.h"
#include "tink/signature/internal/testing/ed25519_test_vectors.h"
#include "tink/signature/internal/testing/signature_test_vector.h"
#include "tink/signature/subtle/create_ed25519_signer.h"
#include "tink/signature/subtle/create_ed25519_verifier.h"
#include "tink/util/test_util.h"
#include "proto/tink.pb.h"

namespace crypto {
namespace tink {
namespace {

using ::absl_testing::IsOk;
using ::absl_testing::IsOkAndHolds;
using ::absl_testing::StatusIs;
using ::crypto::tink::internal::PrimitiveSet;
using ::crypto::tink::test::DummyPublicKeySign;
using ::crypto::tink::test::DummyPublicKeyVerify;
using ::google::crypto::tink::KeysetInfo;
using ::google::crypto::tink::KeyStatusType;
using ::google::crypto::tink::OutputPrefixType;
using ::testing::_;
using ::testing::ByMove;
using ::testing::Combine;
using ::testing::Eq;
using ::testing::HasSubstr;
using ::testing::IsNull;
using ::testing::Not;
using ::testing::NotNull;
using ::testing::Return;
using ::testing::SizeIs;
using ::testing::StartsWith;
using ::testing::StrictMock;
using ::testing::TestParamInfo;
using ::testing::TestWithParam;
using ::testing::Values;
using ::testing::ValuesIn;

enum class PrimitiveMode {
  kLegacy,
  kFull,
  kOnlyFull,
};

absl::string_view PrimitiveModeName(PrimitiveMode mode) {
  switch (mode) {
    case PrimitiveMode::kLegacy:
      return "LegacyPrimitives";
    case PrimitiveMode::kFull:
      return "FullPrimitives";
    case PrimitiveMode::kOnlyFull:
      return "OnlyFullPrimitives";
  }
  ABSL_UNREACHABLE();
}

absl::StatusOr<OutputPrefixType> ToOutputPrefixType(
    Ed25519Parameters::Variant variant) {
  switch (variant) {
    case Ed25519Parameters::Variant::kTink:
      return OutputPrefixType::TINK;
    case Ed25519Parameters::Variant::kCrunchy:
      return OutputPrefixType::CRUNCHY;
    case Ed25519Parameters::Variant::kLegacy:
      return OutputPrefixType::LEGACY;
    case Ed25519Parameters::Variant::kNoPrefix:
      return OutputPrefixType::RAW;
    default:
      return absl::InvalidArgumentError("Unsupported Ed25519 variant");
  }
}

std::string Ed25519TestVectorName(
    const TestParamInfo<
        std::tuple<PrimitiveMode, internal::SignatureTestVector>>& info) {
  const auto& [mode, tv] = info.param;
  const auto* ed25519_key =
      DynamicCast<const Ed25519PrivateKey*>(tv.signature_private_key.get());
  ABSL_CHECK(ed25519_key != nullptr);
  absl::string_view variant_name = "UnknownVariant";
  switch (ed25519_key->GetParameters().GetVariant()) {
    case Ed25519Parameters::Variant::kTink:
      variant_name = "Tink";
      break;
    case Ed25519Parameters::Variant::kCrunchy:
      variant_name = "Crunchy";
      break;
    case Ed25519Parameters::Variant::kLegacy:
      variant_name = "Legacy";
      break;
    case Ed25519Parameters::Variant::kNoPrefix:
      variant_name = "NoPrefix";
      break;
    default:
      break;
  }
  return absl::StrCat(PrimitiveModeName(mode), "_", variant_name);
}

absl::StatusOr<std::unique_ptr<PublicKeySign>> CreateRawEd25519Sign(
    const Ed25519PrivateKey& key) {
  absl::StatusOr<Ed25519Parameters> params =
      Ed25519Parameters::Create(Ed25519Parameters::Variant::kNoPrefix);
  if (!params.ok()) {
    return params.status();
  }
  absl::StatusOr<Ed25519PrivateKey> raw_key = Ed25519PrivateKey::Create(
      *params, key.GetPrivateKeyBytes(GetPartialKeyAccess()), std::nullopt,
      GetPartialKeyAccess());
  if (!raw_key.ok()) {
    return raw_key.status();
  }
  return subtle::CreateEd25519PublicKeySign(*raw_key);
}

KeysetInfo::KeyInfo PopulateKeyInfo(uint32_t key_id,
                                    OutputPrefixType out_prefix_type,
                                    KeyStatusType status) {
  KeysetInfo::KeyInfo key_info;
  key_info.set_output_prefix_type(out_prefix_type);
  key_info.set_key_id(key_id);
  key_info.set_status(status);
  return key_info;
}

// Creates a test keyset info object.
KeysetInfo CreateTestKeysetInfo() {
  KeysetInfo keyset_info;
  *keyset_info.add_key_info() =
      PopulateKeyInfo(/*key_id=*/1234543, OutputPrefixType::TINK,
                      /*status=*/KeyStatusType::ENABLED);
  *keyset_info.add_key_info() =
      PopulateKeyInfo(/*key_id=*/726329, OutputPrefixType::LEGACY,
                      /*status=*/KeyStatusType::ENABLED);
  *keyset_info.add_key_info() =
      PopulateKeyInfo(/*key_id=*/7213743, OutputPrefixType::TINK,
                      /*status=*/KeyStatusType::ENABLED);
  return keyset_info;
}

std::string ExpectedOutputPrefix(const KeysetInfo::KeyInfo& key_info) {
  if (key_info.output_prefix_type() == OutputPrefixType::WITH_ID_REQUIREMENT) {
    return "";
  }
  absl::StatusOr<std::string> output_prefix =
      CryptoFormat::GetOutputPrefix(key_info);
  ABSL_CHECK_OK(output_prefix);
  return *output_prefix;
}

std::unique_ptr<PublicKeySign> MakeFullDummyPublicKeySign(
    absl::string_view name, const KeysetInfo::KeyInfo& key_info) {
  absl::string_view message_suffix =
      key_info.output_prefix_type() == OutputPrefixType::LEGACY
          ? absl::string_view("\0", 1)
          : "";
  return std::make_unique<DummyPublicKeySign>(
      name, ExpectedOutputPrefix(key_info), message_suffix);
}

std::unique_ptr<PublicKeyVerify> MakeFullDummyPublicKeyVerify(
    absl::string_view name, const KeysetInfo::KeyInfo& key_info) {
  absl::string_view message_suffix =
      key_info.output_prefix_type() == OutputPrefixType::LEGACY
          ? absl::string_view("\0", 1)
          : "";
  return std::make_unique<DummyPublicKeyVerify>(
      name, ExpectedOutputPrefix(key_info), message_suffix);
}

class PublicKeySignSetWrapperTest : public TestWithParam<bool> {
 public:
  bool UseFullPrimitives() const { return GetParam(); }

  void AddPrimitive(absl::string_view name, const KeysetInfo::KeyInfo& key_info,
                    PrimitiveSet<PublicKeySign>::Builder& builder) {
    if (UseFullPrimitives()) {
      builder.AddPrimitive(CreateAlwaysFailingPublicKeySign("raw"),
                           MakeFullDummyPublicKeySign(name, key_info),
                           key_info);
    } else {
      builder.AddPrimitive(std::make_unique<DummyPublicKeySign>(name),
                           key_info);
    }
  }

  void AddPrimaryPrimitive(absl::string_view name,
                           const KeysetInfo::KeyInfo& key_info,
                           PrimitiveSet<PublicKeySign>::Builder& builder) {
    if (UseFullPrimitives()) {
      builder.AddPrimaryPrimitive(CreateAlwaysFailingPublicKeySign("raw"),
                                  MakeFullDummyPublicKeySign(name, key_info),
                                  key_info);
    } else {
      builder.AddPrimaryPrimitive(std::make_unique<DummyPublicKeySign>(name),
                                  key_info);
    }
  }

  void AddPrimaryAlwaysFailingPrimitive(
      const KeysetInfo::KeyInfo& key_info,
      PrimitiveSet<PublicKeySign>::Builder& builder) {
    if (UseFullPrimitives()) {
      builder.AddPrimaryPrimitive(CreateAlwaysFailingPublicKeySign("raw"),
                                  CreateAlwaysFailingPublicKeySign("full"),
                                  key_info);
    } else {
      builder.AddPrimaryPrimitive(CreateAlwaysFailingPublicKeySign("raw"),
                                  key_info);
    }
  }
};

INSTANTIATE_TEST_SUITE_P(PublicKeySignSetWrapperTest,
                         PublicKeySignSetWrapperTest, Values(false, true),
                         [](const TestParamInfo<bool>& info) {
                           return info.param ? "FullPrimitives"
                                             : "LegacyPrimitives";
                         });

TEST(PublicKeySignWrapperTest, WrapNullptr) {
  absl::StatusOr<std::unique_ptr<PublicKeySign>> pk_sign_result =
      PublicKeySignWrapper().Wrap(/*primitive_set=*/nullptr);
  EXPECT_THAT(pk_sign_result,
              StatusIs(absl::StatusCode::kInternal, HasSubstr("non-NULL")));
}

TEST(PublicKeySignWrapperTest, WrapEmpty) {
  absl::StatusOr<PrimitiveSet<PublicKeySign>> empty_pk_sign_set =
      PrimitiveSet<PublicKeySign>::Builder().Build();
  ASSERT_THAT(empty_pk_sign_set, IsOk());
  auto pk_sign_set = std::make_unique<PrimitiveSet<PublicKeySign>>(
      *std::move(empty_pk_sign_set));
  absl::StatusOr<std::unique_ptr<PublicKeySign>> pk_sign_result =
      PublicKeySignWrapper().Wrap(std::move(pk_sign_set));
  EXPECT_THAT(pk_sign_result, StatusIs(absl::StatusCode::kInvalidArgument,
                                       HasSubstr("no primary")));
}

TEST_P(PublicKeySignSetWrapperTest, Basic) {
  KeysetInfo keyset_info;
  *keyset_info.add_key_info() = PopulateKeyInfo(
      /*key_id=*/1234543, OutputPrefixType::TINK, KeyStatusType::ENABLED);
  *keyset_info.add_key_info() = PopulateKeyInfo(
      /*key_id=*/726329, OutputPrefixType::LEGACY, KeyStatusType::ENABLED);
  *keyset_info.add_key_info() = PopulateKeyInfo(
      /*key_id=*/7213743, OutputPrefixType::RAW, KeyStatusType::ENABLED);

  PrimitiveSet<PublicKeySign>::Builder pk_sign_set_builder;
  AddPrimitive("signature_0", keyset_info.key_info(0), pk_sign_set_builder);
  AddPrimitive("signature_1", keyset_info.key_info(1), pk_sign_set_builder);
  AddPrimaryPrimitive("signature_2", keyset_info.key_info(2),
                      pk_sign_set_builder);
  absl::StatusOr<PrimitiveSet<PublicKeySign>> pk_sign_set =
      std::move(pk_sign_set_builder).Build();
  ASSERT_THAT(pk_sign_set, IsOk());

  // Wrap pk_sign_set and test the resulting PublicKeySign.
  absl::StatusOr<std::unique_ptr<PublicKeySign>> pk_sign =
      PublicKeySignWrapper().Wrap(std::make_unique<PrimitiveSet<PublicKeySign>>(
          *std::move(pk_sign_set)));
  ASSERT_THAT(pk_sign, IsOk());
  std::string data = "some data to sign";
  absl::StatusOr<std::string> signature = (*pk_sign)->Sign(data);
  ASSERT_THAT(signature, IsOk());
  EXPECT_THAT(
      MakeFullDummyPublicKeyVerify("signature_2", keyset_info.key_info(2))
          ->Verify(*signature, data),
      IsOk());
}

absl::string_view OutputPrefixTypeName(OutputPrefixType prefix_type) {
  switch (prefix_type) {
    case OutputPrefixType::TINK:
      return "Tink";
    case OutputPrefixType::LEGACY:
      return "Legacy";
    case OutputPrefixType::CRUNCHY:
      return "Crunchy";
    case OutputPrefixType::RAW:
      return "Raw";
    case OutputPrefixType::WITH_ID_REQUIREMENT:
      return "WithIdRequirement";
    default:
      return "Unknown";
  }
}

std::string PrefixModeTestName(
    const TestParamInfo<std::tuple<bool, OutputPrefixType>>& info) {
  const auto& [use_full, prefix_type] = info.param;
  return absl::StrCat(use_full ? "FullPrimitives_" : "LegacyPrimitives_",
                      OutputPrefixTypeName(prefix_type));
}

absl::StatusOr<std::unique_ptr<PublicKeySign>> WrapPrimaryDummyPublicKeySign(
    bool use_full, const KeysetInfo::KeyInfo& primary_info) {
  PrimitiveSet<PublicKeySign>::Builder pk_sign_set_builder;
  if (use_full) {
    pk_sign_set_builder.AddPrimaryPrimitive(
        CreateAlwaysFailingPublicKeySign("raw"),
        MakeFullDummyPublicKeySign("primary", primary_info), primary_info);
  } else {
    pk_sign_set_builder.AddPrimaryPrimitive(
        std::make_unique<DummyPublicKeySign>("primary"), primary_info);
  }
  absl::StatusOr<PrimitiveSet<PublicKeySign>> pk_sign_set =
      std::move(pk_sign_set_builder).Build();
  if (!pk_sign_set.ok()) {
    return pk_sign_set.status();
  }
  return PublicKeySignWrapper().Wrap(
      std::make_unique<PrimitiveSet<PublicKeySign>>(*std::move(pk_sign_set)));
}

using PublicKeySignPrefixedKeyTest =
    TestWithParam<std::tuple<bool, OutputPrefixType>>;

TEST_P(PublicKeySignPrefixedKeyTest, SignsWithNonEmptyOutputPrefix) {
  const auto& [use_full, prefix_type] = GetParam();
  const KeysetInfo::KeyInfo primary_info = PopulateKeyInfo(
      /*key_id=*/1234543, prefix_type, KeyStatusType::ENABLED);
  absl::StatusOr<std::unique_ptr<PublicKeySign>> pk_sign =
      WrapPrimaryDummyPublicKeySign(use_full, primary_info);
  ASSERT_THAT(pk_sign, IsOk());

  constexpr absl::string_view kData = "some data to sign";
  absl::StatusOr<std::string> signature = (*pk_sign)->Sign(kData);
  ASSERT_THAT(signature, IsOk());
  std::string expected_prefix = ExpectedOutputPrefix(primary_info);
  ASSERT_THAT(expected_prefix, SizeIs(CryptoFormat::kNonRawPrefixSize));
  EXPECT_THAT(*signature, StartsWith(expected_prefix));
  EXPECT_THAT(MakeFullDummyPublicKeyVerify("primary", primary_info)
                  ->Verify(*signature, kData),
              IsOk());
}

INSTANTIATE_TEST_SUITE_P(PrefixedTypes, PublicKeySignPrefixedKeyTest,
                         Combine(Values(false, true),
                                 Values(OutputPrefixType::TINK,
                                        OutputPrefixType::LEGACY,
                                        OutputPrefixType::CRUNCHY)),
                         PrefixModeTestName);

using PublicKeySignUnprefixedKeyTest =
    TestWithParam<std::tuple<bool, OutputPrefixType>>;

TEST_P(PublicKeySignUnprefixedKeyTest, SignsWithoutOutputPrefix) {
  const auto& [use_full, prefix_type] = GetParam();
  const KeysetInfo::KeyInfo primary_info = PopulateKeyInfo(
      /*key_id=*/7213743, prefix_type, KeyStatusType::ENABLED);
  absl::StatusOr<std::unique_ptr<PublicKeySign>> pk_sign =
      WrapPrimaryDummyPublicKeySign(use_full, primary_info);
  ASSERT_THAT(pk_sign, IsOk());

  constexpr absl::string_view kData = "some data to sign";
  absl::StatusOr<std::string> signature = (*pk_sign)->Sign(kData);
  ASSERT_THAT(signature, IsOk());
  absl::StatusOr<std::string> expected_raw_signature =
      DummyPublicKeySign("primary").Sign(kData);
  ASSERT_THAT(expected_raw_signature, IsOk());
  EXPECT_THAT(*signature, Eq(*expected_raw_signature));
  EXPECT_THAT(MakeFullDummyPublicKeyVerify("primary", primary_info)
                  ->Verify(*signature, kData),
              IsOk());
}

INSTANTIATE_TEST_SUITE_P(UnprefixedTypes, PublicKeySignUnprefixedKeyTest,
                         Combine(Values(false, true),
                                 Values(OutputPrefixType::RAW,
                                        OutputPrefixType::WITH_ID_REQUIREMENT)),
                         PrefixModeTestName);

TEST_P(PublicKeySignSetWrapperTest, TestLegacySignatures) {
  // Prepare a set for the wrapper.
  KeysetInfo::KeyInfo key = PopulateKeyInfo(
      /*key_id=*/1234543, OutputPrefixType::LEGACY, KeyStatusType::ENABLED);
  std::string signature_name = "SomeLegacySignatures";

  PrimitiveSet<PublicKeySign>::Builder pk_sign_set_builder;
  AddPrimaryPrimitive(signature_name, key, pk_sign_set_builder);
  absl::StatusOr<PrimitiveSet<PublicKeySign>> pk_sign_set =
      std::move(pk_sign_set_builder).Build();
  ASSERT_THAT(pk_sign_set, IsOk());

  std::string data = "Some data to sign";

  // Wrap pk_sign_set and test the resulting PublicKeySign.
  absl::StatusOr<std::unique_ptr<PublicKeySign>> pk_sign =
      PublicKeySignWrapper().Wrap(std::make_unique<PrimitiveSet<PublicKeySign>>(
          *std::move(pk_sign_set)));
  ASSERT_THAT(pk_sign, IsOk());

  // Compute the signature via wrapper.
  absl::StatusOr<std::string> signature = (*pk_sign)->Sign(data);
  ASSERT_THAT(signature, IsOk());
  EXPECT_THAT(*signature, StartsWith(ExpectedOutputPrefix(key)));
  EXPECT_THAT(*signature, HasSubstr(signature_name));

  // Try verifying on raw PublicKeyVerify-primitive using original data.
  DummyPublicKeyVerify raw_pk_verify(signature_name);
  std::string raw_signature =
      signature->substr(CryptoFormat::kNonRawPrefixSize);
  EXPECT_THAT(raw_pk_verify.Verify(raw_signature, data),
              StatusIs(absl::StatusCode::kInvalidArgument));

  // Verify on raw PublicKeyVerify-primitive using legacy-formatted data.
  std::string legacy_data = data;
  legacy_data.append(1, CryptoFormat::kLegacyStartByte);
  EXPECT_THAT(raw_pk_verify.Verify(raw_signature, legacy_data), IsOk());
}

TEST(PublicKeySignWrapperTest,
     WrapFailsWhenPrimaryHasNoPrimitiveOrFullPrimitive) {
  KeysetInfo::KeyInfo key_info = PopulateKeyInfo(
      /*key_id=*/1234543, OutputPrefixType::TINK, KeyStatusType::ENABLED);
  absl::StatusOr<PrimitiveSet<PublicKeySign>> built_set =
      PrimitiveSet<PublicKeySign>::Builder()
          .AddPrimaryPrimitive(std::make_unique<DummyPublicKeySign>("sign0"),
                               MakeFullDummyPublicKeySign("sign0", key_info),
                               key_info)
          .Build();
  ASSERT_THAT(built_set, IsOk());
  auto sign_set =
      std::make_unique<PrimitiveSet<PublicKeySign>>(*std::move(built_set));
  sign_set->get_all()[0]->ReleasePrimitive();
  sign_set->get_all()[0]->ReleaseFullPrimitive();

  EXPECT_THAT(PublicKeySignWrapper().Wrap(std::move(sign_set)),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST(PublicKeySignWrapperTest,
     WrapFailsWhenNonPrimaryHasNoPrimitiveOrFullPrimitive) {
  KeysetInfo keyset_info = CreateTestKeysetInfo();
  absl::StatusOr<PrimitiveSet<PublicKeySign>> built_set =
      PrimitiveSet<PublicKeySign>::Builder()
          .AddPrimaryPrimitive(
              std::make_unique<DummyPublicKeySign>("sign0"),
              MakeFullDummyPublicKeySign("sign0", keyset_info.key_info(0)),
              keyset_info.key_info(0))
          .AddPrimitive(
              std::make_unique<DummyPublicKeySign>("sign1"),
              MakeFullDummyPublicKeySign("sign1", keyset_info.key_info(1)),
              keyset_info.key_info(1))
          .Build();
  ASSERT_THAT(built_set, IsOk());
  auto sign_set =
      std::make_unique<PrimitiveSet<PublicKeySign>>(*std::move(built_set));
  sign_set->get_all_in_keyset_order()[1]->ReleasePrimitive();
  sign_set->get_all_in_keyset_order()[1]->ReleaseFullPrimitive();

  EXPECT_THAT(PublicKeySignWrapper().Wrap(std::move(sign_set)),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST(PublicKeySignWrapperTest, WrapSucceedsWithOnlyFullPrimitive) {
  KeysetInfo keyset_info = CreateTestKeysetInfo();
  absl::StatusOr<PrimitiveSet<PublicKeySign>> built_set =
      PrimitiveSet<PublicKeySign>::Builder()
          .AddPrimitive(
              /*primitive=*/nullptr,
              MakeFullDummyPublicKeySign("sign0", keyset_info.key_info(0)),
              keyset_info.key_info(0))
          .AddPrimaryPrimitive(
              /*primitive=*/nullptr,
              MakeFullDummyPublicKeySign("sign1", keyset_info.key_info(1)),
              keyset_info.key_info(1))
          .Build();
  ASSERT_THAT(built_set, IsOk());

  absl::StatusOr<std::unique_ptr<PublicKeySign>> sign =
      PublicKeySignWrapper().Wrap(
          std::make_unique<PrimitiveSet<PublicKeySign>>(*std::move(built_set)));
  ASSERT_THAT(sign, IsOk());

  absl::StatusOr<std::string> signature = (*sign)->Sign("data");
  ASSERT_THAT(signature, IsOk());
  EXPECT_THAT(MakeFullDummyPublicKeyVerify("sign1", keyset_info.key_info(1))
                  ->Verify(*signature, "data"),
              IsOk());
}

absl::Status AddPrimaryEd25519Primitive(
    PrimitiveMode mode, const Ed25519PrivateKey& key,
    const KeysetInfo::KeyInfo& key_info,
    PrimitiveSet<PublicKeySign>::Builder& builder) {
  switch (mode) {
    case PrimitiveMode::kLegacy: {
      absl::StatusOr<std::unique_ptr<PublicKeySign>> raw_sign =
          CreateRawEd25519Sign(key);
      if (!raw_sign.ok()) {
        return raw_sign.status();
      }
      builder.AddPrimaryPrimitive(*std::move(raw_sign), key_info);
      return absl::OkStatus();
    }
    case PrimitiveMode::kFull: {
      absl::StatusOr<std::unique_ptr<PublicKeySign>> full_sign =
          subtle::CreateEd25519PublicKeySign(key);
      if (!full_sign.ok()) {
        return full_sign.status();
      }
      builder.AddPrimaryPrimitive(CreateAlwaysFailingPublicKeySign("raw"),
                                  *std::move(full_sign), key_info);
      return absl::OkStatus();
    }
    case PrimitiveMode::kOnlyFull: {
      absl::StatusOr<std::unique_ptr<PublicKeySign>> full_sign =
          subtle::CreateEd25519PublicKeySign(key);
      if (!full_sign.ok()) {
        return full_sign.status();
      }
      builder.AddPrimaryPrimitive(/*primitive=*/nullptr, *std::move(full_sign),
                                  key_info);
      return absl::OkStatus();
    }
  }
  return absl::InvalidArgumentError("Unsupported PrimitiveMode");
}

using PublicKeySignSetWrapperEd25519Test =
    TestWithParam<std::tuple<PrimitiveMode, internal::SignatureTestVector>>;

TEST_P(PublicKeySignSetWrapperEd25519Test, SignEd25519) {
  if (internal::IsFipsModeEnabled()) {
    GTEST_SKIP() << "Ed25519 is not supported in FIPS mode.";
  }
  const auto& [mode, tv] = GetParam();
  const auto* ed25519_key =
      DynamicCast<const Ed25519PrivateKey*>(tv.signature_private_key.get());
  ASSERT_THAT(ed25519_key, NotNull());

  absl::StatusOr<OutputPrefixType> prefix_type =
      ToOutputPrefixType(ed25519_key->GetParameters().GetVariant());
  ASSERT_THAT(prefix_type, IsOk());
  KeysetInfo::KeyInfo key_info = PopulateKeyInfo(
      static_cast<uint32_t>(ed25519_key->GetIdRequirement().value_or(1000)),
      *prefix_type, KeyStatusType::ENABLED);

  PrimitiveSet<PublicKeySign>::Builder pk_sign_set_builder;
  ASSERT_THAT(AddPrimaryEd25519Primitive(mode, *ed25519_key, key_info,
                                         pk_sign_set_builder),
              IsOk());

  absl::StatusOr<PrimitiveSet<PublicKeySign>> sign_set =
      std::move(pk_sign_set_builder).Build();
  ASSERT_THAT(sign_set, IsOk());
  absl::StatusOr<std::unique_ptr<PublicKeySign>> sign =
      PublicKeySignWrapper().Wrap(
          std::make_unique<PrimitiveSet<PublicKeySign>>(*std::move(sign_set)));
  ASSERT_THAT(sign, IsOk());

  absl::StatusOr<std::string> signature = (*sign)->Sign(tv.message);
  ASSERT_THAT(signature, IsOk());
  EXPECT_THAT(*signature, Eq(tv.signature));

  absl::StatusOr<std::unique_ptr<PublicKeyVerify>> verify =
      subtle::CreateEd25519PublicKeyVerify(ed25519_key->GetPublicKey());
  ASSERT_THAT(verify, IsOk());
  EXPECT_THAT((*verify)->Verify(*signature, tv.message), IsOk());
}

INSTANTIATE_TEST_SUITE_P(
    PublicKeySignSetWrapperEd25519Tests, PublicKeySignSetWrapperEd25519Test,
    Combine(Values(PrimitiveMode::kLegacy, PrimitiveMode::kFull,
                   PrimitiveMode::kOnlyFull),
            ValuesIn(internal::CreateEd25519TestVectors())),
    Ed25519TestVectorName);

// Tests for the monitoring behavior.
class PublicKeySignSetWrapperWithMonitoringTest
    : public PublicKeySignSetWrapperTest {
 protected:
  // Perform some common initialization: reset the global registry, set expected
  // calls for the mock monitoring factory and the returned clients.
  void SetUp() override {
    Registry::Reset();

    // Setup mocks for catching Monitoring calls.
    auto monitoring_client_factory =
        std::make_unique<internal::MockMonitoringClientFactory>();
    auto sign_monitoring_client =
        std::make_unique<StrictMock<internal::MockMonitoringClient>>();
    sign_monitoring_client_ = sign_monitoring_client.get();

    // Monitoring tests expect that the client factory will create the
    // corresponding internal::MockMonitoringClients.
    EXPECT_CALL(*monitoring_client_factory, New(_))
        .WillOnce(Return(
            ByMove(absl::StatusOr<std::unique_ptr<internal::MonitoringClient>>(
                std::move(sign_monitoring_client)))));

    ASSERT_THAT(internal::RegistryImpl::GlobalInstance()
                    .RegisterMonitoringClientFactory(
                        std::move(monitoring_client_factory)),
                IsOk());
    ASSERT_THAT(
        internal::RegistryImpl::GlobalInstance().GetMonitoringClientFactory(),
        Not(IsNull()));
  }

  // Cleanup the registry to avoid mock leaks.
  ~PublicKeySignSetWrapperWithMonitoringTest() override { Registry::Reset(); }

  internal::MockMonitoringClient* sign_monitoring_client_;
};

INSTANTIATE_TEST_SUITE_P(PublicKeySignSetWrapperWithMonitoringTest,
                         PublicKeySignSetWrapperWithMonitoringTest,
                         Values(false, true),
                         [](const TestParamInfo<bool>& info) {
                           return info.param ? "FullPrimitives"
                                             : "LegacyPrimitives";
                         });

// Test that successful sign operations are logged.
TEST_P(PublicKeySignSetWrapperWithMonitoringTest,
       WrapKeysetWithMonitoringSignSuccess) {
  KeysetInfo keyset_info = CreateTestKeysetInfo();
  const absl::flat_hash_map<std::string, std::string> kAnnotations = {
      {"key1", "value1"}, {"key2", "value2"}, {"key3", "value3"}};
  PrimitiveSet<PublicKeySign>::Builder pk_sign_set_builder;
  pk_sign_set_builder.AddAnnotations(kAnnotations);
  AddPrimitive("sign0", keyset_info.key_info(0), pk_sign_set_builder);
  AddPrimitive("sign1", keyset_info.key_info(1), pk_sign_set_builder);
  AddPrimaryPrimitive("sign2", keyset_info.key_info(2), pk_sign_set_builder);
  absl::StatusOr<PrimitiveSet<PublicKeySign>> public_key_sign_primitive_set =
      std::move(pk_sign_set_builder).Build();
  ASSERT_THAT(public_key_sign_primitive_set, IsOk());

  // Record the ID of the primary key.
  const uint32_t kPrimaryKeyId = keyset_info.key_info(2).key_id();

  // Create a PublicKeySign primitive and sign some data.
  absl::StatusOr<std::unique_ptr<PublicKeySign>> public_key_sign =
      PublicKeySignWrapper().Wrap(std::make_unique<PrimitiveSet<PublicKeySign>>(
          *std::move(public_key_sign_primitive_set)));
  ASSERT_THAT(public_key_sign, IsOkAndHolds(NotNull()));

  constexpr absl::string_view kMessage = "This is some message!";

  // Check that calling Sign triggers a Log() call.
  EXPECT_CALL(*sign_monitoring_client_, Log(kPrimaryKeyId, kMessage.size()));
  EXPECT_THAT((*public_key_sign)->Sign(kMessage), IsOk());
}

TEST_P(PublicKeySignSetWrapperWithMonitoringTest,
       WrapLegacyPrimaryWithMonitoringSignSuccess) {
  KeysetInfo keyset_info;
  *keyset_info.add_key_info() = PopulateKeyInfo(
      /*key_id=*/726329, OutputPrefixType::LEGACY, KeyStatusType::ENABLED);
  PrimitiveSet<PublicKeySign>::Builder pk_sign_set_builder;
  AddPrimaryPrimitive("sign0", keyset_info.key_info(0), pk_sign_set_builder);
  absl::StatusOr<PrimitiveSet<PublicKeySign>> public_key_sign_primitive_set =
      std::move(pk_sign_set_builder).Build();
  ASSERT_THAT(public_key_sign_primitive_set, IsOk());

  const uint32_t kPrimaryKeyId = keyset_info.key_info(0).key_id();
  absl::StatusOr<std::unique_ptr<PublicKeySign>> public_key_sign =
      PublicKeySignWrapper().Wrap(std::make_unique<PrimitiveSet<PublicKeySign>>(
          *std::move(public_key_sign_primitive_set)));
  ASSERT_THAT(public_key_sign, IsOkAndHolds(NotNull()));

  constexpr absl::string_view kMessage = "This is some message!";
  EXPECT_CALL(*sign_monitoring_client_, Log(kPrimaryKeyId, kMessage.size()));
  EXPECT_THAT((*public_key_sign)->Sign(kMessage), IsOk());
}

TEST_P(PublicKeySignSetWrapperWithMonitoringTest,
       WrapRawKeyWithMonitoringSignSuccess) {
  KeysetInfo keyset_info;
  *keyset_info.add_key_info() = PopulateKeyInfo(
      /*key_id=*/7213743, OutputPrefixType::RAW, KeyStatusType::ENABLED);
  PrimitiveSet<PublicKeySign>::Builder pk_sign_set_builder;
  AddPrimaryPrimitive("sign0", keyset_info.key_info(0), pk_sign_set_builder);
  absl::StatusOr<PrimitiveSet<PublicKeySign>> public_key_sign_primitive_set =
      std::move(pk_sign_set_builder).Build();
  ASSERT_THAT(public_key_sign_primitive_set, IsOk());

  const uint32_t kPrimaryKeyId = keyset_info.key_info(0).key_id();
  absl::StatusOr<std::unique_ptr<PublicKeySign>> public_key_sign =
      PublicKeySignWrapper().Wrap(std::make_unique<PrimitiveSet<PublicKeySign>>(
          *std::move(public_key_sign_primitive_set)));
  ASSERT_THAT(public_key_sign, IsOkAndHolds(NotNull()));

  constexpr absl::string_view kMessage = "This is some message!";
  EXPECT_CALL(*sign_monitoring_client_, Log(kPrimaryKeyId, kMessage.size()));
  EXPECT_THAT((*public_key_sign)->Sign(kMessage), IsOk());
}

TEST_P(PublicKeySignSetWrapperWithMonitoringTest,
       WrapKeysetWithMonitoringSignFailures) {
  // Create a primitive set and fill it with some entries.
  KeysetInfo keyset_info = CreateTestKeysetInfo();
  const absl::flat_hash_map<std::string, std::string> kAnnotations = {
      {"key1", "value1"}, {"key2", "value2"}, {"key3", "value3"}};
  PrimitiveSet<PublicKeySign>::Builder pk_sign_set_builder;
  pk_sign_set_builder.AddAnnotations(kAnnotations);
  AddPrimaryAlwaysFailingPrimitive(keyset_info.key_info(2),
                                   pk_sign_set_builder);
  absl::StatusOr<PrimitiveSet<PublicKeySign>> public_key_sign_primitive_set =
      std::move(pk_sign_set_builder).Build();
  ASSERT_THAT(public_key_sign_primitive_set, IsOk());

  // Create a PublicKeySign and sign some data.
  absl::StatusOr<std::unique_ptr<PublicKeySign>> public_key_sign =
      PublicKeySignWrapper().Wrap(std::make_unique<PrimitiveSet<PublicKeySign>>(
          *std::move(public_key_sign_primitive_set)));
  ASSERT_THAT(public_key_sign, IsOkAndHolds(NotNull()));

  constexpr absl::string_view kPlaintext = "This is some message!";

  // Check that calling Sign triggers a LogFailure() call.
  EXPECT_CALL(*sign_monitoring_client_, LogFailure());
  EXPECT_THAT((*public_key_sign)->Sign(kPlaintext),
              StatusIs(absl::StatusCode::kInternal,
                       HasSubstr(UseFullPrimitives() ? "full" : "raw")));
}

}  // namespace
}  // namespace tink
}  // namespace crypto
