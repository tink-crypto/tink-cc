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

#include "tink/signature/internal/sign_prehash_wrapper.h"

#include <cstdint>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/algorithm/container.h"
#include "absl/status/status.h"
#include "absl/status/status_matchers.h"
#include "absl/status/statusor.h"
#include "absl/strings/str_cat.h"
#include "absl/strings/string_view.h"
#include "absl/types/optional.h"
#include "tink/configuration.h"
#include "tink/insecure_secret_key_access.h"
#include "tink/internal/fips_utils.h"
#include "tink/internal/primitive_set.h"
#include "tink/internal/testing/wycheproof_util.h"
#include "tink/key_status.h"
#include "tink/keyset_handle.h"
#include "tink/partial_key_access.h"
#include "tink/public_key_verify.h"
#include "tink/restricted_data.h"
#include "tink/signature/internal/config_2026.h"
#include "tink/signature/ml_dsa_parameters.h"
#include "tink/signature/ml_dsa_private_key.h"
#include "tink/signature/ml_dsa_public_key.h"
#include "tink/signature/prehash.h"
#include "tink/signature/sign_prehash.h"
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
using ::testing::Not;

TEST(SignPrehashWrapperTest, WrapNullPtr) {
  EXPECT_THAT(SignPrehashWrapper().Wrap(nullptr).status(),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST(SignPrehashWrapperTest, WrapEmpty) {
  absl::StatusOr<PrimitiveSet<SignPrehash>> empty_prehash_sign_set =
      PrimitiveSet<SignPrehash>::Builder().Build();
  ASSERT_THAT(empty_prehash_sign_set, IsOk());
  auto prehash_sign_set = std::make_unique<PrimitiveSet<SignPrehash>>(
      *std::move(empty_prehash_sign_set));
  EXPECT_THAT(SignPrehashWrapper().Wrap(std::move(prehash_sign_set)).status(),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

class ReverseSign : public SignPrehash {
 public:
  absl::StatusOr<std::string> Sign(absl::string_view prehash) const override {
    std::string output = std::string(prehash);
    absl::c_reverse(output);
    return output;
  }
};

TEST(SignPrehashWrapperTest, WrapWithRawPrimitiveNotAllowed) {
  KeysetInfo::KeyInfo* key_info;
  KeysetInfo keyset_info;

  key_info = keyset_info.add_key_info();
  key_info->set_output_prefix_type(OutputPrefixType::RAW);
  key_info->set_key_id(0x7b);
  key_info->set_status(KeyStatusType::ENABLED);

  PrimitiveSet<SignPrehash>::Builder sign_set_builder;
  sign_set_builder.AddPrimaryPrimitive(std::make_unique<ReverseSign>(),
                                       keyset_info.key_info(0));
  absl::StatusOr<PrimitiveSet<SignPrehash>> sign_set =
      std::move(sign_set_builder).Build();
  ASSERT_THAT(sign_set, IsOk());

  absl::StatusOr<std::unique_ptr<SignPrehash>> sign_set_primitive =
      SignPrehashWrapper().Wrap(
          std::make_unique<PrimitiveSet<SignPrehash>>(*std::move(sign_set)));
  EXPECT_THAT(sign_set_primitive.status(),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST(SignPrehashWrapperTest, WrapWithTinkPrimary) {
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

  PrimitiveSet<SignPrehash>::Builder sign_set_builder;
  sign_set_builder.AddPrimitive(std::make_unique<ReverseSign>(),
                                keyset_info.key_info(0));
  sign_set_builder.AddPrimitive(std::make_unique<ReverseSign>(),
                                keyset_info.key_info(1));
  // Primary prehash sign primitive has key id 0x315 (from above).
  sign_set_builder.AddPrimaryPrimitive(std::make_unique<ReverseSign>(),
                                       keyset_info.key_info(2));
  absl::StatusOr<PrimitiveSet<SignPrehash>> sign_set =
      std::move(sign_set_builder).Build();
  ASSERT_THAT(sign_set, IsOk());

  absl::StatusOr<std::unique_ptr<SignPrehash>> sign_set_primitive =
      SignPrehashWrapper().Wrap(
          std::make_unique<PrimitiveSet<SignPrehash>>(*std::move(sign_set)));
  ASSERT_THAT(sign_set_primitive, IsOk());

  // Expected signature components (in order):
  //   1. Tink start byte = 0x01
  //   2. Key id = 0x00000315
  //   3. Reversed input string
  std::string prehash_prefix = HexDecodeOrDie("ff00000315");
  std::string signature_prefix = HexDecodeOrDie("0100000315");
  EXPECT_THAT(
      (*sign_set_primitive)->Sign(absl::StrCat(prehash_prefix, "abcde")),
      IsOkAndHolds(absl::StrCat(signature_prefix, "edcba")));
}

TEST(SignPrehashWrapperTest, WrapWithLegacyPrimary) {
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

  PrimitiveSet<SignPrehash>::Builder sign_set_builder;
  sign_set_builder.AddPrimitive(std::make_unique<ReverseSign>(),
                                keyset_info.key_info(0));
  // Primary prehash sign primitive has key id 0x1c8 (from above).
  sign_set_builder.AddPrimaryPrimitive(std::make_unique<ReverseSign>(),
                                       keyset_info.key_info(1));
  sign_set_builder.AddPrimitive(std::make_unique<ReverseSign>(),
                                keyset_info.key_info(2));
  absl::StatusOr<PrimitiveSet<SignPrehash>> sign_set =
      std::move(sign_set_builder).Build();
  ASSERT_THAT(sign_set, IsOk());

  absl::StatusOr<std::unique_ptr<SignPrehash>> sign_set_primitive =
      SignPrehashWrapper().Wrap(
          std::make_unique<PrimitiveSet<SignPrehash>>(*std::move(sign_set)));
  ASSERT_THAT(sign_set_primitive, IsOk());

  // Expected signature components (in order):
  //   1. Legacy start byte = 0x00
  //   2. Key id = 0x000001c8
  //   3. Reversed input string
  std::string prehash_prefix = HexDecodeOrDie("ff000001c8");
  std::string signature_prefix = HexDecodeOrDie("00000001c8");
  EXPECT_THAT(
      (*sign_set_primitive)->Sign(absl::StrCat(prehash_prefix, "abcde")),
      IsOkAndHolds(absl::StrCat(signature_prefix, "edcba")));
}

TEST(SignPrehashWrapperTest, WrapWithWithIdRequirementPrimary) {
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

  PrimitiveSet<SignPrehash>::Builder sign_set_builder;
  // Primary prehash sign primitive has key id 0x7b (from above).
  sign_set_builder.AddPrimaryPrimitive(std::make_unique<ReverseSign>(),
                                       keyset_info.key_info(0));
  sign_set_builder.AddPrimitive(std::make_unique<ReverseSign>(),
                                keyset_info.key_info(1));
  sign_set_builder.AddPrimitive(std::make_unique<ReverseSign>(),
                                keyset_info.key_info(2));
  absl::StatusOr<PrimitiveSet<SignPrehash>> sign_set =
      std::move(sign_set_builder).Build();
  ASSERT_THAT(sign_set, IsOk());

  absl::StatusOr<std::unique_ptr<SignPrehash>> sign_set_primitive =
      SignPrehashWrapper().Wrap(
          std::make_unique<PrimitiveSet<SignPrehash>>(*std::move(sign_set)));
  ASSERT_THAT(sign_set_primitive, IsOk());

  std::string prehash_prefix = HexDecodeOrDie("ff0000007b");
  EXPECT_THAT(
      (*sign_set_primitive)->Sign(absl::StrCat(prehash_prefix, "abcde")),
      IsOkAndHolds("edcba"));
}

struct KeySpec {
  OutputPrefixType prefix_type;
  uint32_t key_id;
  bool is_primary;
};

absl::StatusOr<std::unique_ptr<SignPrehash>> WrapSignPrehashKeys(
    const std::vector<KeySpec>& keys) {
  PrimitiveSet<SignPrehash>::Builder builder;
  for (const KeySpec& spec : keys) {
    KeysetInfo::KeyInfo info;
    info.set_output_prefix_type(spec.prefix_type);
    info.set_key_id(spec.key_id);
    info.set_status(KeyStatusType::ENABLED);
    if (spec.is_primary) {
      builder.AddPrimaryPrimitive(std::make_unique<ReverseSign>(), info);
    } else {
      builder.AddPrimitive(std::make_unique<ReverseSign>(), info);
    }
  }
  absl::StatusOr<PrimitiveSet<SignPrehash>> sign_set =
      std::move(builder).Build();
  if (!sign_set.ok()) {
    return sign_set.status();
  }
  return SignPrehashWrapper().Wrap(
      std::make_unique<PrimitiveSet<SignPrehash>>(*std::move(sign_set)));
}

TEST(SignPrehashWrapperTest, SignWithNonPrimaryKeyAndEmptyPayload) {
  absl::StatusOr<std::unique_ptr<SignPrehash>> signer = WrapSignPrehashKeys({
      {OutputPrefixType::WITH_ID_REQUIREMENT, 0x7b, false},
      {OutputPrefixType::LEGACY, 0x1c8, false},
      {OutputPrefixType::TINK, 0x315, true},
      {OutputPrefixType::TINK, 0xfe800001, false},
  });
  ASSERT_THAT(signer, IsOk());

  EXPECT_THAT(
      (*signer)->Sign(absl::StrCat(HexDecodeOrDie("ff0000007b"), "abcde")),
      IsOkAndHolds("edcba"));
  EXPECT_THAT(
      (*signer)->Sign(absl::StrCat(HexDecodeOrDie("ff000001c8"), "abcde")),
      IsOkAndHolds(absl::StrCat(HexDecodeOrDie("00000001c8"), "edcba")));
  EXPECT_THAT(
      (*signer)->Sign(absl::StrCat(HexDecodeOrDie("fffe800001"), "abcde")),
      IsOkAndHolds(absl::StrCat(HexDecodeOrDie("01fe800001"), "edcba")));
  EXPECT_THAT((*signer)->Sign(HexDecodeOrDie("ff00000315")),
              IsOkAndHolds(HexDecodeOrDie("0100000315")));
}

TEST(SignPrehashWrapperTest, SignFailsOnInvalidPrefixOrUnknownKeyId) {
  absl::StatusOr<std::unique_ptr<SignPrehash>> signer = WrapSignPrehashKeys({
      {OutputPrefixType::TINK, 0x315, true},
  });
  ASSERT_THAT(signer, IsOk());

  for (absl::string_view short_hex : {"", "ff", "ff000003"}) {
    SCOPED_TRACE(short_hex);
    EXPECT_THAT((*signer)->Sign(HexDecodeOrDie(short_hex)),
                StatusIs(absl::StatusCode::kInvalidArgument));
  }
  for (absl::string_view bad_prefix_hex :
       {"0100000315", "0000000315", "fe00000315"}) {
    SCOPED_TRACE(bad_prefix_hex);
    EXPECT_THAT(
        (*signer)->Sign(absl::StrCat(HexDecodeOrDie(bad_prefix_hex), "abcde")),
        StatusIs(absl::StatusCode::kInvalidArgument));
  }
  for (absl::string_view unknown_id_hex : {"ffdeadbeef", "ff15030000"}) {
    SCOPED_TRACE(unknown_id_hex);
    EXPECT_THAT(
        (*signer)->Sign(absl::StrCat(HexDecodeOrDie(unknown_id_hex), "abcde")),
        StatusIs(absl::StatusCode::kNotFound));
  }
}

using ::testing::TestWithParam;
using ::testing::Values;

// Wycheproof test vectors from mldsa_{44,65,87}_sign_seed_test.json.
struct WycheproofTestCase {
  MlDsaParameters::Instance instance;
  std::string filename;
};

using SignPrehashWrapperWycheproofTest = TestWithParam<WycheproofTestCase>;

INSTANTIATE_TEST_SUITE_P(
    SignPrehashWrapperWycheproofTestSuite, SignPrehashWrapperWycheproofTest,
    Values(WycheproofTestCase{MlDsaParameters::Instance::kMlDsa44,
                              "mldsa_44_sign_seed_test.json"},
           WycheproofTestCase{MlDsaParameters::Instance::kMlDsa65,
                              "mldsa_65_sign_seed_test.json"},
           WycheproofTestCase{MlDsaParameters::Instance::kMlDsa87,
                              "mldsa_87_sign_seed_test.json"}));

TEST_P(SignPrehashWrapperWycheproofTest,
       PrehashSignVerifyWycheproofTestVectors) {
  if (internal::IsFipsModeEnabled() && !internal::IsFipsEnabledInSsl()) {
    GTEST_SKIP()
        << "Test is skipped if kOnlyUseFips but BoringCrypto is unavailable.";
  }

  WycheproofTestCase test_case = GetParam();

  absl::StatusOr<google::protobuf::Struct> parsed_input =
      wycheproof_testing::ReadTestVectorsV1(test_case.filename);
  ASSERT_THAT(parsed_input, IsOk());

  Configuration config;
  ASSERT_THAT(AddSignature2026(config), IsOk());

  absl::StatusOr<MlDsaParameters> key_parameters = MlDsaParameters::Create(
      test_case.instance, MlDsaParameters::Variant::kNoPrefixWithPrehashId);
  ASSERT_THAT(key_parameters, IsOk());

  const google::protobuf::Value& test_groups =
      parsed_input->fields().at("testGroups");
  for (const google::protobuf::Value& test_group :
       test_groups.list_value().values()) {
    bool initialized = false;
    constexpr uint32_t kKeyId = 0x01020304;
    absl::StatusOr<std::unique_ptr<Prehash>> prehasher;
    absl::StatusOr<std::unique_ptr<SignPrehash>> prehash_signer;
    absl::StatusOr<std::unique_ptr<PublicKeyVerify>> verifier;

    for (const google::protobuf::Value& test :
         test_group.struct_value().fields().at("tests").list_value().values()) {
      auto test_fields = test.struct_value().fields();

      if (wycheproof_testing::HasAnyFlag(test_fields.at("flags"),
                                         {"Internal", "Randomized"})) {
        continue;
      }

      if (!initialized) {
        std::string private_seed_bytes =
            wycheproof_testing::GetBytesFromHexValue(
                test_group.struct_value().fields().at("privateSeed"));
        RestrictedData private_seed(private_seed_bytes,
                                    InsecureSecretKeyAccess::Get());

        absl::StatusOr<MlDsaPrivateKey> private_key = MlDsaPrivateKey::Create(
            *key_parameters, private_seed,
            /*id_requirement=*/kKeyId, GetPartialKeyAccess());
        if (wycheproof_testing::HasFlag(test_fields.at("flags"),
                                        "IncorrectPrivateKeyLength")) {
          ASSERT_THAT(private_key, Not(IsOk()));
          continue;
        }
        ASSERT_THAT(private_key, IsOk());

        absl::StatusOr<KeysetHandle> private_handle =
            KeysetHandleBuilder()
                .AddEntry(KeysetHandleBuilder::Entry::CreateFromCopyableKey(
                    *private_key, KeyStatus::kEnabled,
                    /*is_primary=*/true))
                .Build();
        ASSERT_THAT(private_handle, IsOk());

        absl::StatusOr<KeysetHandle> public_handle =
            KeysetHandleBuilder()
                .AddEntry(KeysetHandleBuilder::Entry::CreateFromCopyableKey(
                    private_key->GetPublicKey(), KeyStatus::kEnabled,
                    /*is_primary=*/true))
                .Build();
        ASSERT_THAT(public_handle, IsOk());

        prehasher = public_handle->GetPrimitive<Prehash>(config);
        ASSERT_THAT(prehasher, IsOk());

        prehash_signer = private_handle->GetPrimitive<SignPrehash>(config);
        ASSERT_THAT(prehash_signer, IsOk());

        verifier = public_handle->GetPrimitive<PublicKeyVerify>(config);
        ASSERT_THAT(verifier, IsOk());
        initialized = true;
      }

      std::string msg =
          wycheproof_testing::GetBytesFromHexValue(test_fields.at("msg"));

      absl::StatusOr<std::string> prehash = (*prehasher)->Compute(msg);
      ASSERT_THAT(prehash, IsOk());

      absl::StatusOr<std::string> signature = (*prehash_signer)->Sign(*prehash);
      ASSERT_THAT(signature, IsOk());

      EXPECT_THAT((*verifier)->Verify(*signature, msg), IsOk());
    }
  }
}

TEST(SignPrehashWrapperTest, WrapFailsWhenEntryHasNoPrimitive) {
  KeysetInfo::KeyInfo key_info;
  key_info.set_output_prefix_type(OutputPrefixType::WITH_ID_REQUIREMENT);
  key_info.set_key_id(0x7b);
  key_info.set_status(KeyStatusType::ENABLED);
  absl::StatusOr<PrimitiveSet<SignPrehash>> built_set =
      PrimitiveSet<SignPrehash>::Builder()
          .AddPrimaryPrimitive(std::make_unique<ReverseSign>(), key_info)
          .Build();
  ASSERT_THAT(built_set, IsOk());
  auto sign_set =
      std::make_unique<PrimitiveSet<SignPrehash>>(*std::move(built_set));
  sign_set->get_all()[0]->ReleasePrimitive();

  EXPECT_THAT(SignPrehashWrapper().Wrap(std::move(sign_set)).status(),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

class FailingSignPrehash : public SignPrehash {
 public:
  absl::StatusOr<std::string> Sign(
      absl::string_view /*prehash*/) const override {
    return absl::InternalError("FailingSignPrehash");
  }
};

class FullEchoSignPrehash : public SignPrehash {
 public:
  absl::StatusOr<std::string> Sign(absl::string_view prehash) const override {
    return absl::StrCat("full:", prehash);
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

TEST(SignPrehashWrapperTest, WrapWithRawFullPrimitiveFails) {
  PrimitiveSet<SignPrehash>::Builder builder;
  builder.AddPrimaryPrimitive(/*primitive=*/nullptr,
                              std::make_unique<FullEchoSignPrehash>(),
                              PopulateKeyInfo(0x7b, OutputPrefixType::RAW));
  absl::StatusOr<PrimitiveSet<SignPrehash>> sign_set =
      std::move(builder).Build();
  ASSERT_THAT(sign_set, IsOk());

  EXPECT_THAT(SignPrehashWrapper()
                  .Wrap(std::make_unique<PrimitiveSet<SignPrehash>>(
                      *std::move(sign_set)))
                  .status(),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST(SignPrehashWrapperTest, WrapFailsWhenPrimaryFullPrimitiveIsMissing) {
  PrimitiveSet<SignPrehash>::Builder builder;
  builder.AddPrimaryPrimitive(
      /*primitive=*/nullptr, std::make_unique<FullEchoSignPrehash>(),
      PopulateKeyInfo(0x7b, OutputPrefixType::WITH_ID_REQUIREMENT));
  absl::StatusOr<PrimitiveSet<SignPrehash>> built_set =
      std::move(builder).Build();
  ASSERT_THAT(built_set, IsOk());
  auto sign_set =
      std::make_unique<PrimitiveSet<SignPrehash>>(*std::move(built_set));
  sign_set->get_all()[0]->ReleaseFullPrimitive();

  EXPECT_THAT(SignPrehashWrapper().Wrap(std::move(sign_set)).status(),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST(SignPrehashWrapperTest, WrapFailsWhenNonPrimaryEntryHasNoPrimitive) {
  PrimitiveSet<SignPrehash>::Builder builder;
  builder.AddPrimaryPrimitive(
      std::make_unique<ReverseSign>(),
      PopulateKeyInfo(0x7b, OutputPrefixType::WITH_ID_REQUIREMENT));
  builder.AddPrimitive(/*primitive=*/nullptr,
                       std::make_unique<FullEchoSignPrehash>(),
                       PopulateKeyInfo(0x315, OutputPrefixType::TINK));
  absl::StatusOr<PrimitiveSet<SignPrehash>> built_set =
      std::move(builder).Build();
  ASSERT_THAT(built_set, IsOk());
  auto sign_set =
      std::make_unique<PrimitiveSet<SignPrehash>>(*std::move(built_set));
  sign_set->get_all_in_keyset_order()[1]->ReleaseFullPrimitive();

  EXPECT_THAT(SignPrehashWrapper().Wrap(std::move(sign_set)).status(),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST(SignPrehashWrapperTest, WrapWithOnlyFullPrimitives) {
  PrimitiveSet<SignPrehash>::Builder builder;
  builder.AddPrimitive(
      /*primitive=*/nullptr, std::make_unique<FullEchoSignPrehash>(),
      PopulateKeyInfo(0x7b, OutputPrefixType::WITH_ID_REQUIREMENT));
  builder.AddPrimitive(/*primitive=*/nullptr,
                       std::make_unique<FullEchoSignPrehash>(),
                       PopulateKeyInfo(0x1c8, OutputPrefixType::LEGACY));
  builder.AddPrimaryPrimitive(/*primitive=*/nullptr,
                              std::make_unique<FullEchoSignPrehash>(),
                              PopulateKeyInfo(0x315, OutputPrefixType::TINK));
  absl::StatusOr<PrimitiveSet<SignPrehash>> sign_set =
      std::move(builder).Build();
  ASSERT_THAT(sign_set, IsOk());

  absl::StatusOr<std::unique_ptr<SignPrehash>> signer =
      SignPrehashWrapper().Wrap(
          std::make_unique<PrimitiveSet<SignPrehash>>(*std::move(sign_set)));
  ASSERT_THAT(signer, IsOk());

  std::string tink_prehash = absl::StrCat(HexDecodeOrDie("ff00000315"), "abcde");
  EXPECT_THAT((*signer)->Sign(tink_prehash),
              IsOkAndHolds(absl::StrCat("full:", tink_prehash)));

  std::string legacy_prehash =
      absl::StrCat(HexDecodeOrDie("ff000001c8"), "abcde");
  EXPECT_THAT((*signer)->Sign(legacy_prehash),
              IsOkAndHolds(absl::StrCat("full:", legacy_prehash)));

  std::string id_req_prehash = HexDecodeOrDie("ff0000007b");
  EXPECT_THAT((*signer)->Sign(id_req_prehash),
              IsOkAndHolds(absl::StrCat("full:", id_req_prehash)));

  EXPECT_THAT((*signer)->Sign(absl::StrCat(HexDecodeOrDie("0100000315"), "a")),
              StatusIs(absl::StatusCode::kInvalidArgument));
  EXPECT_THAT((*signer)->Sign(absl::StrCat(HexDecodeOrDie("ffdeadbeef"), "a")),
              StatusIs(absl::StatusCode::kNotFound));
}

TEST(SignPrehashWrapperTest, FullPrimitivePrecedenceAndMixedKeyset) {
  PrimitiveSet<SignPrehash>::Builder builder;
  builder.AddPrimitive(
      /*primitive=*/nullptr, std::make_unique<FullEchoSignPrehash>(),
      PopulateKeyInfo(0x7b, OutputPrefixType::WITH_ID_REQUIREMENT));
  builder.AddPrimitive(std::make_unique<ReverseSign>(),
                       PopulateKeyInfo(0x1c8, OutputPrefixType::LEGACY));
  builder.AddPrimaryPrimitive(std::make_unique<FailingSignPrehash>(),
                              std::make_unique<FullEchoSignPrehash>(),
                              PopulateKeyInfo(0x315, OutputPrefixType::TINK));
  absl::StatusOr<PrimitiveSet<SignPrehash>> sign_set =
      std::move(builder).Build();
  ASSERT_THAT(sign_set, IsOk());

  absl::StatusOr<std::unique_ptr<SignPrehash>> signer =
      SignPrehashWrapper().Wrap(
          std::make_unique<PrimitiveSet<SignPrehash>>(*std::move(sign_set)));
  ASSERT_THAT(signer, IsOk());

  std::string tink_prehash = absl::StrCat(HexDecodeOrDie("ff00000315"), "abcde");
  EXPECT_THAT((*signer)->Sign(tink_prehash),
              IsOkAndHolds(absl::StrCat("full:", tink_prehash)));

  EXPECT_THAT(
      (*signer)->Sign(absl::StrCat(HexDecodeOrDie("ff000001c8"), "abcde")),
      IsOkAndHolds(absl::StrCat(HexDecodeOrDie("00000001c8"), "edcba")));

  std::string id_req_prehash =
      absl::StrCat(HexDecodeOrDie("ff0000007b"), "abcde");
  EXPECT_THAT((*signer)->Sign(id_req_prehash),
              IsOkAndHolds(absl::StrCat("full:", id_req_prehash)));
}

}  // namespace
}  // namespace internal
}  // namespace tink
}  // namespace crypto
