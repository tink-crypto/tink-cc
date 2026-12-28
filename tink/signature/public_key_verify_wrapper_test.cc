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

#include "tink/signature/public_key_verify_wrapper.h"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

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
#include "tink/signature/ecdsa_parameters.h"
#include "tink/signature/ecdsa_private_key.h"
#include "tink/signature/ecdsa_public_key.h"
#include "tink/signature/ed25519_parameters.h"
#include "tink/signature/ed25519_private_key.h"
#include "tink/signature/ed25519_public_key.h"
#include "tink/signature/failing_signature.h"
#include "tink/signature/internal/testing/ecdsa_test_vectors.h"
#include "tink/signature/internal/testing/ed25519_test_vectors.h"
#include "tink/signature/internal/testing/signature_test_vector.h"
#include "tink/signature/subtle/create_ecdsa_verifier.h"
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
using ::testing::HasSubstr;
using ::testing::IsNull;
using ::testing::Not;
using ::testing::NotNull;
using ::testing::Return;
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

absl::StatusOr<OutputPrefixType> ToOutputPrefixType(
    EcdsaParameters::Variant variant) {
  switch (variant) {
    case EcdsaParameters::Variant::kTink:
      return OutputPrefixType::TINK;
    case EcdsaParameters::Variant::kCrunchy:
      return OutputPrefixType::CRUNCHY;
    case EcdsaParameters::Variant::kLegacy:
      return OutputPrefixType::LEGACY;
    case EcdsaParameters::Variant::kNoPrefix:
      return OutputPrefixType::RAW;
    case EcdsaParameters::Variant::kNoPrefixWithPrehashId:
      return OutputPrefixType::WITH_ID_REQUIREMENT;
    default:
      return absl::InvalidArgumentError("Unsupported ECDSA variant");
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

std::string EcdsaTestVectorName(
    const TestParamInfo<
        std::tuple<PrimitiveMode, internal::SignatureTestVector>>& info) {
  const auto& [mode, tv] = info.param;
  const auto* ecdsa_key =
      DynamicCast<const EcdsaPrivateKey*>(tv.signature_private_key.get());
  ABSL_CHECK(ecdsa_key != nullptr);
  const EcdsaParameters& params = ecdsa_key->GetParameters();
  absl::string_view curve_name = "UnknownCurve";
  switch (params.GetCurveType()) {
    case EcdsaParameters::CurveType::kNistP256:
      curve_name = "P256";
      break;
    case EcdsaParameters::CurveType::kNistP384:
      curve_name = "P384";
      break;
    case EcdsaParameters::CurveType::kNistP521:
      curve_name = "P521";
      break;
    default:
      break;
  }
  absl::string_view hash_name = "UnknownHash";
  switch (params.GetHashType()) {
    case EcdsaParameters::HashType::kSha256:
      hash_name = "Sha256";
      break;
    case EcdsaParameters::HashType::kSha384:
      hash_name = "Sha384";
      break;
    case EcdsaParameters::HashType::kSha512:
      hash_name = "Sha512";
      break;
    default:
      break;
  }
  absl::string_view encoding_name = "UnknownEncoding";
  switch (params.GetSignatureEncoding()) {
    case EcdsaParameters::SignatureEncoding::kDer:
      encoding_name = "Der";
      break;
    case EcdsaParameters::SignatureEncoding::kIeeeP1363:
      encoding_name = "IeeeP1363";
      break;
    default:
      break;
  }
  absl::string_view variant_name = "UnknownVariant";
  switch (params.GetVariant()) {
    case EcdsaParameters::Variant::kTink:
      variant_name = "Tink";
      break;
    case EcdsaParameters::Variant::kCrunchy:
      variant_name = "Crunchy";
      break;
    case EcdsaParameters::Variant::kLegacy:
      variant_name = "Legacy";
      break;
    case EcdsaParameters::Variant::kNoPrefix:
      variant_name = "NoPrefix";
      break;
    case EcdsaParameters::Variant::kNoPrefixWithPrehashId:
      variant_name = "NoPrefixWithPrehashId";
      break;
    default:
      break;
  }
  return absl::StrCat(PrimitiveModeName(mode), "_", curve_name, "_", hash_name,
                      "_", encoding_name, "_", variant_name);
}

absl::StatusOr<std::unique_ptr<PublicKeyVerify>> CreateRawEd25519Verify(
    const Ed25519PublicKey& key) {
  absl::StatusOr<Ed25519Parameters> params =
      Ed25519Parameters::Create(Ed25519Parameters::Variant::kNoPrefix);
  if (!params.ok()) {
    return params.status();
  }
  absl::StatusOr<Ed25519PublicKey> raw_key = Ed25519PublicKey::Create(
      *params, key.GetPublicKeyBytes(GetPartialKeyAccess()), std::nullopt,
      GetPartialKeyAccess());
  if (!raw_key.ok()) {
    return raw_key.status();
  }
  return subtle::CreateEd25519PublicKeyVerify(*raw_key);
}

absl::StatusOr<std::unique_ptr<PublicKeyVerify>> CreateRawEcdsaVerify(
    const EcdsaPublicKey& key) {
  absl::StatusOr<EcdsaParameters> params =
      EcdsaParameters::Builder()
          .SetCurveType(key.GetParameters().GetCurveType())
          .SetHashType(key.GetParameters().GetHashType())
          .SetSignatureEncoding(key.GetParameters().GetSignatureEncoding())
          .SetVariant(EcdsaParameters::Variant::kNoPrefix)
          .Build();
  if (!params.ok()) {
    return params.status();
  }
  absl::StatusOr<EcdsaPublicKey> raw_key =
      EcdsaPublicKey::Create(*params, key.GetPublicPoint(GetPartialKeyAccess()),
                             std::nullopt, GetPartialKeyAccess());
  if (!raw_key.ok()) {
    return raw_key.status();
  }
  return subtle::CreateEcdsaPublicKeyVerify(*raw_key);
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

std::string ExpectedOutputPrefix(const KeysetInfo::KeyInfo& key_info) {
  if (key_info.output_prefix_type() == OutputPrefixType::WITH_ID_REQUIREMENT) {
    return "";
  }
  absl::StatusOr<std::string> output_prefix =
      CryptoFormat::GetOutputPrefix(key_info);
  ABSL_CHECK_OK(output_prefix);
  return *output_prefix;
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

std::unique_ptr<PublicKeySign> MakeFullDummyPublicKeySign(
    absl::string_view name, const KeysetInfo::KeyInfo& key_info) {
  absl::string_view message_suffix =
      key_info.output_prefix_type() == OutputPrefixType::LEGACY
          ? absl::string_view("\0", 1)
          : "";
  return std::make_unique<DummyPublicKeySign>(
      name, ExpectedOutputPrefix(key_info), message_suffix);
}

constexpr absl::string_view kData = "some data to sign";

struct TestKey {
  absl::string_view name;
  uint32_t key_id;
  OutputPrefixType prefix_type;
};

struct PrefixVector {
  TestKey key;
  absl::string_view prefix_hex;
  absl::string_view signed_suffix;
};

// PrimitiveSet leaves the identifier empty for WITH_ID_REQUIREMENT (no prefix
// is added to the signature).
constexpr PrefixVector kWithIdVector = {
    {"with_id", 0xddeeff00, OutputPrefixType::WITH_ID_REQUIREMENT}, "", ""};
constexpr PrefixVector kRawVector = {
    {"raw", 0x01020304, OutputPrefixType::RAW}, "", ""};
constexpr PrefixVector kTinkVector = {
    {"tink", 0x11223344, OutputPrefixType::TINK}, "0111223344", ""};
constexpr PrefixVector kCrunchyVector = {
    {"crunchy", 0x55667788, OutputPrefixType::CRUNCHY}, "0055667788", ""};
constexpr PrefixVector kLegacyVector = {
    {"legacy", 0x99aabbcc, OutputPrefixType::LEGACY},
    "0099aabbcc",
    absl::string_view("\0", 1)};

std::string PrefixVectorWithModeName(
    const TestParamInfo<std::tuple<bool, PrefixVector>>& info) {
  const auto& [use_full, vec] = info.param;
  return absl::StrCat(use_full ? "FullPrimitives_" : "LegacyPrimitives_",
                      vec.key.name);
}

absl::StatusOr<std::unique_ptr<PublicKeyVerify>> WrapTestKeys(
    const std::vector<TestKey>& keys, bool use_full) {
  PrimitiveSet<PublicKeyVerify>::Builder builder;
  for (size_t i = 0; i < keys.size(); ++i) {
    KeysetInfo::KeyInfo info = PopulateKeyInfo(
        keys[i].key_id, keys[i].prefix_type, KeyStatusType::ENABLED);
    if (use_full) {
      std::unique_ptr<PublicKeyVerify> raw_primitive =
          CreateAlwaysFailingPublicKeyVerify("raw");
      std::unique_ptr<PublicKeyVerify> full_primitive =
          MakeFullDummyPublicKeyVerify(keys[i].name, info);
      if (i == 0) {
        builder.AddPrimaryPrimitive(std::move(raw_primitive),
                                    std::move(full_primitive), info);
      } else {
        builder.AddPrimitive(std::move(raw_primitive),
                             std::move(full_primitive), info);
      }
    } else {
      auto primitive = std::make_unique<DummyPublicKeyVerify>(keys[i].name);
      if (i == 0) {
        builder.AddPrimaryPrimitive(std::move(primitive), info);
      } else {
        builder.AddPrimitive(std::move(primitive), info);
      }
    }
  }
  absl::StatusOr<PrimitiveSet<PublicKeyVerify>> primitive_set =
      std::move(builder).Build();
  if (!primitive_set.ok()) {
    return primitive_set.status();
  }
  return PublicKeyVerifyWrapper().Wrap(
      std::make_unique<PrimitiveSet<PublicKeyVerify>>(
          *std::move(primitive_set)));
}

absl::StatusOr<std::string> SignVector(const PrefixVector& vec,
                                       absl::string_view data) {
  absl::StatusOr<std::string> raw_sig =
      DummyPublicKeySign(vec.key.name)
          .Sign(absl::StrCat(data, vec.signed_suffix));
  if (!raw_sig.ok()) {
    return raw_sig.status();
  }
  return absl::StrCat(test::HexDecodeOrDie(vec.prefix_hex), *raw_sig);
}

class AlwaysOkPublicKeyVerify final : public PublicKeyVerify {
 public:
  absl::Status Verify(absl::string_view /*signature*/,
                      absl::string_view /*data*/) const override {
    return absl::OkStatus();
  }
};

// Produces a signature starting with a LEGACY key prefix (0x00 || 0xffffffff).
class TryBreakLegacySign final : public PublicKeySign {
 public:
  absl::StatusOr<std::string> Sign(absl::string_view data) const override {
    return absl::StrCat(std::string("\x00", 1), "\xff\xff\xff\xff", data);
  }
};

class TryBreakLegacyVerify final : public PublicKeyVerify {
 public:
  absl::Status Verify(absl::string_view signature,
                      absl::string_view data) const override {
    absl::StatusOr<std::string> expected_signature =
        TryBreakLegacySign().Sign(data);
    if (!expected_signature.ok()) {
      return expected_signature.status();
    }
    if (signature != *expected_signature) {
      return absl::InvalidArgumentError("Wrong signature");
    }
    return absl::OkStatus();
  }
};

absl::StatusOr<std::unique_ptr<PublicKeyVerify>> WrapSingleAlwaysOk(
    uint32_t key_id, OutputPrefixType prefix_type, bool use_full) {
  PrimitiveSet<PublicKeyVerify>::Builder builder;
  KeysetInfo::KeyInfo key_info =
      PopulateKeyInfo(key_id, prefix_type, KeyStatusType::ENABLED);
  if (use_full) {
    builder.AddPrimaryPrimitive(CreateAlwaysFailingPublicKeyVerify("raw"),
                                std::make_unique<AlwaysOkPublicKeyVerify>(),
                                key_info);
  } else {
    builder.AddPrimaryPrimitive(std::make_unique<AlwaysOkPublicKeyVerify>(),
                                key_info);
  }
  absl::StatusOr<PrimitiveSet<PublicKeyVerify>> primitive_set =
      std::move(builder).Build();
  if (!primitive_set.ok()) {
    return primitive_set.status();
  }
  return PublicKeyVerifyWrapper().Wrap(
      std::make_unique<PrimitiveSet<PublicKeyVerify>>(
          *std::move(primitive_set)));
}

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

class PublicKeyVerifySetWrapperTest : public TestWithParam<bool> {
 public:
  bool UseFullPrimitives() const { return GetParam(); }

  void AddPrimitive(absl::string_view name, const KeysetInfo::KeyInfo& key_info,
                    PrimitiveSet<PublicKeyVerify>::Builder& builder) {
    if (UseFullPrimitives()) {
      builder.AddPrimitive(CreateAlwaysFailingPublicKeyVerify("raw"),
                           MakeFullDummyPublicKeyVerify(name, key_info),
                           key_info);
    } else {
      builder.AddPrimitive(std::make_unique<DummyPublicKeyVerify>(name),
                           key_info);
    }
  }

  void AddPrimaryPrimitive(absl::string_view name,
                           const KeysetInfo::KeyInfo& key_info,
                           PrimitiveSet<PublicKeyVerify>::Builder& builder) {
    if (UseFullPrimitives()) {
      builder.AddPrimaryPrimitive(CreateAlwaysFailingPublicKeyVerify("raw"),
                                  MakeFullDummyPublicKeyVerify(name, key_info),
                                  key_info);
    } else {
      builder.AddPrimaryPrimitive(std::make_unique<DummyPublicKeyVerify>(name),
                                  key_info);
    }
  }
};

INSTANTIATE_TEST_SUITE_P(PublicKeyVerifySetWrapperTest,
                         PublicKeyVerifySetWrapperTest, Values(false, true),
                         [](const TestParamInfo<bool>& info) {
                           return info.param ? "FullPrimitives"
                                             : "LegacyPrimitives";
                         });

TEST(PublicKeyVerifyWrapperTest, WrapNullptr) {
  absl::StatusOr<std::unique_ptr<PublicKeyVerify>> pk_verify_result =
      PublicKeyVerifyWrapper().Wrap(/*public_key_verify_set=*/nullptr);
  EXPECT_THAT(pk_verify_result,
              StatusIs(absl::StatusCode::kInternal, HasSubstr("non-NULL")));
}

TEST(PublicKeyVerifyWrapperTest, WrapEmpty) {
  absl::StatusOr<PrimitiveSet<PublicKeyVerify>> empty_pk_verify_set =
      PrimitiveSet<PublicKeyVerify>::Builder().Build();
  ASSERT_THAT(empty_pk_verify_set, IsOk());
  auto pk_verify_set = std::make_unique<PrimitiveSet<PublicKeyVerify>>(
      *std::move(empty_pk_verify_set));
  absl::StatusOr<std::unique_ptr<PublicKeyVerify>> pk_verify_result =
      PublicKeyVerifyWrapper().Wrap(std::move(pk_verify_set));
  EXPECT_THAT(pk_verify_result, StatusIs(absl::StatusCode::kInvalidArgument,
                                         HasSubstr("no primary")));
}

TEST_P(PublicKeyVerifySetWrapperTest, Basic) {
  KeysetInfo keyset_info;
  *keyset_info.add_key_info() = PopulateKeyInfo(
      /*key_id=*/1234543, OutputPrefixType::RAW, KeyStatusType::ENABLED);
  *keyset_info.add_key_info() = PopulateKeyInfo(
      /*key_id=*/726329, OutputPrefixType::LEGACY, KeyStatusType::ENABLED);
  *keyset_info.add_key_info() = PopulateKeyInfo(
      /*key_id=*/7213743, OutputPrefixType::TINK, KeyStatusType::ENABLED);

  PrimitiveSet<PublicKeyVerify>::Builder pk_verify_set_builder;
  AddPrimitive("signature_0", keyset_info.key_info(0), pk_verify_set_builder);
  AddPrimitive("signature_1", keyset_info.key_info(1), pk_verify_set_builder);
  AddPrimaryPrimitive("signature_2", keyset_info.key_info(2),
                      pk_verify_set_builder);
  absl::StatusOr<PrimitiveSet<PublicKeyVerify>> pk_verify_set =
      std::move(pk_verify_set_builder).Build();
  ASSERT_THAT(pk_verify_set, IsOk());

  // Wrap pk_verify_set and test the resulting PublicKeyVerify.
  absl::StatusOr<std::unique_ptr<PublicKeyVerify>> pk_verify =
      PublicKeyVerifyWrapper().Wrap(
          std::make_unique<PrimitiveSet<PublicKeyVerify>>(
              *std::move(pk_verify_set)));
  ASSERT_THAT(pk_verify, IsOk());

  std::string data = "some data to sign";
  absl::StatusOr<std::string> signature =
      DummyPublicKeySign("signature_0").Sign(data);
  ASSERT_THAT(signature, IsOk());
  EXPECT_THAT((*pk_verify)->Verify(*signature, data), IsOk());
}

TEST_P(PublicKeyVerifySetWrapperTest, VerifyNonPrimary) {
  KeysetInfo keyset_info;
  *keyset_info.add_key_info() = PopulateKeyInfo(
      /*key_id=*/1234543, OutputPrefixType::TINK, KeyStatusType::ENABLED);
  *keyset_info.add_key_info() = PopulateKeyInfo(
      /*key_id=*/726329, OutputPrefixType::LEGACY, KeyStatusType::ENABLED);
  *keyset_info.add_key_info() = PopulateKeyInfo(
      /*key_id=*/918273, OutputPrefixType::CRUNCHY, KeyStatusType::ENABLED);
  *keyset_info.add_key_info() = PopulateKeyInfo(
      /*key_id=*/7213743, OutputPrefixType::RAW, KeyStatusType::ENABLED);
  *keyset_info.add_key_info() =
      PopulateKeyInfo(/*key_id=*/8329174, OutputPrefixType::WITH_ID_REQUIREMENT,
                      KeyStatusType::ENABLED);

  PrimitiveSet<PublicKeyVerify>::Builder pk_verify_set_builder;
  AddPrimitive("sig0", keyset_info.key_info(0), pk_verify_set_builder);
  AddPrimitive("sig1", keyset_info.key_info(1), pk_verify_set_builder);
  AddPrimitive("sig2", keyset_info.key_info(2), pk_verify_set_builder);
  AddPrimitive("sig3", keyset_info.key_info(3), pk_verify_set_builder);
  AddPrimaryPrimitive("sig4", keyset_info.key_info(4), pk_verify_set_builder);
  absl::StatusOr<PrimitiveSet<PublicKeyVerify>> pk_verify_set =
      std::move(pk_verify_set_builder).Build();
  ASSERT_THAT(pk_verify_set, IsOk());

  absl::StatusOr<std::unique_ptr<PublicKeyVerify>> verifier =
      PublicKeyVerifyWrapper().Wrap(
          std::make_unique<PrimitiveSet<PublicKeyVerify>>(
              *std::move(pk_verify_set)));
  ASSERT_THAT(verifier, IsOk());

  for (int i = 0; i < keyset_info.key_info_size(); ++i) {
    SCOPED_TRACE(absl::StrCat("i = ", i));
    absl::StatusOr<std::string> sig =
        MakeFullDummyPublicKeySign(absl::StrCat("sig", i),
                                   keyset_info.key_info(i))
            ->Sign(kData);
    ASSERT_THAT(sig, IsOk());
    EXPECT_THAT((*verifier)->Verify(*sig, kData), IsOk());
    EXPECT_THAT((*verifier)->Verify(*sig, "wrong data"),
                StatusIs(absl::StatusCode::kInvalidArgument));
  }
}

// All 5 output prefix types in a single keyset.
class PublicKeyVerifyOutputPrefixTest
    : public TestWithParam<std::tuple<bool, PrefixVector>> {
 protected:
  void SetUp() override {
    absl::StatusOr<std::unique_ptr<PublicKeyVerify>> verifier =
        WrapTestKeys({kWithIdVector.key, kRawVector.key, kTinkVector.key,
                      kCrunchyVector.key, kLegacyVector.key},
                     std::get<0>(GetParam()));
    ASSERT_THAT(verifier, IsOk());
    verifier_ = *std::move(verifier);
  }

  std::unique_ptr<PublicKeyVerify> verifier_;
};

TEST_P(PublicKeyVerifyOutputPrefixTest, VerifyValidSignature) {
  absl::StatusOr<std::string> sig = SignVector(std::get<1>(GetParam()), kData);
  ASSERT_THAT(sig, IsOk());
  EXPECT_THAT(verifier_->Verify(*sig, kData), IsOk());
}

INSTANTIATE_TEST_SUITE_P(AllPrefixTypes, PublicKeyVerifyOutputPrefixTest,
                         Combine(Values(false, true),
                                 Values(kWithIdVector, kRawVector, kTinkVector,
                                        kCrunchyVector, kLegacyVector)),
                         PrefixVectorWithModeName);

// Negative checks for prefixed keys (TINK, CRUNCHY, LEGACY).
class PublicKeyVerifyPrefixedKeyTest
    : public TestWithParam<std::tuple<bool, PrefixVector>> {
 protected:
  void SetUp() override {
    absl::StatusOr<std::unique_ptr<PublicKeyVerify>> verifier =
        WrapTestKeys({kTinkVector.key, kCrunchyVector.key, kLegacyVector.key},
                     std::get<0>(GetParam()));
    ASSERT_THAT(verifier, IsOk());
    verifier_ = *std::move(verifier);
  }

  std::unique_ptr<PublicKeyVerify> verifier_;
};

TEST_P(PublicKeyVerifyPrefixedKeyTest, RejectsWrongPrefixVersionByte) {
  absl::StatusOr<std::string> sig = SignVector(std::get<1>(GetParam()), kData);
  ASSERT_THAT(sig, IsOk());
  ASSERT_THAT(verifier_->Verify(*sig, kData), IsOk());

  std::string swapped_start_byte = *sig;
  swapped_start_byte[0] ^= 0x01;
  EXPECT_THAT(verifier_->Verify(swapped_start_byte, kData),
              StatusIs(absl::StatusCode::kInvalidArgument));

  std::string unknown_start_byte = *sig;
  unknown_start_byte[0] = 0x02;
  EXPECT_THAT(verifier_->Verify(unknown_start_byte, kData),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST_P(PublicKeyVerifyPrefixedKeyTest, RejectsWrongKeyId) {
  absl::StatusOr<std::string> sig = SignVector(std::get<1>(GetParam()), kData);
  ASSERT_THAT(sig, IsOk());
  ASSERT_THAT(verifier_->Verify(*sig, kData), IsOk());

  std::string wrong_msb_key_id = *sig;
  wrong_msb_key_id[1] ^= 0x01;
  EXPECT_THAT(verifier_->Verify(wrong_msb_key_id, kData),
              StatusIs(absl::StatusCode::kInvalidArgument));

  std::string wrong_lsb_key_id = *sig;
  wrong_lsb_key_id[4] ^= 0x01;
  EXPECT_THAT(verifier_->Verify(wrong_lsb_key_id, kData),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST_P(PublicKeyVerifyPrefixedKeyTest, RejectsUnprefixedSignature) {
  absl::StatusOr<std::string> raw_sig =
      DummyPublicKeySign(std::get<1>(GetParam()).key.name).Sign(kData);
  ASSERT_THAT(raw_sig, IsOk());
  EXPECT_THAT(verifier_->Verify(*raw_sig, kData),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

INSTANTIATE_TEST_SUITE_P(PrefixedTypes, PublicKeyVerifyPrefixedKeyTest,
                         Combine(Values(false, true),
                                 Values(kTinkVector, kCrunchyVector,
                                        kLegacyVector)),
                         PrefixVectorWithModeName);

// Unprefixed keys (RAW, WITH_ID_REQUIREMENT) must not strip prefixes.
class PublicKeyVerifyUnprefixedKeyTest
    : public TestWithParam<std::tuple<bool, PrefixVector>> {
 protected:
  void SetUp() override {
    absl::StatusOr<std::unique_ptr<PublicKeyVerify>> verifier =
        WrapTestKeys({kRawVector.key, kWithIdVector.key, kTinkVector.key},
                     std::get<0>(GetParam()));
    ASSERT_THAT(verifier, IsOk());
    verifier_ = *std::move(verifier);
  }

  std::unique_ptr<PublicKeyVerify> verifier_;
};

TEST_P(PublicKeyVerifyUnprefixedKeyTest, DoesNotStripPrefix) {
  const PrefixVector& vec = std::get<1>(GetParam());
  const TestKey& key = vec.key;
  absl::StatusOr<std::string> raw_sig = SignVector(vec, kData);
  ASSERT_THAT(raw_sig, IsOk());
  ASSERT_THAT(verifier_->Verify(*raw_sig, kData), IsOk());

  absl::StatusOr<std::string> tink_prefix = CryptoFormat::GetOutputPrefix(
      PopulateKeyInfo(key.key_id, OutputPrefixType::TINK,
                      KeyStatusType::ENABLED));
  ASSERT_THAT(tink_prefix, IsOk());
  EXPECT_THAT(verifier_->Verify(absl::StrCat(*tink_prefix, *raw_sig), kData),
              StatusIs(absl::StatusCode::kInvalidArgument));

  absl::StatusOr<std::string> legacy_prefix = CryptoFormat::GetOutputPrefix(
      PopulateKeyInfo(key.key_id, OutputPrefixType::LEGACY,
                      KeyStatusType::ENABLED));
  ASSERT_THAT(legacy_prefix, IsOk());
  EXPECT_THAT(verifier_->Verify(absl::StrCat(*legacy_prefix, *raw_sig), kData),
              StatusIs(absl::StatusCode::kInvalidArgument));

  const std::string zero_prefix(CryptoFormat::kNonRawPrefixSize, '\0');
  EXPECT_THAT(verifier_->Verify(absl::StrCat(zero_prefix, *raw_sig), kData),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

INSTANTIATE_TEST_SUITE_P(UnprefixedTypes, PublicKeyVerifyUnprefixedKeyTest,
                         Combine(Values(false, true),
                                 Values(kRawVector, kWithIdVector)),
                         PrefixVectorWithModeName);

TEST_P(PublicKeyVerifySetWrapperTest, VerifyRejectsLegacyWithoutNullByte) {
  absl::StatusOr<std::unique_ptr<PublicKeyVerify>> verifier =
      WrapTestKeys({kLegacyVector.key, kTinkVector.key}, UseFullPrimitives());
  ASSERT_THAT(verifier, IsOk());

  absl::StatusOr<std::string> raw_sig =
      DummyPublicKeySign(kLegacyVector.key.name).Sign(kData);
  ASSERT_THAT(raw_sig, IsOk());
  EXPECT_THAT((*verifier)->Verify(
                  absl::StrCat(test::HexDecodeOrDie(kLegacyVector.prefix_hex),
                               *raw_sig),
                  kData),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST_P(PublicKeyVerifySetWrapperTest,
       VerifyRejectsUnprefixedLegacyWithNullByte) {
  absl::StatusOr<std::unique_ptr<PublicKeyVerify>> verifier =
      WrapTestKeys({kLegacyVector.key, kTinkVector.key}, UseFullPrimitives());
  ASSERT_THAT(verifier, IsOk());

  absl::StatusOr<std::string> legacy_raw_sig =
      DummyPublicKeySign(kLegacyVector.key.name)
          .Sign(absl::StrCat(kData, kLegacyVector.signed_suffix));
  ASSERT_THAT(legacy_raw_sig, IsOk());
  EXPECT_THAT((*verifier)->Verify(*legacy_raw_sig, kData),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST_P(PublicKeyVerifySetWrapperTest, VerifyRejectsShortRawSignatures) {
  absl::StatusOr<std::unique_ptr<PublicKeyVerify>> verifier =
      WrapSingleAlwaysOk(kRawVector.key.key_id, OutputPrefixType::RAW,
                         UseFullPrimitives());
  ASSERT_THAT(verifier, IsOk());

  EXPECT_THAT((*verifier)->Verify("", kData),
              StatusIs(absl::StatusCode::kInvalidArgument));
  EXPECT_THAT((*verifier)->Verify("1234", kData),
              StatusIs(absl::StatusCode::kInvalidArgument));
  EXPECT_THAT((*verifier)->Verify("12345", kData),
              StatusIs(absl::StatusCode::kInvalidArgument));
  EXPECT_THAT((*verifier)->Verify("123456", kData), IsOk());
}

TEST_P(PublicKeyVerifySetWrapperTest, VerifyRejectsShortPrefixedSignatures) {
  absl::StatusOr<std::unique_ptr<PublicKeyVerify>> verifier =
      WrapSingleAlwaysOk(kTinkVector.key.key_id, OutputPrefixType::TINK,
                         UseFullPrimitives());
  ASSERT_THAT(verifier, IsOk());

  const std::string tink_prefix = test::HexDecodeOrDie(kTinkVector.prefix_hex);
  EXPECT_THAT((*verifier)->Verify("", kData),
              StatusIs(absl::StatusCode::kInvalidArgument));
  EXPECT_THAT((*verifier)->Verify(tink_prefix, kData),
              StatusIs(absl::StatusCode::kInvalidArgument));
  EXPECT_THAT((*verifier)->Verify(absl::StrCat(tink_prefix, "x"), kData),
              IsOk());
}

TEST_P(PublicKeyVerifySetWrapperTest, VerifyFallsBackAcrossDuplicatePrefix) {
  absl::StatusOr<std::unique_ptr<PublicKeyVerify>> verifier = WrapTestKeys(
      {
          {"tink_first", kTinkVector.key.key_id, OutputPrefixType::TINK},
          {"tink_second", kTinkVector.key.key_id, OutputPrefixType::TINK},
      },
      UseFullPrimitives());
  ASSERT_THAT(verifier, IsOk());

  const std::string tink_prefix = test::HexDecodeOrDie(kTinkVector.prefix_hex);
  absl::StatusOr<std::string> second_sig =
      DummyPublicKeySign("tink_second").Sign(kData);
  ASSERT_THAT(second_sig, IsOk());
  EXPECT_THAT(
      (*verifier)->Verify(absl::StrCat(tink_prefix, *second_sig), kData),
      IsOk());
}

TEST_P(PublicKeyVerifySetWrapperTest, VerifyFallsBackFromPrefixedKeyToRawKey) {
  PrimitiveSet<PublicKeyVerify>::Builder builder;
  KeysetInfo::KeyInfo tink_info = PopulateKeyInfo(
      kTinkVector.key.key_id, OutputPrefixType::TINK, KeyStatusType::ENABLED);
  KeysetInfo::KeyInfo raw_info = PopulateKeyInfo(
      kRawVector.key.key_id, OutputPrefixType::RAW, KeyStatusType::ENABLED);
  AddPrimaryPrimitive("tink_first", tink_info, builder);
  if (UseFullPrimitives()) {
    builder.AddPrimitive(CreateAlwaysFailingPublicKeyVerify("raw"),
                         std::make_unique<AlwaysOkPublicKeyVerify>(), raw_info);
  } else {
    builder.AddPrimitive(std::make_unique<AlwaysOkPublicKeyVerify>(), raw_info);
  }
  absl::StatusOr<PrimitiveSet<PublicKeyVerify>> primitive_set =
      std::move(builder).Build();
  ASSERT_THAT(primitive_set, IsOk());
  absl::StatusOr<std::unique_ptr<PublicKeyVerify>> verifier =
      PublicKeyVerifyWrapper().Wrap(
          std::make_unique<PrimitiveSet<PublicKeyVerify>>(
              *std::move(primitive_set)));
  ASSERT_THAT(verifier, IsOk());

  const std::string tink_prefix = test::HexDecodeOrDie(kTinkVector.prefix_hex);
  EXPECT_THAT(
      (*verifier)->Verify(absl::StrCat(tink_prefix, "raw_fallback"), kData),
      IsOk());
}

// Checks that a RAW signature can be verified even when its first 5 bytes
// collide with a LEGACY key's prefix in the same keyset.
TEST_P(PublicKeyVerifySetWrapperTest, VerifyRawAfterLegacy) {
  PrimitiveSet<PublicKeyVerify>::Builder builder;
  KeysetInfo::KeyInfo raw_info = PopulateKeyInfo(
      /*key_id=*/1234, OutputPrefixType::RAW, KeyStatusType::ENABLED);
  if (UseFullPrimitives()) {
    builder.AddPrimitive(CreateAlwaysFailingPublicKeyVerify("raw"),
                         std::make_unique<TryBreakLegacyVerify>(), raw_info);
  } else {
    builder.AddPrimitive(std::make_unique<TryBreakLegacyVerify>(), raw_info);
  }

  KeysetInfo::KeyInfo legacy_info = PopulateKeyInfo(
      /*key_id=*/0xffffffff, OutputPrefixType::LEGACY, KeyStatusType::ENABLED);
  AddPrimaryPrimitive("legacy_key", legacy_info, builder);

  absl::StatusOr<PrimitiveSet<PublicKeyVerify>> primitive_set =
      std::move(builder).Build();
  ASSERT_THAT(primitive_set, IsOk());
  absl::StatusOr<std::unique_ptr<PublicKeyVerify>> verifier =
      PublicKeyVerifyWrapper().Wrap(
          std::make_unique<PrimitiveSet<PublicKeyVerify>>(
              *std::move(primitive_set)));
  ASSERT_THAT(verifier, IsOk());

  absl::StatusOr<std::string> signature = TryBreakLegacySign().Sign(kData);
  ASSERT_THAT(signature, IsOk());
  EXPECT_THAT((*verifier)->Verify(*signature, kData), IsOk());
}

TEST(PublicKeyVerifyWrapperTest, MixedFullAndLegacyPrimitives) {
  const std::vector<KeysetInfo::KeyInfo> keys = {
      // 0 (primary): full TINK.
      PopulateKeyInfo(0x11223344, OutputPrefixType::TINK,
                      KeyStatusType::ENABLED),
      // 1: legacy TINK sharing key_id with 0.
      PopulateKeyInfo(0x11223344, OutputPrefixType::TINK,
                      KeyStatusType::ENABLED),
      // 2: full LEGACY.
      PopulateKeyInfo(0x99aabbcc, OutputPrefixType::LEGACY,
                      KeyStatusType::ENABLED),
      // 3: legacy CRUNCHY sharing prefix 0099aabbcc with 2.
      PopulateKeyInfo(0x99aabbcc, OutputPrefixType::CRUNCHY,
                      KeyStatusType::ENABLED),
      // 4: full WITH_ID_REQUIREMENT.
      PopulateKeyInfo(0xddeeff00, OutputPrefixType::WITH_ID_REQUIREMENT,
                      KeyStatusType::ENABLED),
      // 5: legacy RAW.
      PopulateKeyInfo(0x01020304, OutputPrefixType::RAW,
                      KeyStatusType::ENABLED),
  };

  PrimitiveSet<PublicKeyVerify>::Builder builder;
  // Entries 0, 2, 4 use full primitives with failing raw primitives to ensure
  // the raw primitives are ignored when full primitives are present.
  builder.AddPrimaryPrimitive(CreateAlwaysFailingPublicKeyVerify("raw"),
                              MakeFullDummyPublicKeyVerify("key0", keys[0]),
                              keys[0]);
  builder.AddPrimitive(std::make_unique<DummyPublicKeyVerify>("key1"), keys[1]);
  builder.AddPrimitive(CreateAlwaysFailingPublicKeyVerify("raw"),
                       MakeFullDummyPublicKeyVerify("key2", keys[2]), keys[2]);
  builder.AddPrimitive(std::make_unique<DummyPublicKeyVerify>("key3"), keys[3]);
  builder.AddPrimitive(CreateAlwaysFailingPublicKeyVerify("raw"),
                       MakeFullDummyPublicKeyVerify("key4", keys[4]), keys[4]);
  builder.AddPrimitive(std::make_unique<DummyPublicKeyVerify>("key5"), keys[5]);

  absl::StatusOr<PrimitiveSet<PublicKeyVerify>> primitive_set =
      std::move(builder).Build();
  ASSERT_THAT(primitive_set, IsOk());
  absl::StatusOr<std::unique_ptr<PublicKeyVerify>> verifier =
      PublicKeyVerifyWrapper().Wrap(
          std::make_unique<PrimitiveSet<PublicKeyVerify>>(
              *std::move(primitive_set)));
  ASSERT_THAT(verifier, IsOk());

  for (size_t i = 0; i < keys.size(); ++i) {
    SCOPED_TRACE(absl::StrCat("i = ", i));
    absl::StatusOr<std::string> sig =
        MakeFullDummyPublicKeySign(absl::StrCat("key", i), keys[i])
            ->Sign(kData);
    ASSERT_THAT(sig, IsOk());
    EXPECT_THAT((*verifier)->Verify(*sig, kData), IsOk());
    EXPECT_THAT((*verifier)->Verify(*sig, "wrong data"),
                StatusIs(absl::StatusCode::kInvalidArgument));
  }
}

TEST_P(PublicKeyVerifySetWrapperTest,
       WrapFailsWhenPrimaryHasNoPrimitiveOrFullPrimitive) {
  KeysetInfo::KeyInfo key_info = PopulateKeyInfo(
      /*key_id=*/1234543, OutputPrefixType::TINK, KeyStatusType::ENABLED);
  PrimitiveSet<PublicKeyVerify>::Builder pk_verify_set_builder;
  AddPrimaryPrimitive("verify0", key_info, pk_verify_set_builder);
  absl::StatusOr<PrimitiveSet<PublicKeyVerify>> built_set =
      std::move(pk_verify_set_builder).Build();
  ASSERT_THAT(built_set, IsOk());
  auto verify_set =
      std::make_unique<PrimitiveSet<PublicKeyVerify>>(*std::move(built_set));
  verify_set->get_all()[0]->ReleasePrimitive();
  if (UseFullPrimitives()) {
    verify_set->get_all()[0]->ReleaseFullPrimitive();
  }

  EXPECT_THAT(PublicKeyVerifyWrapper().Wrap(std::move(verify_set)),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST_P(PublicKeyVerifySetWrapperTest,
       WrapFailsWhenNonPrimaryHasNoPrimitiveOrFullPrimitive) {
  KeysetInfo keyset_info = CreateTestKeysetInfo();
  PrimitiveSet<PublicKeyVerify>::Builder pk_verify_set_builder;
  AddPrimaryPrimitive("verify0", keyset_info.key_info(0),
                      pk_verify_set_builder);
  AddPrimitive("verify1", keyset_info.key_info(1), pk_verify_set_builder);
  absl::StatusOr<PrimitiveSet<PublicKeyVerify>> built_set =
      std::move(pk_verify_set_builder).Build();
  ASSERT_THAT(built_set, IsOk());
  auto verify_set =
      std::make_unique<PrimitiveSet<PublicKeyVerify>>(*std::move(built_set));
  verify_set->get_all_in_keyset_order()[1]->ReleasePrimitive();
  if (UseFullPrimitives()) {
    verify_set->get_all_in_keyset_order()[1]->ReleaseFullPrimitive();
  }

  EXPECT_THAT(PublicKeyVerifyWrapper().Wrap(std::move(verify_set)),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST(PublicKeyVerifyWrapperTest, WrapSucceedsWithOnlyFullPrimitives) {
  const std::vector<KeysetInfo::KeyInfo> keys = {
      PopulateKeyInfo(1234, OutputPrefixType::TINK, KeyStatusType::ENABLED),
      PopulateKeyInfo(5678, OutputPrefixType::LEGACY, KeyStatusType::ENABLED),
      PopulateKeyInfo(9012, OutputPrefixType::CRUNCHY, KeyStatusType::ENABLED),
      PopulateKeyInfo(3456, OutputPrefixType::RAW, KeyStatusType::ENABLED),
      PopulateKeyInfo(7890, OutputPrefixType::WITH_ID_REQUIREMENT,
                      KeyStatusType::ENABLED),
  };

  PrimitiveSet<PublicKeyVerify>::Builder builder;
  builder.AddPrimaryPrimitive(
      /*primitive=*/nullptr, MakeFullDummyPublicKeyVerify("key0", keys[0]),
      keys[0]);
  for (size_t i = 1; i < keys.size(); ++i) {
    builder.AddPrimitive(
        /*primitive=*/nullptr,
        MakeFullDummyPublicKeyVerify(absl::StrCat("key", i), keys[i]), keys[i]);
  }
  absl::StatusOr<PrimitiveSet<PublicKeyVerify>> primitive_set =
      std::move(builder).Build();
  ASSERT_THAT(primitive_set, IsOk());

  absl::StatusOr<std::unique_ptr<PublicKeyVerify>> verifier =
      PublicKeyVerifyWrapper().Wrap(
          std::make_unique<PrimitiveSet<PublicKeyVerify>>(
              *std::move(primitive_set)));
  ASSERT_THAT(verifier, IsOk());

  for (size_t i = 0; i < keys.size(); ++i) {
    SCOPED_TRACE(absl::StrCat("i = ", i));
    absl::StatusOr<std::string> sig =
        MakeFullDummyPublicKeySign(absl::StrCat("key", i), keys[i])
            ->Sign(kData);
    ASSERT_THAT(sig, IsOk());
    EXPECT_THAT((*verifier)->Verify(*sig, kData), IsOk());
    EXPECT_THAT((*verifier)->Verify(*sig, "wrong data"),
                StatusIs(absl::StatusCode::kInvalidArgument));
  }
}

using PublicKeyVerifySetWrapperEd25519Test =
    TestWithParam<std::tuple<PrimitiveMode, internal::SignatureTestVector>>;

TEST_P(PublicKeyVerifySetWrapperEd25519Test, VerifyEd25519) {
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

  PrimitiveSet<PublicKeyVerify>::Builder pk_verify_set_builder;
  switch (mode) {
    case PrimitiveMode::kLegacy: {
      absl::StatusOr<std::unique_ptr<PublicKeyVerify>> raw_verify =
          CreateRawEd25519Verify(ed25519_key->GetPublicKey());
      ASSERT_THAT(raw_verify, IsOk());
      pk_verify_set_builder.AddPrimaryPrimitive(*std::move(raw_verify),
                                                key_info);
      break;
    }
    case PrimitiveMode::kFull: {
      absl::StatusOr<std::unique_ptr<PublicKeyVerify>> full_verify =
          subtle::CreateEd25519PublicKeyVerify(ed25519_key->GetPublicKey());
      ASSERT_THAT(full_verify, IsOk());
      pk_verify_set_builder.AddPrimaryPrimitive(
          CreateAlwaysFailingPublicKeyVerify("raw"), *std::move(full_verify),
          key_info);
      break;
    }
    case PrimitiveMode::kOnlyFull: {
      absl::StatusOr<std::unique_ptr<PublicKeyVerify>> full_verify =
          subtle::CreateEd25519PublicKeyVerify(ed25519_key->GetPublicKey());
      ASSERT_THAT(full_verify, IsOk());
      pk_verify_set_builder.AddPrimaryPrimitive(
          /*primitive=*/nullptr, *std::move(full_verify), key_info);
      break;
    }
  }

  absl::StatusOr<PrimitiveSet<PublicKeyVerify>> verify_set =
      std::move(pk_verify_set_builder).Build();
  ASSERT_THAT(verify_set, IsOk());
  absl::StatusOr<std::unique_ptr<PublicKeyVerify>> verify =
      PublicKeyVerifyWrapper().Wrap(
          std::make_unique<PrimitiveSet<PublicKeyVerify>>(
              *std::move(verify_set)));
  ASSERT_THAT(verify, IsOk());

  EXPECT_THAT((*verify)->Verify(tv.signature, tv.message), IsOk());
  EXPECT_THAT((*verify)->Verify(tv.signature, absl::StrCat(tv.message, "x")),
              StatusIs(absl::StatusCode::kInvalidArgument));
  for (size_t j = 0; j < tv.signature.size(); ++j) {
    SCOPED_TRACE(absl::StrCat("j = ", j));
    std::string modified_signature = tv.signature;
    modified_signature[j] ^= 0x01;
    EXPECT_THAT((*verify)->Verify(modified_signature, tv.message),
                StatusIs(absl::StatusCode::kInvalidArgument));
  }
  for (size_t len = 0; len < tv.signature.size(); ++len) {
    SCOPED_TRACE(absl::StrCat("truncated_len = ", len));
    EXPECT_THAT((*verify)->Verify(
                    absl::string_view(tv.signature).substr(0, len), tv.message),
                StatusIs(absl::StatusCode::kInvalidArgument));
  }
}

INSTANTIATE_TEST_SUITE_P(
    PublicKeyVerifySetWrapperEd25519Tests, PublicKeyVerifySetWrapperEd25519Test,
    Combine(Values(PrimitiveMode::kLegacy, PrimitiveMode::kFull,
                   PrimitiveMode::kOnlyFull),
            ValuesIn(internal::CreateEd25519TestVectors())),
    Ed25519TestVectorName);

TEST_P(PublicKeyVerifySetWrapperTest, VerifyEd25519TestVectors) {
  if (internal::IsFipsModeEnabled()) {
    GTEST_SKIP() << "Ed25519 is not supported in FIPS mode.";
  }
  const std::vector<internal::SignatureTestVector>& test_vectors =
      internal::CreateEd25519TestVectors();
  PrimitiveSet<PublicKeyVerify>::Builder pk_verify_set_builder;
  for (size_t i = 0; i < test_vectors.size(); ++i) {
    SCOPED_TRACE(absl::StrCat("i = ", i));
    const internal::SignatureTestVector& tv = test_vectors[i];
    const auto* ed25519_key =
        DynamicCast<const Ed25519PrivateKey*>(tv.signature_private_key.get());
    ASSERT_THAT(ed25519_key, NotNull());
    absl::StatusOr<OutputPrefixType> prefix_type =
        ToOutputPrefixType(ed25519_key->GetParameters().GetVariant());
    ASSERT_THAT(prefix_type, IsOk());
    KeysetInfo::KeyInfo key_info =
        PopulateKeyInfo(static_cast<uint32_t>(
                            ed25519_key->GetIdRequirement().value_or(1000 + i)),
                        *prefix_type, KeyStatusType::ENABLED);
    absl::StatusOr<std::unique_ptr<PublicKeyVerify>> primitive =
        UseFullPrimitives()
            ? subtle::CreateEd25519PublicKeyVerify(ed25519_key->GetPublicKey())
            : CreateRawEd25519Verify(ed25519_key->GetPublicKey());
    ASSERT_THAT(primitive, IsOk());
    if (UseFullPrimitives()) {
      if (i == 0) {
        pk_verify_set_builder.AddPrimaryPrimitive(
            CreateAlwaysFailingPublicKeyVerify("raw"), *std::move(primitive),
            key_info);
      } else {
        pk_verify_set_builder.AddPrimitive(
            CreateAlwaysFailingPublicKeyVerify("raw"), *std::move(primitive),
            key_info);
      }
    } else {
      if (i == 0) {
        pk_verify_set_builder.AddPrimaryPrimitive(*std::move(primitive),
                                                  key_info);
      } else {
        pk_verify_set_builder.AddPrimitive(*std::move(primitive), key_info);
      }
    }
  }

  absl::StatusOr<PrimitiveSet<PublicKeyVerify>> verify_set =
      std::move(pk_verify_set_builder).Build();
  ASSERT_THAT(verify_set, IsOk());
  absl::StatusOr<std::unique_ptr<PublicKeyVerify>> verify =
      PublicKeyVerifyWrapper().Wrap(
          std::make_unique<PrimitiveSet<PublicKeyVerify>>(
              *std::move(verify_set)));
  ASSERT_THAT(verify, IsOk());

  for (size_t i = 0; i < test_vectors.size(); ++i) {
    SCOPED_TRACE(absl::StrCat("i = ", i));
    const internal::SignatureTestVector& tv = test_vectors[i];
    EXPECT_THAT((*verify)->Verify(tv.signature, tv.message), IsOk());
    const auto* ed25519_key =
        DynamicCast<const Ed25519PrivateKey*>(tv.signature_private_key.get());
    ASSERT_THAT(ed25519_key, NotNull());
    // kTink (0x01) and kCrunchy (0x00) test vectors share the same public key
    // and ID requirement, so flipping byte 0 converts one into the other.
    Ed25519Parameters::Variant variant =
        ed25519_key->GetParameters().GetVariant();
    size_t start_byte = (variant == Ed25519Parameters::Variant::kTink ||
                         variant == Ed25519Parameters::Variant::kCrunchy)
                            ? 1
                            : 0;
    for (size_t j = start_byte; j < tv.signature.size(); ++j) {
      SCOPED_TRACE(absl::StrCat("j = ", j));
      std::string modified_signature = tv.signature;
      modified_signature[j] ^= 0x01;
      EXPECT_THAT((*verify)->Verify(modified_signature, tv.message),
                  StatusIs(absl::StatusCode::kInvalidArgument));
    }
    for (size_t len = 0; len < tv.signature.size(); ++len) {
      SCOPED_TRACE(absl::StrCat("truncated_len = ", len));
      EXPECT_THAT(
          (*verify)->Verify(absl::string_view(tv.signature).substr(0, len),
                            tv.message),
          StatusIs(absl::StatusCode::kInvalidArgument));
    }
    EXPECT_THAT((*verify)->Verify(absl::StrCat(tv.signature, "x"), tv.message),
                StatusIs(absl::StatusCode::kInvalidArgument));
    EXPECT_THAT((*verify)->Verify(tv.signature, absl::StrCat(tv.message, "x")),
                StatusIs(absl::StatusCode::kInvalidArgument));
  }
}

TEST(PublicKeyVerifyWrapperTest, VerifyMixedFullAndLegacyEd25519TestVectors) {
  if (internal::IsFipsModeEnabled()) {
    GTEST_SKIP() << "Ed25519 is not supported in FIPS mode.";
  }
  const std::vector<internal::SignatureTestVector> test_vectors = {
      internal::GetEd25519TestVector(Ed25519Parameters::Variant::kTink),
      internal::GetEd25519TestVector(Ed25519Parameters::Variant::kLegacy),
      internal::GetEd25519TestVector(Ed25519Parameters::Variant::kCrunchy),
      internal::GetEd25519TestVector(Ed25519Parameters::Variant::kNoPrefix),
  };
  PrimitiveSet<PublicKeyVerify>::Builder pk_verify_set_builder;
  for (size_t i = 0; i < test_vectors.size(); ++i) {
    SCOPED_TRACE(absl::StrCat("i = ", i));
    const internal::SignatureTestVector& tv = test_vectors[i];
    const auto* ed25519_key =
        DynamicCast<const Ed25519PrivateKey*>(tv.signature_private_key.get());
    ASSERT_THAT(ed25519_key, NotNull());
    Ed25519Parameters::Variant variant =
        ed25519_key->GetParameters().GetVariant();
    absl::StatusOr<OutputPrefixType> prefix_type = ToOutputPrefixType(variant);
    ASSERT_THAT(prefix_type, IsOk());
    KeysetInfo::KeyInfo key_info =
        PopulateKeyInfo(static_cast<uint32_t>(
                            ed25519_key->GetIdRequirement().value_or(1000 + i)),
                        *prefix_type, KeyStatusType::ENABLED);
    // Use full primitives for kTink and kLegacy and legacy raw primitives for
    // kCrunchy and kNoPrefix so the colliding 0x0099887766 prefix bucket mixes
    // both representations.
    bool use_full = variant == Ed25519Parameters::Variant::kTink ||
                    variant == Ed25519Parameters::Variant::kLegacy;
    absl::StatusOr<std::unique_ptr<PublicKeyVerify>> primitive =
        use_full
            ? subtle::CreateEd25519PublicKeyVerify(ed25519_key->GetPublicKey())
            : CreateRawEd25519Verify(ed25519_key->GetPublicKey());
    ASSERT_THAT(primitive, IsOk());
    if (use_full) {
      if (i == 0) {
        pk_verify_set_builder.AddPrimaryPrimitive(
            CreateAlwaysFailingPublicKeyVerify("raw"), *std::move(primitive),
            key_info);
      } else {
        pk_verify_set_builder.AddPrimitive(
            CreateAlwaysFailingPublicKeyVerify("raw"), *std::move(primitive),
            key_info);
      }
    } else {
      if (i == 0) {
        pk_verify_set_builder.AddPrimaryPrimitive(*std::move(primitive),
                                                  key_info);
      } else {
        pk_verify_set_builder.AddPrimitive(*std::move(primitive), key_info);
      }
    }
  }

  absl::StatusOr<PrimitiveSet<PublicKeyVerify>> verify_set =
      std::move(pk_verify_set_builder).Build();
  ASSERT_THAT(verify_set, IsOk());
  absl::StatusOr<std::unique_ptr<PublicKeyVerify>> verify =
      PublicKeyVerifyWrapper().Wrap(
          std::make_unique<PrimitiveSet<PublicKeyVerify>>(
              *std::move(verify_set)));
  ASSERT_THAT(verify, IsOk());

  for (size_t i = 0; i < test_vectors.size(); ++i) {
    SCOPED_TRACE(absl::StrCat("i = ", i));
    const internal::SignatureTestVector& tv = test_vectors[i];
    EXPECT_THAT((*verify)->Verify(tv.signature, tv.message), IsOk());
    EXPECT_THAT((*verify)->Verify(tv.signature, absl::StrCat(tv.message, "x")),
                StatusIs(absl::StatusCode::kInvalidArgument));
  }
}

using PublicKeyVerifySetWrapperEcdsaTest =
    TestWithParam<std::tuple<PrimitiveMode, internal::SignatureTestVector>>;

TEST_P(PublicKeyVerifySetWrapperEcdsaTest, VerifyEcdsa) {
  if (internal::IsFipsModeEnabled() && !internal::IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Test is skipped if kOnlyUseFips is set, but BoringCrypto "
                    "is not available.";
  }
  const auto& [mode, tv] = GetParam();
  const auto* ecdsa_key =
      DynamicCast<const EcdsaPrivateKey*>(tv.signature_private_key.get());
  ASSERT_THAT(ecdsa_key, NotNull());

  absl::StatusOr<OutputPrefixType> prefix_type =
      ToOutputPrefixType(ecdsa_key->GetParameters().GetVariant());
  ASSERT_THAT(prefix_type, IsOk());
  KeysetInfo::KeyInfo key_info = PopulateKeyInfo(
      static_cast<uint32_t>(ecdsa_key->GetIdRequirement().value_or(1000)),
      *prefix_type, KeyStatusType::ENABLED);

  PrimitiveSet<PublicKeyVerify>::Builder pk_verify_set_builder;
  switch (mode) {
    case PrimitiveMode::kLegacy: {
      absl::StatusOr<std::unique_ptr<PublicKeyVerify>> raw_verify =
          CreateRawEcdsaVerify(ecdsa_key->GetPublicKey());
      ASSERT_THAT(raw_verify, IsOk());
      pk_verify_set_builder.AddPrimaryPrimitive(*std::move(raw_verify),
                                                key_info);
      break;
    }
    case PrimitiveMode::kFull: {
      absl::StatusOr<std::unique_ptr<PublicKeyVerify>> full_verify =
          subtle::CreateEcdsaPublicKeyVerify(ecdsa_key->GetPublicKey());
      ASSERT_THAT(full_verify, IsOk());
      pk_verify_set_builder.AddPrimaryPrimitive(
          CreateAlwaysFailingPublicKeyVerify("raw"), *std::move(full_verify),
          key_info);
      break;
    }
    case PrimitiveMode::kOnlyFull: {
      absl::StatusOr<std::unique_ptr<PublicKeyVerify>> full_verify =
          subtle::CreateEcdsaPublicKeyVerify(ecdsa_key->GetPublicKey());
      ASSERT_THAT(full_verify, IsOk());
      pk_verify_set_builder.AddPrimaryPrimitive(
          /*primitive=*/nullptr, *std::move(full_verify), key_info);
      break;
    }
  }

  absl::StatusOr<PrimitiveSet<PublicKeyVerify>> verify_set =
      std::move(pk_verify_set_builder).Build();
  ASSERT_THAT(verify_set, IsOk());
  absl::StatusOr<std::unique_ptr<PublicKeyVerify>> verify =
      PublicKeyVerifyWrapper().Wrap(
          std::make_unique<PrimitiveSet<PublicKeyVerify>>(
              *std::move(verify_set)));
  ASSERT_THAT(verify, IsOk());

  EXPECT_THAT((*verify)->Verify(tv.signature, tv.message), IsOk());
  EXPECT_THAT((*verify)->Verify(tv.signature, absl::StrCat(tv.message, "x")),
              StatusIs(absl::StatusCode::kInvalidArgument));
  for (size_t j = 0; j < tv.signature.size(); ++j) {
    SCOPED_TRACE(absl::StrCat("j = ", j));
    std::string modified_signature = tv.signature;
    modified_signature[j] ^= 0x01;
    EXPECT_THAT((*verify)->Verify(modified_signature, tv.message),
                StatusIs(absl::StatusCode::kInvalidArgument));
  }
  for (size_t len = 0; len < tv.signature.size(); ++len) {
    SCOPED_TRACE(absl::StrCat("truncated_len = ", len));
    EXPECT_THAT((*verify)->Verify(
                    absl::string_view(tv.signature).substr(0, len), tv.message),
                StatusIs(absl::StatusCode::kInvalidArgument));
  }
}

INSTANTIATE_TEST_SUITE_P(PublicKeyVerifySetWrapperEcdsaTests,
                         PublicKeyVerifySetWrapperEcdsaTest,
                         Combine(Values(PrimitiveMode::kLegacy,
                                        PrimitiveMode::kFull,
                                        PrimitiveMode::kOnlyFull),
                                 ValuesIn(internal::CreateEcdsaTestVectors())),
                         EcdsaTestVectorName);

// Tests for the monitoring behavior.
class PublicKeyVerifySetWrapperWithMonitoringTest
    : public PublicKeyVerifySetWrapperTest {
 protected:
  // Perform some common initialization: reset the global registry, set expected
  // calls for the mock monitoring factory and the returned clients.
  void SetUp() override {
    Registry::Reset();

    // Setup mocks for catching Monitoring calls.
    auto monitoring_client_factory =
        std::make_unique<internal::MockMonitoringClientFactory>();
    auto verify_monitoring_client =
        std::make_unique<StrictMock<internal::MockMonitoringClient>>();
    verify_monitoring_client_ = verify_monitoring_client.get();

    // Monitoring tests expect that the client factory will create the
    // corresponding internal::MockMonitoringClients.
    EXPECT_CALL(*monitoring_client_factory, New(_))
        .WillOnce(Return(
            ByMove(absl::StatusOr<std::unique_ptr<internal::MonitoringClient>>(
                std::move(verify_monitoring_client)))));

    ASSERT_THAT(internal::RegistryImpl::GlobalInstance()
                    .RegisterMonitoringClientFactory(
                        std::move(monitoring_client_factory)),
                IsOk());
    ASSERT_THAT(
        internal::RegistryImpl::GlobalInstance().GetMonitoringClientFactory(),
        Not(IsNull()));
  }

  // Cleanup the registry to avoid mock leaks.
  ~PublicKeyVerifySetWrapperWithMonitoringTest() override { Registry::Reset(); }

  internal::MockMonitoringClient* verify_monitoring_client_;
};

INSTANTIATE_TEST_SUITE_P(PublicKeyVerifySetWrapperWithMonitoringTest,
                         PublicKeyVerifySetWrapperWithMonitoringTest,
                         Values(false, true),
                         [](const TestParamInfo<bool>& info) {
                           return info.param ? "FullPrimitives"
                                             : "LegacyPrimitives";
                         });

// Test that successful verify operations are logged.
TEST_P(PublicKeyVerifySetWrapperWithMonitoringTest,
       WrapKeysetWithMonitoringVerifySuccess) {
  KeysetInfo keyset_info = CreateTestKeysetInfo();
  const absl::flat_hash_map<std::string, std::string> kAnnotations = {
      {"key1", "value1"}, {"key2", "value2"}, {"key3", "value3"}};
  PrimitiveSet<PublicKeyVerify>::Builder pk_verify_set_builder;
  pk_verify_set_builder.AddAnnotations(kAnnotations);
  AddPrimitive("verify0", keyset_info.key_info(0), pk_verify_set_builder);
  AddPrimitive("sign1", keyset_info.key_info(1), pk_verify_set_builder);
  AddPrimaryPrimitive("sign2", keyset_info.key_info(2), pk_verify_set_builder);
  absl::StatusOr<PrimitiveSet<PublicKeyVerify>>
      public_key_verify_primitive_set =
          std::move(pk_verify_set_builder).Build();
  ASSERT_THAT(public_key_verify_primitive_set, IsOk());

  // Record the ID of the primary key.
  const uint32_t primary_key_id = keyset_info.key_info(2).key_id();

  // Create a PublicKeyVerify primitive to verify a signature.
  absl::StatusOr<std::unique_ptr<PublicKeyVerify>> public_key_verify =
      PublicKeyVerifyWrapper().Wrap(
          std::make_unique<PrimitiveSet<PublicKeyVerify>>(
              *std::move(public_key_verify_primitive_set)));
  ASSERT_THAT(public_key_verify, IsOkAndHolds(NotNull()));

  // Create a PublicKeySign primitive and sign some data we can verify.
  constexpr absl::string_view kMessage = "This is some message!";
  absl::StatusOr<std::string> output_prefix =
      CryptoFormat::GetOutputPrefix(keyset_info.key_info(2));
  ASSERT_THAT(output_prefix, IsOk());
  absl::StatusOr<std::string> raw_signature =
      DummyPublicKeySign("sign2").Sign(kMessage);
  ASSERT_THAT(raw_signature, IsOk());
  std::string signature = absl::StrCat(*output_prefix, *raw_signature);

  // Check that calling Verify triggers a Log() call.
  EXPECT_CALL(*verify_monitoring_client_, Log(primary_key_id, kMessage.size()));
  EXPECT_THAT((*public_key_verify)->Verify(signature, kMessage), IsOk());
}

TEST_P(PublicKeyVerifySetWrapperWithMonitoringTest,
       WrapLegacyPrimaryWithMonitoringVerifySuccess) {
  KeysetInfo keyset_info;
  *keyset_info.add_key_info() = PopulateKeyInfo(
      /*key_id=*/726329, OutputPrefixType::LEGACY, KeyStatusType::ENABLED);
  PrimitiveSet<PublicKeyVerify>::Builder pk_verify_set_builder;
  AddPrimaryPrimitive("verify0", keyset_info.key_info(0),
                      pk_verify_set_builder);
  absl::StatusOr<PrimitiveSet<PublicKeyVerify>>
      public_key_verify_primitive_set =
          std::move(pk_verify_set_builder).Build();
  ASSERT_THAT(public_key_verify_primitive_set, IsOk());

  const uint32_t primary_key_id = keyset_info.key_info(0).key_id();
  absl::StatusOr<std::unique_ptr<PublicKeyVerify>> public_key_verify =
      PublicKeyVerifyWrapper().Wrap(
          std::make_unique<PrimitiveSet<PublicKeyVerify>>(
              *std::move(public_key_verify_primitive_set)));
  ASSERT_THAT(public_key_verify, IsOkAndHolds(NotNull()));

  constexpr absl::string_view kMessage = "This is some message!";
  absl::StatusOr<std::string> signature =
      MakeFullDummyPublicKeySign("verify0", keyset_info.key_info(0))
          ->Sign(kMessage);
  ASSERT_THAT(signature, IsOk());

  EXPECT_CALL(*verify_monitoring_client_, Log(primary_key_id, kMessage.size()));
  EXPECT_THAT((*public_key_verify)->Verify(*signature, kMessage), IsOk());
}

TEST_P(PublicKeyVerifySetWrapperWithMonitoringTest,
       WrapRawKeyWithMonitoringVerifySuccess) {
  absl::StatusOr<std::unique_ptr<PublicKeyVerify>> verifier =
      WrapTestKeys({kTinkVector.key, kRawVector.key}, UseFullPrimitives());
  ASSERT_THAT(verifier, IsOkAndHolds(NotNull()));

  constexpr absl::string_view kMessage = "This is some message!";
  absl::StatusOr<std::string> sig = SignVector(kRawVector, kMessage);
  ASSERT_THAT(sig, IsOk());

  EXPECT_CALL(*verify_monitoring_client_,
              Log(kRawVector.key.key_id, kMessage.size()));
  EXPECT_THAT((*verifier)->Verify(*sig, kMessage), IsOk());
}

TEST_P(PublicKeyVerifySetWrapperWithMonitoringTest,
       WrapKeysetWithMonitoringVerifyFailures) {
  // Create a primitive set and fill it with some entries.
  KeysetInfo keyset_info = CreateTestKeysetInfo();
  const absl::flat_hash_map<std::string, std::string> kAnnotations = {
      {"key1", "value1"}, {"key2", "value2"}, {"key3", "value3"}};
  PrimitiveSet<PublicKeyVerify>::Builder pk_verify_set_builder;
  pk_verify_set_builder.AddAnnotations(kAnnotations);
  if (UseFullPrimitives()) {
    pk_verify_set_builder.AddPrimitive(
        CreateAlwaysFailingPublicKeyVerify("raw0"),
        CreateAlwaysFailingPublicKeyVerify("full0"), keyset_info.key_info(0));
    pk_verify_set_builder.AddPrimitive(
        CreateAlwaysFailingPublicKeyVerify("raw1"),
        CreateAlwaysFailingPublicKeyVerify("full1"), keyset_info.key_info(1));
    pk_verify_set_builder.AddPrimaryPrimitive(
        CreateAlwaysFailingPublicKeyVerify("raw2"),
        CreateAlwaysFailingPublicKeyVerify("full2"), keyset_info.key_info(2));
  } else {
    pk_verify_set_builder.AddPrimitive(
        CreateAlwaysFailingPublicKeyVerify("sign0"), keyset_info.key_info(0));
    pk_verify_set_builder.AddPrimitive(
        CreateAlwaysFailingPublicKeyVerify("sign1"), keyset_info.key_info(1));
    pk_verify_set_builder.AddPrimaryPrimitive(
        CreateAlwaysFailingPublicKeyVerify("sign2"), keyset_info.key_info(2));
  }
  absl::StatusOr<PrimitiveSet<PublicKeyVerify>>
      public_key_verify_primitive_set =
          std::move(pk_verify_set_builder).Build();
  ASSERT_THAT(public_key_verify_primitive_set, IsOk());

  // Create a PublicKeyVerify and verify invalid data.
  absl::StatusOr<std::unique_ptr<PublicKeyVerify>> public_key_verify =
      PublicKeyVerifyWrapper().Wrap(
          std::make_unique<PrimitiveSet<PublicKeyVerify>>(
              *std::move(public_key_verify_primitive_set)));
  ASSERT_THAT(public_key_verify, IsOkAndHolds(NotNull()));

  constexpr absl::string_view message = "This is some message!";
  constexpr absl::string_view signature = "This is some invalid signature!";

  // Check that calling Verify triggers a LogFailure() call.
  EXPECT_CALL(*verify_monitoring_client_, LogFailure());
  EXPECT_THAT((*public_key_verify)->Verify(signature, message),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST_P(PublicKeyVerifySetWrapperWithMonitoringTest,
       WrapKeysetWithMonitoringVerifyPrefixedKeyFailure) {
  absl::StatusOr<std::unique_ptr<PublicKeyVerify>> verifier =
      WrapTestKeys({kTinkVector.key, kCrunchyVector.key}, UseFullPrimitives());
  ASSERT_THAT(verifier, IsOkAndHolds(NotNull()));

  constexpr absl::string_view kMessage = "This is some message!";
  const std::string bad_sig =
      absl::StrCat(test::HexDecodeOrDie(kTinkVector.prefix_hex), "invalid");
  EXPECT_CALL(*verify_monitoring_client_, LogFailure());
  EXPECT_THAT((*verifier)->Verify(bad_sig, kMessage),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

}  // namespace
}  // namespace tink
}  // namespace crypto
