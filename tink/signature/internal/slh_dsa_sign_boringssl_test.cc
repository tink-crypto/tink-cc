// Copyright 2024 Google LLC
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

#include "tink/signature/internal/slh_dsa_sign_boringssl.h"

#include <memory>
#include <optional>
#include <string>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/status/status.h"
#include "absl/status/status_matchers.h"
#include "absl/status/statusor.h"
#include "absl/strings/string_view.h"
#include "absl/types/optional.h"
#include "openssl/slhdsa.h"
#include "tink/internal/fips_utils.h"
#include "tink/public_key_sign.h"
#include "tink/rtti.h"
#include "tink/signature/internal/slh_dsa_key_creator.h"
#include "tink/signature/internal/testing/signature_test_vector.h"
#include "tink/signature/internal/testing/slh_dsa_test_vectors.h"
#include "tink/signature/slh_dsa_parameters.h"
#include "tink/signature/slh_dsa_private_key.h"

namespace crypto {
namespace tink {
namespace internal {
namespace {

using ::absl_testing::IsOk;
using ::absl_testing::StatusIs;
using ::testing::TestWithParam;
using ::testing::Values;

struct TestCase {
  SlhDsaParameters::Variant variant;
  absl::optional<int> id_requirement;
  std::string output_prefix;
};

class SlhDsaSignBoringSslTest : public TestWithParam<TestCase> {
 protected:
  void SetUp() override {
    if (internal::IsFipsModeEnabled() && !internal::IsFipsEnabledInSsl()) {
      GTEST_SKIP()
          << "kRequiresBoringCrypto is set but BoringCrypto is unavailable.";
    }
  }
};

INSTANTIATE_TEST_SUITE_P(
    SlhDsaSignBoringSslTestSuite, SlhDsaSignBoringSslTest,
    Values(TestCase{SlhDsaParameters::Variant::kTink, 0x02030400,
                    std::string("\x01\x02\x03\x04\x00", 5)},
           TestCase{SlhDsaParameters::Variant::kNoPrefix, std::nullopt, ""}));

TEST_P(SlhDsaSignBoringSslTest, SignatureLengthIsCorrect) {
  TestCase test_case = GetParam();
  absl::StatusOr<SlhDsaParameters> parameters = SlhDsaParameters::Create(
      SlhDsaParameters::HashType::kSha2,
      /*private_key_size_in_bytes=*/SLHDSA_SHA2_128S_PRIVATE_KEY_BYTES,
      SlhDsaParameters::SignatureType::kSmallSignature, test_case.variant);
  ASSERT_THAT(parameters, IsOk());

  absl::StatusOr<std::unique_ptr<SlhDsaPrivateKey>> private_key =
      CreateSlhDsaKey(*parameters, test_case.id_requirement);
  ASSERT_THAT(private_key, IsOk());

  // Create a new signer.
  absl::StatusOr<std::unique_ptr<PublicKeySign>> signer =
      NewSlhDsaSignBoringSsl(*private_key.value());
  ASSERT_THAT(signer, IsOk());

  // Sign a message.
  std::string message = "message to be signed";
  absl::StatusOr<std::string> signature = (*signer)->Sign(message);
  ASSERT_THAT(signature, IsOk());

  // Check signature size.
  EXPECT_NE(*signature, message);
  EXPECT_EQ((*signature).size(),
            test_case.output_prefix.size() + SLHDSA_SHA2_128S_SIGNATURE_BYTES);
  EXPECT_EQ(test_case.output_prefix,
            (*signature).substr(0, test_case.output_prefix.size()));
}

TEST_F(SlhDsaSignBoringSslTest, SignatureIsNonDeterministic) {
  absl::StatusOr<SlhDsaParameters> parameters = SlhDsaParameters::Create(
      SlhDsaParameters::HashType::kSha2,
      /*private_key_size_in_bytes=*/SLHDSA_SHA2_128S_PRIVATE_KEY_BYTES,
      SlhDsaParameters::SignatureType::kSmallSignature,
      SlhDsaParameters::Variant::kNoPrefix);
  ASSERT_THAT(parameters, IsOk());

  absl::StatusOr<std::unique_ptr<SlhDsaPrivateKey>> private_key =
      CreateSlhDsaKey(*parameters, /*id_requirement=*/std::nullopt);
  ASSERT_THAT(private_key, IsOk());

  // Create a signer based on the private key.
  absl::StatusOr<std::unique_ptr<PublicKeySign>> signer =
      NewSlhDsaSignBoringSsl(*private_key.value());
  ASSERT_THAT(signer, IsOk());

  // Sign the same message twice, using the same private key.
  std::string message = "message to be signed";
  absl::StatusOr<std::string> first_signature = (*signer)->Sign(message);
  ASSERT_THAT(first_signature, IsOk());

  absl::StatusOr<std::string> second_signature = (*signer)->Sign(message);
  ASSERT_THAT(second_signature, IsOk());

  // Check the signatures' sizes.
  EXPECT_EQ((*first_signature).size(), SLHDSA_SHA2_128S_SIGNATURE_BYTES);
  EXPECT_EQ((*second_signature).size(), SLHDSA_SHA2_128S_SIGNATURE_BYTES);

  EXPECT_NE(*first_signature, *second_signature);
}

TEST_F(SlhDsaSignBoringSslTest, FipsModeSha2128sSucceeds) {
  if (!internal::IsFipsModeEnabled()) {
    GTEST_SKIP() << "Only test in FIPS mode";
  }
  const SignatureTestVector& test_vector =
      GetSlhDsaTestVector(SlhDsaParameters::HashType::kSha2,
                          SlhDsaParameters::SignatureType::kSmallSignature,
                          SlhDsaParameters::Variant::kNoPrefix);
  const SlhDsaPrivateKey* private_key = DynamicCast<const SlhDsaPrivateKey*>(
      test_vector.signature_private_key.get());
  ASSERT_NE(private_key, nullptr);

  absl::StatusOr<std::unique_ptr<PublicKeySign>> signer =
      NewSlhDsaSignBoringSsl(*private_key);
  ASSERT_THAT(signer, IsOk());
  EXPECT_THAT((*signer)->Sign(test_vector.message), IsOk());
}

TEST_F(SlhDsaSignBoringSslTest, FipsModeShake256fFails) {
  if (!internal::IsFipsModeEnabled()) {
    GTEST_SKIP() << "Only test in FIPS mode";
  }
  const SignatureTestVector& test_vector =
      GetSlhDsaTestVector(SlhDsaParameters::HashType::kShake,
                          SlhDsaParameters::SignatureType::kFastSigning,
                          SlhDsaParameters::Variant::kNoPrefix);
  const SlhDsaPrivateKey* private_key = DynamicCast<const SlhDsaPrivateKey*>(
      test_vector.signature_private_key.get());
  ASSERT_NE(private_key, nullptr);

  EXPECT_THAT(NewSlhDsaSignBoringSsl(*private_key).status(),
              StatusIs(absl::StatusCode::kInternal));
}

TEST_F(SlhDsaSignBoringSslTest, SignNullStringViewMessage) {
  absl::StatusOr<SlhDsaParameters> parameters = SlhDsaParameters::Create(
      SlhDsaParameters::HashType::kSha2,
      /*private_key_size_in_bytes=*/SLHDSA_SHA2_128S_PRIVATE_KEY_BYTES,
      SlhDsaParameters::SignatureType::kSmallSignature,
      SlhDsaParameters::Variant::kTink);
  ASSERT_THAT(parameters, IsOk());

  absl::StatusOr<std::unique_ptr<SlhDsaPrivateKey>> private_key =
      CreateSlhDsaKey(*parameters, /*id_requirement=*/0x01020304);
  ASSERT_THAT(private_key, IsOk());

  absl::StatusOr<std::unique_ptr<PublicKeySign>> signer =
      NewSlhDsaSignBoringSsl(**private_key);
  ASSERT_THAT(signer, IsOk());

  absl::StatusOr<std::string> signature = (*signer)->Sign(absl::string_view());
  ASSERT_THAT(signature, IsOk());
  EXPECT_EQ(signature->size(), 5 + SLHDSA_SHA2_128S_SIGNATURE_BYTES);
}

}  // namespace
}  // namespace internal
}  // namespace tink
}  // namespace crypto
