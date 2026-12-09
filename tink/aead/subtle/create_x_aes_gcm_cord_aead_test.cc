// Copyright 2026 Google LLC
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

#include "tink/aead/subtle/create_x_aes_gcm_cord_aead.h"

#include <cstddef>
#include <memory>
#include <string>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/status/status_matchers.h"
#include "absl/status/statusor.h"
#include "absl/strings/cord.h"
#include "absl/strings/string_view.h"
#include "tink/aead/cord_aead.h"
#include "tink/aead/internal/testing/aead_test_vector.h"
#include "tink/aead/internal/testing/x_aes_gcm_test_vectors.h"
#include "tink/aead/x_aes_gcm_key.h"
#include "tink/aead/x_aes_gcm_parameters.h"
#include "tink/internal/fips_utils.h"
#include "tink/rtti.h"

namespace crypto {
namespace tink {
namespace subtle {
namespace {

using ::absl_testing::IsOk;
using ::absl_testing::IsOkAndHolds;
using ::crypto::tink::internal::AeadTestVector;
using ::crypto::tink::internal::CreateXAesGcmTestVectors;
using ::crypto::tink::internal::GetXAesGcmTestVector;
using ::testing::Not;
using ::testing::TestWithParam;
using ::testing::ValuesIn;

using CreateXAesGcmCordAeadTestVectorTest = TestWithParam<AeadTestVector>;

TEST_P(CreateXAesGcmCordAeadTestVectorTest, DecryptTestVectors) {
  if (internal::IsFipsModeEnabled()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode";
  }
  const AeadTestVector& test_vector = GetParam();
  const XAesGcmKey* key =
      DynamicCast<const XAesGcmKey*>(test_vector.aead_key.get());
  ASSERT_NE(key, nullptr);
  absl::StatusOr<std::unique_ptr<CordAead>> aead = CreateXAesGcmCordAead(*key);
  ASSERT_THAT(aead, IsOk());

  EXPECT_THAT((*aead)->Decrypt(absl::Cord(test_vector.ciphertext),
                               absl::Cord(test_vector.associated_data)),
              IsOkAndHolds(absl::Cord(test_vector.plaintext)));
}

TEST_P(CreateXAesGcmCordAeadTestVectorTest, EncryptDecryptTestVectors) {
  if (internal::IsFipsModeEnabled()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode";
  }
  const AeadTestVector& test_vector = GetParam();
  const XAesGcmKey* key =
      DynamicCast<const XAesGcmKey*>(test_vector.aead_key.get());
  ASSERT_NE(key, nullptr);
  absl::StatusOr<std::unique_ptr<CordAead>> aead = CreateXAesGcmCordAead(*key);
  ASSERT_THAT(aead, IsOk());

  absl::Cord plaintext(test_vector.plaintext);
  absl::Cord associated_data(test_vector.associated_data);
  absl::StatusOr<absl::Cord> ciphertext =
      (*aead)->Encrypt(plaintext, associated_data);
  ASSERT_THAT(ciphertext, IsOk());
  EXPECT_TRUE(ciphertext->StartsWith(key->GetOutputPrefix()));

  EXPECT_THAT((*aead)->Decrypt(*ciphertext, associated_data),
              IsOkAndHolds(plaintext));
}

INSTANTIATE_TEST_SUITE_P(CreateXAesGcmCordAeadTestVectorTests,
                         CreateXAesGcmCordAeadTestVectorTest,
                         ValuesIn(CreateXAesGcmTestVectors()));

TEST(CreateXAesGcmCordAeadTest,
     DecryptFailsWithModifiedCiphertextOrAssociatedData) {
  if (internal::IsFipsModeEnabled()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode";
  }
  const AeadTestVector& test_vector =
      GetXAesGcmTestVector(12, XAesGcmParameters::Variant::kTink);
  const XAesGcmKey* key =
      DynamicCast<const XAesGcmKey*>(test_vector.aead_key.get());
  ASSERT_NE(key, nullptr);
  absl::StatusOr<std::unique_ptr<CordAead>> aead = CreateXAesGcmCordAead(*key);
  ASSERT_THAT(aead, IsOk());
  absl::Cord associated_data(test_vector.associated_data);

  for (size_t i = 0; i < test_vector.ciphertext.size(); ++i) {
    std::string modified_ciphertext = test_vector.ciphertext;
    modified_ciphertext[i] ^= 0x01;
    EXPECT_THAT((*aead)
                    ->Decrypt(absl::Cord(modified_ciphertext), associated_data)
                    .status(),
                Not(IsOk()));
  }

  EXPECT_THAT((*aead)
                  ->Decrypt(absl::Cord(test_vector.ciphertext),
                            absl::Cord("modified associated data"))
                  .status(),
              Not(IsOk()));

  for (size_t len = 0; len < test_vector.ciphertext.size(); ++len) {
    EXPECT_THAT(
        (*aead)
            ->Decrypt(
                absl::Cord(
                    absl::string_view(test_vector.ciphertext).substr(0, len)),
                associated_data)
            .status(),
        Not(IsOk()));
  }
}

}  // namespace
}  // namespace subtle
}  // namespace tink
}  // namespace crypto
