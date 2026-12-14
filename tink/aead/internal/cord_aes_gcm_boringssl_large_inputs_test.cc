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

#include <cstddef>
#include <limits>
#include <memory>
#include <optional>
#include <string>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/status/status_matchers.h"
#include "absl/status/statusor.h"
#include "absl/strings/cord.h"
#include "absl/strings/string_view.h"
#include "tink/aead.h"
#include "tink/aead/aes_gcm_key.h"
#include "tink/aead/aes_gcm_parameters.h"
#include "tink/aead/cord_aead.h"
#include "tink/aead/internal/cord_aes_gcm_boringssl.h"
#include "tink/insecure_secret_key_access.h"
#include "tink/partial_key_access.h"
#include "tink/restricted_data.h"
#include "tink/subtle/aes_gcm_boringssl.h"
#include "tink/util/test_util.h"

namespace crypto {
namespace tink {
namespace internal {
namespace {

using ::absl_testing::IsOk;
using ::absl_testing::IsOkAndHolds;
using ::testing::Eq;
using ::testing::Not;

constexpr absl::string_view kKey128Hex = "000102030405060708090a0b0c0d0e0f";
constexpr absl::string_view kMessage = "Some data to encrypt.";

TEST(CordAesGcmBoringSslLargeInputsTest, LargeAssociatedDataChunk) {
  if (sizeof(size_t) <= sizeof(int)) {
    GTEST_SKIP() << "Requires 64-bit size_t";
  }
  absl::StatusOr<AesGcmParameters> parameters =
      AesGcmParameters::Builder()
          .SetKeySizeInBytes(16)
          .SetIvSizeInBytes(12)
          .SetTagSizeInBytes(16)
          .SetVariant(AesGcmParameters::Variant::kNoPrefix)
          .Build();
  ASSERT_THAT(parameters, IsOk());
  absl::StatusOr<AesGcmKey> key =
      AesGcmKey::Create(*parameters,
                        RestrictedData(test::HexDecodeOrDie(kKey128Hex),
                                       InsecureSecretKeyAccess::Get()),
                        /*id_requirement=*/std::nullopt, GetPartialKeyAccess());
  ASSERT_THAT(key, IsOk());
  absl::StatusOr<std::unique_ptr<CordAead>> cord_aead =
      CordAesGcmBoringSsl::New(*key);
  ASSERT_THAT(cord_aead, IsOk());
  absl::StatusOr<std::unique_ptr<Aead>> string_aead =
      subtle::AesGcmBoringSsl::New(*key);
  ASSERT_THAT(string_aead, IsOk());

  constexpr size_t kLargeAadSize =
      static_cast<size_t>(std::numeric_limits<int>::max()) + 1;
  std::string large_ad_str(kLargeAadSize, 'a');
  large_ad_str.back() = 'z';
  absl::Cord large_ad =
      absl::MakeCordFromExternal(large_ad_str, [](absl::string_view) {});

  absl::StatusOr<absl::Cord> ct =
      (*cord_aead)->Encrypt(absl::Cord(kMessage), large_ad);
  ASSERT_THAT(ct, IsOk());
  EXPECT_THAT((*string_aead)->Decrypt(ct->Flatten(), large_ad_str),
              IsOkAndHolds(Eq(kMessage)));
  EXPECT_THAT((*cord_aead)->Decrypt(*ct, large_ad), IsOkAndHolds(Eq(kMessage)));

  large_ad.Clear();
  large_ad_str.back() = 'b';
  absl::Cord modified_large_ad =
      absl::MakeCordFromExternal(large_ad_str, [](absl::string_view) {});
  EXPECT_THAT((*cord_aead)->Decrypt(*ct, modified_large_ad), Not(IsOk()));
}

}  // namespace
}  // namespace internal
}  // namespace tink
}  // namespace crypto
