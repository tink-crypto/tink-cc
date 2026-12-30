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
///////////////////////////////////////////////////////////////////////////////

#include "tink/aead/internal/full_cord_aead_adapter.h"

#include <string>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/status/status.h"
#include "absl/status/status_matchers.h"
#include "absl/status/statusor.h"
#include "absl/strings/cord.h"
#include "absl/strings/cord_test_helpers.h"
#include "absl/strings/str_cat.h"
#include "absl/strings/str_split.h"
#include "absl/strings/string_view.h"
#include "tink/aead/cord_aead.h"
#include "tink/util/test_util.h"

namespace crypto {
namespace tink {
namespace internal {
namespace {

using ::absl_testing::IsOk;
using ::absl_testing::IsOkAndHolds;
using ::absl_testing::StatusIs;
using ::crypto::tink::test::DummyCordAead;
using ::testing::Eq;

class FailingCordAead : public CordAead {
 public:
  absl::StatusOr<absl::Cord> Encrypt(absl::Cord, absl::Cord) const override {
    return absl::InternalError("encrypt error");
  }
  absl::StatusOr<absl::Cord> Decrypt(absl::Cord, absl::Cord) const override {
    return absl::InternalError("decrypt error");
  }
};

TEST(FullCordAeadAdapterTest, EncryptAndDecryptWithPrefix) {
  constexpr absl::string_view kPrefix = "\x01\x02\x03\x04\x05";
  DummyCordAead raw_aead("aead0");
  FullCordAeadAdapter full_aead(&raw_aead, kPrefix);

  absl::StatusOr<absl::Cord> ciphertext =
      full_aead.Encrypt(absl::Cord("plaintext"), absl::Cord("ad"));
  ASSERT_THAT(ciphertext, IsOk());

  absl::StatusOr<absl::Cord> expected_raw =
      raw_aead.Encrypt(absl::Cord("plaintext"), absl::Cord("ad"));
  ASSERT_THAT(expected_raw, IsOk());
  EXPECT_THAT(*ciphertext, Eq(absl::StrCat(kPrefix, *expected_raw)));

  absl::Cord fragmented_ciphertext = absl::MakeFragmentedCord(
      absl::StrSplit(std::string(*ciphertext), absl::ByLength(2)));
  EXPECT_THAT(full_aead.Decrypt(fragmented_ciphertext, absl::Cord("ad")),
              IsOkAndHolds(absl::Cord("plaintext")));
}

TEST(FullCordAeadAdapterTest, EncryptAndDecryptWithEmptyPrefix) {
  DummyCordAead raw_aead("aead0");
  FullCordAeadAdapter full_aead(&raw_aead, "");

  absl::StatusOr<absl::Cord> ciphertext =
      full_aead.Encrypt(absl::Cord("plaintext"), absl::Cord("ad"));
  ASSERT_THAT(ciphertext, IsOk());

  absl::StatusOr<absl::Cord> expected_raw =
      raw_aead.Encrypt(absl::Cord("plaintext"), absl::Cord("ad"));
  ASSERT_THAT(expected_raw, IsOk());
  EXPECT_THAT(*ciphertext, Eq(*expected_raw));

  EXPECT_THAT(full_aead.Decrypt(*ciphertext, absl::Cord("ad")),
              IsOkAndHolds(absl::Cord("plaintext")));
}

TEST(FullCordAeadAdapterTest, DecryptFailsOnPrefixMismatch) {
  constexpr absl::string_view kPrefix = "\x01\x02\x03\x04\x05";
  DummyCordAead raw_aead("aead0");
  FullCordAeadAdapter full_aead(&raw_aead, kPrefix);

  absl::StatusOr<absl::Cord> raw_ciphertext =
      raw_aead.Encrypt(absl::Cord("plaintext"), absl::Cord("ad"));
  ASSERT_THAT(raw_ciphertext, IsOk());

  EXPECT_THAT(full_aead.Decrypt(*raw_ciphertext, absl::Cord("ad")),
              StatusIs(absl::StatusCode::kInvalidArgument));
  EXPECT_THAT(
      full_aead.Decrypt(
          absl::Cord(absl::StrCat("\x01\x02\x03\x04\x06", *raw_ciphertext)),
          absl::Cord("ad")),
      StatusIs(absl::StatusCode::kInvalidArgument));
  EXPECT_THAT(full_aead.Decrypt(absl::Cord("\x01\x02"), absl::Cord("ad")),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST(FullCordAeadAdapterTest, PropagatesCordAeadErrors) {
  constexpr absl::string_view kPrefix = "\x01\x02\x03\x04\x05";
  FailingCordAead failing_aead;
  FullCordAeadAdapter full_aead(&failing_aead, kPrefix);

  EXPECT_THAT(full_aead.Encrypt(absl::Cord("pt"), absl::Cord("ad")),
              StatusIs(absl::StatusCode::kInternal));
  EXPECT_THAT(full_aead.Decrypt(absl::Cord(absl::StrCat(kPrefix, "raw_ct")),
                                absl::Cord("ad")),
              StatusIs(absl::StatusCode::kInternal));
}

}  // namespace
}  // namespace internal
}  // namespace tink
}  // namespace crypto
