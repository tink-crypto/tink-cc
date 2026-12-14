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

#include "tink/aead/internal/full_aead_adapter.h"

#include <string>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/status/status.h"
#include "absl/status/status_matchers.h"
#include "absl/status/statusor.h"
#include "absl/strings/str_cat.h"
#include "absl/strings/string_view.h"
#include "tink/aead/mock_aead.h"
#include "tink/util/test_util.h"

namespace crypto {
namespace tink {
namespace internal {
namespace {

using ::absl_testing::IsOk;
using ::absl_testing::IsOkAndHolds;
using ::absl_testing::StatusIs;
using ::crypto::tink::test::DummyAead;
using ::testing::Eq;
using ::testing::HasSubstr;
using ::testing::Return;
using ::testing::StartsWith;
using ::testing::StrictMock;

TEST(FullAeadAdapterTest, EncryptAndDecryptWithPrefix) {
  constexpr absl::string_view kPrefix = "\x01\x02\x03\x04\x05";
  DummyAead raw_aead("aead0");
  FullAeadAdapter full_aead(&raw_aead, kPrefix);

  absl::StatusOr<std::string> ciphertext = full_aead.Encrypt("plaintext", "ad");
  ASSERT_THAT(ciphertext, IsOk());
  EXPECT_THAT(*ciphertext, StartsWith(kPrefix));

  absl::StatusOr<std::string> expected_raw =
      raw_aead.Encrypt("plaintext", "ad");
  ASSERT_THAT(expected_raw, IsOk());
  EXPECT_THAT(*ciphertext, Eq(absl::StrCat(kPrefix, *expected_raw)));

  EXPECT_THAT(full_aead.Decrypt(*ciphertext, "ad"), IsOkAndHolds("plaintext"));
}

TEST(FullAeadAdapterTest, EncryptAndDecryptWithEmptyPrefix) {
  DummyAead raw_aead("aead0");
  FullAeadAdapter full_aead(&raw_aead, "");

  absl::StatusOr<std::string> ciphertext = full_aead.Encrypt("plaintext", "ad");
  ASSERT_THAT(ciphertext, IsOk());

  absl::StatusOr<std::string> expected_raw =
      raw_aead.Encrypt("plaintext", "ad");
  ASSERT_THAT(expected_raw, IsOk());
  EXPECT_THAT(*ciphertext, Eq(*expected_raw));

  EXPECT_THAT(full_aead.Decrypt(*ciphertext, "ad"), IsOkAndHolds("plaintext"));
}

TEST(FullAeadAdapterTest, DecryptFailsOnPrefixMismatch) {
  constexpr absl::string_view kPrefix = "\x01\x02\x03\x04\x05";
  DummyAead raw_aead("aead0");
  FullAeadAdapter full_aead(&raw_aead, kPrefix);

  absl::StatusOr<std::string> raw_ciphertext =
      raw_aead.Encrypt("plaintext", "ad");
  ASSERT_THAT(raw_ciphertext, IsOk());

  EXPECT_THAT(full_aead.Decrypt(*raw_ciphertext, "ad"),
              StatusIs(absl::StatusCode::kInvalidArgument,
                       HasSubstr("output prefix mismatch")));
  EXPECT_THAT(full_aead.Decrypt("\x01\x02", "ad"),
              StatusIs(absl::StatusCode::kInvalidArgument,
                       HasSubstr("output prefix mismatch")));
}

TEST(FullAeadAdapterTest, PropagatesAeadErrors) {
  constexpr absl::string_view kPrefix = "\x01\x02\x03\x04\x05";
  StrictMock<MockAead> mock_aead;
  EXPECT_CALL(mock_aead, Encrypt("pt", "ad"))
      .WillOnce(Return(absl::InternalError("encrypt error")));
  EXPECT_CALL(mock_aead, Decrypt("raw_ct", "ad"))
      .WillOnce(Return(absl::InternalError("decrypt error")));

  FullAeadAdapter full_aead(&mock_aead, kPrefix);
  EXPECT_THAT(
      full_aead.Encrypt("pt", "ad"),
      StatusIs(absl::StatusCode::kInternal, HasSubstr("encrypt error")));
  EXPECT_THAT(
      full_aead.Decrypt(absl::StrCat(kPrefix, "raw_ct"), "ad"),
      StatusIs(absl::StatusCode::kInternal, HasSubstr("decrypt error")));
}

}  // namespace
}  // namespace internal
}  // namespace tink
}  // namespace crypto
