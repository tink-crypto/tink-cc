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

#include "tink/daead/internal/full_deterministic_aead_adapter.h"

#include <string>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/status/status.h"
#include "absl/status/status_matchers.h"
#include "absl/status/statusor.h"
#include "absl/strings/str_cat.h"
#include "absl/strings/string_view.h"
#include "tink/deterministic_aead.h"
#include "tink/util/test_util.h"

namespace crypto {
namespace tink {
namespace internal {
namespace {

using ::absl_testing::IsOk;
using ::absl_testing::IsOkAndHolds;
using ::absl_testing::StatusIs;
using ::crypto::tink::test::DummyDeterministicAead;
using ::testing::Eq;
using ::testing::HasSubstr;
using ::testing::Return;
using ::testing::StartsWith;
using ::testing::StrictMock;

class MockDeterministicAead : public DeterministicAead {
 public:
  MOCK_METHOD(absl::StatusOr<std::string>, EncryptDeterministically,
              (absl::string_view plaintext, absl::string_view associated_data),
              (const, override));
  MOCK_METHOD(absl::StatusOr<std::string>, DecryptDeterministically,
              (absl::string_view ciphertext, absl::string_view associated_data),
              (const, override));
};

TEST(FullDeterministicAeadAdapterTest, EncryptAndDecryptWithPrefix) {
  constexpr absl::string_view kPrefix = "\x01\x02\x03\x04\x05";
  DummyDeterministicAead raw_daead("daead0");
  FullDeterministicAeadAdapter full_daead(&raw_daead, kPrefix);

  absl::StatusOr<std::string> ciphertext =
      full_daead.EncryptDeterministically("plaintext", "ad");
  ASSERT_THAT(ciphertext, IsOk());
  EXPECT_THAT(*ciphertext, StartsWith(kPrefix));

  absl::StatusOr<std::string> expected_raw =
      raw_daead.EncryptDeterministically("plaintext", "ad");
  ASSERT_THAT(expected_raw, IsOk());
  EXPECT_THAT(*ciphertext, Eq(absl::StrCat(kPrefix, *expected_raw)));

  EXPECT_THAT(full_daead.DecryptDeterministically(*ciphertext, "ad"),
              IsOkAndHolds("plaintext"));
}

TEST(FullDeterministicAeadAdapterTest, EncryptAndDecryptWithEmptyPrefix) {
  DummyDeterministicAead raw_daead("daead0");
  FullDeterministicAeadAdapter full_daead(&raw_daead, "");

  absl::StatusOr<std::string> ciphertext =
      full_daead.EncryptDeterministically("plaintext", "ad");
  ASSERT_THAT(ciphertext, IsOk());

  absl::StatusOr<std::string> expected_raw =
      raw_daead.EncryptDeterministically("plaintext", "ad");
  ASSERT_THAT(expected_raw, IsOk());
  EXPECT_THAT(*ciphertext, Eq(*expected_raw));

  EXPECT_THAT(full_daead.DecryptDeterministically(*ciphertext, "ad"),
              IsOkAndHolds("plaintext"));
}

TEST(FullDeterministicAeadAdapterTest, DecryptFailsOnPrefixMismatch) {
  constexpr absl::string_view kPrefix = "\x01\x02\x03\x04\x05";
  DummyDeterministicAead raw_daead("daead0");
  FullDeterministicAeadAdapter full_daead(&raw_daead, kPrefix);

  absl::StatusOr<std::string> raw_ciphertext =
      raw_daead.EncryptDeterministically("plaintext", "ad");
  ASSERT_THAT(raw_ciphertext, IsOk());

  EXPECT_THAT(full_daead.DecryptDeterministically(*raw_ciphertext, "ad"),
              StatusIs(absl::StatusCode::kInvalidArgument,
                       HasSubstr("output prefix mismatch")));
  EXPECT_THAT(full_daead.DecryptDeterministically("\x01\x02", "ad"),
              StatusIs(absl::StatusCode::kInvalidArgument,
                       HasSubstr("output prefix mismatch")));
}

TEST(FullDeterministicAeadAdapterTest, PropagatesDeterministicAeadErrors) {
  constexpr absl::string_view kPrefix = "\x01\x02\x03\x04\x05";
  StrictMock<MockDeterministicAead> mock_daead;
  EXPECT_CALL(mock_daead, EncryptDeterministically("pt", "ad"))
      .WillOnce(Return(absl::InternalError("encrypt error")));
  EXPECT_CALL(mock_daead, DecryptDeterministically("raw_ct", "ad"))
      .WillOnce(Return(absl::InternalError("decrypt error")));

  FullDeterministicAeadAdapter full_daead(&mock_daead, kPrefix);
  EXPECT_THAT(
      full_daead.EncryptDeterministically("pt", "ad"),
      StatusIs(absl::StatusCode::kInternal, HasSubstr("encrypt error")));
  EXPECT_THAT(
      full_daead.DecryptDeterministically(absl::StrCat(kPrefix, "raw_ct"),
                                          "ad"),
      StatusIs(absl::StatusCode::kInternal, HasSubstr("decrypt error")));
}

}  // namespace
}  // namespace internal
}  // namespace tink
}  // namespace crypto
