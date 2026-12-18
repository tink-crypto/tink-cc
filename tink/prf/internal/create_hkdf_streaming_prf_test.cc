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

#include "tink/prf/internal/create_hkdf_streaming_prf.h"

#include <memory>
#include <optional>
#include <string>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/status/status.h"
#include "absl/status/status_matchers.h"
#include "absl/status/statusor.h"
#include "absl/strings/str_cat.h"
#include "absl/strings/string_view.h"
#include "tink/input_stream.h"
#include "tink/internal/fips_utils.h"
#include "tink/internal/testing/scoped_fips_restriction.h"
#include "tink/partial_key_access.h"
#include "tink/prf/hkdf_prf_key.h"
#include "tink/prf/hkdf_prf_parameters.h"
#include "tink/prf/internal/hkdf_prf_test_vectors.h"
#include "tink/restricted_data.h"
#include "tink/subtle/prf/streaming_prf.h"
#include "tink/util/input_stream_util.h"

namespace crypto {
namespace tink {
namespace internal {
namespace {

using ::absl_testing::IsOk;
using ::absl_testing::IsOkAndHolds;
using ::absl_testing::StatusIs;
using ::testing::HasSubstr;
using ::testing::NotNull;
using ::testing::TestParamInfo;
using ::testing::TestWithParam;
using ::testing::Values;
using ::testing::ValuesIn;

std::string HashTypeName(HkdfPrfParameters::HashType hash_type) {
  switch (hash_type) {
    case HkdfPrfParameters::HashType::kSha1:
      return "Sha1";
    case HkdfPrfParameters::HashType::kSha224:
      return "Sha224";
    case HkdfPrfParameters::HashType::kSha256:
      return "Sha256";
    case HkdfPrfParameters::HashType::kSha384:
      return "Sha384";
    case HkdfPrfParameters::HashType::kSha512:
      return "Sha512";
    default:
      return absl::StrCat("Unknown", static_cast<int>(hash_type));
  }
}

using CreateHkdfStreamingPrfVectorTest = TestWithParam<HkdfPrfTestVector>;

TEST_P(CreateHkdfStreamingPrfVectorTest, ComputePrfWithTestVectors) {
  if (IsFipsModeEnabled()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode";
  }
  const HkdfPrfTestVector& test_vector = GetParam();
  absl::StatusOr<std::unique_ptr<StreamingPrf>> streaming_prf =
      CreateHkdfStreamingPrf(test_vector.key);
  ASSERT_THAT(streaming_prf, IsOk());

  std::unique_ptr<InputStream> stream =
      (*streaming_prf)->ComputePrf(test_vector.input);
  ASSERT_THAT(stream, NotNull());
  EXPECT_THAT(ReadBytesFromStream(static_cast<int>(test_vector.output.size()),
                                  stream.get()),
              IsOkAndHolds(test_vector.output));

  int prefix_size = static_cast<int>(test_vector.output.size() / 2);
  std::unique_ptr<InputStream> second_stream =
      (*streaming_prf)->ComputePrf(test_vector.input);
  ASSERT_THAT(second_stream, NotNull());
  EXPECT_THAT(
      ReadBytesFromStream(prefix_size, second_stream.get()),
      IsOkAndHolds(
          absl::string_view(test_vector.output).substr(0, prefix_size)));
}

INSTANTIATE_TEST_SUITE_P(CreateHkdfStreamingPrfVectorTests,
                         CreateHkdfStreamingPrfVectorTest,
                         ValuesIn(CreateHkdfPrfTestVectors()),
                         [](const TestParamInfo<HkdfPrfTestVector>& info) {
                           const HkdfPrfParameters& params =
                               info.param.key.GetParameters();
                           return absl::StrCat(
                               "Key", params.KeySizeInBytes(), "_",
                               HashTypeName(params.GetHashType()));
                         });

using CreateHkdfStreamingPrfUnsupportedHashTest =
    TestWithParam<HkdfPrfParameters::HashType>;

TEST_P(CreateHkdfStreamingPrfUnsupportedHashTest, Fails) {
  if (IsFipsModeEnabled()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode";
  }
  absl::StatusOr<HkdfPrfParameters> parameters = HkdfPrfParameters::Create(
      /*key_size_in_bytes=*/32, GetParam(), /*salt=*/std::nullopt);
  ASSERT_THAT(parameters, IsOk());
  absl::StatusOr<HkdfPrfKey> key = HkdfPrfKey::Create(
      *parameters, RestrictedData(32), GetPartialKeyAccess());
  ASSERT_THAT(key, IsOk());
  EXPECT_THAT(CreateHkdfStreamingPrf(*key),
              StatusIs(absl::StatusCode::kInvalidArgument,
                       HasSubstr("Unsupported hash type")));
}

INSTANTIATE_TEST_SUITE_P(
    CreateHkdfStreamingPrfUnsupportedHashTests,
    CreateHkdfStreamingPrfUnsupportedHashTest,
    Values(HkdfPrfParameters::HashType::kSha224,
           HkdfPrfParameters::HashType::kSha384),
    [](const TestParamInfo<HkdfPrfParameters::HashType>& info) {
      return HashTypeName(info.param);
    });

TEST(CreateHkdfStreamingPrfTest, FailsInFipsMode) {
  ScopedFipsRestriction fips_restriction;
  const HkdfPrfTestVector& test_vector = GetHkdfPrfTestVector(
      /*key_size_in_bytes=*/22, HkdfPrfParameters::HashType::kSha256);
  EXPECT_THAT(CreateHkdfStreamingPrf(test_vector.key),
              StatusIs(absl::StatusCode::kInternal));
}

}  // namespace
}  // namespace internal
}  // namespace tink
}  // namespace crypto
