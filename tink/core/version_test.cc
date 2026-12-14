// Copyright 2018 Google LLC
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

#include "tink/version.h"

#include <cstddef>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/strings/ascii.h"
#include "absl/strings/string_view.h"
#include "absl/strings/strip.h"

namespace crypto {
namespace tink {
namespace internal {
namespace {

using ::testing::Not;

// NOTE: This is a rough port of the semver spec's grammar at www.semver.org.
//
// It has been slightly relaxed for simplicity, and in particular allows leading
// zeros in numeric identifiers.
//
// It is implemented this way as the portable subset of regexes supported by
// GTest is insufficient.

template <typename F>
bool ConsumeAtLeastOneOf(absl::string_view& sv, F func) {
  size_t count = 0;
  while (count < sv.size() && func(sv[count])) {
    ++count;
  }
  if (count == 0) {
    return false;
  }
  sv.remove_prefix(count);
  return true;
}

// Matches <identifier character> (<digit> | <letter> | "-") on www.semver.org.
bool IsIdentifierChar(char c) { return absl::ascii_isalnum(c) || c == '-'; }

// Consumes <build> (<dot-separated build identifiers>) on www.semver.org, and
// also <pre-release> (<dot-separated pre-release identifiers>) when leading
// zeros in numeric identifiers are allowed.
bool ConsumeDotSeparatedIdentifiers(absl::string_view& sv) {
  do {
    if (!ConsumeAtLeastOneOf(sv, IsIdentifierChar)) {
      return false;
    }
  } while (absl::ConsumePrefix(&sv, "."));
  return true;
}

// Matches a simplified <valid semver> on www.semver.org (allowing leading zeros
// in numeric identifiers):
//   <version core>
//   | <version core> "-" <pre-release>
//   | <version core> "+" <build>
//   | <version core> "-" <pre-release> "+" <build>
//
// For example:
//   1.2.3
//   1.2.3-beta
//   1.2.3-RC1
//   1.2.3+build1.2-3
//
// Note that this check is not exhaustive - it should accept any correct
// semantic version, and reject most mistakes.
bool IsValidSemver(absl::string_view version) {
  // <version core> ::= <major> "." <minor> "." <patch>
  // Uses <digits> in place of <numeric identifier>.
  if (!ConsumeAtLeastOneOf(version, absl::ascii_isdigit) ||
      !absl::ConsumePrefix(&version, ".") ||
      !ConsumeAtLeastOneOf(version, absl::ascii_isdigit) ||
      !absl::ConsumePrefix(&version, ".") ||
      !ConsumeAtLeastOneOf(version, absl::ascii_isdigit)) {
    return false;
  }
  // "-" <pre-release>
  if (absl::ConsumePrefix(&version, "-") &&
      !ConsumeDotSeparatedIdentifiers(version)) {
    return false;
  }
  // "+" <build>
  if (absl::ConsumePrefix(&version, "+") &&
      !ConsumeDotSeparatedIdentifiers(version)) {
    return false;
  }
  return version.empty();
}

MATCHER(IsSemantic,
        negation ? "is not a semantic version" : "is a semantic version") {
  return IsValidSemver(arg);
}

TEST(VersionTest, IsSemantic) {
  EXPECT_THAT("1.2.3", IsSemantic());
  EXPECT_THAT("0.0.0", IsSemantic());
  EXPECT_THAT("10.20.30", IsSemantic());
  EXPECT_THAT("1.2.3-beta", IsSemantic());
  EXPECT_THAT("1.2.3-RC1", IsSemantic());
  EXPECT_THAT("1.2.3-alpha.1", IsSemantic());
  EXPECT_THAT("1.2.3+build1.2.3", IsSemantic());
  EXPECT_THAT("1.2.3+build1.2-3", IsSemantic());

  // Combination of prerelease and build info.
  EXPECT_THAT("1.2.3-RC1+build1.2.3", IsSemantic());

  // Invalid <version core>.
  EXPECT_THAT("", Not(IsSemantic()));
  EXPECT_THAT("1.2", Not(IsSemantic()));
  EXPECT_THAT("1.2.3a", Not(IsSemantic()));
  EXPECT_THAT("1.2.3.4", Not(IsSemantic()));
  EXPECT_THAT(".2.3", Not(IsSemantic()));
  EXPECT_THAT("1..3", Not(IsSemantic()));
  EXPECT_THAT("1.2.", Not(IsSemantic()));

  // Invalid <pre-release> / <pre-release identifier>.
  EXPECT_THAT("1.2.3-", Not(IsSemantic()));
  EXPECT_THAT("1.2.3-.", Not(IsSemantic()));
  EXPECT_THAT("1.2.3-a..b", Not(IsSemantic()));
  EXPECT_THAT("1.2.3-a.", Not(IsSemantic()));
  EXPECT_THAT("1.2.3-+build1", Not(IsSemantic()));
  EXPECT_THAT("1.2.3-RC1_beta", Not(IsSemantic()));

  // Invalid <build> / <build identifier>.
  EXPECT_THAT("1.2.3+", Not(IsSemantic()));
  EXPECT_THAT("1.2.3+.", Not(IsSemantic()));
  EXPECT_THAT("1.2.3+a..b", Not(IsSemantic()));
  EXPECT_THAT("1.2.3+a.", Not(IsSemantic()));
  EXPECT_THAT("1.2.3-RC1+", Not(IsSemantic()));
  EXPECT_THAT("1.2.3+build1.2+3", Not(IsSemantic()));
}

TEST(VersionTest, VersionHasCorrectFormat) {
  EXPECT_THAT(Version::kTinkVersion, IsSemantic());
  EXPECT_THAT(Version::Semantic(), IsSemantic());
}

TEST(VersionTest, SameVersionIsSimple) {
  EXPECT_EQ(BuildSemanticVersionFromParts("1.2.3", "1.2.3"), "1.2.3");
  EXPECT_EQ(BuildSemanticVersionFromParts("1.2.3+debian4", "1.2.3+debian4"),
            "1.2.3+debian4");
}

TEST(VersionTest, DifferingVersionsAreDetailed) {
  EXPECT_EQ(BuildSemanticVersionFromParts("1.2.3", "1.2.9"),
            "1.2.9+headers.1.2.3");
  EXPECT_EQ(BuildSemanticVersionFromParts("1.2.3+debian4", "1.2.9"),
            "1.2.9+headers.1.2.3.debian4");
  EXPECT_EQ(BuildSemanticVersionFromParts("1.2.3", "1.2.9+debian4"),
            "1.2.9+debian4.headers.1.2.3");
  EXPECT_EQ(BuildSemanticVersionFromParts("1.2.3+debian4", "1.2.9+debian4"),
            "1.2.9+debian4.headers.1.2.3.debian4");
}

}  // namespace
}  // namespace internal
}  // namespace tink
}  // namespace crypto
