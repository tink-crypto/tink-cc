// Copyright 2018 Google LLC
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

#include "tink/version.h"

#include <string>

#include "absl/strings/match.h"
#include "absl/strings/str_cat.h"
#include "absl/strings/str_replace.h"
#include "absl/strings/string_view.h"

namespace crypto {
namespace tink {

std::string Version::BuildSemanticVersion(absl::string_view header_version) {
  return internal::BuildSemanticVersionFromParts(header_version,
                                                 internal::kTinkVersion);
}

namespace internal {
std::string BuildSemanticVersionFromParts(absl::string_view header_version,
                                          absl::string_view library_version) {
  // If headers and runtime shared library match, return clean version.
  if (header_version == library_version) {
    return std::string(header_version);
  }
  // Semver only allows for one plus sign to start build information.
  const bool contains_plus = absl::StrContains(library_version, "+");
  return absl::StrCat(library_version, contains_plus ? "." : "+", "headers.",
                      absl::StrReplaceAll(header_version, {{"+", "."}}));
}
}  // namespace internal

}  // namespace tink
}  // namespace crypto
