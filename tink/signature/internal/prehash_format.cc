// Copyright 2022 Google LLC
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

#include "tink/signature/internal/prehash_format.h"

#include <cstdint>
#include <string>

#include "absl/strings/str_cat.h"
#include "absl/types/optional.h"
#include "tink/internal/endian.h"

namespace crypto {
namespace tink {
namespace internal {

std::string GetPrehashPrefix(absl::optional<int32_t> id_requirement) {
  if (!id_requirement.has_value()) {
    return std::string("");
  }

  int32_t key_id = id_requirement.value();
  return absl::StrCat(std::string(1, kPrehashStartByte),
                      BigEndian32AsStringView(
                          EncodeBigEndian32(static_cast<uint32_t>(key_id))));
}

}  // namespace internal
}  // namespace tink
}  // namespace crypto
