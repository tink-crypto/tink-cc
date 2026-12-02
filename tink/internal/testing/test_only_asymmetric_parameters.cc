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

#include "tink/internal/testing/test_only_asymmetric_parameters.h"

#include "absl/status/status.h"
#include "absl/status/statusor.h"
#include "tink/parameters.h"
#include "tink/rtti.h"

namespace crypto {
namespace tink {
namespace internal {

absl::StatusOr<TestOnlyAsymmetricParameters>
TestOnlyAsymmetricParameters::Create(Variant variant) {
  switch (variant) {
    case Variant::kTink:
    case Variant::kCrunchy:
    case Variant::kLegacy:
    case Variant::kNoPrefix:
      return TestOnlyAsymmetricParameters(variant);
    default:
      return absl::InvalidArgumentError("Invalid variant");
  }
}

bool TestOnlyAsymmetricParameters::operator==(const Parameters& other) const {
  const TestOnlyAsymmetricParameters* that =
      DynamicCast<const TestOnlyAsymmetricParameters*>(&other);
  return that != nullptr && variant_ == that->variant_;
}

}  // namespace internal
}  // namespace tink
}  // namespace crypto
