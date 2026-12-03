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

#include "tink/aead/internal/legacy_kms_envelope_aead_key_creator.h"

#include <memory>
#include <optional>
#include <utility>

#include "absl/status/status_macros.h"
#include "absl/status/statusor.h"
#include "tink/aead/legacy_kms_envelope_aead_key.h"
#include "tink/aead/legacy_kms_envelope_aead_parameters.h"
#include "tink/internal/fips_utils.h"
#include "tink/key.h"

namespace crypto {
namespace tink {
namespace internal {

absl::StatusOr<std::unique_ptr<Key>> CreateLegacyKmsEnvelopeAeadKey(
    const LegacyKmsEnvelopeAeadParameters& parameters,
    std::optional<int> id_requirement) {
  ABSL_RETURN_IF_ERROR(ChecksFipsCompatibility(FipsCompatibility::kNotFips));
  ABSL_ASSIGN_OR_RETURN(
      LegacyKmsEnvelopeAeadKey key,
      LegacyKmsEnvelopeAeadKey::Create(parameters, id_requirement));
  return std::make_unique<LegacyKmsEnvelopeAeadKey>(std::move(key));
}

}  // namespace internal
}  // namespace tink
}  // namespace crypto
