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

#include "tink/daead/aes_siv_key_manager.h"

#include <memory>
#include <optional>

#include "absl/status/statusor.h"
#include "tink/daead/aes_siv_key.h"
#include "tink/daead/aes_siv_parameters.h"
#include "tink/deterministic_aead.h"
#include "tink/insecure_secret_key_access.h"
#include "tink/partial_key_access.h"
#include "tink/restricted_data.h"
#include "tink/subtle/aes_siv_boringssl.h"
#include "proto/aes_siv.pb.h"

namespace crypto {
namespace tink {

absl::StatusOr<std::unique_ptr<DeterministicAead>>
AesSivKeyManager::DeterministicAeadFactory::Create(
    const google::crypto::tink::AesSivKey& key) const {
  absl::StatusOr<AesSivParameters> params = AesSivParameters::Create(
      key.key_value().size(), AesSivParameters::Variant::kNoPrefix);
  if (!params.ok()) return params.status();
  absl::StatusOr<crypto::tink::AesSivKey> siv_key =
      crypto::tink::AesSivKey::Create(
          *params,
          RestrictedData(key.key_value(), InsecureSecretKeyAccess::Get()),
          /*id_requirement=*/std::nullopt, GetPartialKeyAccess());
  if (!siv_key.ok()) return siv_key.status();
  return subtle::AesSivBoringSsl::New(*siv_key);
}

}  // namespace tink
}  // namespace crypto
