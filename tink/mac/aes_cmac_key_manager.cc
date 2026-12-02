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

#include "tink/mac/aes_cmac_key_manager.h"

#include <memory>
#include <optional>

#include "absl/status/status_macros.h"
#include "absl/status/statusor.h"
#include "tink/insecure_secret_key_access.h"
#include "tink/mac.h"
#include "tink/mac/aes_cmac_key.h"
#include "tink/mac/aes_cmac_parameters.h"
#include "tink/mac/internal/aes_cmac_boringssl.h"
#include "tink/partial_key_access.h"
#include "tink/restricted_data.h"
#include "proto/aes_cmac.pb.h"

namespace crypto {
namespace tink {

absl::StatusOr<std::unique_ptr<Mac>> AesCmacKeyManager::MacFactory::Create(
    const google::crypto::tink::AesCmacKey& key) const {
  ABSL_ASSIGN_OR_RETURN(
      AesCmacParameters parameters,
      AesCmacParameters::Create(key.key_value().size(),
                                static_cast<int>(key.params().tag_size()),
                                AesCmacParameters::Variant::kNoPrefix));
  ABSL_ASSIGN_OR_RETURN(
      AesCmacKey aes_cmac_key,
      AesCmacKey::Create(
          parameters,
          RestrictedData(key.key_value(), InsecureSecretKeyAccess::Get()),
          /*id_requirement=*/std::nullopt, GetPartialKeyAccess()));
  return internal::NewAesCmacBoringSsl(aes_cmac_key);
}

}  // namespace tink
}  // namespace crypto
