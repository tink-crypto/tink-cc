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

#include "tink/aead/aes_eax_key_manager.h"

#include <memory>
#include <optional>

#include "absl/status/status.h"
#include "absl/status/statusor.h"
#include "tink/aead.h"
#include "tink/aead/aes_eax_key.h"
#include "tink/aead/aes_eax_parameters.h"
#include "tink/insecure_secret_key_access.h"
#include "tink/partial_key_access.h"
#include "tink/restricted_data.h"
#include "tink/subtle/aes_eax_boringssl.h"
#include "proto/aes_eax.pb.h"

namespace crypto {
namespace tink {

absl::StatusOr<std::unique_ptr<Aead>> AesEaxKeyManager::AeadFactory::Create(
    const google::crypto::tink::AesEaxKey& key) const {
  if (key.key_value().size() > 32) {
    return absl::InvalidArgumentError("Invalid key size");
  }
  if (key.params().iv_size() > 16) {
    return absl::InvalidArgumentError("Invalid nonce size");
  }
  absl::StatusOr<AesEaxParameters> parameters =
      AesEaxParameters::Builder()
          .SetKeySizeInBytes(static_cast<int>(key.key_value().size()))
          .SetIvSizeInBytes(static_cast<int>(key.params().iv_size()))
          .SetTagSizeInBytes(16)
          .SetVariant(AesEaxParameters::Variant::kNoPrefix)
          .Build();
  if (!parameters.ok()) {
    return parameters.status();
  }
  absl::StatusOr<AesEaxKey> aes_eax_key = AesEaxKey::Create(
      *parameters,
      RestrictedData(key.key_value(), InsecureSecretKeyAccess::Get()),
      /*id_requirement=*/std::nullopt, GetPartialKeyAccess());
  if (!aes_eax_key.ok()) {
    return aes_eax_key.status();
  }
  return subtle::AesEaxBoringSsl::New(*aes_eax_key);
}

}  // namespace tink
}  // namespace crypto
