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

#include "tink/aead/aes_gcm_key_manager.h"

#include <memory>
#include <optional>

#include "absl/status/status_macros.h"
#include "absl/status/statusor.h"
#include "tink/aead.h"
#include "tink/aead/aes_gcm_key.h"
#include "tink/aead/aes_gcm_parameters.h"
#include "tink/aead/cord_aead.h"
#include "tink/aead/internal/cord_aes_gcm_boringssl.h"
#include "tink/insecure_secret_key_access.h"
#include "tink/partial_key_access.h"
#include "tink/restricted_data.h"
#include "tink/subtle/aes_gcm_boringssl.h"
#include "proto/aes_gcm.pb.h"

namespace crypto {
namespace tink {
namespace {

absl::StatusOr<crypto::tink::AesGcmKey> BuildAesGcmKey(
    const google::crypto::tink::AesGcmKey& key) {
  ABSL_ASSIGN_OR_RETURN(AesGcmParameters params,
                        AesGcmParameters::Builder()
                            .SetKeySizeInBytes(key.key_value().size())
                            .SetIvSizeInBytes(12)
                            .SetTagSizeInBytes(16)
                            .SetVariant(AesGcmParameters::Variant::kNoPrefix)
                            .Build());
  return crypto::tink::AesGcmKey::Create(
      params, RestrictedData(key.key_value(), InsecureSecretKeyAccess::Get()),
      /*id_requirement=*/std::nullopt, GetPartialKeyAccess());
}

}  // namespace

absl::StatusOr<std::unique_ptr<Aead>> AesGcmKeyManager::AeadFactory::Create(
    const google::crypto::tink::AesGcmKey& key) const {
  ABSL_ASSIGN_OR_RETURN(crypto::tink::AesGcmKey gcm_key, BuildAesGcmKey(key));
  return subtle::AesGcmBoringSsl::New(gcm_key);
}

absl::StatusOr<std::unique_ptr<CordAead>>
AesGcmKeyManager::CordAeadFactory::Create(
    const google::crypto::tink::AesGcmKey& key) const {
  ABSL_ASSIGN_OR_RETURN(crypto::tink::AesGcmKey gcm_key, BuildAesGcmKey(key));
  return internal::NewCordAesGcmBoringSsl(gcm_key);
}

}  // namespace tink
}  // namespace crypto
