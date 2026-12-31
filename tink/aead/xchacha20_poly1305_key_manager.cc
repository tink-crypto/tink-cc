// Copyright 2026 Google LLC.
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

#include "tink/aead/xchacha20_poly1305_key_manager.h"

#include <memory>
#include <optional>

#include "absl/status/statusor.h"
#include "tink/aead.h"
#include "tink/aead/xchacha20_poly1305_key.h"
#include "tink/aead/xchacha20_poly1305_parameters.h"
#include "tink/insecure_secret_key_access.h"
#include "tink/partial_key_access.h"
#include "tink/restricted_data.h"
#include "tink/subtle/xchacha20_poly1305_boringssl.h"
#include "proto/xchacha20_poly1305.pb.h"

namespace crypto {
namespace tink {

absl::StatusOr<std::unique_ptr<Aead>>
XChaCha20Poly1305KeyManager::AeadFactory::Create(
    const google::crypto::tink::XChaCha20Poly1305Key& key) const {
  absl::StatusOr<XChaCha20Poly1305Key> xchacha_key =
      XChaCha20Poly1305Key::Create(
          XChaCha20Poly1305Parameters::Variant::kNoPrefix,
          RestrictedData(key.key_value(), InsecureSecretKeyAccess::Get()),
          /*id_requirement=*/std::nullopt, GetPartialKeyAccess());
  if (!xchacha_key.ok()) {
    return xchacha_key.status();
  }
  return subtle::XChacha20Poly1305BoringSsl::New(*xchacha_key);
}

}  // namespace tink
}  // namespace crypto
