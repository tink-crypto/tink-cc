// Copyright 2019 Google LLC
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

#include "tink/subtle/ed25519_sign_boringssl.h"

#include <cstddef>
#include <memory>
#include <optional>

#include "absl/status/status.h"
#include "absl/status/status_macros.h"
#include "absl/status/statusor.h"
#include "absl/strings/str_format.h"
#include "openssl/curve25519.h"
#include "tink/insecure_secret_key_access.h"
#include "tink/partial_key_access.h"
#include "tink/public_key_sign.h"
#include "tink/restricted_data.h"
#include "tink/signature/ed25519_parameters.h"
#include "tink/signature/ed25519_private_key.h"
#include "tink/signature/subtle/create_ed25519_signer.h"
#include "tink/util/secret_data.h"

namespace crypto {
namespace tink {
namespace subtle {

// static
absl::StatusOr<std::unique_ptr<PublicKeySign>> Ed25519SignBoringSsl::New(
    SecretData private_key) {
  // CreateEd25519PublicKeySign already checks FIPS compatibility.
  // BoringSSL considers the ED25519 private key to be: seed || public_key.
  if (private_key.size() != ED25519_PRIVATE_KEY_LEN) {
    return absl::InvalidArgumentError(absl::StrFormat(
        "Invalid ED25519 private key size (%d). The only valid size is %d.",
        private_key.size(), ED25519_PRIVATE_KEY_LEN));
  }
  constexpr size_t kEd25519SeedLen =
      ED25519_PRIVATE_KEY_LEN - ED25519_PUBLIC_KEY_LEN;
  ABSL_ASSIGN_OR_RETURN(
      Ed25519Parameters parameters,
      Ed25519Parameters::Create(Ed25519Parameters::Variant::kNoPrefix));
  ABSL_ASSIGN_OR_RETURN(
      Ed25519PrivateKey key,
      Ed25519PrivateKey::Create(
          parameters,
          RestrictedData(private_key.AsStringView().substr(0, kEd25519SeedLen),
                         InsecureSecretKeyAccess::Get()),
          /*id_requirement=*/std::nullopt, GetPartialKeyAccess()));
  return CreateEd25519PublicKeySign(key);
}

absl::StatusOr<std::unique_ptr<PublicKeySign>> Ed25519SignBoringSsl::New(
    const Ed25519PrivateKey& key) {
  return CreateEd25519PublicKeySign(key);
}

}  // namespace subtle
}  // namespace tink
}  // namespace crypto
