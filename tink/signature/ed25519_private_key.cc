// Copyright 2023 Google LLC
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

#include "tink/signature/ed25519_private_key.h"

#include <memory>
#include <optional>

#include "absl/status/status.h"
#include "absl/status/status_macros.h"
#include "absl/strings/string_view.h"
#include "openssl/crypto.h"
#include "tink/insecure_secret_key_access.h"
#include "tink/internal/ec_util.h"
#include "tink/key.h"
#include "tink/partial_key_access_token.h"
#include "tink/restricted_data.h"
#include "tink/rtti.h"
#include "tink/signature/ed25519_parameters.h"
#include "tink/signature/ed25519_public_key.h"

namespace crypto {
namespace tink {

absl::StatusOr<Ed25519PrivateKey> Ed25519PrivateKey::Create(
    const Ed25519PublicKey& public_key, const RestrictedData& private_key_bytes,
    PartialKeyAccessToken token) {
  if (private_key_bytes.size() != 32) {
    return absl::Status(absl::StatusCode::kInvalidArgument,
                        "Ed25519 private key length must be 32 bytes.");
  }
  // Confirm that private key and public key are a valid Ed25519 key pair.
  absl::StatusOr<std::unique_ptr<internal::Ed25519Key>> key_pair =
      internal::NewEd25519Key(
          private_key_bytes.Get(InsecureSecretKeyAccess::Get()));
  ABSL_RETURN_IF_ERROR(key_pair.status());
  absl::string_view expected_public_key = public_key.GetPublicKeyBytes(token);
  if (expected_public_key.size() != 32 ||
      (*key_pair)->public_key.size() != 32 ||
      CRYPTO_memcmp(expected_public_key.data(), (*key_pair)->public_key.data(),
                    32) != 0) {
    return absl::Status(absl::StatusCode::kInvalidArgument,
                        "Invalid public key for private key bytes.");
  }
  return Ed25519PrivateKey(public_key, private_key_bytes);
}

absl::StatusOr<Ed25519PrivateKey> Ed25519PrivateKey::Create(
    const Ed25519Parameters& parameters,
    const RestrictedData& private_key_bytes,
    std::optional<int> id_requirement, PartialKeyAccessToken token) {
  if (private_key_bytes.size() != 32) {
    return absl::Status(absl::StatusCode::kInvalidArgument,
                        "Ed25519 private key length must be 32 bytes.");
  }

  absl::StatusOr<std::unique_ptr<internal::Ed25519Key>> key_pair =
      internal::NewEd25519Key(
          private_key_bytes.Get(InsecureSecretKeyAccess::Get()));
  if (!key_pair.ok()) {
    return key_pair.status();
  }

  absl::StatusOr<Ed25519PublicKey> public_key = Ed25519PublicKey::Create(
      parameters, (*key_pair)->public_key, id_requirement, token);
  if (!public_key.ok()) {
    return public_key.status();
  }

  return Ed25519PrivateKey(*public_key, private_key_bytes);
}

bool Ed25519PrivateKey::operator==(const Key& other) const {
  const Ed25519PrivateKey* that =
      DynamicCast<const Ed25519PrivateKey*>(&other);
  if (that == nullptr) {
    return false;
  }
  if (public_key_ != that->public_key_) {
    return false;
  }
  return private_key_bytes_ == that->private_key_bytes_;
}

}  // namespace tink
}  // namespace crypto
