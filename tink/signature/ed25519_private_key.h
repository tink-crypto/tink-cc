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

#ifndef TINK_SIGNATURE_ED25519_PRIVATE_KEY_H_
#define TINK_SIGNATURE_ED25519_PRIVATE_KEY_H_

#include <memory>
#include <optional>

#include "absl/status/statusor.h"
#include "tink/key.h"
#include "tink/partial_key_access_token.h"
#include "tink/restricted_data.h"
#include "tink/rtti.h"
#include "tink/signature/ed25519_parameters.h"
#include "tink/signature/ed25519_public_key.h"
#include "tink/signature/signature_private_key.h"

namespace crypto {
namespace tink {

class Ed25519PrivateKey final : public SignaturePrivateKey {
 public:
  // Copyable and movable.
  Ed25519PrivateKey(const Ed25519PrivateKey& other) = default;
  Ed25519PrivateKey& operator=(const Ed25519PrivateKey& other) = default;
  Ed25519PrivateKey(Ed25519PrivateKey&& other) = default;
  Ed25519PrivateKey& operator=(Ed25519PrivateKey&& other) = default;

  // Creates a new Ed25519 private key from `private_key_bytes`. Returns an
  // error if `public_key` does not belong to the same key pair as
  // `private_key_bytes`.
  static absl::StatusOr<Ed25519PrivateKey> Create(
      const Ed25519PublicKey& public_key,
      const RestrictedData& private_key_bytes, PartialKeyAccessToken token);

  // Creates a new Ed25519 private key from `private_key_bytes` and
  // `parameters`.
  static absl::StatusOr<Ed25519PrivateKey> Create(
      const Ed25519Parameters& parameters,
      const RestrictedData& private_key_bytes,
      std::optional<int> id_requirement, PartialKeyAccessToken token);

  const RestrictedData& GetPrivateKeyBytes(PartialKeyAccessToken token) const {
    return private_key_bytes_;
  }

  const Ed25519PublicKey& GetPublicKey() const override { return public_key_; }

  const Ed25519Parameters& GetParameters() const override {
    return public_key_.GetParameters();
  }
  bool operator==(const Key& other) const override;

  std::unique_ptr<Key> Clone() const override {
    return std::make_unique<Ed25519PrivateKey>(*this);
  };

 private:
  explicit Ed25519PrivateKey(const Ed25519PublicKey& public_key,
                             const RestrictedData& private_key_bytes)
      : public_key_(public_key), private_key_bytes_(private_key_bytes) {}

  TINK_INTERNAL_RTTI_ADD_METHODS_DERIVED(SignaturePrivateKey);
  TINK_INTERNAL_RTTI_SET_TYPE_ID(809);

  Ed25519PublicKey public_key_;
  RestrictedData private_key_bytes_;
};

}  // namespace tink
}  // namespace crypto

#endif  // TINK_SIGNATURE_ED25519_PRIVATE_KEY_H_
