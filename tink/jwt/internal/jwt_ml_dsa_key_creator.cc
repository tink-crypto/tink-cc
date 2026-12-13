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

#include "tink/jwt/internal/jwt_ml_dsa_key_creator.h"

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

#include "absl/status/status.h"
#include "absl/status/status_macros.h"
#include "absl/status/statusor.h"
#include "absl/strings/string_view.h"
#include "openssl/mldsa.h"
#include "tink/internal/call_with_core_dump_protection.h"
#include "tink/internal/fips_utils.h"
#include "tink/internal/internal_insecure_secret_key_access.h"
#include "tink/internal/secret_buffer.h"
#include "tink/jwt/jwt_ml_dsa_parameters.h"
#include "tink/jwt/jwt_ml_dsa_private_key.h"
#include "tink/jwt/jwt_ml_dsa_public_key.h"
#include "tink/partial_key_access.h"
#include "tink/restricted_data.h"
#include "tink/secret_data.h"
#include "tink/util/secret_data.h"

namespace crypto {
namespace tink {
namespace internal {
namespace {

absl::StatusOr<std::unique_ptr<JwtMlDsaPrivateKey>> BuildJwtMlDsaKey(
    const JwtMlDsaParameters& parameters, std::optional<int> id_requirement,
    std::optional<std::string_view> custom_kid,
    absl::string_view public_key_bytes, SecretData private_key_seed_bytes) {
  JwtMlDsaPublicKey::Builder builder = JwtMlDsaPublicKey::Builder()
                                           .SetParameters(parameters)
                                           .SetPublicKeyBytes(public_key_bytes);
  if (id_requirement.has_value()) {
    builder.SetIdRequirement(*id_requirement);
  }
  if (custom_kid.has_value()) {
    builder.SetCustomKid(*custom_kid);
  }
  absl::StatusOr<JwtMlDsaPublicKey> public_key =
      builder.Build(GetPartialKeyAccess());
  if (!public_key.ok()) {
    return public_key.status();
  }

  absl::StatusOr<JwtMlDsaPrivateKey> key = JwtMlDsaPrivateKey::Create(
      *public_key,
      RestrictedData(std::move(private_key_seed_bytes),
                     GetInsecureSecretKeyAccessInternal()),
      GetPartialKeyAccess());
  if (!key.ok()) {
    return key.status();
  }
  return std::make_unique<JwtMlDsaPrivateKey>(*key);
}

absl::StatusOr<std::unique_ptr<JwtMlDsaPrivateKey>> CreateJwtMlDsa44Key(
    const JwtMlDsaParameters& parameters, std::optional<int> id_requirement,
    std::optional<std::string_view> custom_kid) {
  if (parameters.GetAlgorithm() != JwtMlDsaParameters::Algorithm::kMlDsa44) {
    return absl::InternalError("Expected ML-DSA-44 instance");
  }

  std::string public_key_bytes(MLDSA44_PUBLIC_KEY_BYTES, '\0');
  internal::SecretBuffer private_seed_bytes(MLDSA_SEED_BYTES);
  auto private_key = util::MakeSecretUniquePtr<MLDSA44_private_key>();

  if (!crypto::tink::internal::CallWithCoreDumpProtection([&] {
        return MLDSA44_generate_key(
                   reinterpret_cast<uint8_t*>(&public_key_bytes[0]),
                   private_seed_bytes.data(), private_key.get()) == 1;
      })) {
    return absl::InternalError("Failed to generate ML-DSA-44 key");
  }

  SecretData secret_data =
      SecretData(std::move(private_seed_bytes));

  return BuildJwtMlDsaKey(parameters, id_requirement, custom_kid,
                          public_key_bytes, std::move(secret_data));
}

absl::StatusOr<std::unique_ptr<JwtMlDsaPrivateKey>> CreateJwtMlDsa65Key(
    const JwtMlDsaParameters& parameters, std::optional<int> id_requirement,
    std::optional<std::string_view> custom_kid) {
  if (parameters.GetAlgorithm() != JwtMlDsaParameters::Algorithm::kMlDsa65) {
    return absl::InternalError("Expected ML-DSA-65 instance");
  }

  std::string public_key_bytes(MLDSA65_PUBLIC_KEY_BYTES, '\0');
  internal::SecretBuffer private_seed_bytes(MLDSA_SEED_BYTES);
  auto private_key = util::MakeSecretUniquePtr<MLDSA65_private_key>();

  if (!crypto::tink::internal::CallWithCoreDumpProtection([&] {
        return MLDSA65_generate_key(
                   reinterpret_cast<uint8_t*>(&public_key_bytes[0]),
                   private_seed_bytes.data(), private_key.get()) == 1;
      })) {
    return absl::InternalError("Failed to generate ML-DSA-65 key");
  }

  SecretData secret_data =
      SecretData(std::move(private_seed_bytes));

  return BuildJwtMlDsaKey(parameters, id_requirement, custom_kid,
                          public_key_bytes, std::move(secret_data));
}

absl::StatusOr<std::unique_ptr<JwtMlDsaPrivateKey>> CreateJwtMlDsa87Key(
    const JwtMlDsaParameters& parameters, std::optional<int> id_requirement,
    std::optional<std::string_view> custom_kid) {
  if (parameters.GetAlgorithm() != JwtMlDsaParameters::Algorithm::kMlDsa87) {
    return absl::InternalError("Expected ML-DSA-87 instance");
  }

  std::string public_key_bytes(MLDSA87_PUBLIC_KEY_BYTES, '\0');
  internal::SecretBuffer private_seed_bytes(MLDSA_SEED_BYTES);
  auto private_key = util::MakeSecretUniquePtr<MLDSA87_private_key>();
  if (!crypto::tink::internal::CallWithCoreDumpProtection([&] {
        return MLDSA87_generate_key(
                   reinterpret_cast<uint8_t*>(&public_key_bytes[0]),
                   private_seed_bytes.data(), private_key.get()) == 1;
      })) {
    return absl::InternalError("Failed to generate ML-DSA-87 key");
  }

  SecretData secret_data =
      SecretData(std::move(private_seed_bytes));

  return BuildJwtMlDsaKey(parameters, id_requirement, custom_kid,
                          public_key_bytes, std::move(secret_data));
}

}  // namespace

absl::StatusOr<std::unique_ptr<JwtMlDsaPrivateKey>> CreateJwtMlDsaKey(
    const JwtMlDsaParameters& parameters, std::optional<int> id_requirement,
    std::optional<std::string_view> custom_kid) {
  ABSL_RETURN_IF_ERROR(
      ChecksFipsCompatibility(FipsCompatibility::kRequiresBoringCrypto));

  switch (parameters.GetAlgorithm()) {
    case JwtMlDsaParameters::Algorithm::kMlDsa44:
      return CreateJwtMlDsa44Key(parameters, id_requirement, custom_kid);
    case JwtMlDsaParameters::Algorithm::kMlDsa65:
      return CreateJwtMlDsa65Key(parameters, id_requirement, custom_kid);
    case JwtMlDsaParameters::Algorithm::kMlDsa87:
      return CreateJwtMlDsa87Key(parameters, id_requirement, custom_kid);
    default:
      return absl::InvalidArgumentError(
          "Only ML-DSA-44, ML-DSA-65, and ML-DSA-87 are supported");
  }
}

}  // namespace internal
}  // namespace tink
}  // namespace crypto
