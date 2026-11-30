// Copyright 2024 Google LLC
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

#include "tink/jwt/internal/jwt_signature_key_gen_config_2026.h"

#include <memory>
#include <optional>

#include "absl/status/status.h"
#include "absl/status/status_macros.h"
#include "tink/internal/key_gen_configuration_impl.h"
#include "tink/internal/serialization_registry.h"
#include "tink/jwt/internal/jwt_ecdsa_key_creator.h"
#include "tink/jwt/internal/jwt_ecdsa_proto_serialization_impl.h"
#include "tink/jwt/internal/jwt_ecdsa_sign_key_manager.h"
#include "tink/jwt/internal/jwt_ecdsa_verify_key_manager.h"
#include "tink/jwt/internal/jwt_ml_dsa_key_creator.h"
#include "tink/jwt/internal/jwt_ml_dsa_proto_serialization_impl.h"
#include "tink/jwt/internal/jwt_rsa_ssa_pkcs1_key_creator.h"
#include "tink/jwt/internal/jwt_rsa_ssa_pkcs1_proto_serialization_impl.h"
#include "tink/jwt/internal/jwt_rsa_ssa_pkcs1_sign_key_manager.h"
#include "tink/jwt/internal/jwt_rsa_ssa_pkcs1_verify_key_manager.h"
#include "tink/jwt/internal/jwt_rsa_ssa_pss_key_creator.h"
#include "tink/jwt/internal/jwt_rsa_ssa_pss_proto_serialization_impl.h"
#include "tink/jwt/internal/jwt_rsa_ssa_pss_sign_key_manager.h"
#include "tink/jwt/internal/jwt_rsa_ssa_pss_verify_key_manager.h"
#include "tink/jwt/jwt_ecdsa_parameters.h"
#include "tink/jwt/jwt_ml_dsa_parameters.h"
#include "tink/jwt/jwt_ml_dsa_proto_serialization.h"
#include "tink/jwt/jwt_rsa_ssa_pkcs1_parameters.h"
#include "tink/jwt/jwt_rsa_ssa_pss_parameters.h"
#include "tink/key_gen_configuration.h"

namespace crypto {
namespace tink {
namespace jwt_internal {

absl::Status AddJwtSignatureKeyGen2026(KeyGenConfiguration& config) {
  ABSL_ASSIGN_OR_RETURN(
      internal::SerializationRegistry * serialization_registry,
      internal::KeyGenConfigurationImpl::GetSerializationRegistry(config));
  ABSL_RETURN_IF_ERROR(internal::RegisterJwtEcdsaProtoSerializationWithRegistry(
      *serialization_registry));
  ABSL_RETURN_IF_ERROR(
      internal::RegisterJwtRsaSsaPkcs1ProtoSerializationWithRegistry(
          *serialization_registry));
  ABSL_RETURN_IF_ERROR(
      internal::RegisterJwtRsaSsaPssProtoSerializationWithRegistry(
          *serialization_registry));
  ABSL_RETURN_IF_ERROR(internal::RegisterJwtMlDsaProtoSerializationWithRegistry(
      *serialization_registry));

  ABSL_RETURN_IF_ERROR(
      internal::KeyGenConfigurationImpl::AddKeyCreator<JwtEcdsaParameters>(
          [](const JwtEcdsaParameters& parameters,
             std::optional<int> id_requirement) {
            return internal::CreateJwtEcdsaPrivateKey(parameters,
                                                      id_requirement);
          },
          config));
  ABSL_RETURN_IF_ERROR(internal::KeyGenConfigurationImpl::AddKeyCreator<
                       JwtRsaSsaPkcs1Parameters>(
      [](const JwtRsaSsaPkcs1Parameters& parameters,
         std::optional<int> id_requirement) {
        return internal::CreatePrivateJwtRsaSsaPkcs1Key(parameters,
                                                        id_requirement);
      },
      config));
  ABSL_RETURN_IF_ERROR(
      internal::KeyGenConfigurationImpl::AddKeyCreator<JwtRsaSsaPssParameters>(
          [](const JwtRsaSsaPssParameters& parameters,
             std::optional<int> id_requirement) {
            return internal::CreatePrivateJwtRsaSsaPssKey(parameters,
                                                          id_requirement);
          },
          config));

  absl::Status status =
      internal::KeyGenConfigurationImpl::AddAsymmetricKeyManagers(
          std::make_unique<JwtEcdsaSignKeyManager>(),
          std::make_unique<JwtEcdsaVerifyKeyManager>(), config);
  if (!status.ok()) {
    return status;
  }
  status = internal::KeyGenConfigurationImpl::AddAsymmetricKeyManagers(
      std::make_unique<JwtRsaSsaPkcs1SignKeyManager>(),
      std::make_unique<JwtRsaSsaPkcs1VerifyKeyManager>(), config);
  if (!status.ok()) {
    return status;
  }
  status = internal::KeyGenConfigurationImpl::AddAsymmetricKeyManagers(
      std::make_unique<JwtRsaSsaPssSignKeyManager>(),
      std::make_unique<JwtRsaSsaPssVerifyKeyManager>(), config);
  if (!status.ok()) {
    return status;
  }

  // JWT ML-DSA
  status = RegisterJwtMlDsaProtoSerialization();
  if (!status.ok()) {
    return status;
  }
  status = internal::KeyGenConfigurationImpl::AddKeyCreator<JwtMlDsaParameters>(
      [](const JwtMlDsaParameters& parameters,
         std::optional<int> id_requirement) {
        return internal::CreateJwtMlDsaKey(parameters, id_requirement);
      },
      config);
  if (!status.ok()) {
    return status;
  }

  return absl::OkStatus();
}

}  // namespace jwt_internal
}  // namespace tink
}  // namespace crypto
