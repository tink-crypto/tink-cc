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

#include "tink/jwt/internal/jwt_mac_key_gen_config_2026.h"

#include <memory>
#include <optional>

#include "absl/status/status.h"
#include "absl/status/status_macros.h"
#include "tink/internal/key_gen_configuration_impl.h"
#include "tink/internal/serialization_registry.h"
#include "tink/jwt/internal/jwt_hmac_key_manager.h"
#include "tink/jwt/internal/jwt_hmac_proto_serialization_impl.h"
#include "tink/jwt/internal/jwt_mac_key_creator.h"
#include "tink/jwt/jwt_hmac_parameters.h"
#include "tink/key_gen_configuration.h"

namespace crypto {
namespace tink {
namespace jwt_internal {

absl::Status AddJwtMacKeyGen2026(KeyGenConfiguration& config) {
  ABSL_ASSIGN_OR_RETURN(
      internal::SerializationRegistry * serialization_registry,
      internal::KeyGenConfigurationImpl::GetSerializationRegistry(config));
  ABSL_RETURN_IF_ERROR(internal::RegisterJwtHmacProtoSerializationWithRegistry(
      *serialization_registry));
  ABSL_RETURN_IF_ERROR(
      internal::KeyGenConfigurationImpl::AddKeyCreator<JwtHmacParameters>(
          [](const JwtHmacParameters& parameters,
             std::optional<int> id_requirement) {
            return internal::CreateJwtMacKey(parameters, id_requirement);
          },
          config));
  return internal::KeyGenConfigurationImpl::AddKeyTypeManager(
      std::make_unique<JwtHmacKeyManager>(), config);
}

}  // namespace jwt_internal
}  // namespace tink
}  // namespace crypto
