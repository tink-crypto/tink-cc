// Copyright 2023 Google LLC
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

#include "tink/mac/internal/key_gen_config_2026.h"

#include <memory>

#include "absl/status/status.h"
#include "absl/status/status_macros.h"
#include "tink/internal/key_gen_configuration_impl.h"
#include "tink/internal/serialization_registry.h"
#include "tink/key_gen_configuration.h"
#include "tink/mac/aes_cmac_key_manager.h"
#include "tink/mac/aes_cmac_parameters.h"
#include "tink/mac/aes_cmac_proto_serialization.h"
#include "tink/mac/hmac_key_manager.h"
#include "tink/mac/hmac_parameters.h"
#include "tink/mac/hmac_proto_serialization.h"
#include "tink/mac/internal/aes_cmac_key_creator.h"
#include "tink/mac/internal/aes_cmac_proto_serialization_impl.h"
#include "tink/mac/internal/hmac_key_creator.h"
#include "tink/mac/internal/hmac_proto_serialization_impl.h"

namespace crypto {
namespace tink {
namespace internal {

absl::Status AddMacKeyGen2026(KeyGenConfiguration& config) {
  ABSL_ASSIGN_OR_RETURN(
      SerializationRegistry * serialization_registry,
      KeyGenConfigurationImpl::GetSerializationRegistry(config));
  ABSL_RETURN_IF_ERROR(RegisterAesCmacProtoSerialization());
  ABSL_RETURN_IF_ERROR(
      RegisterAesCmacProtoSerializationWithRegistry(*serialization_registry));
  ABSL_RETURN_IF_ERROR(
      KeyGenConfigurationImpl::AddKeyCreator<AesCmacParameters>(
          CreateAesCmacKey, config));
  ABSL_RETURN_IF_ERROR(KeyGenConfigurationImpl::AddKeyTypeManager(
      std::make_unique<AesCmacKeyManager>(), config));
  ABSL_RETURN_IF_ERROR(RegisterHmacProtoSerialization());
  ABSL_RETURN_IF_ERROR(
      RegisterHmacProtoSerializationWithRegistry(*serialization_registry));
  ABSL_RETURN_IF_ERROR(KeyGenConfigurationImpl::AddKeyCreator<HmacParameters>(
      CreateHmacKey, config));
  return KeyGenConfigurationImpl::AddKeyTypeManager(
      std::make_unique<HmacKeyManager>(), config);
}

}  // namespace internal
}  // namespace tink
}  // namespace crypto
