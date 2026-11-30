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

#include "tink/prf/internal/key_gen_config_2026.h"

#include <memory>

#include "absl/status/status.h"
#include "absl/status/status_macros.h"
#include "tink/internal/key_gen_configuration_impl.h"
#include "tink/internal/serialization_registry.h"
#include "tink/key_gen_configuration.h"
#include "tink/prf/aes_cmac_prf_key_manager.h"
#include "tink/prf/aes_cmac_prf_parameters.h"
#include "tink/prf/hkdf_prf_key_manager.h"
#include "tink/prf/hkdf_prf_parameters.h"
#include "tink/prf/hmac_prf_key_manager.h"
#include "tink/prf/hmac_prf_parameters.h"
#include "tink/prf/internal/aes_cmac_prf_key_creator.h"
#include "tink/prf/internal/aes_cmac_prf_proto_serialization_impl.h"
#include "tink/prf/internal/hkdf_prf_key_creator.h"
#include "tink/prf/internal/hkdf_prf_proto_serialization_impl.h"
#include "tink/prf/internal/hmac_prf_key_creator.h"
#include "tink/prf/internal/hmac_prf_proto_serialization_impl.h"

namespace crypto {
namespace tink {
namespace internal {

absl::Status AddPrfKeyGen2026(KeyGenConfiguration& config) {
  ABSL_ASSIGN_OR_RETURN(
      SerializationRegistry * serialization_registry,
      KeyGenConfigurationImpl::GetSerializationRegistry(config));
  ABSL_RETURN_IF_ERROR(RegisterAesCmacPrfProtoSerializationWithRegistry(
      *serialization_registry));
  ABSL_RETURN_IF_ERROR(
      RegisterHkdfPrfProtoSerializationWithRegistry(*serialization_registry));
  ABSL_RETURN_IF_ERROR(
      RegisterHmacPrfProtoSerializationWithRegistry(*serialization_registry));

  ABSL_RETURN_IF_ERROR(
      KeyGenConfigurationImpl::AddKeyCreator<AesCmacPrfParameters>(
          CreateAesCmacPrfKey, config));
  ABSL_RETURN_IF_ERROR(
      KeyGenConfigurationImpl::AddKeyCreator<HkdfPrfParameters>(
          CreateHkdfPrfKey, config));
  ABSL_RETURN_IF_ERROR(
      KeyGenConfigurationImpl::AddKeyCreator<HmacPrfParameters>(
          CreateHmacPrfKey, config));

  absl::Status status = KeyGenConfigurationImpl::AddKeyTypeManager(
      std::make_unique<AesCmacPrfKeyManager>(), config);
  if (!status.ok()) {
    return status;
  }
  status = KeyGenConfigurationImpl::AddKeyTypeManager(
      std::make_unique<HkdfPrfKeyManager>(), config);
  if (!status.ok()) {
    return status;
  }
  return KeyGenConfigurationImpl::AddKeyTypeManager(
      std::make_unique<HmacPrfKeyManager>(), config);
}

}  // namespace internal
}  // namespace tink
}  // namespace crypto
