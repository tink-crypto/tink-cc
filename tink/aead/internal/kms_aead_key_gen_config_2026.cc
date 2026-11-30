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

#include "tink/aead/internal/kms_aead_key_gen_config_2026.h"

#include <memory>

#include "absl/status/status.h"
#include "absl/status/status_macros.h"
#include "tink/aead/internal/legacy_kms_aead_key_creator.h"
#include "tink/aead/internal/legacy_kms_aead_proto_serialization_impl.h"
#include "tink/aead/internal/legacy_kms_envelope_aead_key_creator.h"
#include "tink/aead/internal/legacy_kms_envelope_aead_proto_serialization_impl.h"
#include "tink/aead/kms_aead_key_manager.h"
#include "tink/aead/kms_envelope_aead_key_manager.h"
#include "tink/aead/legacy_kms_aead_parameters.h"
#include "tink/aead/legacy_kms_envelope_aead_parameters.h"
#include "tink/internal/key_gen_configuration_impl.h"
#include "tink/internal/serialization_registry.h"
#include "tink/key_gen_configuration.h"

namespace crypto {
namespace tink {
namespace internal {

absl::Status AddKmsAeadKeyGen2026(KeyGenConfiguration& config) {
  ABSL_ASSIGN_OR_RETURN(
      SerializationRegistry * serialization_registry,
      KeyGenConfigurationImpl::GetSerializationRegistry(config));
  ABSL_RETURN_IF_ERROR(RegisterLegacyKmsAeadProtoSerializationWithRegistry(
      *serialization_registry));
  ABSL_RETURN_IF_ERROR(
      RegisterLegacyKmsEnvelopeAeadProtoSerializationWithRegistry(
          *serialization_registry));

  ABSL_RETURN_IF_ERROR(KeyGenConfigurationImpl::AddKeyTypeManager(
      std::make_unique<KmsAeadKeyManager>(), config));
  ABSL_RETURN_IF_ERROR(
      KeyGenConfigurationImpl::AddKeyCreator<LegacyKmsAeadParameters>(
          CreateLegacyKmsAeadKey, config));

  ABSL_RETURN_IF_ERROR(KeyGenConfigurationImpl::AddKeyTypeManager(
      std::make_unique<KmsEnvelopeAeadKeyManager>(), config));
  return KeyGenConfigurationImpl::AddKeyCreator<
      LegacyKmsEnvelopeAeadParameters>(CreateLegacyKmsEnvelopeAeadKey, config);
}

}  // namespace internal
}  // namespace tink
}  // namespace crypto
