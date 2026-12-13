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

#include "tink/signature/internal/key_gen_config_2026.h"

#include "absl/status/status.h"
#include "absl/status/status_macros.h"
#include "tink/internal/key_gen_configuration_impl.h"
#include "tink/internal/serialization_registry.h"
#include "tink/key_gen_configuration.h"
#include "tink/signature/composite_ml_dsa_parameters.h"
#include "tink/signature/composite_ml_dsa_proto_serialization.h"
#include "tink/signature/ecdsa_parameters.h"
#include "tink/signature/ecdsa_proto_serialization.h"
#include "tink/signature/ed25519_parameters.h"
#include "tink/signature/ed25519_proto_serialization.h"
#include "tink/signature/internal/composite_ml_dsa_key_creator.h"
#include "tink/signature/internal/composite_ml_dsa_proto_serialization_impl.h"
#include "tink/signature/internal/ecdsa_key_creator.h"
#include "tink/signature/internal/ecdsa_proto_serialization_impl.h"
#include "tink/signature/internal/ed25519_key_creator.h"
#include "tink/signature/internal/ed25519_proto_serialization_impl.h"
#include "tink/signature/internal/ml_dsa_key_creator.h"
#include "tink/signature/internal/ml_dsa_proto_serialization.h"
#include "tink/signature/internal/ml_dsa_proto_serialization_impl.h"
#include "tink/signature/internal/rsa_ssa_pkcs1_key_creator.h"
#include "tink/signature/internal/rsa_ssa_pkcs1_proto_serialization_impl.h"
#include "tink/signature/internal/rsa_ssa_pss_key_creator.h"
#include "tink/signature/internal/rsa_ssa_pss_proto_serialization_impl.h"
#include "tink/signature/internal/slh_dsa_key_creator.h"
#include "tink/signature/internal/slh_dsa_proto_serialization.h"
#include "tink/signature/internal/slh_dsa_proto_serialization_impl.h"
#include "tink/signature/ml_dsa_parameters.h"
#include "tink/signature/rsa_ssa_pkcs1_parameters.h"
#include "tink/signature/rsa_ssa_pkcs1_proto_serialization.h"
#include "tink/signature/rsa_ssa_pss_parameters.h"
#include "tink/signature/rsa_ssa_pss_proto_serialization.h"
#include "tink/signature/slh_dsa_parameters.h"

namespace crypto {
namespace tink {
namespace internal {

absl::Status AddSignatureKeyGen2026(KeyGenConfiguration& config) {
  ABSL_ASSIGN_OR_RETURN(
      SerializationRegistry * serialization_registry,
      KeyGenConfigurationImpl::GetSerializationRegistry(config));
  ABSL_RETURN_IF_ERROR(
      RegisterEcdsaProtoSerializationWithRegistry(*serialization_registry));
  ABSL_RETURN_IF_ERROR(
      RegisterRsaSsaPssProtoSerializationWithRegistry(*serialization_registry));
  ABSL_RETURN_IF_ERROR(RegisterRsaSsaPkcs1ProtoSerializationWithRegistry(
      *serialization_registry));
  ABSL_RETURN_IF_ERROR(
      RegisterEd25519ProtoSerializationWithRegistry(*serialization_registry));
  ABSL_RETURN_IF_ERROR(
      RegisterMlDsaProtoSerializationWithRegistry(*serialization_registry));
  ABSL_RETURN_IF_ERROR(
      RegisterSlhDsaProtoSerializationWithRegistry(*serialization_registry));
  ABSL_RETURN_IF_ERROR(RegisterCompositeMlDsaProtoSerializationWithRegistry(
      *serialization_registry));

  ABSL_RETURN_IF_ERROR(
      KeyGenConfigurationImpl::AddKeyCreator<EcdsaParameters>(
          CreateEcdsaKey, config));
  ABSL_RETURN_IF_ERROR(
      KeyGenConfigurationImpl::AddKeyCreator<RsaSsaPssParameters>(
          CreateRsaSsaPssKey, config));
  ABSL_RETURN_IF_ERROR(
      KeyGenConfigurationImpl::AddKeyCreator<RsaSsaPkcs1Parameters>(
          CreateRsaSsaPkcs1Key, config));
  ABSL_RETURN_IF_ERROR(
      KeyGenConfigurationImpl::AddKeyCreator<Ed25519Parameters>(
          CreateEd25519Key, config));

  ABSL_RETURN_IF_ERROR(RegisterEcdsaProtoSerialization());
  ABSL_RETURN_IF_ERROR(RegisterRsaSsaPssProtoSerialization());
  ABSL_RETURN_IF_ERROR(RegisterRsaSsaPkcs1ProtoSerialization());
  ABSL_RETURN_IF_ERROR(RegisterEd25519ProtoSerialization());

  // ML-DSA
  ABSL_RETURN_IF_ERROR(RegisterMlDsaProtoSerialization());
  ABSL_RETURN_IF_ERROR(KeyGenConfigurationImpl::AddKeyCreator<MlDsaParameters>(
      CreateMlDsaKey, config));

  // SLH-DSA
  ABSL_RETURN_IF_ERROR(RegisterSlhDsaProtoSerialization());
  ABSL_RETURN_IF_ERROR(KeyGenConfigurationImpl::AddKeyCreator<SlhDsaParameters>(
      CreateSlhDsaKey, config));

  // Composite ML-DSA
  ABSL_RETURN_IF_ERROR(RegisterCompositeMlDsaProtoSerialization());
  return KeyGenConfigurationImpl::AddKeyCreator<CompositeMlDsaParameters>(
      CreateCompositeMlDsaKey, config);
}

}  // namespace internal
}  // namespace tink
}  // namespace crypto
