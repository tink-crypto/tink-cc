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

#include "tink/config/key_gen_fips_140_2.h"

#include <memory>

#include "absl/log/absl_check.h"
#include "absl/status/status.h"
#include "absl/status/status_macros.h"
#include "tink/aead/aes_ctr_hmac_aead_key_manager.h"
#include "tink/aead/aes_ctr_hmac_aead_parameters.h"
#include "tink/aead/aes_gcm_key_manager.h"
#include "tink/aead/aes_gcm_parameters.h"
#include "tink/aead/internal/aes_ctr_hmac_aead_proto_serialization_impl.h"
#include "tink/aead/internal/aes_ctr_hmac_key_creator.h"
#include "tink/aead/internal/aes_gcm_key_creator.h"
#include "tink/aead/internal/aes_gcm_proto_serialization_impl.h"
#include "tink/internal/fips_utils.h"
#include "tink/internal/key_gen_configuration_impl.h"
#include "tink/internal/serialization_registry.h"
#include "tink/key_gen_configuration.h"
#include "tink/mac/hmac_key_manager.h"
#include "tink/mac/hmac_parameters.h"
#include "tink/mac/internal/hmac_key_creator.h"
#include "tink/mac/internal/hmac_proto_serialization_impl.h"
#include "tink/prf/hmac_prf_key_manager.h"
#include "tink/prf/hmac_prf_parameters.h"
#include "tink/prf/internal/hmac_prf_key_creator.h"
#include "tink/prf/internal/hmac_prf_proto_serialization_impl.h"
#include "tink/signature/ecdsa_parameters.h"
#include "tink/signature/ecdsa_sign_key_manager.h"
#include "tink/signature/ecdsa_verify_key_manager.h"
#include "tink/signature/internal/ecdsa_key_creator.h"
#include "tink/signature/internal/ecdsa_proto_serialization_impl.h"
#include "tink/signature/internal/rsa_ssa_pkcs1_key_creator.h"
#include "tink/signature/internal/rsa_ssa_pkcs1_proto_serialization_impl.h"
#include "tink/signature/internal/rsa_ssa_pss_key_creator.h"
#include "tink/signature/internal/rsa_ssa_pss_proto_serialization_impl.h"
#include "tink/signature/rsa_ssa_pkcs1_parameters.h"
#include "tink/signature/rsa_ssa_pkcs1_sign_key_manager.h"
#include "tink/signature/rsa_ssa_pkcs1_verify_key_manager.h"
#include "tink/signature/rsa_ssa_pss_parameters.h"
#include "tink/signature/rsa_ssa_pss_sign_key_manager.h"
#include "tink/signature/rsa_ssa_pss_verify_key_manager.h"

namespace crypto {
namespace tink {
namespace {

absl::Status AddMac(KeyGenConfiguration& config) {
  ABSL_ASSIGN_OR_RETURN(
      internal::SerializationRegistry * serialization_registry,
      internal::KeyGenConfigurationImpl::GetSerializationRegistry(config));
  ABSL_RETURN_IF_ERROR(internal::RegisterHmacProtoSerializationWithRegistry(
      *serialization_registry));
  ABSL_RETURN_IF_ERROR(
      internal::KeyGenConfigurationImpl::AddKeyCreator<HmacParameters>(
          internal::CreateHmacKey, config));
  return internal::KeyGenConfigurationImpl::AddKeyTypeManager(
      std::make_unique<HmacKeyManager>(), config);
}

absl::Status AddAead(KeyGenConfiguration& config) {
  ABSL_ASSIGN_OR_RETURN(
      internal::SerializationRegistry * serialization_registry,
      internal::KeyGenConfigurationImpl::GetSerializationRegistry(config));
  ABSL_RETURN_IF_ERROR(
      internal::RegisterAesCtrHmacAeadProtoSerializationWithRegistry(
          *serialization_registry));
  ABSL_RETURN_IF_ERROR(internal::RegisterAesGcmProtoSerializationWithRegistry(
      *serialization_registry));
  ABSL_RETURN_IF_ERROR(internal::KeyGenConfigurationImpl::AddKeyCreator<
                       AesCtrHmacAeadParameters>(internal::CreateAesCtrHmacKey,
                                                 config));
  ABSL_RETURN_IF_ERROR(
      internal::KeyGenConfigurationImpl::AddKeyCreator<AesGcmParameters>(
          internal::CreateAesGcmKey, config));
  absl::Status status = internal::KeyGenConfigurationImpl::AddKeyTypeManager(
      std::make_unique<AesCtrHmacAeadKeyManager>(), config);
  if (!status.ok()) {
    return status;
  }
  return internal::KeyGenConfigurationImpl::AddKeyTypeManager(
      std::make_unique<AesGcmKeyManager>(), config);
}

absl::Status AddPrf(KeyGenConfiguration& config) {
  ABSL_ASSIGN_OR_RETURN(
      internal::SerializationRegistry * serialization_registry,
      internal::KeyGenConfigurationImpl::GetSerializationRegistry(config));
  ABSL_RETURN_IF_ERROR(internal::RegisterHmacPrfProtoSerializationWithRegistry(
      *serialization_registry));
  ABSL_RETURN_IF_ERROR(
      internal::KeyGenConfigurationImpl::AddKeyCreator<HmacPrfParameters>(
          internal::CreateHmacPrfKey, config));
  return internal::KeyGenConfigurationImpl::AddKeyTypeManager(
      std::make_unique<HmacPrfKeyManager>(), config);
}

absl::Status AddSignature(KeyGenConfiguration& config) {
  ABSL_ASSIGN_OR_RETURN(
      internal::SerializationRegistry * serialization_registry,
      internal::KeyGenConfigurationImpl::GetSerializationRegistry(config));
  ABSL_RETURN_IF_ERROR(internal::RegisterEcdsaProtoSerializationWithRegistry(
      *serialization_registry));
  ABSL_RETURN_IF_ERROR(
      internal::RegisterRsaSsaPssProtoSerializationWithRegistry(
          *serialization_registry));
  ABSL_RETURN_IF_ERROR(
      internal::RegisterRsaSsaPkcs1ProtoSerializationWithRegistry(
          *serialization_registry));
  ABSL_RETURN_IF_ERROR(
      internal::KeyGenConfigurationImpl::AddKeyCreator<EcdsaParameters>(
          internal::CreateEcdsaKey, config));
  ABSL_RETURN_IF_ERROR(
      internal::KeyGenConfigurationImpl::AddKeyCreator<RsaSsaPssParameters>(
          internal::CreateRsaSsaPssKey, config));
  ABSL_RETURN_IF_ERROR(
      internal::KeyGenConfigurationImpl::AddKeyCreator<RsaSsaPkcs1Parameters>(
          internal::CreateRsaSsaPkcs1Key, config));
  absl::Status status =
      internal::KeyGenConfigurationImpl::AddAsymmetricKeyManagers(
          std::make_unique<EcdsaSignKeyManager>(),
          std::make_unique<EcdsaVerifyKeyManager>(), config);
  if (!status.ok()) {
    return status;
  }
  status = internal::KeyGenConfigurationImpl::AddAsymmetricKeyManagers(
      std::make_unique<RsaSsaPssSignKeyManager>(),
      std::make_unique<RsaSsaPssVerifyKeyManager>(), config);
  if (!status.ok()) {
    return status;
  }
  return internal::KeyGenConfigurationImpl::AddAsymmetricKeyManagers(
      std::make_unique<RsaSsaPkcs1SignKeyManager>(),
      std::make_unique<RsaSsaPkcs1VerifyKeyManager>(), config);
}

}  // namespace

const KeyGenConfiguration& KeyGenConfigFips140_2() {
  static const KeyGenConfiguration* instance = [] {
    internal::SetFipsRestricted();
    ABSL_CHECK_OK(internal::ChecksFipsCompatibility(
        internal::FipsCompatibility::kRequiresBoringCrypto));

    static KeyGenConfiguration* config = new KeyGenConfiguration();
    ABSL_CHECK_OK(AddMac(*config));
    ABSL_CHECK_OK(AddAead(*config));
    ABSL_CHECK_OK(AddPrf(*config));
    ABSL_CHECK_OK(AddSignature(*config));

    return config;
  }();
  return *instance;
}

}  // namespace tink
}  // namespace crypto
