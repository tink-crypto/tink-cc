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
///////////////////////////////////////////////////////////////////////////////

#include "tink/config/fips_140_2.h"

#include <memory>

#include "absl/log/absl_check.h"
#include "absl/status/status.h"
#include "absl/status/status_macros.h"
#include "tink/aead.h"
#include "tink/aead/aead_wrapper.h"
#include "tink/aead/aes_ctr_hmac_aead_key.h"
#include "tink/aead/aes_ctr_hmac_aead_key_manager.h"
#include "tink/aead/aes_ctr_hmac_aead_proto_serialization.h"
#include "tink/aead/aes_gcm_key.h"
#include "tink/aead/aes_gcm_key_manager.h"
#include "tink/aead/aes_gcm_proto_serialization.h"
#include "tink/aead/internal/aes_ctr_hmac_aead_proto_serialization_impl.h"
#include "tink/aead/internal/aes_gcm_proto_serialization_impl.h"
#include "tink/aead/subtle/create_aes_ctr_hmac_aead.h"
#include "tink/aead/subtle/create_aes_gcm_aead.h"
#include "tink/chunked_mac.h"
#include "tink/configuration.h"
#include "tink/internal/configuration_impl.h"
#include "tink/internal/fips_utils.h"
#include "tink/internal/primitive_mode.h"
#include "tink/internal/serialization_registry.h"
#include "tink/mac.h"
#include "tink/mac/hmac_key.h"
#include "tink/mac/hmac_key_manager.h"
#include "tink/mac/hmac_proto_serialization.h"
#include "tink/mac/internal/chunked_mac_wrapper.h"
#include "tink/mac/internal/hmac_proto_serialization_impl.h"
#include "tink/mac/mac_wrapper.h"
#include "tink/mac/subtle/create_hmac_chunked_mac.h"
#include "tink/mac/subtle/create_hmac_mac.h"
#include "tink/prf/hmac_prf_key_manager.h"
#include "tink/prf/internal/hmac_prf_proto_serialization_impl.h"
#include "tink/prf/prf_set_wrapper.h"
#include "tink/public_key_sign.h"
#include "tink/public_key_verify.h"
#include "tink/signature/ecdsa_private_key.h"
#include "tink/signature/ecdsa_proto_serialization.h"
#include "tink/signature/ecdsa_public_key.h"
#include "tink/signature/ecdsa_sign_key_manager.h"
#include "tink/signature/ecdsa_verify_key_manager.h"
#include "tink/signature/internal/ecdsa_proto_serialization_impl.h"
#include "tink/signature/internal/rsa_ssa_pkcs1_proto_serialization_impl.h"
#include "tink/signature/internal/rsa_ssa_pss_proto_serialization_impl.h"
#include "tink/signature/public_key_sign_wrapper.h"
#include "tink/signature/public_key_verify_wrapper.h"
#include "tink/signature/rsa_ssa_pkcs1_private_key.h"
#include "tink/signature/rsa_ssa_pkcs1_proto_serialization.h"
#include "tink/signature/rsa_ssa_pkcs1_public_key.h"
#include "tink/signature/rsa_ssa_pkcs1_sign_key_manager.h"
#include "tink/signature/rsa_ssa_pkcs1_verify_key_manager.h"
#include "tink/signature/rsa_ssa_pss_private_key.h"
#include "tink/signature/rsa_ssa_pss_proto_serialization.h"
#include "tink/signature/rsa_ssa_pss_public_key.h"
#include "tink/signature/rsa_ssa_pss_sign_key_manager.h"
#include "tink/signature/rsa_ssa_pss_verify_key_manager.h"
#include "tink/signature/subtle/create_ecdsa_signer.h"
#include "tink/signature/subtle/create_ecdsa_verifier.h"
#include "tink/signature/subtle/create_rsa_ssa_pkcs1_signer.h"
#include "tink/signature/subtle/create_rsa_ssa_pkcs1_verifier.h"
#include "tink/signature/subtle/create_rsa_ssa_pss_signer.h"
#include "tink/signature/subtle/create_rsa_ssa_pss_verifier.h"

namespace crypto {
namespace tink {
namespace {

absl::Status AddMac(Configuration& config) {
  ABSL_ASSIGN_OR_RETURN(
      internal::SerializationRegistry * serialization_registry,
      internal::ConfigurationImpl::GetSerializationRegistry(config));
  ABSL_RETURN_IF_ERROR(internal::RegisterHmacProtoSerializationWithRegistry(
      *serialization_registry));
  ABSL_RETURN_IF_ERROR(RegisterHmacProtoSerialization());

  absl::Status status = internal::ConfigurationImpl::AddPrimitiveWrapper(
      std::make_unique<MacWrapper>(), config,
      internal::PrimitiveMode::kPreferFull);
  if (!status.ok()) {
    return status;
  }
  status = internal::ConfigurationImpl::AddPrimitiveWrapper(
      std::make_unique<internal::ChunkedMacWrapper>(), config,
      internal::PrimitiveMode::kPreferFull);
  if (!status.ok()) {
    return status;
  }

  status = internal::ConfigurationImpl::AddKeyTypeManager(
      std::make_unique<HmacKeyManager>(), config);
  if (!status.ok()) {
    return status;
  }
  status = internal::ConfigurationImpl::AddPrimitiveGetter<Mac, HmacKey>(
      subtle::CreateHmacMac, config);
  if (!status.ok()) {
    return status;
  }
  return internal::ConfigurationImpl::AddPrimitiveGetter<ChunkedMac, HmacKey>(
      subtle::CreateHmacChunkedMac, config);
}

absl::Status AddAead(Configuration& config) {
  ABSL_ASSIGN_OR_RETURN(
      internal::SerializationRegistry * serialization_registry,
      internal::ConfigurationImpl::GetSerializationRegistry(config));
  ABSL_RETURN_IF_ERROR(
      internal::RegisterAesCtrHmacAeadProtoSerializationWithRegistry(
          *serialization_registry));
  ABSL_RETURN_IF_ERROR(internal::RegisterAesGcmProtoSerializationWithRegistry(
      *serialization_registry));
  ABSL_RETURN_IF_ERROR(RegisterAesCtrHmacAeadProtoSerialization());
  ABSL_RETURN_IF_ERROR(RegisterAesGcmProtoSerialization());

  absl::Status status = internal::ConfigurationImpl::AddPrimitiveWrapper(
      std::make_unique<AeadWrapper>(), config,
      internal::PrimitiveMode::kPreferFull);
  if (!status.ok()) {
    return status;
  }

  status = internal::ConfigurationImpl::AddKeyTypeManager(
      std::make_unique<AesCtrHmacAeadKeyManager>(), config);
  if (!status.ok()) {
    return status;
  }
  status = internal::ConfigurationImpl::AddPrimitiveGetter<
      Aead, AesCtrHmacAeadKey>(subtle::CreateAesCtrHmacAead, config);
  if (!status.ok()) {
    return status;
  }
  status = internal::ConfigurationImpl::AddKeyTypeManager(
      std::make_unique<AesGcmKeyManager>(), config);
  if (!status.ok()) {
    return status;
  }
  return internal::ConfigurationImpl::AddPrimitiveGetter<Aead, AesGcmKey>(
      subtle::CreateAesGcmAead, config);
}

absl::Status AddPrf(Configuration& config) {
  ABSL_ASSIGN_OR_RETURN(
      internal::SerializationRegistry * serialization_registry,
      internal::ConfigurationImpl::GetSerializationRegistry(config));
  ABSL_RETURN_IF_ERROR(internal::RegisterHmacPrfProtoSerializationWithRegistry(
      *serialization_registry));

  absl::Status status = internal::ConfigurationImpl::AddPrimitiveWrapper(
      std::make_unique<PrfSetWrapper>(), config);
  if (!status.ok()) {
    return status;
  }

  return internal::ConfigurationImpl::AddKeyTypeManager(
      std::make_unique<HmacPrfKeyManager>(), config);
}

absl::Status AddSignature(Configuration& config) {
  ABSL_ASSIGN_OR_RETURN(
      internal::SerializationRegistry * serialization_registry,
      internal::ConfigurationImpl::GetSerializationRegistry(config));
  ABSL_RETURN_IF_ERROR(internal::RegisterEcdsaProtoSerializationWithRegistry(
      *serialization_registry));
  ABSL_RETURN_IF_ERROR(
      internal::RegisterRsaSsaPssProtoSerializationWithRegistry(
          *serialization_registry));
  ABSL_RETURN_IF_ERROR(
      internal::RegisterRsaSsaPkcs1ProtoSerializationWithRegistry(
          *serialization_registry));
  ABSL_RETURN_IF_ERROR(RegisterEcdsaProtoSerialization());
  ABSL_RETURN_IF_ERROR(RegisterRsaSsaPssProtoSerialization());
  ABSL_RETURN_IF_ERROR(RegisterRsaSsaPkcs1ProtoSerialization());

  absl::Status status = internal::ConfigurationImpl::AddPrimitiveWrapper(
      std::make_unique<PublicKeySignWrapper>(), config,
      internal::PrimitiveMode::kPreferFull);
  if (!status.ok()) {
    return status;
  }
  status = internal::ConfigurationImpl::AddPrimitiveWrapper(
      std::make_unique<PublicKeyVerifyWrapper>(), config,
      internal::PrimitiveMode::kPreferFull);
  if (!status.ok()) {
    return status;
  }

  status = internal::ConfigurationImpl::AddAsymmetricKeyManagers(
      std::make_unique<EcdsaSignKeyManager>(),
      std::make_unique<EcdsaVerifyKeyManager>(), config);
  if (!status.ok()) {
    return status;
  }
  status = internal::ConfigurationImpl::AddPrimitiveGetter<PublicKeySign,
                                                           EcdsaPrivateKey>(
      subtle::CreateEcdsaPublicKeySign, config);
  if (!status.ok()) {
    return status;
  }
  status = internal::ConfigurationImpl::AddPrimitiveGetter<PublicKeyVerify,
                                                           EcdsaPublicKey>(
      subtle::CreateEcdsaPublicKeyVerify, config);
  if (!status.ok()) {
    return status;
  }
  status = internal::ConfigurationImpl::AddAsymmetricKeyManagers(
      std::make_unique<RsaSsaPssSignKeyManager>(),
      std::make_unique<RsaSsaPssVerifyKeyManager>(), config);
  if (!status.ok()) {
    return status;
  }
  status = internal::ConfigurationImpl::AddPrimitiveGetter<PublicKeySign,
                                                           RsaSsaPssPrivateKey>(
      subtle::CreateRsaSsaPssPublicKeySign, config);
  if (!status.ok()) {
    return status;
  }
  status = internal::ConfigurationImpl::AddPrimitiveGetter<PublicKeyVerify,
                                                           RsaSsaPssPublicKey>(
      subtle::CreateRsaSsaPssPublicKeyVerify, config);
  if (!status.ok()) {
    return status;
  }
  status = internal::ConfigurationImpl::AddAsymmetricKeyManagers(
      std::make_unique<RsaSsaPkcs1SignKeyManager>(),
      std::make_unique<RsaSsaPkcs1VerifyKeyManager>(), config);
  if (!status.ok()) {
    return status;
  }
  status =
      internal::ConfigurationImpl::AddPrimitiveGetter<PublicKeySign,
                                                      RsaSsaPkcs1PrivateKey>(
          subtle::CreateRsaSsaPkcs1PublicKeySign, config);
  if (!status.ok()) {
    return status;
  }
  return internal::ConfigurationImpl::AddPrimitiveGetter<PublicKeyVerify,
                                                         RsaSsaPkcs1PublicKey>(
      subtle::CreateRsaSsaPkcs1PublicKeyVerify, config);
}

}  // namespace

const Configuration& ConfigFips140_2() {
  static const Configuration* instance = [] {
    internal::SetFipsRestricted();
    ABSL_CHECK_OK(internal::ChecksFipsCompatibility(
        internal::FipsCompatibility::kRequiresBoringCrypto));

    static Configuration* config = new Configuration();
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
