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

#include "tink/hybrid/internal/config_2026.h"

#include <memory>

#include "absl/memory/memory.h"
#include "absl/status/status.h"
#include "absl/status/status_macros.h"
#include "absl/status/statusor.h"
#include "tink/configuration.h"
#include "tink/hybrid/ecies_aead_hkdf_private_key_manager.h"
#include "tink/hybrid/ecies_aead_hkdf_public_key_manager.h"
#include "tink/hybrid/ecies_private_key.h"
#include "tink/hybrid/ecies_proto_serialization.h"
#include "tink/hybrid/ecies_public_key.h"
#include "tink/hybrid/hpke_private_key.h"
#include "tink/hybrid/hpke_proto_serialization.h"
#include "tink/hybrid/hpke_public_key.h"
#include "tink/hybrid/hybrid_decrypt_wrapper.h"
#include "tink/hybrid/hybrid_encrypt_wrapper.h"
#include "tink/hybrid/internal/ecies_aead_hkdf_hybrid_decrypt.h"
#include "tink/hybrid/internal/ecies_aead_hkdf_hybrid_encrypt.h"
#include "tink/hybrid/internal/ecies_proto_serialization_impl.h"
#include "tink/hybrid/internal/hpke_decrypt.h"
#include "tink/hybrid/internal/hpke_encrypt.h"
#include "tink/hybrid/internal/hpke_private_key_manager.h"
#include "tink/hybrid/internal/hpke_proto_serialization_impl.h"
#include "tink/hybrid/internal/hpke_public_key_manager.h"
#include "tink/hybrid_decrypt.h"
#include "tink/hybrid_encrypt.h"
#include "tink/internal/configuration_impl.h"
#include "tink/internal/serialization_registry.h"

namespace crypto {
namespace tink {
namespace internal {

namespace {

absl::StatusOr<std::unique_ptr<HybridDecrypt>> NewHpkeDecrypt(
    const HpkePrivateKey& key) {
  return crypto::tink::internal::HpkeDecrypt::New(key);
}

absl::StatusOr<std::unique_ptr<HybridEncrypt>> NewHpkeEncrypt(
    const HpkePublicKey& key) {
  return crypto::tink::internal::HpkeEncrypt::New(key);
}

}  // namespace

absl::Status AddHybrid2026(Configuration& config) {
  ABSL_ASSIGN_OR_RETURN(SerializationRegistry * serialization_registry,
                        ConfigurationImpl::GetSerializationRegistry(config));
  ABSL_RETURN_IF_ERROR(
      RegisterHpkeProtoSerializationWithRegistry(*serialization_registry));
  ABSL_RETURN_IF_ERROR(
      RegisterEciesProtoSerializationWithRegistry(*serialization_registry));

  absl::Status status = ConfigurationImpl::AddPrimitiveWrapper(
      std::make_unique<HybridEncryptWrapper>(), config);
  if (!status.ok()) {
    return status;
  }
  status = ConfigurationImpl::AddPrimitiveWrapper(
      std::make_unique<HybridDecryptWrapper>(), config);
  if (!status.ok()) {
    return status;
  }

  status = ConfigurationImpl::AddAsymmetricKeyManagers(
      std::make_unique<HpkePrivateKeyManager>(),
      std::make_unique<HpkePublicKeyManager>(), config);
  if (!status.ok()) {
    return status;
  }
  status = RegisterHpkeProtoSerialization();
  if (!status.ok()) {
    return status;
  }
  status = ConfigurationImpl::AddPrimitiveGetter<HybridDecrypt, HpkePrivateKey>(
      NewHpkeDecrypt, config);
  if (!status.ok()) {
    return status;
  }
  status = ConfigurationImpl::AddPrimitiveGetter<HybridEncrypt, HpkePublicKey>(
      NewHpkeEncrypt, config);
  if (!status.ok()) {
    return status;
  }
  ABSL_RETURN_IF_ERROR(ConfigurationImpl::AddAsymmetricKeyManagers(
      std::make_unique<EciesAeadHkdfPrivateKeyManager>(),
      std::make_unique<EciesAeadHkdfPublicKeyManager>(), config));
  ABSL_RETURN_IF_ERROR(RegisterEciesProtoSerialization());
  ABSL_RETURN_IF_ERROR(
      (ConfigurationImpl::AddPrimitiveGetter<HybridDecrypt, EciesPrivateKey>(
          NewEciesAeadHkdfHybridDecrypt, config)));
  return ConfigurationImpl::AddPrimitiveGetter<HybridEncrypt, EciesPublicKey>(
      NewEciesAeadHkdfHybridEncrypt, config);
}

}  // namespace internal
}  // namespace tink
}  // namespace crypto
