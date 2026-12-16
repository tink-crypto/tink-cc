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

#include "tink/prf/internal/config_2026.h"

#include <memory>

#include "absl/status/status.h"
#include "absl/status/status_macros.h"
#include "absl/status/statusor.h"
#include "absl/strings/str_cat.h"
#include "tink/configuration.h"
#include "tink/internal/configuration_impl.h"
#include "tink/internal/serialization_registry.h"
#include "tink/prf/aes_cmac_prf_key.h"
#include "tink/prf/aes_cmac_prf_key_manager.h"
#include "tink/prf/aes_cmac_prf_parameters.h"
#include "tink/prf/aes_cmac_prf_proto_serialization.h"
#include "tink/prf/hkdf_prf_key.h"
#include "tink/prf/hkdf_prf_key_manager.h"
#include "tink/prf/hkdf_prf_parameters.h"
#include "tink/prf/hkdf_prf_proto_serialization.h"
#include "tink/prf/hmac_prf_key.h"
#include "tink/prf/hmac_prf_key_manager.h"
#include "tink/prf/hmac_prf_proto_serialization.h"
#include "tink/prf/internal/aes_cmac_prf_proto_serialization_impl.h"
#include "tink/prf/internal/hkdf_prf_proto_serialization_impl.h"
#include "tink/prf/internal/hmac_prf_proto_serialization_impl.h"
#include "tink/prf/prf_set.h"
#include "tink/prf/prf_set_wrapper.h"
#include "tink/prf/subtle/create_aes_cmac_prf.h"
#include "tink/prf/subtle/create_hkdf_prf.h"
#include "tink/prf/subtle/create_hmac_prf.h"

namespace crypto {
namespace tink {
namespace internal {
namespace {

// Matches AesCmacPrfKeyManager::kKeySizeInBytes, which only allows 256-bit
// keys.
constexpr int kAesCmacPrfKeySizeInBytes = 32;
// Matches HkdfPrfKeyManager::kMinKeySizeBytes.
constexpr int kHkdfPrfMinKeySizeInBytes = 32;

absl::StatusOr<std::unique_ptr<Prf>> CreateAesCmacPrfPrimitive(
    const AesCmacPrfKey& key) {
  if (key.GetParameters().KeySizeInBytes() != kAesCmacPrfKeySizeInBytes) {
    return absl::InvalidArgumentError(absl::StrCat(
        "Invalid key size: ", key.GetParameters().KeySizeInBytes(),
        " bytes; valid keys must have ", kAesCmacPrfKeySizeInBytes, " bytes."));
  }
  return subtle::CreateAesCmacPrf(key);
}

// Matches HkdfPrfKeyManager's minimum key size and SHA-256/SHA-512 restriction.
absl::StatusOr<std::unique_ptr<Prf>> CreateHkdfPrfPrimitive(
    const HkdfPrfKey& key) {
  if (key.GetParameters().KeySizeInBytes() < kHkdfPrfMinKeySizeInBytes) {
    return absl::InvalidArgumentError(
        absl::StrCat("Invalid key size: ", key.GetParameters().KeySizeInBytes(),
                     " bytes; valid keys must have at least ",
                     kHkdfPrfMinKeySizeInBytes, " bytes."));
  }
  HkdfPrfParameters::HashType hash_type = key.GetParameters().GetHashType();
  if (hash_type != HkdfPrfParameters::HashType::kSha256 &&
      hash_type != HkdfPrfParameters::HashType::kSha512) {
    return absl::InvalidArgumentError(
        "Invalid HkdfPrfKey: only SHA-256 and SHA-512 are supported.");
  }
  return subtle::CreateHkdfPrf(key);
}

}  // namespace

absl::Status AddPrf2026(Configuration& config) {
  ABSL_ASSIGN_OR_RETURN(SerializationRegistry * serialization_registry,
                        ConfigurationImpl::GetSerializationRegistry(config));
  ABSL_RETURN_IF_ERROR(RegisterAesCmacPrfProtoSerializationWithRegistry(
      *serialization_registry));
  ABSL_RETURN_IF_ERROR(
      RegisterHkdfPrfProtoSerializationWithRegistry(*serialization_registry));
  ABSL_RETURN_IF_ERROR(
      RegisterHmacPrfProtoSerializationWithRegistry(*serialization_registry));
  ABSL_RETURN_IF_ERROR(RegisterAesCmacPrfProtoSerialization());
  ABSL_RETURN_IF_ERROR(RegisterHkdfPrfProtoSerialization());
  ABSL_RETURN_IF_ERROR(RegisterHmacPrfProtoSerialization());

  absl::Status status = ConfigurationImpl::AddPrimitiveWrapper(
      std::make_unique<PrfSetWrapper>(), config);
  if (!status.ok()) {
    return status;
  }

  status = ConfigurationImpl::AddKeyTypeManager(
      std::make_unique<AesCmacPrfKeyManager>(), config);
  if (!status.ok()) {
    return status;
  }
  ABSL_RETURN_IF_ERROR(
      (ConfigurationImpl::AddPrimitiveGetter<Prf, AesCmacPrfKey>(
          CreateAesCmacPrfPrimitive, config)));
  status = ConfigurationImpl::AddKeyTypeManager(
      std::make_unique<HkdfPrfKeyManager>(), config);
  if (!status.ok()) {
    return status;
  }
  ABSL_RETURN_IF_ERROR((ConfigurationImpl::AddPrimitiveGetter<Prf, HkdfPrfKey>(
      CreateHkdfPrfPrimitive, config)));
  ABSL_RETURN_IF_ERROR(ConfigurationImpl::AddKeyTypeManager(
      std::make_unique<HmacPrfKeyManager>(), config));
  return ConfigurationImpl::AddPrimitiveGetter<Prf, HmacPrfKey>(
      subtle::CreateHmacPrf, config);
}

}  // namespace internal
}  // namespace tink
}  // namespace crypto
