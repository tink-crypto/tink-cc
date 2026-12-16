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

#include "tink/mac/internal/config_2026.h"

#include <memory>

#include "absl/status/status.h"
#include "absl/status/status_macros.h"
#include "absl/status/statusor.h"
#include "absl/strings/str_cat.h"
#include "tink/chunked_mac.h"
#include "tink/configuration.h"
#include "tink/internal/configuration_impl.h"
#include "tink/internal/primitive_mode.h"
#include "tink/internal/serialization_registry.h"
#include "tink/mac.h"
#include "tink/mac/aes_cmac_key.h"
#include "tink/mac/aes_cmac_key_manager.h"
#include "tink/mac/aes_cmac_parameters.h"
#include "tink/mac/aes_cmac_proto_serialization.h"
#include "tink/mac/hmac_key.h"
#include "tink/mac/hmac_key_manager.h"
#include "tink/mac/hmac_proto_serialization.h"
#include "tink/mac/internal/aes_cmac_proto_serialization_impl.h"
#include "tink/mac/internal/chunked_mac_wrapper.h"
#include "tink/mac/internal/hmac_proto_serialization_impl.h"
#include "tink/mac/mac_wrapper.h"
#include "tink/mac/subtle/create_aes_cmac_chunked_mac.h"
#include "tink/mac/subtle/create_aes_cmac_mac.h"
#include "tink/mac/subtle/create_hmac_chunked_mac.h"
#include "tink/mac/subtle/create_hmac_mac.h"

namespace crypto {
namespace tink {
namespace internal {
namespace {

// Due to https://www.math.uwaterloo.ca/~ajmeneze/publications/tightness.pdf,
// we only allow key sizes of 32 bytes for AES-CMAC.
constexpr int kAesCmacKeySizeInBytes = 32;

absl::Status ValidateAesCmacKeySize(const AesCmacKey& key) {
  if (key.GetParameters().KeySizeInBytes() != kAesCmacKeySizeInBytes) {
    return absl::InvalidArgumentError(absl::StrCat(
        "Invalid key size: ", key.GetParameters().KeySizeInBytes(),
        " bytes; valid keys must have ", kAesCmacKeySizeInBytes, " bytes."));
  }
  return absl::OkStatus();
}

absl::StatusOr<std::unique_ptr<Mac>> CreateAesCmacPrimitive(
    const AesCmacKey& key) {
  ABSL_RETURN_IF_ERROR(ValidateAesCmacKeySize(key));
  return subtle::CreateAesCmacMac(key);
}

absl::StatusOr<std::unique_ptr<ChunkedMac>> CreateAesCmacChunkedPrimitive(
    const AesCmacKey& key) {
  ABSL_RETURN_IF_ERROR(ValidateAesCmacKeySize(key));
  return subtle::CreateAesCmacChunkedMac(key);
}

}  // namespace

absl::Status AddMac2026(Configuration& config) {
  ABSL_ASSIGN_OR_RETURN(SerializationRegistry * serialization_registry,
                        ConfigurationImpl::GetSerializationRegistry(config));
  ABSL_RETURN_IF_ERROR(
      RegisterAesCmacProtoSerializationWithRegistry(*serialization_registry));
  ABSL_RETURN_IF_ERROR(
      RegisterHmacProtoSerializationWithRegistry(*serialization_registry));
  ABSL_RETURN_IF_ERROR(RegisterAesCmacProtoSerialization());
  ABSL_RETURN_IF_ERROR(RegisterHmacProtoSerialization());

  absl::Status status = ConfigurationImpl::AddPrimitiveWrapper(
      std::make_unique<MacWrapper>(), config, PrimitiveMode::kPreferFull);
  if (!status.ok()) {
    return status;
  }
  status = ConfigurationImpl::AddPrimitiveWrapper(
      std::make_unique<ChunkedMacWrapper>(), config,
      PrimitiveMode::kPreferFull);
  if (!status.ok()) {
    return status;
  }

  status = ConfigurationImpl::AddKeyTypeManager(
      std::make_unique<AesCmacKeyManager>(), config);
  if (!status.ok()) {
    return status;
  }
  ABSL_RETURN_IF_ERROR((ConfigurationImpl::AddPrimitiveGetter<Mac, AesCmacKey>(
      CreateAesCmacPrimitive, config)));
  ABSL_RETURN_IF_ERROR(
      (ConfigurationImpl::AddPrimitiveGetter<ChunkedMac, AesCmacKey>(
          CreateAesCmacChunkedPrimitive, config)));

  ABSL_RETURN_IF_ERROR(ConfigurationImpl::AddKeyTypeManager(
      std::make_unique<HmacKeyManager>(), config));
  ABSL_RETURN_IF_ERROR((ConfigurationImpl::AddPrimitiveGetter<Mac, HmacKey>(
      subtle::CreateHmacMac, config)));
  return ConfigurationImpl::AddPrimitiveGetter<ChunkedMac, HmacKey>(
      subtle::CreateHmacChunkedMac, config);
}

}  // namespace internal
}  // namespace tink
}  // namespace crypto
