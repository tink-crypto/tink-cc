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

#include "tink/daead/internal/config_2026.h"

#include <memory>

#include "absl/status/status.h"
#include "absl/status/status_macros.h"
#include "absl/status/statusor.h"
#include "absl/strings/str_cat.h"
#include "tink/configuration.h"
#include "tink/daead/aes_siv_key.h"
#include "tink/daead/aes_siv_key_manager.h"
#include "tink/daead/aes_siv_parameters.h"
#include "tink/daead/aes_siv_proto_serialization.h"
#include "tink/daead/deterministic_aead_wrapper.h"
#include "tink/daead/internal/aes_siv_proto_serialization_impl.h"
#include "tink/daead/subtle/create_aes_siv_deterministic_aead.h"
#include "tink/deterministic_aead.h"
#include "tink/internal/configuration_impl.h"
#include "tink/internal/primitive_mode.h"
#include "tink/internal/serialization_registry.h"

namespace crypto {
namespace tink {
namespace internal {
namespace {

// We only allow 64-byte keys for AES-SIV (see
// https://developers.google.com/tink/deterministic-aead).
constexpr int kAesSivKeySizeInBytes = 64;

absl::StatusOr<std::unique_ptr<DeterministicAead>> CreateAesSivPrimitive(
    const AesSivKey& key) {
  if (key.GetParameters().KeySizeInBytes() != kAesSivKeySizeInBytes) {
    return absl::InvalidArgumentError(absl::StrCat(
        "Invalid key size: ", key.GetParameters().KeySizeInBytes(),
        " bytes; valid keys must have ", kAesSivKeySizeInBytes, " bytes."));
  }
  return subtle::CreateAesSivDeterministicAead(key);
}

}  // namespace

absl::Status AddDeterministicAead2026(Configuration& config) {
  ABSL_ASSIGN_OR_RETURN(SerializationRegistry * serialization_registry,
                        ConfigurationImpl::GetSerializationRegistry(config));
  ABSL_RETURN_IF_ERROR(
      RegisterAesSivProtoSerializationWithRegistry(*serialization_registry));
  ABSL_RETURN_IF_ERROR(RegisterAesSivProtoSerialization());

  absl::Status status = ConfigurationImpl::AddPrimitiveWrapper(
      std::make_unique<DeterministicAeadWrapper>(), config,
      PrimitiveMode::kPreferFull);
  if (!status.ok()) {
    return status;
  }

  status = ConfigurationImpl::AddKeyTypeManager(
      std::make_unique<AesSivKeyManager>(), config);
  if (!status.ok()) {
    return status;
  }
  return ConfigurationImpl::AddPrimitiveGetter<DeterministicAead, AesSivKey>(
      CreateAesSivPrimitive, config);
}

}  // namespace internal
}  // namespace tink
}  // namespace crypto
