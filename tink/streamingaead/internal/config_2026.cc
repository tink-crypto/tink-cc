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

#include "tink/streamingaead/internal/config_2026.h"

#include <memory>

#include "absl/status/status.h"
#include "absl/status/status_macros.h"
#include "tink/configuration.h"
#include "tink/internal/configuration_impl.h"
#include "tink/internal/serialization_registry.h"
#include "tink/streaming_aead.h"
#include "tink/streamingaead/aes_ctr_hmac_streaming_key.h"
#include "tink/streamingaead/aes_ctr_hmac_streaming_key_manager.h"
#include "tink/streamingaead/aes_ctr_hmac_streaming_proto_serialization.h"
#include "tink/streamingaead/aes_gcm_hkdf_streaming_key.h"
#include "tink/streamingaead/aes_gcm_hkdf_streaming_key_manager.h"
#include "tink/streamingaead/aes_gcm_hkdf_streaming_proto_serialization.h"
#include "tink/streamingaead/internal/aes_ctr_hmac_streaming_proto_serialization_impl.h"
#include "tink/streamingaead/internal/aes_gcm_hkdf_streaming_proto_serialization_impl.h"
#include "tink/streamingaead/streaming_aead_wrapper.h"
#include "tink/streamingaead/subtle/create_aes_ctr_hmac_streaming_aead.h"
#include "tink/streamingaead/subtle/create_aes_gcm_hkdf_streaming_aead.h"

namespace crypto {
namespace tink {
namespace internal {

absl::Status AddStreamingAead2026(Configuration& config) {
  ABSL_ASSIGN_OR_RETURN(SerializationRegistry * serialization_registry,
                        ConfigurationImpl::GetSerializationRegistry(config));
  ABSL_RETURN_IF_ERROR(
      RegisterAesCtrHmacStreamingProtoSerializationWithRegistry(
          *serialization_registry));
  ABSL_RETURN_IF_ERROR(
      RegisterAesGcmHkdfStreamingProtoSerializationWithRegistry(
          *serialization_registry));
  ABSL_RETURN_IF_ERROR(RegisterAesCtrHmacStreamingProtoSerialization());
  ABSL_RETURN_IF_ERROR(RegisterAesGcmHkdfStreamingProtoSerialization());

  absl::Status status = ConfigurationImpl::AddPrimitiveWrapper(
      std::make_unique<StreamingAeadWrapper>(), config);
  if (!status.ok()) {
    return status;
  }

  status = ConfigurationImpl::AddKeyTypeManager(
      std::make_unique<AesCtrHmacStreamingKeyManager>(), config);
  if (!status.ok()) {
    return status;
  }
  ABSL_RETURN_IF_ERROR(
      (ConfigurationImpl::AddPrimitiveGetter<StreamingAead,
                                             AesCtrHmacStreamingKey>(
          subtle::CreateAesCtrHmacStreamingAead, config)));
  ABSL_RETURN_IF_ERROR(ConfigurationImpl::AddKeyTypeManager(
      std::make_unique<AesGcmHkdfStreamingKeyManager>(), config));
  return ConfigurationImpl::AddPrimitiveGetter<StreamingAead,
                                               AesGcmHkdfStreamingKey>(
      subtle::CreateAesGcmHkdfStreamingAead, config);
}

}  // namespace internal
}  // namespace tink
}  // namespace crypto
