// Copyright 2017 Google LLC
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

#include "tink/streamingaead/aes_gcm_hkdf_streaming_key_manager.h"

#include <cstdint>
#include <memory>

#include "absl/status/status.h"
#include "absl/status/status_macros.h"
#include "absl/status/statusor.h"
#include "tink/input_stream.h"
#include "tink/insecure_secret_key_access.h"
#include "tink/partial_key_access.h"
#include "tink/restricted_data.h"
#include "tink/streaming_aead.h"
#include "tink/streamingaead/aes_gcm_hkdf_streaming_key.h"
#include "tink/streamingaead/aes_gcm_hkdf_streaming_parameters.h"
#include "tink/streamingaead/internal/aes_gcm_hkdf_streaming.h"
#include "tink/subtle/aes_gcm_hkdf_stream_segment_encrypter.h"
#include "tink/subtle/random.h"
#include "tink/util/input_stream_util.h"
#include "tink/util/secret_data.h"
#include "tink/util/validation.h"
#include "proto/common.pb.h"

namespace crypto {
namespace tink {

using ::crypto::tink::subtle::AesGcmHkdfStreamSegmentEncrypter;
using ::google::crypto::tink::AesGcmHkdfStreamingKeyFormat;
using ::google::crypto::tink::AesGcmHkdfStreamingParams;
using ::google::crypto::tink::HashType;

namespace {

absl::StatusOr<AesGcmHkdfStreamingParameters::HashType> FromProtoHashType(
    HashType hash_type) {
  switch (hash_type) {
    case HashType::SHA1:
      return AesGcmHkdfStreamingParameters::HashType::kSha1;
    case HashType::SHA256:
      return AesGcmHkdfStreamingParameters::HashType::kSha256;
    case HashType::SHA512:
      return AesGcmHkdfStreamingParameters::HashType::kSha512;
    default:
      return absl::InvalidArgumentError("Unsupported proto hash type");
  }
}

absl::Status ValidateParams(const AesGcmHkdfStreamingParams& params) {
  if (!(params.hkdf_hash_type() == HashType::SHA1 ||
        params.hkdf_hash_type() == HashType::SHA256 ||
        params.hkdf_hash_type() == HashType::SHA512)) {
    return absl::Status(absl::StatusCode::kInvalidArgument,
                        "unsupported hkdf_hash_type");
  }
  ABSL_RETURN_IF_ERROR(ValidateAesKeySize(params.derived_key_size()));
  int header_size = 1 + params.derived_key_size() +
      AesGcmHkdfStreamSegmentEncrypter::kNoncePrefixSizeInBytes;
  if (params.ciphertext_segment_size() <=
      static_cast<uint64_t>(
          header_size + AesGcmHkdfStreamSegmentEncrypter::kTagSizeInBytes)) {
    return absl::Status(absl::StatusCode::kInvalidArgument,
                        "ciphertext_segment_size too small");
  }
  return absl::OkStatus();
}

}  // namespace

absl::StatusOr<std::unique_ptr<StreamingAead>>
AesGcmHkdfStreamingKeyManager::AesGcmHkdfStreamingKeyManagerFactory::Create(
    const google::crypto::tink::AesGcmHkdfStreamingKey& key) const {
  ABSL_ASSIGN_OR_RETURN(AesGcmHkdfStreamingParameters::HashType hkdf_hash_type,
                        FromProtoHashType(key.params().hkdf_hash_type()));
  ABSL_ASSIGN_OR_RETURN(
      AesGcmHkdfStreamingParameters parameters,
      AesGcmHkdfStreamingParameters::Builder()
          .SetKeySizeInBytes(key.key_value().size())
          .SetDerivedKeySizeInBytes(key.params().derived_key_size())
          .SetHashType(hkdf_hash_type)
          .SetCiphertextSegmentSizeInBytes(
              key.params().ciphertext_segment_size())
          .Build());
  ABSL_ASSIGN_OR_RETURN(
      crypto::tink::AesGcmHkdfStreamingKey streaming_key,
      crypto::tink::AesGcmHkdfStreamingKey::Create(
          parameters,
          RestrictedData(key.key_value(), InsecureSecretKeyAccess::Get()),
          GetPartialKeyAccess()));
  return internal::NewAesGcmHkdfStreaming(streaming_key);
}

absl::StatusOr<google::crypto::tink::AesGcmHkdfStreamingKey>
AesGcmHkdfStreamingKeyManager::CreateKey(
    const google::crypto::tink::AesGcmHkdfStreamingKeyFormat& key_format)
    const {
  google::crypto::tink::AesGcmHkdfStreamingKey key;
  key.set_version(get_version());
  key.set_key_value(subtle::Random::GetRandomBytes(key_format.key_size()));
  *key.mutable_params() = key_format.params();
  return key;
};

absl::StatusOr<google::crypto::tink::AesGcmHkdfStreamingKey>
AesGcmHkdfStreamingKeyManager::DeriveKey(
    const google::crypto::tink::AesGcmHkdfStreamingKeyFormat& key_format,
    InputStream* input_stream) const {
  absl::Status status = ValidateVersion(key_format.version(), get_version());
  if (!status.ok()) return status;

  absl::StatusOr<SecretData> randomness_or =
      ReadSecretBytesFromStream(key_format.key_size(), input_stream);
  if (!randomness_or.ok()) {
    return randomness_or.status();
  }
  google::crypto::tink::AesGcmHkdfStreamingKey key;
  key.set_version(get_version());
  key.set_key_value(util::SecretDataAsStringView(*randomness_or));
  *key.mutable_params() = key_format.params();
  return key;
}

absl::Status AesGcmHkdfStreamingKeyManager::ValidateKey(
    const google::crypto::tink::AesGcmHkdfStreamingKey& key) const {
  absl::Status status = ValidateVersion(key.version(), get_version());
  if (!status.ok()) return status;
  if (key.key_value().size() < key.params().derived_key_size()) {
    return absl::Status(absl::StatusCode::kInvalidArgument,
                        "key_value (i.e. ikm) too short");
  }
  return ValidateParams(key.params());
}

absl::Status AesGcmHkdfStreamingKeyManager::ValidateKeyFormat(
    const AesGcmHkdfStreamingKeyFormat& key_format) const {
  if (key_format.key_size() < key_format.params().derived_key_size()) {
    return absl::Status(absl::StatusCode::kInvalidArgument,
                        "key_size must not be smaller than derived_key_size");
  }
  return ValidateParams(key_format.params());
}

}  // namespace tink
}  // namespace crypto
