// Copyright 2023 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
////////////////////////////////////////////////////////////////////////////////

#ifndef TINK_INTERNAL_MUTABLE_SERIALIZATION_REGISTRY_H_
#define TINK_INTERNAL_MUTABLE_SERIALIZATION_REGISTRY_H_

#include <memory>
#include <optional>

#include "absl/base/thread_annotations.h"
#include "absl/status/statusor.h"
#include "absl/synchronization/mutex.h"
#include "absl/types/optional.h"
#include "tink/internal/key_parser.h"
#include "tink/internal/key_serializer.h"
#include "tink/internal/parameters_parser.h"
#include "tink/internal/parameters_serializer.h"
#include "tink/internal/serialization.h"
#include "tink/internal/serialization_registry.h"
#include "tink/key.h"
#include "tink/parameters.h"
#include "tink/secret_key_access_token.h"
#include "tink/util/status.h"
#include "tink/util/statusor.h"

namespace crypto {
namespace tink {
namespace internal {

// This class provides a global, thread-safe serialization registry by wrapping
// a thread-compatible `SerializationRegistry`.
class MutableSerializationRegistry {
 public:
  // Returns the global serialization registry.
  static MutableSerializationRegistry& GlobalInstance();

  // Registers parameters `parser`. Returns an error if a different parameters
  // parser with the same parser index has already been registered.
  absl::Status RegisterParametersParser(ParametersParser* parser)
      ABSL_LOCKS_EXCLUDED(registry_mutex_);

  // Registers parameters `serializer`. Returns an error if a different
  // parameters serializer with the same serializer index has already been
  // registered.
  absl::Status RegisterParametersSerializer(ParametersSerializer* serializer)
      ABSL_LOCKS_EXCLUDED(registry_mutex_);

  // Registers key `parser`. Returns an error if a different key parser with the
  // same parser index has already been registered.
  absl::Status RegisterKeyParser(KeyParser* parser)
      ABSL_LOCKS_EXCLUDED(registry_mutex_);

  // Registers key `serializer`. Returns an error if a different key serializer
  // with the same serializer index has already been registered.
  absl::Status RegisterKeySerializer(KeySerializer* serializer)
      ABSL_LOCKS_EXCLUDED(registry_mutex_);

  // Parses `serialization` into a non-null `Parameters` instance, or returns
  // `nullptr` if no parameters parser is registered for `serialization`.
  // Returns `kInternal` if the registered parser returns `nullptr`.
  absl::StatusOr<std::unique_ptr<Parameters>> TryParseParameters(
      const Serialization& serialization) ABSL_LOCKS_EXCLUDED(registry_mutex_);

  // Parses `serialization` into a `Parameters` instance.
  absl::StatusOr<std::unique_ptr<Parameters>> ParseParameters(
      const Serialization& serialization) ABSL_LOCKS_EXCLUDED(registry_mutex_);

  // Similar to `ParseParameters` but falls back to legacy proto parameters
  // serialization if the corresponding parameters parser is not found.
  absl::StatusOr<std::unique_ptr<Parameters>> ParseParametersWithLegacyFallback(
      const Serialization& serialization) ABSL_LOCKS_EXCLUDED(registry_mutex_);

  // Serializes `parameters` into a non-null `SerializationT` instance, or
  // returns `nullptr` if no parameters serializer is registered for
  // `parameters`. Returns `kInternal` if the registered serializer returns
  // `nullptr` or the wrong type.
  template <typename SerializationT>
  absl::StatusOr<std::unique_ptr<SerializationT>> TrySerializeParameters(
      const Parameters& parameters) ABSL_LOCKS_EXCLUDED(registry_mutex_) {
    absl::ReaderMutexLock lock(registry_mutex_);
    return registry_.TrySerializeParameters<SerializationT>(parameters);
  }

  // Serializes `parameters` into a `SerializationT` instance.
  template <typename SerializationT>
  absl::StatusOr<std::unique_ptr<SerializationT>> SerializeParameters(
      const Parameters& parameters) ABSL_LOCKS_EXCLUDED(registry_mutex_) {
    absl::ReaderMutexLock lock(registry_mutex_);
    return registry_.SerializeParameters<SerializationT>(parameters);
  }

  // Parses `serialization` into a non-null `Key` instance, or returns `nullptr`
  // if no key parser is registered for `serialization`. Returns `kInternal` if
  // the registered parser returns `nullptr`.
  absl::StatusOr<std::unique_ptr<Key>> TryParseKey(
      const Serialization& serialization,
      std::optional<SecretKeyAccessToken> token)
      ABSL_LOCKS_EXCLUDED(registry_mutex_);

  // Parses `serialization` into a `Key` instance.
  absl::StatusOr<std::unique_ptr<Key>> ParseKey(
      const Serialization& serialization,
      absl::optional<SecretKeyAccessToken> token)
      ABSL_LOCKS_EXCLUDED(registry_mutex_);

  // Similar to `ParseKey` but falls back to legacy proto key serialization if
  // the corresponding key parser is not found.
  absl::StatusOr<std::unique_ptr<Key>> ParseKeyWithLegacyFallback(
      const Serialization& serialization, SecretKeyAccessToken token)
      ABSL_LOCKS_EXCLUDED(registry_mutex_);

  // Serializes `key` into a non-null `SerializationT` instance, or returns
  // `nullptr` if no key serializer is registered for `key`. Returns `kInternal`
  // if the registered serializer returns `nullptr` or the wrong type.
  template <typename SerializationT>
  absl::StatusOr<std::unique_ptr<SerializationT>> TrySerializeKey(
      const Key& key, std::optional<SecretKeyAccessToken> token)
      ABSL_LOCKS_EXCLUDED(registry_mutex_) {
    absl::ReaderMutexLock lock(registry_mutex_);
    return registry_.TrySerializeKey<SerializationT>(key, token);
  }

  // Serializes `key` into a `SerializationT` instance.
  template <typename SerializationT>
  absl::StatusOr<std::unique_ptr<SerializationT>> SerializeKey(
      const Key& key, absl::optional<SecretKeyAccessToken> token)
      ABSL_LOCKS_EXCLUDED(registry_mutex_) {
    absl::ReaderMutexLock lock(registry_mutex_);
    return registry_.SerializeKey<SerializationT>(key, token);
  }

  // Resets to a new empty registry.
  void Reset() ABSL_LOCKS_EXCLUDED(registry_mutex_);

 private:
  mutable absl::Mutex registry_mutex_;
  // Simple wrappers around const methods of `registry_` may safely acquire a
  // shared (reader) lock. Other calls require an exclusive (writer) lock.
  SerializationRegistry registry_ ABSL_GUARDED_BY(registry_mutex_);
};

}  // namespace internal
}  // namespace tink
}  // namespace crypto

#endif  // TINK_INTERNAL_MUTABLE_SERIALIZATION_REGISTRY_H_
