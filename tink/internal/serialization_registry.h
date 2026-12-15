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

#ifndef TINK_INTERNAL_SERIALIZATION_REGISTRY_H_
#define TINK_INTERNAL_SERIALIZATION_REGISTRY_H_

#include <map>
#include <memory>
#include <optional>
#include <string>
#include <utility>

#include "absl/container/flat_hash_map.h"
#include "absl/status/status.h"
#include "absl/status/status_macros.h"
#include "absl/status/statusor.h"
#include "absl/strings/str_format.h"
#include "absl/types/optional.h"
#include "tink/internal/key_parser.h"
#include "tink/internal/key_serializer.h"
#include "tink/internal/parameters_parser.h"
#include "tink/internal/parameters_serializer.h"
#include "tink/internal/parser_index.h"
#include "tink/internal/serialization.h"
#include "tink/internal/serializer_index.h"
#include "tink/key.h"
#include "tink/parameters.h"
#include "tink/rtti.h"
#include "tink/secret_key_access_token.h"
#include "tink/util/status.h"
#include "tink/util/statusor.h"

namespace crypto {
namespace tink {
namespace internal {

// Registry of parameters and key parsers and serializers.
//
// `SerializationRegistry` is thread-compatible.
class SerializationRegistry {
 public:
  // Creates empty serialization registry.
  SerializationRegistry() = default;

  // Movable and copyable.
  SerializationRegistry(SerializationRegistry&& other) = default;
  SerializationRegistry& operator=(SerializationRegistry&& other) = default;
  SerializationRegistry(const SerializationRegistry& other) = default;
  SerializationRegistry& operator=(const SerializationRegistry& other) =
      default;

  // Returns true if no parsers or serializers are registered.
  bool IsEmpty() const {
    return parameters_parsers_.empty() && parameters_serializers_.empty() &&
           key_parsers_.empty() && key_serializers_.empty();
  }

  // Registers parameters `parser`. Returns an error if a different parameters
  // parser with the same parser index has already been registered.
  absl::Status RegisterParametersParser(ParametersParser* parser);

  // Registers parameters `serializer`. Returns an error if a different
  // parameters serializer with the same serializer index has already been
  // registered.
  absl::Status RegisterParametersSerializer(ParametersSerializer* serializer);

  // Registers key `parser`. Returns an error if a different key parser with the
  // same parser index has already been registered.
  absl::Status RegisterKeyParser(KeyParser* parser);

  // Registers key `serializer`. Returns an error if a different key serializer
  // with the same serializer index has already been registered.
  absl::Status RegisterKeySerializer(KeySerializer* serializer);

  // Parses `serialization` into a non-null `Parameters` instance, or returns
  // `nullptr` if no parameters parser is registered for `serialization`.
  // Returns `kInternal` if the registered parser returns `nullptr`.
  absl::StatusOr<std::unique_ptr<Parameters>> TryParseParameters(
      const Serialization& serialization) const;

  // Parses `serialization` into a `Parameters` instance.
  absl::StatusOr<std::unique_ptr<Parameters>> ParseParameters(
      const Serialization& serialization) const;

  // Similar to `ParseParameters` but falls back to legacy proto parameters
  // serialization if the corresponding parameters parser is not found.
  absl::StatusOr<std::unique_ptr<Parameters>> ParseParametersWithLegacyFallback(
      const Serialization& serialization) const;

  // Serializes `parameters` into a non-null `SerializationT` instance, or
  // returns `nullptr` if no parameters serializer is registered for
  // `parameters`. Returns `kInternal` if the registered serializer returns
  // `nullptr` or the wrong type.
  template <typename SerializationT>
  absl::StatusOr<std::unique_ptr<SerializationT>> TrySerializeParameters(
      const Parameters& parameters) const {
    SerializerIndex index = SerializerIndex::Create<SerializationT>(parameters);
    auto it = parameters_serializers_.find(index);
    if (it == parameters_serializers_.end()) {
      return nullptr;
    }

    ABSL_ASSIGN_OR_RETURN(std::unique_ptr<Serialization> serialization,
                          it->second->SerializeParameters(parameters));
    SerializationT* result = DynamicCast<SerializationT*>(serialization.get());
    if (result == nullptr) {
      return absl::Status(
          absl::StatusCode::kInternal,
          absl::StrFormat(
              "Registered parameters serializer for parameters type %s did not "
              "return a serialization of type %s",
              GetTypeIndex(parameters).name(),
              GetStaticTypeIndex<SerializationT>().name()));
    }
    serialization.release();
    return std::unique_ptr<SerializationT>(result);
  }

  // Serializes `parameters` into a `SerializationT` instance.
  template <typename SerializationT>
  absl::StatusOr<std::unique_ptr<SerializationT>> SerializeParameters(
      const Parameters& parameters) const {
    SerializerIndex index = SerializerIndex::Create<SerializationT>(parameters);
    auto it = parameters_serializers_.find(index);
    if (it == parameters_serializers_.end()) {
      return absl::Status(
          absl::StatusCode::kNotFound,
          absl::StrFormat(
              "No parameters serializer found for parameters type %s",
              GetTypeIndex(parameters).name()));
    }

    absl::StatusOr<std::unique_ptr<Serialization>> serialization =
        it->second->SerializeParameters(parameters);
    if (!serialization.ok()) {
      return serialization.status();
    }
    SerializationT* result = DynamicCast<SerializationT*>(serialization->get());
    if (result == nullptr) {
      return absl::Status(
          absl::StatusCode::kInternal,
          absl::StrFormat(
              "Registered parameters serializer for parameters type %s did not "
              "return a serialization of type %s",
              GetTypeIndex(parameters).name(),
              GetStaticTypeIndex<SerializationT>().name()));
    }
    serialization->release();
    return std::unique_ptr<SerializationT>(result);
  }

  // Parses `serialization` into a non-null `Key` instance, or returns `nullptr`
  // if no key parser is registered for `serialization`. Returns `kInternal` if
  // the registered parser returns `nullptr`.
  absl::StatusOr<std::unique_ptr<Key>> TryParseKey(
      const Serialization& serialization,
      std::optional<SecretKeyAccessToken> token) const;

  // Parses `serialization` into a `Key` instance.
  absl::StatusOr<std::unique_ptr<Key>> ParseKey(
      const Serialization& serialization,
      absl::optional<SecretKeyAccessToken> token) const;

  // Similar to `ParseKey` but falls back to legacy proto key serialization if
  // the corresponding key parser is not found.
  absl::StatusOr<std::unique_ptr<Key>> ParseKeyWithLegacyFallback(
      const Serialization& serialization, SecretKeyAccessToken token) const;

  // Serializes `key` into a non-null `SerializationT` instance, or returns
  // `nullptr` if no key serializer is registered for `key`. Returns `kInternal`
  // if the registered serializer returns `nullptr` or the wrong type.
  template <typename SerializationT>
  absl::StatusOr<std::unique_ptr<SerializationT>> TrySerializeKey(
      const Key& key, std::optional<SecretKeyAccessToken> token) const {
    SerializerIndex index = SerializerIndex::Create<SerializationT>(key);
    auto it = key_serializers_.find(index);
    if (it == key_serializers_.end()) {
      return nullptr;
    }

    ABSL_ASSIGN_OR_RETURN(std::unique_ptr<Serialization> serialization,
                          it->second->SerializeKey(key, token));
    SerializationT* result = DynamicCast<SerializationT*>(serialization.get());
    if (result == nullptr) {
      return absl::Status(
          absl::StatusCode::kInternal,
          absl::StrFormat(
              "Registered key serializer for key type %s did not return a "
              "serialization of type %s",
              GetTypeIndex(key).name(),
              GetStaticTypeIndex<SerializationT>().name()));
    }
    serialization.release();
    return std::unique_ptr<SerializationT>(result);
  }

  // Serializes `key` into a `SerializationT` instance.
  template <typename SerializationT>
  absl::StatusOr<std::unique_ptr<SerializationT>> SerializeKey(
      const Key& key, absl::optional<SecretKeyAccessToken> token) const {
    SerializerIndex index = SerializerIndex::Create<SerializationT>(key);
    auto it = key_serializers_.find(index);
    if (it == key_serializers_.end()) {
      return absl::Status(
          absl::StatusCode::kNotFound,
          absl::StrFormat("No key serializer found for key type %s",
                          GetTypeIndex(key).name()));
    }

    absl::StatusOr<std::unique_ptr<Serialization>> serialization =
        it->second->SerializeKey(key, token);
    if (!serialization.ok()) {
      return serialization.status();
    }
    SerializationT* result = DynamicCast<SerializationT*>(serialization->get());
    if (result == nullptr) {
      return absl::Status(
          absl::StatusCode::kInternal,
          absl::StrFormat(
              "Registered key serializer for key type %s did not return a "
              "serialization of type %s",
              GetTypeIndex(key).name(),
              GetStaticTypeIndex<SerializationT>().name()));
    }
    serialization->release();
    return std::unique_ptr<SerializationT>(result);
  }

 private:
  absl::flat_hash_map<ParserIndex, ParametersParser*> parameters_parsers_;
  absl::flat_hash_map<SerializerIndex, ParametersSerializer*>
      parameters_serializers_;
  absl::flat_hash_map<ParserIndex, KeyParser*> key_parsers_;
  absl::flat_hash_map<SerializerIndex, KeySerializer*> key_serializers_;
};

}  // namespace internal
}  // namespace tink
}  // namespace crypto

#endif  // TINK_INTERNAL_SERIALIZATION_REGISTRY_H_
