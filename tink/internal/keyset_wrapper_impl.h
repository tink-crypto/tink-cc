// Copyright 2020 Google LLC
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

#ifndef TINK_INTERNAL_KEYSET_WRAPPER_IMPL_H_
#define TINK_INTERNAL_KEYSET_WRAPPER_IMPL_H_

#include <cstddef>
#include <memory>
#include <optional>
#include <string>
#include <utility>

#include "absl/container/flat_hash_map.h"
#include "absl/functional/any_invocable.h"
#include "absl/status/status.h"
#include "absl/status/statusor.h"
#include "absl/types/optional.h"
#include "absl/types/span.h"
#include "tink/internal/internal_insecure_secret_key_access.h"
#include "tink/internal/key_info.h"
#include "tink/internal/keyset_wrapper.h"
#include "tink/internal/mutable_serialization_registry.h"
#include "tink/internal/primitive_mode.h"
#include "tink/internal/primitive_set.h"
#include "tink/internal/proto_key_serialization.h"
#include "tink/key.h"
#include "tink/primitive_wrapper.h"
#include "tink/restricted_data.h"
#include "tink/util/validation.h"
#include "proto/tink.pb.h"

namespace crypto {
namespace tink {
namespace internal {

template <typename P, typename Q>
class KeysetWrapperImpl : public KeysetWrapper<Q> {
 public:
  explicit KeysetWrapperImpl(
      const PrimitiveWrapper<P, Q>* transforming_wrapper,
      absl::AnyInvocable<absl::StatusOr<std::unique_ptr<P>>(
          const google::crypto::tink::KeyData& key_data) const>
          primitive_getter,
      absl::AnyInvocable<absl::StatusOr<std::unique_ptr<P>>(const Key& key)
                             const>
          primitive_getter_from_key,
      PrimitiveMode primitive_mode = PrimitiveMode::kLegacyOnly)
      : primitive_getter_(std::move(primitive_getter)),
        primitive_getter_from_key_(std::move(primitive_getter_from_key)),
        transforming_wrapper_(*transforming_wrapper),
        primitive_mode_(primitive_mode) {}

  absl::StatusOr<std::unique_ptr<Q>> Wrap(
      const google::crypto::tink::Keyset& keyset,
      const absl::flat_hash_map<std::string, std::string>& annotations)
      const override {
    return Wrap(keyset, /*keys=*/{}, annotations);
  }

  absl::StatusOr<std::unique_ptr<Q>> Wrap(
      const google::crypto::tink::Keyset& keyset,
      absl::Span<const Key* const> keys,
      const absl::flat_hash_map<std::string, std::string>& annotations)
      const override {
    absl::Status status = ValidateKeyset(keyset);
    if (!status.ok()) return status;
    typename PrimitiveSet<P>::Builder primitives_builder;
    primitives_builder.AddAnnotations(annotations);
    for (int i = 0; i < keyset.key_size(); ++i) {
      const google::crypto::tink::Keyset::Key& proto_key = keyset.key(i);
      if (proto_key.status() != google::crypto::tink::KeyStatusType::ENABLED) {
        continue;
      }

      absl::StatusOr<std::unique_ptr<P>> full_primitive = nullptr;
      switch (primitive_mode_) {
        case PrimitiveMode::kLegacyOnly:
          break;
        case PrimitiveMode::kPreferFull: {
          // TODO: b/570907312 - Eventually make the full primitive required,
          // and the legacy primitive optional?
          if (static_cast<size_t>(i) < keys.size() && keys[i] != nullptr) {
            // Create the full primitive directly from the entry's `Key` object,
            // without deserializing the key from its proto serialization, so
            // that the primitive can share whatever the `Key` object owns.
            full_primitive = primitive_getter_from_key_(*keys[i]);
            if (full_primitive.status().code() != absl::StatusCode::kNotFound) {
              break;
            }
            // Unknown `Key` type (e.g. a `LegacyProtoKey`): use the proto key.
          }
          absl::optional<int> id_requirement = std::nullopt;
          if (proto_key.output_prefix_type() !=
              google::crypto::tink::OutputPrefixType::RAW) {
            id_requirement = proto_key.key_id();
          }
          absl::StatusOr<internal::ProtoKeySerialization> full_serialization =
              internal::ProtoKeySerialization::Create(
                  proto_key.key_data().type_url(),
                  RestrictedData(
                      proto_key.key_data().value(),
                      internal::GetInsecureSecretKeyAccessInternal()),
                  static_cast<google::crypto::tink::internal::KeyDataTP::
                                  KeyMaterialTypeTP>(
                      proto_key.key_data().key_material_type()),
                  static_cast<
                      google::crypto::tink::internal::OutputPrefixTypeTP>(
                      proto_key.output_prefix_type()),
                  id_requirement);
          if (!full_serialization.ok()) {
            return full_serialization.status();
          }
          absl::StatusOr<std::unique_ptr<const Key>> full_key =
              internal::MutableSerializationRegistry::GlobalInstance().ParseKey(
                  *full_serialization,
                  internal::GetInsecureSecretKeyAccessInternal());
          if (!full_key.ok()) {
            full_primitive = std::move(full_key).status();
            break;
          }
          full_primitive = primitive_getter_from_key_(**full_key);
          // `full_primitive` is optional in `kPreferFull` mode; if creation
          // fails with `kNotFound`, it falls back to the legacy primitive
          // below.
          break;
        }
      }

      absl::StatusOr<std::unique_ptr<P>> primitive;
      switch (primitive_mode_) {
        case PrimitiveMode::kPreferFull:
          if (full_primitive.ok()) {
            break;
          }
          if (full_primitive.status().code() != absl::StatusCode::kNotFound) {
            return full_primitive.status();
          }
          [[fallthrough]];
        case PrimitiveMode::kLegacyOnly: {
          // Build the legacy (raw) primitive.
          absl::StatusOr<internal::ProtoKeySerialization> serialization =
              internal::ProtoKeySerialization::Create(
                  proto_key.key_data().type_url(),
                  RestrictedData(
                      proto_key.key_data().value(),
                      internal::GetInsecureSecretKeyAccessInternal()),
                  static_cast<google::crypto::tink::internal::KeyDataTP::
                                  KeyMaterialTypeTP>(
                      proto_key.key_data().key_material_type()),
                  google::crypto::tink::internal::OutputPrefixTypeTP::kRaw,
                  /*id_requirement=*/std::nullopt);
          if (!serialization.ok()) {
            return serialization.status();
          }
          absl::StatusOr<std::unique_ptr<const Key>> key =
              internal::MutableSerializationRegistry::GlobalInstance().ParseKey(
                  *serialization,
                  internal::GetInsecureSecretKeyAccessInternal());
          if (key.ok()) {
            primitive = primitive_getter_from_key_(*key.value());
          }

          // Try the legacy way.
          if (!key.ok() ||
              primitive.status().code() == absl::StatusCode::kNotFound) {
            primitive = primitive_getter_(proto_key.key_data());
          }
          if (!primitive.ok()) {
            // If `ParseKey` failed with a non-NotFound error (e.g., invalid
            // key proto) and no legacy key manager was registered, propagate
            // the parse error instead of overwriting it with `kNotFound`.
            if (!key.ok() &&
                key.status().code() != absl::StatusCode::kNotFound &&
                primitive.status().code() == absl::StatusCode::kNotFound) {
              return key.status();
            }
            // `primitive` is mandatory.
            return primitive.status();
          }
        }
      }

      if (keyset.primary_key_id() == proto_key.key_id()) {
        primitives_builder.AddPrimaryPrimitive(
            primitive.ok() ? std::move(primitive).value() : nullptr,
            full_primitive.ok() ? std::move(full_primitive).value() : nullptr,
            KeyInfoFromKey(proto_key));
      } else {
        primitives_builder.AddPrimitive(
            primitive.ok() ? std::move(primitive).value() : nullptr,
            full_primitive.ok() ? std::move(full_primitive).value() : nullptr,
            KeyInfoFromKey(proto_key));
      }
    }
    absl::StatusOr<PrimitiveSet<P>> primitives =
        std::move(primitives_builder).Build();
    if (!primitives.ok()) return primitives.status();
    return transforming_wrapper_.Wrap(
        absl::make_unique<PrimitiveSet<P>>(*std::move(primitives)));
  }

 private:
  absl::AnyInvocable<absl::StatusOr<std::unique_ptr<P>>(
      const google::crypto::tink::KeyData& key_data) const>
      primitive_getter_;
  absl::AnyInvocable<absl::StatusOr<std::unique_ptr<P>>(const Key& key) const>
      primitive_getter_from_key_;
  const PrimitiveWrapper<P, Q>& transforming_wrapper_;
  PrimitiveMode primitive_mode_;
};

}  // namespace internal
}  // namespace tink
}  // namespace crypto

#endif  // TINK_INTERNAL_KEYSET_WRAPPER_IMPL_H_
