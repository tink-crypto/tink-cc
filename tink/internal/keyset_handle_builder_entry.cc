// Copyright 2022 Google LLC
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

#include "tink/internal/keyset_handle_builder_entry.h"

#include <cstdint>
#include <memory>
#include <optional>
#include <utility>

#include "absl/status/status.h"
#include "absl/status/status_macros.h"
#include "absl/status/statusor.h"
#include "absl/strings/string_view.h"
#include "absl/types/optional.h"
#include "tink/insecure_secret_key_access.h"
#include "tink/internal/call_with_core_dump_protection.h"
#include "tink/internal/key_gen_configuration_impl.h"
#include "tink/internal/key_status_util.h"
#include "tink/internal/key_type_info_store.h"
#include "tink/internal/legacy_proto_key.h"
#include "tink/internal/legacy_proto_parameters.h"
#include "tink/internal/mutable_serialization_registry.h"
#include "tink/internal/proto_key_serialization.h"
#include "tink/internal/proto_parameters_serialization.h"
#include "tink/internal/serialization.h"
#include "tink/internal/serialization_registry.h"
#include "tink/key.h"
#include "tink/key_gen_configuration.h"
#include "tink/parameters.h"
#include "tink/registry.h"
#include "tink/restricted_data.h"
#include "tink/rtti.h"
#include "tink/secret_key_access_token.h"
#include "tink/util/secret_proto.h"
#include "proto/tink.pb.h"
#include "proto/tink.tinkpb.h"

namespace crypto {
namespace tink {
namespace internal {
namespace {

using ::crypto::tink::util::SecretProto;
using ::google::crypto::tink::KeyData;
using ::google::crypto::tink::Keyset;
using ::google::crypto::tink::KeyStatusType;

SecretProto<Keyset::Key> ToKeysetKey(
    int id, KeyStatusType status, const ProtoKeySerialization& serialization) {
  SecretProto<Keyset::Key> key;
  key->set_status(status);
  key->set_key_id(id);
  key->set_output_prefix_type(
      static_cast<google::crypto::tink::OutputPrefixType>(
          serialization.GetOutputPrefixTypeTP()));
  KeyData* key_data = key->mutable_key_data();
  key_data->set_type_url(serialization.TypeUrl());
  internal::CallWithCoreDumpProtection([&]() {
    key_data->set_value(serialization.SerializedKeyProto().GetSecret(
        InsecureSecretKeyAccess::Get()));
  });
  key_data->set_key_material_type(static_cast<KeyData::KeyMaterialType>(
      serialization.GetKeyMaterialTypeTP()));
  return key;
}

absl::StatusOr<ProtoParametersSerialization> ToProtoParametersSerialization(
    const absl::StatusOr<std::unique_ptr<Serialization>>& serialization) {
  ABSL_RETURN_IF_ERROR(serialization.status());

  const ProtoParametersSerialization* proto_serialization =
      DynamicCast<const ProtoParametersSerialization*>(serialization->get());
  if (proto_serialization == nullptr) {
    return absl::Status(absl::StatusCode::kInternal,
                        "Failed to serialize proto parameters.");
  }

  return *proto_serialization;
}

absl::StatusOr<ProtoParametersSerialization> SerializeLegacyParameters(
    const Parameters* params) {
  const LegacyProtoParameters* proto_params =
      DynamicCast<const LegacyProtoParameters*>(params);
  if (proto_params == nullptr) {
    return absl::Status(absl::StatusCode::kInvalidArgument,
                        "Failed to serialize legacy proto parameters.");
  }
  return proto_params->Serialization();
}

absl::StatusOr<ProtoParametersSerialization> GetProtoParametersSerialization(
    const Parameters& params, const KeyGenConfiguration& config) {
  if (!internal::KeyGenConfigurationImpl::IsInGlobalRegistryMode(config)) {
    ABSL_ASSIGN_OR_RETURN(
        const SerializationRegistry* registry,
        internal::KeyGenConfigurationImpl::GetSerializationRegistry(config));

    absl::StatusOr<ProtoParametersSerialization> serialization =
        ToProtoParametersSerialization(
            registry->SerializeParameters<ProtoParametersSerialization>(
                params));
    // TODO(b/582254954): Remove the fallback to
    // `MutableSerializationRegistry::GlobalInstance()` once all non-global
    // `KeyGenConfiguration`s register their own serializers.
    // TODO(b/359489205): Make sure that this excludes kNotFound error
    // potentially returned by registered classes.
    if (serialization.ok() ||
        serialization.status().code() != absl::StatusCode::kNotFound) {
      return serialization;
    }
  }
  absl::StatusOr<ProtoParametersSerialization> serialization =
      ToProtoParametersSerialization(
          MutableSerializationRegistry::GlobalInstance()
              .SerializeParameters<ProtoParametersSerialization>(params));
  // TODO(b/359489205): Make sure that this excludes kNotFound error
  // potentially returned by registered classes.
  if (serialization.status().code() == absl::StatusCode::kNotFound) {
    // Fallback to legacy proto parameters.
    serialization = SerializeLegacyParameters(&params);
  }

  return serialization;
}

absl::StatusOr<SecretProto<Keyset::Key>>
CreateKeysetKeyFromProtoParametersSerialization(
    const ProtoParametersSerialization& serialization, int id,
    KeyStatusType status, const KeyGenConfiguration& config) {
  // TODO(tholenst): ensure this doesn't leak.
  // Create KeyData from KeyTemplate and KeyTypeManagers.
  absl::StatusOr<std::unique_ptr<KeyData>> key_data;
  const google::crypto::tink::internal::KeyTemplateTP& key_template =
      serialization.GetKeyTemplate();
  if (internal::KeyGenConfigurationImpl::IsInGlobalRegistryMode(config)) {
    google::crypto::tink::KeyTemplate proto_key_template;
    proto_key_template.set_type_url(key_template.type_url());
    proto_key_template.set_output_prefix_type(
        static_cast<google::crypto::tink::OutputPrefixType>(
            key_template.output_prefix_type()));
    proto_key_template.set_value(key_template.value());
    key_data = Registry::NewKeyData(proto_key_template);
  } else {
    absl::StatusOr<const internal::KeyTypeInfoStore *> key_type_info_store =
        internal::KeyGenConfigurationImpl::GetKeyTypeInfoStore(config);
    if (!key_type_info_store.ok()) {
      return key_type_info_store.status();
    }
    absl::StatusOr<const internal::KeyTypeInfoStore::Info*> key_type_info =
        (*key_type_info_store)->Get(key_template.type_url());
    if (!key_type_info.ok()) {
      return key_type_info.status();
    }
    key_data = (*key_type_info)->key_factory().NewKeyData(key_template.value());
  }
  if (!key_data.ok()) {
    return key_data.status();
  }

  SecretProto<Keyset::Key> key;
  key->set_status(status);
  key->set_key_id(id);
  key->set_output_prefix_type(
      static_cast<google::crypto::tink::OutputPrefixType>(
          key_template.output_prefix_type()));
  *key->mutable_key_data() = **key_data;
  return key;
}

// Creates Keyset::Key from KeyTemplate stored in serialized `parameters`.
absl::StatusOr<SecretProto<Keyset::Key>> CreateKeysetKeyFromParameters(
    const Parameters& parameters, int id, KeyStatusType status,
    const KeyGenConfiguration& config) {
  absl::StatusOr<ProtoParametersSerialization> serialization =
      GetProtoParametersSerialization(parameters, config);
  if (!serialization.ok()) {
    return serialization.status();
  }

  return CreateKeysetKeyFromProtoParametersSerialization(*serialization, id,
                                                         status, config);
}

absl::StatusOr<ProtoKeySerialization> SerializeLegacyKey(const Key* key) {
  const LegacyProtoKey* proto_key = DynamicCast<const LegacyProtoKey*>(key);
  if (proto_key == nullptr) {
    return absl::Status(absl::StatusCode::kInvalidArgument,
                        "Failed to serialize legacy proto key.");
  }
  absl::StatusOr<const ProtoKeySerialization&> serialized_key =
      proto_key->Serialization(InsecureSecretKeyAccess::Get());
  if (!serialized_key.ok()) return serialized_key.status();

  return *serialized_key;
}

absl::StatusOr<ProtoKeySerialization> GetProtoKeySerialization(
    const Key& key, const KeyGenConfiguration& config) {
  if (!internal::KeyGenConfigurationImpl::IsInGlobalRegistryMode(config)) {
    ABSL_ASSIGN_OR_RETURN(
        const SerializationRegistry* registry,
        internal::KeyGenConfigurationImpl::GetSerializationRegistry(config));

    absl::StatusOr<std::unique_ptr<ProtoKeySerialization>> serialization =
        registry->SerializeKey<ProtoKeySerialization>(
            key, InsecureSecretKeyAccess::Get());
    if (serialization.ok()) {
      return std::move(**serialization);
    }
    // TODO(b/582254954): Remove the fallback to
    // `MutableSerializationRegistry::GlobalInstance()` once all non-global
    // `KeyGenConfiguration`s register their own serializers.
    // TODO(b/359489205): Make sure that this excludes kNotFound error
    // potentially returned by registered classes.
    if (serialization.status().code() != absl::StatusCode::kNotFound) {
      return serialization.status();
    }
  }
  absl::StatusOr<std::unique_ptr<ProtoKeySerialization>> serialization =
      MutableSerializationRegistry::GlobalInstance()
          .SerializeKey<ProtoKeySerialization>(key,
                                               InsecureSecretKeyAccess::Get());
  if (serialization.ok()) {
    return std::move(**serialization);
  }
  // TODO(b/359489205): Make sure that this excludes kNotFound error
  // potentially returned by registered classes.
  if (serialization.status().code() == absl::StatusCode::kNotFound) {
    // Fallback to legacy proto key.
    return SerializeLegacyKey(&key);
  }

  return serialization.status();
}

absl::StatusOr<SecretProto<Keyset::Key>>
CreateKeysetKeyFromProtoKeySerialization(const ProtoKeySerialization& key,
                                         int id, KeyStatusType status) {
  absl::optional<int> id_requirement = key.IdRequirement();
  if (id_requirement.has_value() && *id_requirement != id) {
    return absl::Status(absl::StatusCode::kInvalidArgument,
                        "Wrong ID set for key with ID requirement.");
  }
  return ToKeysetKey(id, status, key);
}

absl::StatusOr<SecretProto<Keyset::Key>> CreateKeysetKeyFromKey(
    const Key& key, int id, KeyStatusType status,
    const KeyGenConfiguration& config) {
  ABSL_ASSIGN_OR_RETURN(ProtoKeySerialization serialization,
                        GetProtoKeySerialization(key, config));

  return CreateKeysetKeyFromProtoKeySerialization(serialization, id, status);
}

}  // namespace

void KeysetHandleBuilderEntry::SetFixedId(int id) {
  strategy_.strategy = KeyIdStrategyEnum::kFixedId;
  strategy_.id_requirement = id;
}

void KeysetHandleBuilderEntry::SetRandomId() {
  strategy_.strategy = KeyIdStrategyEnum::kRandomId;
  strategy_.id_requirement = std::nullopt;
}

absl::StatusOr<SecretProto<Keyset::Key>> KeyEntry::CreateKeysetKey(
    int32_t id, const KeyGenConfiguration& config) {
  ABSL_ASSIGN_OR_RETURN(KeyStatusType key_status,
                        ToKeyStatusType(key_status_));

  if (GetKeyIdRequirement().has_value() && GetKeyIdRequirement() != id) {
    return absl::Status(absl::StatusCode::kInvalidArgument,
                        "Requested id does not match id requirement.");
  }

  return CreateKeysetKeyFromKey(*key_, id, key_status, config);
}

absl::StatusOr<SecretProto<Keyset::Key>> ParametersEntry::CreateKeysetKey(
    int32_t id, const KeyGenConfiguration& config) {
  absl::StatusOr<KeyStatusType> key_status = ToKeyStatusType(key_status_);
  if (!key_status.ok()) return key_status.status();

  if (GetKeyIdRequirement().has_value() && GetKeyIdRequirement() != id) {
    return absl::Status(absl::StatusCode::kInvalidArgument,
                        "Requested id does not match id requirement.");
  }

  // Try to create a Key from Parameters using the KeyGenConfiguration. If
  // `parameters_` is a LegacyProtoParameters, first try to parse it using
  // `config`'s SerializationRegistry so a registered KeyCreatorFn can be used.
  // If successful, create the keyset key from the proto key serialization. If
  // in global registry mode, or if no parameters parser or KeyCreatorFn is
  // stored in the passed config, continue and try to create the key from the
  // proto parameters serialization.
  if (!internal::KeyGenConfigurationImpl::IsInGlobalRegistryMode(config)) {
    const Parameters* effective_parameters = parameters_.get();
    std::unique_ptr<Parameters> parsed_parameters;
    if (const LegacyProtoParameters* legacy_params =
            DynamicCast<const LegacyProtoParameters*>(parameters_.get());
        legacy_params != nullptr) {
      ABSL_ASSIGN_OR_RETURN(
          const SerializationRegistry* registry,
          internal::KeyGenConfigurationImpl::GetSerializationRegistry(config));
      absl::StatusOr<std::unique_ptr<Parameters>> parsed =
          registry->ParseParameters(legacy_params->Serialization());
      if (parsed.ok()) {
        parsed_parameters = *std::move(parsed);
        effective_parameters = parsed_parameters.get();
      } else if (parsed.status().code() != absl::StatusCode::kNotFound) {
        return parsed.status();
      }
    }

    absl::optional<int> id_requirement =
        effective_parameters->HasIdRequirement() ? std::make_optional(id)
                                                 : std::nullopt;
    absl::StatusOr<std::unique_ptr<Key>> key =
        internal::KeyGenConfigurationImpl::CreateKey(*effective_parameters,
                                                     id_requirement, config);

    if (!key.status().ok() &&
        key.status().code() != absl::StatusCode::kUnimplemented) {
      // Key creator function was found, but failed to create the key
      return key.status();
    } else if (key.status().ok()) {
      // Key creation successful
      return CreateKeysetKeyFromKey(**key, id, *key_status, config);
    }
  }

  // Global registry mode or KeyCreatorFn was not found; fall back to creating
  // the key from the KeyTemplate stored in Parameters.
  return CreateKeysetKeyFromParameters(*parameters_, id, *key_status, config);
}

}  // namespace internal
}  // namespace tink
}  // namespace crypto
