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

#ifndef TINK_INTERNAL_CONFIGURATION_IMPL_H_
#define TINK_INTERNAL_CONFIGURATION_IMPL_H_

#include <memory>
#include <optional>
#include <tuple>
#include <typeindex>
#include <utility>

#include "absl/base/attributes.h"
#include "absl/status/status.h"
#include "absl/status/status_macros.h"
#include "absl/status/statusor.h"
#include "absl/strings/str_cat.h"
#include "absl/strings/string_view.h"
#include "tink/configuration.h"
#include "tink/internal/configuration_helper.h"
#include "tink/internal/key_type_info_store.h"
#include "tink/internal/keyset_wrapper_store.h"
#include "tink/internal/primitive_mode.h"
#include "tink/internal/serialization_registry.h"
#include "tink/key.h"
#include "tink/key_manager.h"
#include "tink/rtti.h"
#include "tink/util/status.h"
#include "tink/util/statusor.h"
#include "proto/tink.pb.h"

namespace crypto {
namespace tink {
namespace internal {

constexpr absl::string_view kConfigurationImplErr =
    "Use crypto::tink::Registry instead when in global registry mode.";

class ConfigurationImpl {
 public:
  template <class PW>
  static absl::Status AddPrimitiveWrapper(
      std::unique_ptr<PW> wrapper, crypto::tink::Configuration& config,
      PrimitiveMode primitive_mode = PrimitiveMode::kLegacyOnly) {
    if (config.global_registry_mode_) {
      return absl::Status(absl::StatusCode::kFailedPrecondition,
                          kConfigurationImplErr);
    }

    // `primitive_getter` must be defined here, as PW::InputPrimitive is not
    // accessible later.
    // TODO(b/284084337): Move primitive getter out of key manager.
    TryPrimitiveGetterFn<typename PW::InputPrimitive,
                         google::crypto::tink::KeyData>
        primitive_getter =
            [&config](const google::crypto::tink::KeyData& key_data)
        -> absl::StatusOr<std::unique_ptr<typename PW::InputPrimitive>> {
      const crypto::tink::internal::KeyTypeInfoStore::Info* info =
          config.key_type_info_store_.TryGet(key_data.type_url());
      if (info == nullptr) {
        return nullptr;
      }
      ABSL_ASSIGN_OR_RETURN(
          std::unique_ptr<typename PW::InputPrimitive> primitive,
          info->GetPrimitive<typename PW::InputPrimitive>(key_data));
      if (primitive == nullptr) {
        return absl::InternalError(absl::StrCat("Key manager for type '",
                                                key_data.type_url(),
                                                "' returned nullptr."));
      }
      return primitive;
    };

    // Return kInvalidArgument rather than falling back to kNotFound (or a
    // KeyTypeManager) when `key` is registered for a different primitive.
    TryPrimitiveGetterFn<typename PW::InputPrimitive, Key>
        primitive_getter_from_key = [&config](const Key& key)
        -> absl::StatusOr<std::unique_ptr<typename PW::InputPrimitive>> {
      ABSL_ASSIGN_OR_RETURN(
          std::unique_ptr<typename PW::InputPrimitive> primitive,
          TryGetPrimitiveFromKey<typename PW::InputPrimitive>(config, key));
      if (primitive != nullptr) {
        return primitive;
      }
      if (HasPrimitiveGetterForKey(config, key)) {
        return absl::InvalidArgumentError(absl::StrCat(
            "Primitive type ",
            GetStaticTypeIndex<typename PW::InputPrimitive>().name(),
            " not among supported primitives for key type ",
            GetTypeIndex(key).name()));
      }
      return nullptr;
    };

    return config.keyset_wrapper_store_
        .Add<typename PW::InputPrimitive, typename PW::Primitive>(
            std::move(wrapper), std::move(primitive_getter),
            std::move(primitive_getter_from_key), primitive_mode);
  }

  template <class P, class K>
  static absl::Status AddPrimitiveGetter(
      PrimitiveGetterFn<P, K> primitive_getter_fn,
      crypto::tink::Configuration& config) {
    if (config.global_registry_mode_) {
      return absl::Status(absl::StatusCode::kFailedPrecondition,
                          kConfigurationImplErr);
    }

    auto it = config.primitive_getter_fn_map_.find(
        std::tuple<TypeIndex, TypeIndex>(GetStaticTypeIndex<P>(),
                                         GetStaticTypeIndex<K>()));
    if (it != config.primitive_getter_fn_map_.end()) {
      return absl::Status(absl::StatusCode::kAlreadyExists,
                          absl::StrCat("Primitive getter for ",
                                       GetStaticTypeIndex<P>().name(),
                                       " already exists."));
    }

    TypeErasedPrimitiveGetterFn wrapper_fn =
        [primitive_getter_fn = std::move(primitive_getter_fn)](
            const void* key) -> absl::StatusOr<void*> {
      absl::StatusOr<std::unique_ptr<P>> value =
          primitive_getter_fn(*reinterpret_cast<const K*>(key));
      if (!value.ok()) {
        return value.status();
      }
      // Release ownership, so that `value` doesn't destroy the pointed-to
      // object when it goes out of scope here. Callsite must re-acquire.
      return reinterpret_cast<void*>(value->release());
    };

    // Creates a pair to be inserted in the map.
    std::pair<std::tuple<TypeIndex, TypeIndex>, TypeErasedPrimitiveGetterFn>
        map_entry{std::tuple<TypeIndex, TypeIndex>(GetStaticTypeIndex<P>(),
                                                   GetStaticTypeIndex<K>()),
                  std::move(wrapper_fn)};

    config.primitive_getter_fn_map_.insert(std::move(map_entry));
    return absl::OkStatus();
  }

  template <class KM>
  static absl::Status AddKeyTypeManager(std::unique_ptr<KM> key_manager,
                                        crypto::tink::Configuration& config) {
    if (config.global_registry_mode_) {
      return absl::Status(absl::StatusCode::kFailedPrecondition,
                          kConfigurationImplErr);
    }
    return config.key_type_info_store_.AddKeyTypeManager(
        std::move(key_manager), /*new_key_allowed=*/true);
  }

  template <class PrivateKM, class PublicKM>
  static absl::Status AddAsymmetricKeyManagers(
      std::unique_ptr<PrivateKM> private_key_manager,
      std::unique_ptr<PublicKM> public_key_manager,
      crypto::tink::Configuration& config) {
    if (config.global_registry_mode_) {
      return absl::Status(absl::StatusCode::kFailedPrecondition,
                          kConfigurationImplErr);
    }
    return config.key_type_info_store_.AddAsymmetricKeyTypeManagers(
        std::move(private_key_manager), std::move(public_key_manager),
        /*new_key_allowed=*/true);
  }

  template <class P>
  static absl::Status AddLegacyKeyManager(
      std::unique_ptr<KeyManager<P>> key_manager,
      crypto::tink::Configuration& config) {
    if (config.global_registry_mode_) {
      return absl::Status(absl::StatusCode::kFailedPrecondition,
                          kConfigurationImplErr);
    }
    return config.key_type_info_store_.AddKeyManager(std::move(key_manager),
                                                     /*new_key_allowed=*/true);
  }

  // Looks up the primitive getter for `(P, type(key))` in `config` and invokes
  // it. Returns a non-null primitive when registered, `nullptr` if no getter is
  // registered, `kFailedPrecondition` if `config` is in global registry mode,
  // `kInternal` if the registered getter returns `nullptr`, or the getter's
  // status if the getter was registered and failed.
  template <class P>
  static absl::StatusOr<std::unique_ptr<P>> TryGetPrimitiveFromKey(
      const crypto::tink::Configuration& config, const Key& key) {
    if (config.global_registry_mode_) {
      return absl::Status(absl::StatusCode::kFailedPrecondition,
                          kConfigurationImplErr);
    }
    auto it =
        config.primitive_getter_fn_map_.find(std::tuple<TypeIndex, TypeIndex>(
            GetStaticTypeIndex<P>(), GetTypeIndex(key)));
    if (it == config.primitive_getter_fn_map_.end()) {
      return nullptr;
    }
    const TypeErasedPrimitiveGetterFn& fn = it->second;
    ABSL_ASSIGN_OR_RETURN(void* value, fn(reinterpret_cast<const void*>(&key)));
    if (value == nullptr) {
      return absl::InternalError(
          absl::StrCat("Primitive getter for (", GetStaticTypeIndex<P>().name(),
                       ",", GetTypeIndex(key).name(), ") returned nullptr."));
    }
    auto* p = reinterpret_cast<P*>(value);
    // Restore the pointer ownership that was "released" when converting to a
    // `void*`.
    return std::unique_ptr<P>(p);
  }

  template <class P>
  static absl::StatusOr<std::unique_ptr<P>> GetPrimitiveFromKey(
      const crypto::tink::Configuration& config, const Key& key) {
    ABSL_ASSIGN_OR_RETURN(std::unique_ptr<P> primitive,
                          TryGetPrimitiveFromKey<P>(config, key));
    if (primitive == nullptr) {
      return absl::Status(
          absl::StatusCode::kNotFound,
          absl::StrCat("Primitive getter for (", GetStaticTypeIndex<P>().name(),
                       ",", GetTypeIndex(key).name(), ") not found."));
    }
    return primitive;
  }

  static absl::StatusOr<const crypto::tink::internal::KeyTypeInfoStore*>
  GetKeyTypeInfoStore(const crypto::tink::Configuration& config) {
    if (config.global_registry_mode_) {
      return absl::Status(absl::StatusCode::kFailedPrecondition,
                          kConfigurationImplErr);
    }
    return &config.key_type_info_store_;
  }

  static absl::StatusOr<const crypto::tink::internal::KeysetWrapperStore*>
  GetKeysetWrapperStore(const crypto::tink::Configuration& config) {
    if (config.global_registry_mode_) {
      return absl::Status(absl::StatusCode::kFailedPrecondition,
                          kConfigurationImplErr);
    }
    return &config.keyset_wrapper_store_;
  }

  // Returns a non-null pointer to `config`'s internal `SerializationRegistry`
  // (valid for the lifetime of `config`), or `kFailedPrecondition` if `config`
  // is in global registry mode.
  static absl::StatusOr<const crypto::tink::internal::SerializationRegistry*>
  GetSerializationRegistry(
      const crypto::tink::Configuration& config ABSL_ATTRIBUTE_LIFETIME_BOUND) {
    if (config.global_registry_mode_) {
      return absl::Status(absl::StatusCode::kFailedPrecondition,
                          kConfigurationImplErr);
    }
    return &config.serialization_registry_;
  }

  static absl::StatusOr<crypto::tink::internal::SerializationRegistry*>
  GetSerializationRegistry(
      crypto::tink::Configuration& config ABSL_ATTRIBUTE_LIFETIME_BOUND) {
    if (config.global_registry_mode_) {
      return absl::Status(absl::StatusCode::kFailedPrecondition,
                          kConfigurationImplErr);
    }
    return &config.serialization_registry_;
  }

  // `config` can be set to global registry mode only if empty.
  static absl::Status SetGlobalRegistryMode(
      crypto::tink::Configuration& config) {
    if (!config.key_type_info_store_.IsEmpty() ||
        !config.keyset_wrapper_store_.IsEmpty() ||
        !config.primitive_getter_fn_map_.empty() ||
        !config.serialization_registry_.IsEmpty()) {
      return absl::Status(absl::StatusCode::kFailedPrecondition,
                          "Using the global registry is only "
                          "allowed when Configuration is empty.");
    }
    config.global_registry_mode_ = true;
    return absl::OkStatus();
  }

  static bool IsInGlobalRegistryMode(
      const crypto::tink::Configuration& config) {
    return config.global_registry_mode_;
  }

 private:
  static bool HasPrimitiveGetterForKey(
      const crypto::tink::Configuration& config, const Key& key) {
    TypeIndex key_type = GetTypeIndex(key);
    for (const auto& [key_pair, unused_getter] :
         config.primitive_getter_fn_map_) {
      const auto& [unused_primitive_type, registered_key_type] = key_pair;
      if (registered_key_type == key_type) {
        return true;
      }
    }
    return false;
  }
};

}  // namespace internal
}  // namespace tink
}  // namespace crypto

#endif  // TINK_INTERNAL_CONFIGURATION_IMPL_H_
