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

#ifndef TINK_INTERNAL_KEY_GEN_CONFIGURATION_IMPL_H_
#define TINK_INTERNAL_KEY_GEN_CONFIGURATION_IMPL_H_

#include <memory>
#include <optional>
#include <typeindex>
#include <utility>

#include "absl/base/attributes.h"
#include "absl/status/status.h"
#include "absl/status/status_macros.h"
#include "absl/status/statusor.h"
#include "absl/strings/str_cat.h"
#include "absl/strings/string_view.h"
#include "absl/types/optional.h"
#include "tink/internal/key_type_info_store.h"
#include "tink/internal/serialization_registry.h"
#include "tink/key.h"
#include "tink/key_gen_configuration.h"
#include "tink/key_manager.h"
#include "tink/parameters.h"
#include "tink/rtti.h"
#include "tink/util/status.h"
#include "tink/util/statusor.h"

namespace crypto {
namespace tink {
namespace internal {

constexpr absl::string_view kKeyGenConfigurationImplErr =
    "Use crypto::tink::Registry instead when in global registry mode.";

class KeyGenConfigurationImpl {
 public:
  template <class KM>
  static absl::Status AddKeyTypeManager(
      std::unique_ptr<KM> key_manager,
      crypto::tink::KeyGenConfiguration& config) {
    if (config.global_registry_mode_) {
      return absl::Status(absl::StatusCode::kFailedPrecondition,
                          kKeyGenConfigurationImplErr);
    }
    return config.key_type_info_store_.AddKeyTypeManager(
        std::move(key_manager), /*new_key_allowed=*/true);
  }

  template <class P>
  static absl::Status AddKeyCreator(KeyCreatorFn<P> key_creator_fn,
                                    crypto::tink::KeyGenConfiguration& config) {
    if (config.global_registry_mode_) {
      return absl::Status(absl::StatusCode::kFailedPrecondition,
                          kKeyGenConfigurationImplErr);
    }
    // Check if the key creator already exists.
    auto it = config.key_creator_fn_map_.find(GetStaticTypeIndex<P>());
    if (it != config.key_creator_fn_map_.end()) {
      return absl::Status(absl::StatusCode::kUnimplemented,
                          absl::StrCat("Key creator for ",
                                       GetStaticTypeIndex<P>().name(),
                                       " already exists."));
    }

    KeyCreatorFn<Parameters> wrapped_fn =
        [key_creator_fn = std::move(key_creator_fn)](
            const Parameters& params, absl::optional<int> key_template_index)
        -> absl::StatusOr<std::unique_ptr<Key>> {
      const P* p = DynamicCast<const P*>(&params);
      if (p) {
        return key_creator_fn(*p, key_template_index);
      } else {
        return absl::Status(absl::StatusCode::kInvalidArgument,
                            "Failed to cast Parameters to P");
      }
    };

    config.key_creator_fn_map_.insert(
        {GetStaticTypeIndex<P>(), std::move(wrapped_fn)});
    return absl::OkStatus();
  }

  static absl::StatusOr<const crypto::tink::internal::KeyTypeInfoStore*>
  GetKeyTypeInfoStore(const crypto::tink::KeyGenConfiguration& config) {
    if (config.global_registry_mode_) {
      return absl::Status(absl::StatusCode::kFailedPrecondition,
                          kKeyGenConfigurationImplErr);
    }
    return &config.key_type_info_store_;
  }

  // Returns a non-null pointer to `config`'s internal `SerializationRegistry`
  // (valid for the lifetime of `config`), or `kFailedPrecondition` if `config`
  // is in global registry mode.
  static absl::StatusOr<const crypto::tink::internal::SerializationRegistry*>
  GetSerializationRegistry(const crypto::tink::KeyGenConfiguration& config
                               ABSL_ATTRIBUTE_LIFETIME_BOUND) {
    if (config.global_registry_mode_) {
      return absl::Status(absl::StatusCode::kFailedPrecondition,
                          kKeyGenConfigurationImplErr);
    }
    return &config.serialization_registry_;
  }

  static absl::StatusOr<crypto::tink::internal::SerializationRegistry*>
  GetSerializationRegistry(
      crypto::tink::KeyGenConfiguration& config ABSL_ATTRIBUTE_LIFETIME_BOUND) {
    if (config.global_registry_mode_) {
      return absl::Status(absl::StatusCode::kFailedPrecondition,
                          kKeyGenConfigurationImplErr);
    }
    return &config.serialization_registry_;
  }

  // Creates a new non-null key from `parameters` using `config`'s
  // `key_creator_fn_map_`, or returns `nullptr` if no key creator is
  // registered for `parameters`. Only works for key types added to `config`
  // via `AddKeyCreator`. Returns `kFailedPrecondition` if `config` is in
  // global registry mode, `kInvalidArgument` if a key creator is registered
  // and `id_requirement.has_value()` does not match
  // `parameters.HasIdRequirement()`, or `kInternal` if the registered key
  // creator returns `nullptr`.
  static absl::StatusOr<std::unique_ptr<crypto::tink::Key>> TryCreateKey(
      const crypto::tink::Parameters& parameters,
      std::optional<int> id_requirement,
      const crypto::tink::KeyGenConfiguration& config) {
    if (config.global_registry_mode_) {
      return absl::Status(absl::StatusCode::kFailedPrecondition,
                          kKeyGenConfigurationImplErr);
    }
    auto it = config.key_creator_fn_map_.find(GetTypeIndex(parameters));
    if (it == config.key_creator_fn_map_.end()) {
      return nullptr;
    }
    if (parameters.HasIdRequirement() != id_requirement.has_value()) {
      return absl::InvalidArgumentError(
          "ID requirement must be set if and only if parameters require an "
          "ID.");
    }
    ABSL_ASSIGN_OR_RETURN(std::unique_ptr<crypto::tink::Key> key,
                          it->second(parameters, id_requirement));
    if (key == nullptr) {
      return absl::InternalError(absl::StrCat("Key creator for ",
                                              GetTypeIndex(parameters).name(),
                                              " returned nullptr."));
    }
    return key;
  }

  // Creates a new non-null key from `parameters` using `config`'s
  // `key_creator_fn_map_`. Only works for key types added to `config` via
  // `AddKeyCreator`. Returns `kFailedPrecondition` if `config` is in global
  // registry mode, `kUnimplemented` if no key creator is registered,
  // `kInvalidArgument` if `id_requirement.has_value()` does not match
  // `parameters.HasIdRequirement()`, or `kInternal` if the registered key
  // creator returns `nullptr`.
  static absl::StatusOr<std::unique_ptr<crypto::tink::Key>> CreateKey(
      const crypto::tink::Parameters& parameters,
      std::optional<int> id_requirement,
      const crypto::tink::KeyGenConfiguration& config) {
    ABSL_ASSIGN_OR_RETURN(std::unique_ptr<crypto::tink::Key> key,
                          TryCreateKey(parameters, id_requirement, config));
    if (key == nullptr) {
      return absl::Status(absl::StatusCode::kUnimplemented,
                          absl::StrCat("Key creator not found for ",
                                       GetTypeIndex(parameters).name()));
    }
    return key;
  }

  // `config` can be set to global registry mode only if empty.
  static absl::Status SetGlobalRegistryMode(
      crypto::tink::KeyGenConfiguration& config) {
    if (!config.key_type_info_store_.IsEmpty() ||
        !config.key_creator_fn_map_.empty() ||
        !config.serialization_registry_.IsEmpty()) {
      return absl::Status(
          absl::StatusCode::kFailedPrecondition,
          "Using the global registry is only allowed when KeyGenConfiguration "
          "is empty.");
    }
    config.global_registry_mode_ = true;
    return absl::OkStatus();
  }

  static bool IsInGlobalRegistryMode(
      const crypto::tink::KeyGenConfiguration& config) {
    return config.global_registry_mode_;
  }
};

}  // namespace internal
}  // namespace tink
}  // namespace crypto

#endif  // TINK_INTERNAL_KEY_GEN_CONFIGURATION_IMPL_H_
