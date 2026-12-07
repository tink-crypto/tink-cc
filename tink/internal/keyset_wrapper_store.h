// Copyright 2018 Google LLC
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

#ifndef TINK_INTERNAL_KEYSET_WRAPPER_STORE_H_
#define TINK_INTERNAL_KEYSET_WRAPPER_STORE_H_

#include <memory>
#include <type_traits>

#include "absl/container/flat_hash_map.h"
#include "absl/functional/any_invocable.h"
#include "absl/status/status.h"
#include "absl/status/statusor.h"
#include "absl/strings/str_cat.h"
#include "tink/internal/configuration_helper.h"
#include "tink/internal/keyset_wrapper.h"
#include "tink/internal/keyset_wrapper_impl.h"
#include "tink/internal/primitive_mode.h"
#include "tink/key.h"
#include "tink/primitive_wrapper.h"
#include "tink/rtti.h"
#include "tink/util/status.h"
#include "tink/util/statusor.h"
#include "proto/tink.pb.h"

namespace crypto {
namespace tink {
namespace internal {

// Stores KeysetWrappers constructed from their PrimitiveWrapper. This is used
// by the Configuration and Registry classes.
//
// Once inserted, elements in Info, which include the PrimitiveWrapper, must not
// be replaced.
//
// Example:
//  KeysetWrapperStore store;
//  absl::Status status = store.Add<Aead, Aead>(
//      absl::make_unique<AeadWrapper>(), std::move(primitive_getter));
//  absl::StatusOr<const KeysetWrapper<Aead>*> wrapper =
//      store.Get<Aead>();
class KeysetWrapperStore {
 public:
  KeysetWrapperStore() = default;

  // Movable, but not copyable.
  KeysetWrapperStore(KeysetWrapperStore&& other) = default;
  KeysetWrapperStore& operator=(KeysetWrapperStore&& other) = default;

  // Adds a crypto::tink::PrimitiveWrapper and two `primitive_getter` functions
  // (one using the legacy KeyData API and one using the key objects) to
  // KeysetWrapperStore. The wrapper would first check the key objects API, and
  // if that fails, it would fall back to the using KeyData. `primitive_mode`
  // controls whether `full_primitive` is also populated in each
  // `PrimitiveSet::Entry`.
  template <class P, class Q>
  absl::Status Add(std::unique_ptr<PrimitiveWrapper<P, Q>> wrapper,
                   absl::AnyInvocable<absl::StatusOr<std::unique_ptr<P>>(
                       const google::crypto::tink::KeyData& key_data) const>
                       primitive_getter,
                   PrimitiveGetterFn<P, Key> primitive_getter_from_key,
                   PrimitiveMode primitive_mode = PrimitiveMode::kLegacyOnly);

  // Gets the PrimitiveWrapper that produces primitive P. This is a legacy
  // function.
  template <class P>
  absl::StatusOr<const PrimitiveWrapper<P, P>*> GetPrimitiveWrapper() const;

  // Gets the KeysetWrapper that produces primitive Q.
  template <class Q>
  absl::StatusOr<const KeysetWrapper<Q>*> Get() const;

  // Gets the PrimitiveMode registered for the wrapper that produces Q.
  template <class Q>
  absl::StatusOr<PrimitiveMode> GetPrimitiveMode() const;

  // Gets the untyped KeysetWrapper that produces the primitive associated with
  // `type_index`. Returns a NOT_FOUND status if no wrapper is registered for
  // the given type.
  absl::StatusOr<const UntypedKeysetWrapper*> Get(TypeIndex type_index) const;

  bool IsEmpty() const { return primitive_to_info_.empty(); }

 private:
  class Info {
   public:
    template <typename P, typename Q>
    explicit Info(std::unique_ptr<PrimitiveWrapper<P, Q>> wrapper,
                  absl::AnyInvocable<absl::StatusOr<std::unique_ptr<P>>(
                      const google::crypto::tink::KeyData& key_data) const>
                      primitive_getter,
                  PrimitiveGetterFn<P, Key> primitive_getter_from_key,
                  PrimitiveMode primitive_mode = PrimitiveMode::kLegacyOnly)
        : is_same_primitive_wrapping_(std::is_same_v<P, Q>),
          wrapper_type_index_(GetTypeIndex(*wrapper)),
          q_type_index_(GetStaticTypeIndex<Q>()),
          primitive_mode_(primitive_mode),
          original_wrapper_(nullptr, +[](void*) {}) {
      auto typed_wrapper = absl::make_unique<KeysetWrapperImpl<P, Q>>(
          wrapper.get(), std::move(primitive_getter),
          std::move(primitive_getter_from_key), primitive_mode);
      keyset_wrapper_ = absl::make_unique<UntypedKeysetWrapperImpl<Q>>(
          std::move(typed_wrapper));
      original_wrapper_ = std::unique_ptr<void, void (*)(void*)>(
          wrapper.release(),
          +[](void* p) { delete static_cast<PrimitiveWrapper<P, Q>*>(p); });
    }

    template <typename Q>
    absl::StatusOr<const KeysetWrapper<Q>*> Get() const {
      if (q_type_index_ != GetStaticTypeIndex<Q>()) {
        return absl::Status(
            absl::StatusCode::kInternal,
            "RegistryImpl::KeysetWrapper() called with wrong type");
      }
      auto* impl = static_cast<const UntypedKeysetWrapperImpl<Q>*>(
          keyset_wrapper_.get());
      return impl->GetTypedWrapper();
    }

    // Returns the untyped keyset wrapper for type-erased primitive creation.
    absl::StatusOr<const UntypedKeysetWrapper*> GetUntyped() const {
      return keyset_wrapper_.get();
    }

    // TODO(b/171021679): Deprecate this and upstream functions.
    template <typename P>
    absl::StatusOr<const PrimitiveWrapper<P, P>*> GetPrimitiveWrapper() const {
      if (!is_same_primitive_wrapping_) {
        // This happens if a user uses a legacy method (like Registry::Wrap)
        // directly or has a custom key manager for a primitive which has a
        // PrimitiveWrapper<P,Q> with P != Q.
        return absl::Status(
            absl::StatusCode::kFailedPrecondition,
            absl::StrCat("Cannot use primitive type ",
                         GetStaticTypeIndex<P>().name(),
                         " with a custom key manager."));
      }
      if (q_type_index_ != GetStaticTypeIndex<P>()) {
        return absl::Status(
            absl::StatusCode::kInternal,
            "RegistryImpl::LegacyWrapper() called with wrong type");
      }
      return static_cast<const PrimitiveWrapper<P, P>*>(
          original_wrapper_.get());
    }

    // Returns true if the PrimitiveWrapper is the same class as the one used
    // to construct this Info.
    template <typename P, typename Q>
    bool HasSameType(const PrimitiveWrapper<P, Q>& wrapper) const {
      return wrapper_type_index_ == GetTypeIndex(wrapper);
    }

    PrimitiveMode primitive_mode() const { return primitive_mode_; }

   private:
    bool is_same_primitive_wrapping_;
    // Dynamic TypeIndex of the actual PrimitiveWrapper<P,Q> class for
    // which this key was inserted.
    TypeIndex wrapper_type_index_;
    // TypeIndex of Q, when PrimitiveWrapper<P,Q> was inserted.
    TypeIndex q_type_index_;
    PrimitiveMode primitive_mode_;
    // The input primitive wrapper, type-erased with a custom deleter.
    std::unique_ptr<void, void (*)(void*)> original_wrapper_;
    // The keyset_wrapper_.
    std::unique_ptr<UntypedKeysetWrapper> keyset_wrapper_;
  };

  // Map from primitive type_index to Info.
  absl::flat_hash_map<TypeIndex, Info> primitive_to_info_;
};

template <class P, class Q>
absl::Status KeysetWrapperStore::Add(
    std::unique_ptr<PrimitiveWrapper<P, Q>> wrapper,
    absl::AnyInvocable<absl::StatusOr<std::unique_ptr<P>>(
        const google::crypto::tink::KeyData& key_data) const>
        primitive_getter,
    PrimitiveGetterFn<P, Key> primitive_getter_from_key,
    PrimitiveMode primitive_mode) {
  if (wrapper == nullptr) {
    return absl::Status(absl::StatusCode::kInvalidArgument,
                        "Parameter 'wrapper' must be non-null.");
  }
  auto it = primitive_to_info_.find(GetStaticTypeIndex<Q>());
  if (it != primitive_to_info_.end()) {
    if (!it->second.HasSameType(*wrapper)) {
      return absl::Status(absl::StatusCode::kAlreadyExists,
                          "A wrapper named for this primitive already exists.");
    }
    if (it->second.primitive_mode() != primitive_mode) {
      return absl::Status(
          absl::StatusCode::kAlreadyExists,
          "A wrapper for this primitive with a different PrimitiveMode already "
          "exists.");
    }
    return absl::OkStatus();
  }

  primitive_to_info_.try_emplace(GetStaticTypeIndex<Q>(), std::move(wrapper),
                                 std::move(primitive_getter),
                                 std::move(primitive_getter_from_key),
                                 primitive_mode);

  return absl::OkStatus();
}

template <class P>
absl::StatusOr<const PrimitiveWrapper<P, P>*>
KeysetWrapperStore::GetPrimitiveWrapper() const {
  auto it = primitive_to_info_.find(GetStaticTypeIndex<P>());
  if (it == primitive_to_info_.end()) {
    return absl::Status(
        absl::StatusCode::kNotFound,
        absl::StrCat("No wrapper registered for type ",
                     GetStaticTypeIndex<P>().name()));
  }
  return it->second.template GetPrimitiveWrapper<P>();
}

template <class P>
absl::StatusOr<const KeysetWrapper<P>*> KeysetWrapperStore::Get() const {
  auto it = primitive_to_info_.find(GetStaticTypeIndex<P>());
  if (it == primitive_to_info_.end()) {
    return absl::Status(
        absl::StatusCode::kNotFound,
        absl::StrCat("No wrapper registered for type ",
                     GetStaticTypeIndex<P>().name()));
  }
  return it->second.template Get<P>();
}

template <class Q>
absl::StatusOr<PrimitiveMode> KeysetWrapperStore::GetPrimitiveMode() const {
  auto it = primitive_to_info_.find(GetStaticTypeIndex<Q>());
  if (it == primitive_to_info_.end()) {
    return absl::Status(absl::StatusCode::kNotFound,
                        absl::StrCat("No wrapper registered for type ",
                                     GetStaticTypeIndex<Q>().name()));
  }
  return it->second.primitive_mode();
}

inline absl::StatusOr<const UntypedKeysetWrapper*> KeysetWrapperStore::Get(
    TypeIndex type_index) const {
  auto it = primitive_to_info_.find(type_index);
  if (it == primitive_to_info_.end()) {
    return absl::Status(
        absl::StatusCode::kNotFound,
        absl::StrCat("No wrapper registered for type ", type_index.name()));
  }
  return it->second.GetUntyped();
}

}  // namespace internal
}  // namespace tink
}  // namespace crypto

#endif  // TINK_INTERNAL_KEYSET_WRAPPER_STORE_H_
