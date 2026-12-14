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
///////////////////////////////////////////////////////////////////////////////

#ifndef TINK_INTERNAL_KEY_TYPE_INFO_STORE_H_
#define TINK_INTERNAL_KEY_TYPE_INFO_STORE_H_

#include <atomic>
#include <initializer_list>
#include <memory>
#include <optional>
#include <string>
#include <utility>

#include "absl/container/flat_hash_map.h"
#include "absl/functional/any_invocable.h"
#include "absl/status/status.h"
#include "absl/status/statusor.h"
#include "absl/strings/str_cat.h"
#include "absl/strings/str_join.h"
#include "absl/strings/string_view.h"
#include "absl/types/optional.h"
#include "tink/core/key_manager_impl.h"
#include "tink/core/key_type_manager.h"
#include "tink/core/private_key_manager_impl.h"
#include "tink/core/private_key_type_manager.h"
#include "tink/core/template_util.h"
#include "tink/input_stream.h"
#include "tink/internal/fips_utils.h"
#include "tink/key_manager.h"
#include "tink/rtti.h"
#include "tink/util/errors.h"
#include "tink/util/status.h"
#include "tink/util/statusor.h"
#include "proto/tink.pb.h"

namespace crypto {
namespace tink {
namespace internal {

// Stores information about key types constructed from their KeyTypeManager or
// KeyManager. This is used by the Configuration and Registry classes.
//
// Once inserted, Info objects must remain valid for the lifetime of the
// KeyTypeInfoStore object, and the Info object's pointer stability is required.
// Elements in Info, which include the KeyTypeManager or KeyManager, must not
// be replaced.
//
// Example:
//  KeyTypeInfoStore store;
//  absl::Status status =
//      store.AddKeyTypeManager(absl::make_unique<AesGcmKeyManager>(), true);
//  absl::StatusOr<KeyTypeInfoStore::Info*> info =
//      store.Get(AesGcmKeyManager().get_key_type());
class KeyTypeInfoStore {
 public:
  KeyTypeInfoStore() = default;

  // Movable, but not copyable.
  KeyTypeInfoStore(KeyTypeInfoStore&& other) = default;
  KeyTypeInfoStore& operator=(KeyTypeInfoStore&& other) = default;

  // Information about a key type constructed from its KeyTypeManager or
  // KeyManager.
  class Info {
   public:
    // Takes ownership of `manager`. Queries RTTI via `KeyTypeManagerBase`
    // because `KeyTypeManager<...>` and unannotated subclasses do not declare
    // custom RTTI macros directly (see `key_manager_type_index_` below).
    template <typename KeyProto, typename KeyFormatProto,
              typename... Primitives>
    Info(KeyTypeManager<KeyProto, KeyFormatProto, List<Primitives...>>* manager,
         bool new_key_allowed)
        : key_manager_type_index_(GetTypeIndex<KeyTypeManagerBase>(*manager)),
          public_key_type_manager_type_index_(std::nullopt),
          new_key_allowed_(new_key_allowed),
          key_type_manager_(
              manager, &Delete<KeyTypeManager<KeyProto, KeyFormatProto,
                                              List<Primitives...>>>),
          internal_key_factory_(
              absl::make_unique<internal::KeyFactoryImpl<KeyTypeManager<
                  KeyProto, KeyFormatProto, List<Primitives...>>>>(manager)),
          key_factory_(internal_key_factory_.get()),
          key_deriver_(CreateDeriverFunctionFor(manager)) {
      // TODO(C++17): Replace with a fold expression.
      (void)std::initializer_list<int>{
          0, (primitive_to_manager_.emplace(
                  GetStaticTypeIndex<Primitives>(),
                  internal::MakeKeyManager<Primitives>(manager)),
              0)...};
    }

    // Takes ownership of `private_manager`, but not of `public_manager`, which
    // must only be alive for the duration of the constructor.
    template <typename PrivateKeyProto, typename KeyFormatProto,
              typename PublicKeyProto, typename PublicPrimitivesList,
              typename... PrivatePrimitives>
    Info(PrivateKeyTypeManager<PrivateKeyProto, KeyFormatProto, PublicKeyProto,
                               List<PrivatePrimitives...>>* private_manager,
         KeyTypeManager<PublicKeyProto, void, PublicPrimitivesList>*
             public_manager,
         bool new_key_allowed)
        : key_manager_type_index_(
              GetTypeIndex<KeyTypeManagerBase>(*private_manager)),
          public_key_type_manager_type_index_(
              GetTypeIndex<KeyTypeManagerBase>(*public_manager)),
          new_key_allowed_(new_key_allowed),
          key_type_manager_(
              private_manager,
              &Delete<PrivateKeyTypeManager<PrivateKeyProto, KeyFormatProto,
                                            PublicKeyProto,
                                            List<PrivatePrimitives...>>>),
          internal_key_factory_(
              absl::make_unique<internal::PrivateKeyFactoryImpl<
                  PrivateKeyProto, KeyFormatProto, PublicKeyProto,
                  List<PrivatePrimitives...>, PublicPrimitivesList>>(
                  private_manager, public_manager)),
          key_factory_(internal_key_factory_.get()),
          key_deriver_(CreateDeriverFunctionFor(private_manager)) {
      // TODO(C++17): Replace with a fold expression.
      (void)std::initializer_list<int>{
          0, (primitive_to_manager_.emplace(
                  GetStaticTypeIndex<PrivatePrimitives>(),
                  internal::MakePrivateKeyManager<PrivatePrimitives>(
                      private_manager, public_manager)),
              0)...};
    }

    // Takes ownership of `manager`. KeyManager is the legacy/internal version
    // of KeyTypeManager.
    template <typename P>
    Info(KeyManager<P>* manager, bool new_key_allowed)
        : key_manager_type_index_(GetTypeIndex(*manager)),
          public_key_type_manager_type_index_(std::nullopt),
          new_key_allowed_(new_key_allowed),
          key_type_manager_(nullptr, &NoopDelete),
          internal_key_factory_(nullptr),
          key_factory_(&manager->get_key_factory()) {
      primitive_to_manager_.emplace(GetStaticTypeIndex<P>(),
                                    absl::WrapUnique(manager));
    }

    template <typename P>
    absl::StatusOr<std::unique_ptr<P>> GetPrimitive(
        const google::crypto::tink::KeyData& key_data) const {
      absl::StatusOr<const KeyManager<P>*> key_manager =
          get_key_manager<P>(key_data.type_url());
      if (!key_manager.ok()) {
        return key_manager.status();
      }
      return (*key_manager)->GetPrimitive(key_data);
    }

    template <typename P>
    absl::StatusOr<const KeyManager<P>*> get_key_manager(
        absl::string_view requested_type_url) const {
      auto it = primitive_to_manager_.find(GetStaticTypeIndex<P>());
      if (it == primitive_to_manager_.end()) {
        return absl::Status(
            absl::StatusCode::kInvalidArgument,
            absl::StrCat(
                "Primitive type ", GetStaticTypeIndex<P>().name(),
                " not among supported primitives ",
                absl::StrJoin(
                    primitive_to_manager_.begin(), primitive_to_manager_.end(),
                    ", ",
                    [](std::string* out,
                       const std::pair<const TypeIndex,
                                       std::unique_ptr<KeyManagerBase>>& kv) {
                      absl::StrAppend(out, kv.first.name());
                    }),
                " for type URL ", requested_type_url));
      }
      return static_cast<const KeyManager<P>*>(it->second.get());
    }

    const TypeIndex& key_manager_type_index() const {
      return key_manager_type_index_;
    }

    const absl::optional<TypeIndex>& public_key_type_manager_type_index()
        const {
      return public_key_type_manager_type_index_;
    }

    bool new_key_allowed() const { return new_key_allowed_.load(); }

    void set_new_key_allowed(bool b) { new_key_allowed_.store(b); }

    const KeyFactory& key_factory() const { return *key_factory_; }

    const absl::AnyInvocable<absl::StatusOr<google::crypto::tink::KeyData>(
        absl::string_view, InputStream*) const>&
    key_deriver() const {
      return key_deriver_;
    }

   private:
    template <typename T>
    static void Delete(void* p) {
      delete static_cast<T*>(p);
    }

    static void NoopDelete(void*) {}

    // Dynamic TypeIndex of the KeyManager or KeyTypeManager for this key type.
    // Under TINK_USE_CUSTOM_RTTI, KeyTypeManager instances are queried via
    // GetTypeIndex<KeyTypeManagerBase>(*manager) because KeyTypeManager<...>
    // and unannotated concrete subclasses do not declare RTTI macros directly
    // (GetTypeIndex requires the static argument type itself to be annotated).
    // Unannotated subclasses therefore report KeyTypeManagerBase's TypeIndex;
    // this is safe because these indices only check duplicate-registration
    // compatibility (never casts), and Add() never overwrites an existing Info.
    TypeIndex key_manager_type_index_;
    // Dynamic type_index of the public KeyTypeManager for this key type when
    // inserted into the registry via RegisterAsymmetricKeyManagers. Otherwise,
    // nullopt.
    absl::optional<TypeIndex> public_key_type_manager_type_index_;
    // Whether the key manager allows the creation of new keys.
    std::atomic<bool> new_key_allowed_;

    // Map from primitive type_index to KeyManager.
    absl::flat_hash_map<TypeIndex, std::unique_ptr<KeyManagerBase>>
        primitive_to_manager_;
    // Key type manager. Equals nullptr if Info was constructed from a
    // KeyManager.
    std::unique_ptr<void, void (*)(void*)> key_type_manager_;

    // Key factory. Equals nullptr if Info was constructed from a KeyManager.
    std::unique_ptr<const KeyFactory> internal_key_factory_;
    // Unowned version of `internal_key_factory_` if Info was constructed from a
    // KeyTypeManager. Key factory belonging to the KeyManager if Info was
    // constructed from a KeyManager.
    const KeyFactory* key_factory_;

    // Derives a key if Info was constructed from a KeyTypeManager with a
    // non-void KeyFormat type. Else, this function is empty and casting to a
    // bool returns false.
    absl::AnyInvocable<absl::StatusOr<google::crypto::tink::KeyData>(
        absl::string_view, InputStream*) const>
        key_deriver_;
  };

  // Adds a crypto::tink::KeyTypeManager to KeyTypeInfoStore. `new_key_allowed`
  // indicates whether `manager` may create new keys.
  template <class KeyTypeManager>
  absl::Status AddKeyTypeManager(std::unique_ptr<KeyTypeManager> manager,
                                 bool new_key_allowed);

  // Adds a pair of crypto::tink::PrivateKeyTypeManager and
  // crypto::tink::KeyTypeManager to KeyTypeInfoStore. `new_key_allowed`
  // indicates whether `private_manager` may create new keys.
  template <class PrivateKeyTypeManager, class PublicKeyTypeManager>
  absl::Status AddAsymmetricKeyTypeManagers(
      std::unique_ptr<PrivateKeyTypeManager> private_manager,
      std::unique_ptr<PublicKeyTypeManager> public_manager,
      bool new_key_allowed);

  // Adds a crypto::tink::KeyManager to KeyTypeInfoStore. `new_key_allowed`
  // indicates whether `manager` may create new keys. KeyManager is the
  // legacy/internal version of KeyTypeManager.
  template <class P>
  absl::Status AddKeyManager(std::unique_ptr<KeyManager<P>> manager,
                             bool new_key_allowed);

  // Gets Info associated with `type_url`, returning `nullptr` if no manager is
  // registered for `type_url`.
  Info* TryGet(absl::string_view type_url) const;

  // Gets Info associated with `type_url`, returning either a valid, non-null
  // Info or an error.
  absl::StatusOr<Info*> Get(absl::string_view type_url) const;

  bool IsEmpty() const { return type_url_to_info_.empty(); }

 private:
  // Whether a key manager with `type_url` and `key_manager_type_index` can be
  // inserted.
  absl::Status IsInsertable(absl::string_view type_url,
                            const TypeIndex& key_manager_type_index,
                            bool new_key_allowed) const;

  void Add(std::string type_url, std::unique_ptr<Info> info,
           bool new_key_allowed) {
    auto it = type_url_to_info_.find(type_url);
    if (it != type_url_to_info_.end()) {
      it->second->set_new_key_allowed(new_key_allowed);
    } else {
      type_url_to_info_.insert({type_url, std::move(info)});
    }
  }

  // Map from the type_url to Info.
  // Elements in Info must not be replaced, and pointer stability is required
  // for `Get()`.
  absl::flat_hash_map<std::string, std::unique_ptr<Info>> type_url_to_info_;
};

template <class P>
absl::Status KeyTypeInfoStore::AddKeyManager(
    std::unique_ptr<KeyManager<P>> manager, bool new_key_allowed) {
  std::string type_url = manager->get_key_type();
  if (!manager->DoesSupport(type_url)) {
    return ToStatusF(absl::StatusCode::kInvalidArgument,
                     "The manager does not support type '%s'.", type_url);
  }

  absl::Status status =
      IsInsertable(type_url, GetTypeIndex(*manager), new_key_allowed);
  if (!status.ok()) {
    return status;
  }

  auto info = absl::make_unique<Info>(manager.release(), new_key_allowed);
  Add(type_url, std::move(info), new_key_allowed);
  return absl::OkStatus();
}

template <class KeyTypeManager>
absl::Status KeyTypeInfoStore::AddKeyTypeManager(
    std::unique_ptr<KeyTypeManager> manager, bool new_key_allowed) {
  // Query via KeyTypeManagerBase so unannotated KeyTypeManager subclasses
  // compile under TINK_USE_CUSTOM_RTTI; see Info::key_manager_type_index_.
  const TypeIndex manager_type_index =
      GetTypeIndex<KeyTypeManagerBase>(*manager);
  // Check FIPS status.
  internal::FipsCompatibility fips_compatible = manager->FipsStatus();
  auto fips_status = internal::ChecksFipsCompatibility(fips_compatible);
  if (!fips_status.ok()) {
    return absl::Status(
        absl::StatusCode::kInternal,
        absl::StrCat("Failed registering the key manager for ",
                     manager_type_index.name(),
                     " as it is not FIPS compatible: ", fips_status.message()));
  }

  std::string type_url = manager->get_key_type();
  absl::Status status =
      IsInsertable(type_url, manager_type_index, new_key_allowed);
  if (!status.ok()) {
    return status;
  }

  auto info = absl::make_unique<Info>(manager.release(), new_key_allowed);
  Add(type_url, std::move(info), new_key_allowed);
  return absl::OkStatus();
}

template <class PrivateKeyTypeManager, class PublicKeyTypeManager>
absl::Status KeyTypeInfoStore::AddAsymmetricKeyTypeManagers(
    std::unique_ptr<PrivateKeyTypeManager> private_manager,
    std::unique_ptr<PublicKeyTypeManager> public_manager,
    bool new_key_allowed) {
  std::string private_type_url = private_manager->get_key_type();
  std::string public_type_url = public_manager->get_key_type();
  if (private_type_url == public_type_url) {
    return absl::Status(
        absl::StatusCode::kInvalidArgument,
        "Passed in key managers must have different get_key_type() results.");
  }

  // Query via KeyTypeManagerBase so unannotated KeyTypeManager subclasses
  // compile under TINK_USE_CUSTOM_RTTI; see Info::key_manager_type_index_.
  const TypeIndex private_type_index =
      GetTypeIndex<KeyTypeManagerBase>(*private_manager);
  const TypeIndex public_type_index =
      GetTypeIndex<KeyTypeManagerBase>(*public_manager);

  // Check FIPS status.
  auto private_fips_status =
      internal::ChecksFipsCompatibility(private_manager->FipsStatus());
  if (!private_fips_status.ok()) {
    return absl::Status(
        absl::StatusCode::kInternal,
        absl::StrCat("Failed registering the key manager for ",
                     private_type_index.name(),
                     " as it is not FIPS compatible: ",
                     private_fips_status.message()));
  }
  auto public_fips_status =
      internal::ChecksFipsCompatibility(public_manager->FipsStatus());
  if (!public_fips_status.ok()) {
    return absl::Status(
        absl::StatusCode::kInternal,
        absl::StrCat("Failed registering the key manager for ",
                     public_type_index.name(),
                     " as it is not FIPS compatible: ",
                     public_fips_status.message()));
  }

  absl::Status private_status =
      IsInsertable(private_type_url, private_type_index, new_key_allowed);
  if (!private_status.ok()) {
    return private_status;
  }
  absl::Status public_status =
      IsInsertable(public_type_url, public_type_index, new_key_allowed);
  if (!public_status.ok()) {
    return public_status;
  }

  absl::StatusOr<KeyTypeInfoStore::Info*> private_found = Get(private_type_url);
  absl::StatusOr<const KeyTypeInfoStore::Info*> public_found =
      Get(public_type_url);

  // Only one of the private and public key type managers is found.
  if (private_found.ok() && !public_found.ok()) {
    return absl::Status(
        absl::StatusCode::kInvalidArgument,
        absl::StrCat(
            "Private key manager corresponding to ", private_type_index.name(),
            " was previously registered, but key manager corresponding to ",
            public_type_index.name(),
            " was not, so it's impossible to register them jointly"));
  }
  if (!private_found.ok() && public_found.ok()) {
    return absl::Status(
        absl::StatusCode::kInvalidArgument,
        absl::StrCat("Key manager corresponding to ", public_type_index.name(),
                     " was previously registered, but private key manager "
                     "corresponding to ",
                     private_type_index.name(),
                     " was not, so it's impossible to register them jointly"));
  }

  // Both private and public key type managers are found.
  if (private_found.ok() && public_found.ok()) {
    if (!(*private_found)->public_key_type_manager_type_index().has_value()) {
      return absl::Status(
          absl::StatusCode::kInvalidArgument,
          absl::StrCat("private key manager corresponding to ",
                       private_type_index.name(),
                       " is already registered without public key manager, "
                       "cannot be re-registered with public key manager. "));
    }
    if ((*private_found)->public_key_type_manager_type_index() !=
        public_type_index) {
      return absl::Status(
          absl::StatusCode::kInvalidArgument,
          absl::StrCat(
              "private key manager corresponding to ",
              private_type_index.name(), " is already registered with ",
              (*private_found)->public_key_type_manager_type_index()->name(),
              ", cannot be re-registered with ", public_type_index.name()));
    }
    // Since `private_manager` passed the `IsInsertable` check above, the
    // `set_new_key_allowed` operation is permissible.
    (*private_found)->set_new_key_allowed(new_key_allowed);
    return absl::OkStatus();
  }

  // Both private and public key type managers were not found.
  auto private_info = absl::make_unique<Info>(
      private_manager.release(), public_manager.get(), new_key_allowed);
  Add(private_type_url, std::move(private_info), new_key_allowed);
  // TODO(b/265705174): Store public key type managers in an asymmetric pair
  // with new_key_allowed = false.
  auto public_info =
      absl::make_unique<Info>(public_manager.release(), new_key_allowed);
  Add(public_type_url, std::move(public_info), new_key_allowed);

  return absl::OkStatus();
}

}  // namespace internal
}  // namespace tink
}  // namespace crypto

#endif  // TINK_INTERNAL_KEY_TYPE_INFO_STORE_H_
