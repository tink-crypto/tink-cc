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
////////////////////////////////////////////////////////////////////////////////

#ifndef TINK_KEYSET_HANDLE_H_
#define TINK_KEYSET_HANDLE_H_

#include <cstdint>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <type_traits>
#include <typeindex>
#include <typeinfo>
#include <utility>
#include <vector>

#include "absl/base/macros.h"
#include "absl/base/nullability.h"
#include "absl/container/flat_hash_map.h"
#include "absl/memory/memory.h"
#include "absl/status/status.h"
#include "absl/status/statusor.h"
#include "absl/strings/str_cat.h"
#include "absl/strings/string_view.h"
#include "absl/types/optional.h"
#include "tink/aead.h"
#include "tink/annotations.h"
#include "tink/config/global_registry.h"
#include "tink/configuration.h"
#include "tink/internal/key_info.h"
#include "tink/internal/keyset_handle_builder_entry.h"
#include "tink/internal/legacy_annotations.h"
#include "tink/key.h"
#include "tink/key_gen_configuration.h"
#include "tink/key_status.h"
#include "tink/keyset_reader.h"
#include "tink/keyset_writer.h"
#include "tink/legacy_get_keyset_info.h"
#include "tink/parameters.h"
#include "tink/rtti.h"
#include "tink/secret_key_access_token.h"
#include "tink/util/secret_proto.h"
#include "proto/tink.pb.h"

namespace crypto {
namespace tink {

namespace internal {
class KeysetHandleAccess;
}  // namespace internal

// KeysetHandle provides abstracted access to Keysets, to limit
// the exposure of actual protocol buffers that hold sensitive
// key material.
//
// KeysetHandle is thread-safe (can be shared between threads and used
// concurrently) and promises to remain so.
class KeysetHandle {
 public:
  // Represents a single entry in a `KeysetHandle`. Some current behavior will
  // be changed in the future.
  class Entry {
   public:
    // May return an internal class in case there is no implementation of the
    // corresponding key class yet.
    std::shared_ptr<const Key> GetKey() const { return key_; }

    // Status indicates whether or not a key should still be used.
    KeyStatus GetStatus() const { return status_; }

    // ID should be unique (though currently Tink still accepts keysets with
    // repeated IDs).
    int32_t GetId() const { return id_; }

    // Should return true for exactly one entry (though currently Tink still
    // accepts keysets which have no entry marked as primary).
    bool IsPrimary() const { return is_primary_; }

    // Returns true if all `Entry` object fields have identical values.
    // Otherwise, returns false.
    bool operator==(const Entry& other) const;
    bool operator!=(const Entry& other) const { return !(*this == other); }

   private:
    friend class KeysetHandle;
    friend class KeysetHandleBuilder;

    Entry(std::shared_ptr<const Key> key, KeyStatus status, int32_t id,
          bool is_primary)
        : key_(std::move(key)),
          status_(status),
          id_(id),
          is_primary_(is_primary) {}

    std::shared_ptr<const Key> key_;
    KeyStatus status_;
    int32_t id_;
    bool is_primary_;
  };

  KeysetHandle() = default;
  KeysetHandle(const KeysetHandle& other)
      : keyset_(other.keyset_), entries_(other.entries_) {
    for (const auto& pair : other.annotations_) {
      annotations_[pair.first] =
          std::unique_ptr<Annotations>(pair.second->Clone());
    }
  }
  KeysetHandle(KeysetHandle&&) = default;
  KeysetHandle& operator=(const KeysetHandle& other) {
    if (this == &other) {
      return *this;
    }
    keyset_ = other.keyset_;
    entries_ = other.entries_;
    annotations_.clear();
    for (const auto& pair : other.annotations_) {
      annotations_[pair.first] =
          std::unique_ptr<Annotations>(pair.second->Clone());
    }
    return *this;
  }
  KeysetHandle& operator=(KeysetHandle&&) = default;

  // Returns the number of entries in this keyset.
  int size() const { return keyset_->key_size(); }
  // Validates single `KeysetHandle::Entry` at `index` by making sure that the
  // key entry's type URL is printable and that it has a valid key status.
  absl::Status ValidateAt(int index) const;
  // Validates each individual `KeysetHandle::Entry` in keyset handle by calling
  // `ValidateAt()`.  Also, checks that there is a single enabled primary key.
  absl::Status Validate() const;
  // Returns entry for primary key in this keyset. Crashes if `Validate()`
  // does not return an OK status.  Call `Validate()` prior to calling this
  // method to avoid potentially crashing your program.
  Entry GetPrimary() const;
  // Returns the `KeysetHandle::Entry` at `index`.  Crashes if
  // `ValidateAt(index)` does not return an OK status.  Call `ValidateAt(index)`
  // prior to calling this method to avoid potentially crashing your program.
  Entry operator[](int index) const;

  // Creates a KeysetHandle from an encrypted keyset obtained via `reader`
  // using `master_key_aead` to decrypt the keyset, with monitoring annotations
  // `monitoring_annotations`; by default, `monitoring_annotations` is empty.
  static absl::StatusOr<std::unique_ptr<KeysetHandle>> Read(
      std::unique_ptr<KeysetReader> reader, const Aead& master_key_aead,
      absl::flat_hash_map<std::string, std::string> monitoring_annotations =
          {});

  // Creates a KeysetHandle from an encrypted keyset obtained via `reader`
  // using `master_key_aead` to decrypt the keyset, expecting `associated_data`.
  // The keyset is annotated for monitoring with `monitoring_annotations`; by
  // default, `monitoring_annotations` is empty.
  static absl::StatusOr<std::unique_ptr<KeysetHandle>> ReadWithAssociatedData(
      std::unique_ptr<KeysetReader> reader, const Aead& master_key_aead,
      absl::string_view associated_data,
      absl::flat_hash_map<std::string, std::string> monitoring_annotations =
          {});

  // Creates a KeysetHandle from a serialized keyset `serialized_keyset` which
  // contains no secret key material, and annotates it with
  // `monitoring_annotations` for monitoring; by default,
  // `monitoring_annotations` is empty. This can be used to load public keysets
  // or envelope encryption keysets.
  static absl::StatusOr<std::unique_ptr<KeysetHandle>> ReadNoSecret(
      absl::string_view serialized_keyset,
      absl::flat_hash_map<std::string, std::string> monitoring_annotations =
          {});

  // Returns a KeysetHandle containing one new key generated according to
  // `key_template` using `config`. When specified, the keyset is annotated
  // for monitoring with `monitoring_annotations`.
  //
  // `config` is the corresponding :key_gen_config_v0 for your primitive. For
  // example, use //tink/aead:key_gen_config_v0 for AEAD. If a single
  // GenerateNew call handles multiple primitives, use
  // //tink//config:key_gen_v0.
  static absl::StatusOr<std::unique_ptr<KeysetHandle>> GenerateNew(
      const google::crypto::tink::KeyTemplate& key_template,
      const crypto::tink::KeyGenConfiguration& config,
      absl::flat_hash_map<std::string, std::string> monitoring_annotations);
  static absl::StatusOr<std::unique_ptr<KeysetHandle>> GenerateNew(
      const google::crypto::tink::KeyTemplate& key_template,
      const crypto::tink::KeyGenConfiguration& config);

  // Returns a KeysetHandle containing one new key generated according to
  // `parameters` using `config`. When specified, the keyset is annotated
  // for monitoring with `monitoring_annotations`.
  //
  // This will only work for key types, whose key creation functions have been
  // added to `config` using
  // `crypto::tink::internal::KeyGenConfigurationImpl::AddKeyCreator`. Note that
  // `AddKeyCreator` function is currently restricted.
  template <typename P>
  static absl::StatusOr<std::unique_ptr<KeysetHandle>>
  GenerateNewFromParameters(
      const P& parameters, const crypto::tink::KeyGenConfiguration& config,
      absl::flat_hash_map<std::string, std::string> monitoring_annotations);

  template <typename P>
  static absl::StatusOr<std::unique_ptr<KeysetHandle>>
  GenerateNewFromParameters(const P& parameters,
                            const crypto::tink::KeyGenConfiguration& config);


  // Encrypts the underlying keyset with the provided `master_key_aead`
  // and writes the resulting EncryptedKeyset to the given `writer`,
  // which must be non-null.
  absl::Status Write(KeysetWriter* writer, const Aead& master_key_aead) const;

  // Encrypts the underlying keyset with the provided `master_key_aead`, using
  // `associated_data`. and writes the resulting EncryptedKeyset to the given
  // `writer`, which must be non-null.
  absl::Status WriteWithAssociatedData(KeysetWriter* writer,
                                       const Aead& master_key_aead,
                                       absl::string_view associated_data) const;

  // Returns KeysetInfo, a "safe" Keyset that doesn't contain any actual
  // key material, thus can be used for logging or monitoring.
  [[deprecated("Use LegacyGetKeysetInfo() instead")]] ABSL_REFACTOR_INLINE
      google::crypto::tink::KeysetInfo
      GetKeysetInfo() const {
    return LegacyGetKeysetInfo(*this);
  }

  // Writes the underlying keyset to `writer` only if the keyset does not
  // contain any secret key material.
  // This can be used to persist public keysets or envelope encryption keysets.
  // Users that need to persist cleartext keysets can use
  // `CleartextKeysetHandle`.
  absl::Status WriteNoSecret(KeysetWriter* writer) const;

  // Returns a new KeysetHandle containing public keys corresponding to the
  // private keys in this handle. For non-global configs, relies on `PrivateKey`
  // entries or proto serializations registered in `config`. Returns an error if
  // this handle contains keys that are not private keys.
  absl::StatusOr<std::unique_ptr<KeysetHandle>> GetPublicKeysetHandle(
      const KeyGenConfiguration& config) const;

  // Creates a wrapped primitive using this keyset handle and config, which
  // stores necessary primitive wrappers and key type managers.
  //
  // `config` is the corresponding :config_v0 for your primitive. For example,
  // use //tink/aead:config_v0 for AEAD. If a single GenerateNew call handles
  // multiple primitives, use //tink//config:v0.
  template <class P>
  absl::StatusOr<std::unique_ptr<P>> GetPrimitive(
      const Configuration& config) const;


  // Returns the annotations of this keyset handle or `NOT_FOUND` if no
  // annotations of type `T` are present.
  template <typename T>
  absl::StatusOr<const T&> GetAnnotations() const {
    auto it = annotations_.find(GetStaticTypeIndex<T>());
    if (it == annotations_.end()) {
      return absl::NotFoundError("Annotations not found.");
    }
    return static_cast<const T&>(*(it->second));
  }

 private:
  // Gives Tink-internal code outside of this target access to private members.
  friend class internal::KeysetHandleAccess;

  // These are part of the same target, so they can't use
  // `internal::KeysetHandleAccess`, which depends on this target.
  //
  // LegacyGetKeysetInfo() needs access to get_keyset().
  friend google::crypto::tink::KeysetInfo LegacyGetKeysetInfo(
      const KeysetHandle& keyset_handle);
  // KeysetHandleBuilder::Build() needs access to KeysetHandle(Keyset).
  friend class KeysetHandleBuilder;

  // Helper for `GetPrimitive<P>(config)` that performs type-erased primitive
  // resolution and wrapping. Returns an untyped pointer to the created
  // primitive corresponding to `type_index`. The caller takes ownership of the
  // returned object.
  absl::StatusOr<void*> GetPrimitiveVoid(const Configuration& config,
                                         TypeIndex type_index) const;

  // Creates a handle that contains the given keyset.
  explicit KeysetHandle(util::SecretProto<google::crypto::tink::Keyset> keyset)
      : keyset_(std::move(keyset)) {}
  // Creates a handle that contains the given `keyset` and `entries`.
  KeysetHandle(util::SecretProto<google::crypto::tink::Keyset> keyset,
               std::vector<std::shared_ptr<const Entry>> entries)
      : keyset_(std::move(keyset)), entries_(std::move(entries)) {}
  // Creates a handle that contains the given `keyset` and
  // `annotations`.
  KeysetHandle(
      util::SecretProto<google::crypto::tink::Keyset> keyset,
      absl::flat_hash_map<TypeIndex, std::unique_ptr<Annotations>> annotations)
      : keyset_(std::move(keyset)), annotations_(std::move(annotations)) {}
  // Creates a handle that contains the given `keyset`, `entries`, and
  // `annotations`.
  KeysetHandle(
      util::SecretProto<google::crypto::tink::Keyset> keyset,
      std::vector<std::shared_ptr<const Entry>> entries,
      absl::flat_hash_map<TypeIndex, std::unique_ptr<Annotations>> annotations)
      : keyset_(std::move(keyset)),
        entries_(std::move(entries)),
        annotations_(std::move(annotations)) {}

  const absl::flat_hash_map<std::string, std::string>& GetLegacyAnnotations()
      const;

  // Generates a key from `key_template` and adds it `keyset`.
  static absl::StatusOr<uint32_t> AddToKeyset(
      const google::crypto::tink::KeyTemplate& key_template, bool as_primary,
      const crypto::tink::KeyGenConfiguration& config,
      google::crypto::tink::Keyset* keyset);

  // Creates list of KeysetHandle::Entry entries derived from `keyset` in order.
  static absl::StatusOr<std::vector<std::shared_ptr<const Entry>>>
  GetEntriesFromKeyset(const google::crypto::tink::Keyset& keyset);

  // Creates list of KeysetHandle::Entry entries derived from `keyset` in order,
  // using `config`'s `SerializationRegistry` before falling back to the global
  // serialization registry.
  static absl::StatusOr<std::vector<std::shared_ptr<const Entry>>>
  GetEntriesFromKeyset(const google::crypto::tink::Keyset& keyset,
                       const crypto::tink::KeyGenConfiguration& config);

  // Creates KeysetHandle::Entry for `key`, which will be set to primary if
  // its key id equals `primary_key_id`.
  static absl::StatusOr<Entry> CreateEntry(
      const google::crypto::tink::Keyset::Key& key, uint32_t primary_key_id);

  // Creates KeysetHandle::Entry for `key`, using `config`'s
  // `SerializationRegistry` before falling back to the global serialization
  // registry.
  static absl::StatusOr<Entry> CreateEntry(
      const google::crypto::tink::Keyset::Key& key, uint32_t primary_key_id,
      const crypto::tink::KeyGenConfiguration& config);

  // Generates a key from `key_template` and adds it to the keyset handle.
  absl::StatusOr<uint32_t> AddKey(
      const google::crypto::tink::KeyTemplate& key_template, bool as_primary,
      const crypto::tink::KeyGenConfiguration& config);

  // Returns keyset held by this handle.
  const google::crypto::tink::Keyset& get_keyset() const { return *keyset_; }


  // Creates KeysetHandle::Entry from `keyset_` at `index`.
  Entry CreateEntryAt(int index) const;

  util::SecretProto<google::crypto::tink::Keyset> keyset_;
  // If this keyset handle has been created with a constructor that does not
  // accept an entries argument, then `entries` will be empty and operator[]
  // will fall back to creating the key entry on demand from `keyset_`.
  //
  // If `entries_` is not empty, then it should contain exactly one key entry
  // for each key proto in `keyset_`.
  std::vector<std::shared_ptr<const Entry>> entries_;
  absl::flat_hash_map<TypeIndex, /*absl_nonnull - not yet supported*/ std::unique_ptr<Annotations>>
      annotations_;
};

// Creates new `KeysetHandle` objects.
class KeysetHandleBuilder {
 public:
  // Movable, but not copyable.
  KeysetHandleBuilder(KeysetHandleBuilder&& other) = default;
  KeysetHandleBuilder& operator=(KeysetHandleBuilder&& other) = default;
  KeysetHandleBuilder(const KeysetHandleBuilder& other) = delete;
  KeysetHandleBuilder& operator=(const KeysetHandleBuilder& other) = delete;

  // Creates initially empty keyset handle builder.
  KeysetHandleBuilder() = default;
  // Creates keyset handle builder by initially moving keys from `handle`.
  explicit KeysetHandleBuilder(const KeysetHandle& handle);

  // Represents a single entry in a `KeysetHandleBuilder`.
  class Entry {
   public:
    // Movable, but not copyable.
    Entry(Entry&& other) = default;
    Entry& operator=(Entry&& other) = default;
    Entry(const Entry& other) = delete;
    Entry& operator=(const Entry& other) = delete;

    // Creates new KeysetHandleBuilder::Entry from a given `key`. Also, sets
    // key `status` and whether or not the key `is_primary`.
    static Entry CreateFromKey(std::shared_ptr<const Key> key, KeyStatus status,
                               bool is_primary);

    template <typename CopyableKey>
    static Entry CreateFromCopyableKey(CopyableKey key, KeyStatus status,
                                       bool is_primary) {
      auto copyable_key = absl::make_unique<CopyableKey>(std::move(key));
      return CreateFromKey(std::move(copyable_key), status, is_primary);
    }

    // Creates new KeysetHandleBuilder::Entry from given `parameters`. Also,
    // sets key `status` and whether or not the key `is_primary`. If `id`
    // does not have a value, then the key will be assigned a random id.
    static Entry CreateFromParams(std::shared_ptr<const Parameters> parameters,
                                  KeyStatus status, bool is_primary,
                                  absl::optional<int> id = std::nullopt);

    template <typename CopyableParameters>
    static Entry CreateFromCopyableParams(
        CopyableParameters parameters, KeyStatus status, bool is_primary,
        absl::optional<int> id = std::nullopt) {
      auto copyable_params =
          absl::make_unique<CopyableParameters>(std::move(parameters));
      return CreateFromParams(std::move(copyable_params), status, is_primary,
                              id);
    }

    // Sets the key status of this entry.
    void SetStatus(KeyStatus status) { entry_->SetStatus(status); }
    // Returns key status of this entry.
    KeyStatus GetStatus() const { return entry_->GetStatus(); }

    // Assigns a fixed id when this keyset is built.
    void SetFixedId(int32_t id) { entry_->SetFixedId(id); }
    // Assigns an unused random id when this keyset is built.
    void SetRandomId() { entry_->SetRandomId(); }

    // Sets this entry as the primary key.
    void SetPrimary() { entry_->SetPrimary(); }
    // Unsets this entry as the primary key.
    void UnsetPrimary() { entry_->UnsetPrimary(); }
    // Returns whether or not this entry has been marked as a primary.
    bool IsPrimary() const { return entry_->IsPrimary(); }

   private:
    friend class KeysetHandleBuilder;

    explicit Entry(std::unique_ptr<internal::KeysetHandleBuilderEntry> entry)
        : entry_(std::move(entry)) {}

    // Returns whether or not this entry has a randomly assigned id.
    bool HasRandomId() {
      return entry_->GetKeyIdStrategyEnum() ==
             internal::KeyIdStrategyEnum::kRandomId;
    }

    internal::KeyIdStrategy GetKeyIdStrategy() {
      return entry_->GetKeyIdStrategy();
    }

    absl::StatusOr<
        crypto::tink::util::SecretProto<google::crypto::tink::Keyset::Key>>
    CreateKeysetKey(int32_t id, const KeyGenConfiguration& config) {
      return entry_->CreateKeysetKey(id, config);
    }

    std::unique_ptr<internal::KeysetHandleBuilderEntry> entry_;
    bool added_to_builder_ = false;
  };

  // Adds an `entry` to the keyset builder. Crashes if `entry` has already been
  // added to a keyset handle builder.
  KeysetHandleBuilder& AddEntry(KeysetHandleBuilder::Entry entry);
  // Removes an entry at `index` from keyset builder.
  KeysetHandleBuilder& RemoveEntry(int index);

  // Returns the number of Entry objects in this keyset builder.
  int size() const { return entries_.size(); }

  // Returns entry from keyset builder at `index`.
  KeysetHandleBuilder::Entry& operator[](int index) { return entries_[index]; }

  // Adds the given annotations to be included in the built keyset handle.
  // `T` must be a subclass of `Annotations`.
  // `annotations` must not be null, and annotations for a given type can only
  // be added once. Otherwise, the next call to `Build` will return an error.
  template <typename T>
  KeysetHandleBuilder& AddAnnotations(std::unique_ptr<T> annotations) {
    static_assert(std::is_convertible_v<T*, Annotations*>,
                  "T must be a subclass of Annotations.");
    static_assert(!std::is_same_v<T, Annotations>,
                  "T must be a subclass of Annotations.");

    if (annotations == nullptr) {
      annotations_status_ =
          absl::InvalidArgumentError("Annotations cannot be null.");
    } else if (annotations_.contains(GetStaticTypeIndex<T>())) {
      annotations_status_ = absl::InvalidArgumentError(
          absl::StrCat("Annotations for type ", GetStaticTypeIndex<T>().name(),
                       " have already been added."));
    } else {
      annotations_[GetStaticTypeIndex<T>()] = std::move(annotations);
    }

    return *this;
  }

  // Creates a new `KeysetHandle` object.
  //
  // Note: Since KeysetHandleBuilder::Entry objects might have randomly
  // generated IDs, Build() can only be called once on a single
  // KeysetHandleBuilder object.  Otherwise, the KeysetHandleBuilder::Entry
  // IDs would randomly change for each call to Build(), which would result
  // in incompatible keysets.
  absl::StatusOr<KeysetHandle> Build() {
    return Build(KeyGenConfigGlobalRegistry());
  }

  // Does the same as Build() but also takes a `KeyGenConfiguration` object
  // which is used to generate keys instead of relying on the global registry.
  //
  // Falls back to the global registry if the `config` does not provide the
  // functionality to create the required key type.
  absl::StatusOr<KeysetHandle> Build(const KeyGenConfiguration& config);

 private:
  // Select the next key id based on the given strategy.
  absl::StatusOr<int32_t> NextIdFromKeyIdStrategy(
      internal::KeyIdStrategy strategy, const std::set<int32_t>& ids_so_far);

  // Unset primary flag on all entries.
  void ClearPrimary();

  // Verify that entries with fixed IDs do not follow entries with random IDs.
  absl::Status CheckIdAssignments();

  std::vector<KeysetHandleBuilder::Entry> entries_;
  absl::flat_hash_map<TypeIndex, std::unique_ptr<Annotations>> annotations_;
  absl::Status annotations_status_ = absl::OkStatus();
  bool build_called_ = false;
};

///////////////////////////////////////////////////////////////////////////////
// Implementation details of templated methods.

template <class P>
absl::StatusOr<std::unique_ptr<P>> KeysetHandle::GetPrimitive(
    const Configuration& config) const {
  absl::StatusOr<void*> primitive =
      GetPrimitiveVoid(config, GetStaticTypeIndex<P>());
  if (!primitive.ok()) {
    return primitive.status();
  }
  return std::unique_ptr<P>(static_cast<P*>(*primitive));
}

// Returns a KeysetHandle containing one new key generated according to
// `parameters` using `config`. When specified, the keyset is annotated
// for monitoring with `monitoring_annotations`.
//
// This will only work for key types, whose key creation functions have been
// added to `config` using `AddKeyCreator`.
template <typename P>
absl::StatusOr<std::unique_ptr<KeysetHandle>>
KeysetHandle::GenerateNewFromParameters(
    const P& parameters, const crypto::tink::KeyGenConfiguration& config,
    absl::flat_hash_map<std::string, std::string> monitoring_annotations) {
  // Check that `parameters` is a valid type.
  static_assert(std::is_base_of_v<Parameters, P>, "");

  KeysetHandleBuilder::Entry entry =
      KeysetHandleBuilder::Entry::CreateFromParams(parameters.Clone(),
                                                   KeyStatus::kEnabled,
                                                   /*is_primary=*/true,
                                                   /*id=*/std::nullopt);
  KeysetHandleBuilder builder;
  builder.AddEntry(std::move(entry));
  if (!monitoring_annotations.empty()) {
    builder.AddAnnotations(std::make_unique<internal::LegacyAnnotations>(
        std::move(monitoring_annotations)));
  }
  absl::StatusOr<KeysetHandle> handle = builder.Build(config);
  if (!handle.ok()) {
    return handle.status();
  }
  return std::make_unique<KeysetHandle>(std::move(*handle));
}

template <typename P>
absl::StatusOr<std::unique_ptr<KeysetHandle>>
KeysetHandle::GenerateNewFromParameters(
    const P& parameters, const crypto::tink::KeyGenConfiguration& config) {
  return GenerateNewFromParameters(parameters, config,
                                   /*monitoring_annotations=*/{});
}

}  // namespace tink
}  // namespace crypto

#endif  // TINK_KEYSET_HANDLE_H_
