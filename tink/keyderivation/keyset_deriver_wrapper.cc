// Copyright 2019 Google LLC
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

#include "tink/keyderivation/keyset_deriver_wrapper.h"

#include <memory>
#include <utility>

#include "absl/memory/memory.h"
#include "absl/status/status.h"
#include "absl/status/status_macros.h"
#include "absl/strings/string_view.h"
#include "tink/cleartext_keyset_handle.h"
#include "tink/insecure_secret_key_access.h"
#include "tink/internal/primitive_set.h"
#include "tink/keyderivation/keyset_deriver.h"
#include "tink/keyset_handle.h"
#include "tink/util/status.h"
#include "tink/util/statusor.h"
#include "proto/tink.pb.h"

namespace crypto {
namespace tink {

namespace {

using ::google::crypto::tink::KeyData;
using ::google::crypto::tink::Keyset;

absl::Status Validate(internal::PrimitiveSet<KeysetDeriver>* deriver_set) {
  if (deriver_set == nullptr) {
    return absl::Status(absl::StatusCode::kInternal,
                        "deriver_set must be non-NULL");
  }
  if (deriver_set->get_primary() == nullptr) {
    return absl::Status(absl::StatusCode::kInvalidArgument,
                        "deriver_set has no primary");
  }
  for (const auto* entry : deriver_set->get_all()) {
    if (!entry->has_primitive() && !entry->has_full_primitive()) {
      return absl::Status(
          absl::StatusCode::kInvalidArgument,
          "deriver_set contains an entry without a primitive or "
          "full_primitive");
    }
  }
  return absl::OkStatus();
}

class KeysetDeriverSetWrapper : public KeysetDeriver {
 public:
  explicit KeysetDeriverSetWrapper(
      std::unique_ptr<internal::PrimitiveSet<KeysetDeriver>> deriver_set)
      : deriver_set_(std::move(deriver_set)) {}

  absl::StatusOr<std::unique_ptr<KeysetHandle>> DeriveKeyset(
      absl::string_view salt) const override;

  ~KeysetDeriverSetWrapper() override = default;

 private:
  std::unique_ptr<internal::PrimitiveSet<KeysetDeriver>> deriver_set_;
};

absl::StatusOr<KeyData> DeriveAndGetKeyData(absl::string_view salt,
                                            const KeysetDeriver& deriver) {
  auto keyset_handle_or = deriver.DeriveKeyset(salt);
  if (!keyset_handle_or.ok()) return keyset_handle_or.status();
  ABSL_ASSIGN_OR_RETURN(Keyset keyset, CleartextKeysetHandle::GetKeysetOrError(
                                           *keyset_handle_or.value(),
                                           InsecureSecretKeyAccess::Get()));
  if (keyset.key_size() != 1) {
    return absl::Status(
        absl::StatusCode::kInternal,
        "Wrapper Deriver must create a keyset with exactly one KeyData");
  }
  return keyset.key(0).key_data();
}

absl::StatusOr<std::unique_ptr<KeysetHandle>>
KeysetDeriverSetWrapper::DeriveKeyset(absl::string_view salt) const {
  Keyset keyset;
  for (const auto* entry : deriver_set_->get_all_in_keyset_order()) {
    Keyset::Key* key = keyset.add_key();

    const KeysetDeriver& deriver = entry->has_full_primitive()
                                       ? entry->get_full_primitive()
                                       : entry->get_primitive();
    absl::StatusOr<KeyData> key_data_or = DeriveAndGetKeyData(salt, deriver);
    if (!key_data_or.ok()) return key_data_or.status();
    *key->mutable_key_data() = key_data_or.value();
    key->set_status(entry->get_status());
    key->set_output_prefix_type(entry->get_output_prefix_type());
    key->set_key_id(entry->get_key_id());
  }
  keyset.set_primary_key_id(deriver_set_->get_primary()->get_key_id());
  ABSL_ASSIGN_OR_RETURN(KeysetHandle handle,
                        CleartextKeysetHandle::GetKeysetHandleOrError(
                            keyset, InsecureSecretKeyAccess::Get()));
  return std::make_unique<KeysetHandle>(std::move(handle));
}

}  // namespace

absl::StatusOr<std::unique_ptr<KeysetDeriver>> KeysetDeriverWrapper::Wrap(
    std::unique_ptr<internal::PrimitiveSet<KeysetDeriver>> deriver_set) const {
  absl::Status status = Validate(deriver_set.get());
  if (!status.ok()) return status;
  return {std::make_unique<KeysetDeriverSetWrapper>(std::move(deriver_set))};
}

}  // namespace tink
}  // namespace crypto
