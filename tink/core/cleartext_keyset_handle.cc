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
///////////////////////////////////////////////////////////////////////////////

#include "tink/cleartext_keyset_handle.h"

#include <cstddef>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "absl/container/flat_hash_map.h"
#include "absl/log/absl_check.h"
#include "absl/memory/memory.h"
#include "absl/status/status.h"
#include "absl/status/statusor.h"
#include "tink/annotations.h"
#include "tink/internal/keyset_handle_access.h"
#include "tink/keyset_handle.h"
#include "tink/keyset_reader.h"
#include "tink/keyset_writer.h"
#include "tink/rtti.h"
#include "tink/util/errors.h"
#include "tink/util/secret_proto.h"
#include "proto/tink.pb.h"

using google::crypto::tink::Keyset;

namespace crypto {
namespace tink {
namespace {

absl::StatusOr<std::unique_ptr<KeysetHandle>> ReadCleartextKeyset(
    std::unique_ptr<KeysetReader> reader,
    absl::flat_hash_map<std::string, std::string> monitoring_annotations) {
  absl::StatusOr<std::unique_ptr<Keyset>> keyset_result = reader->Read();
  if (!keyset_result.ok()) {
    return ToStatusF(absl::StatusCode::kInvalidArgument,
                     "Error reading keyset data: %s",
                     keyset_result.status().message());
  }
  absl::StatusOr<std::vector<std::shared_ptr<const KeysetHandle::Entry>>>
      entries =
          internal::KeysetHandleAccess::GetEntriesFromKeyset(**keyset_result);
  if (!entries.ok()) {
    return entries.status();
  }
  int key_size = (*keyset_result)->key_size();
  ABSL_CHECK_GE(key_size, 0);
  if (entries->size() != static_cast<size_t>(key_size)) {
    return absl::Status(absl::StatusCode::kInternal,
                        "Error converting keyset proto into key entries.");
  }
  absl::flat_hash_map<TypeIndex, std::unique_ptr<Annotations>> annotations_map;
  annotations_map[GetStaticTypeIndex<internal::LegacyAnnotations>()] =
      std::make_unique<internal::LegacyAnnotations>(
          std::move(monitoring_annotations));

  return std::make_unique<KeysetHandle>(internal::KeysetHandleAccess::Create(
      util::SecretProto<Keyset>(**keyset_result), *std::move(entries),
      std::move(annotations_map)));
}

absl::Status WriteCleartextKeyset(KeysetWriter* writer,
                                  const KeysetHandle& keyset_handle) {
  if (!writer) {
    return absl::Status(absl::StatusCode::kInvalidArgument,
                        "Error KeysetWriter cannot be null");
  }
  return writer->Write(internal::KeysetHandleAccess::GetKeyset(keyset_handle));
}

}  // namespace

// static
absl::StatusOr<std::unique_ptr<KeysetHandle>> CleartextKeysetHandle::Read(
    std::unique_ptr<KeysetReader> reader, SecretKeyAccessToken token,
    absl::flat_hash_map<std::string, std::string> monitoring_annotations) {
  return ReadCleartextKeyset(std::move(reader),
                             std::move(monitoring_annotations));
}

// static
absl::StatusOr<std::unique_ptr<KeysetHandle>> CleartextKeysetHandle::Read(
    std::unique_ptr<KeysetReader> reader,
    absl::flat_hash_map<std::string, std::string> monitoring_annotations) {
  return ReadCleartextKeyset(std::move(reader),
                             std::move(monitoring_annotations));
}

// static
absl::Status CleartextKeysetHandle::Write(KeysetWriter* writer,
                                          const KeysetHandle& keyset_handle,
                                          SecretKeyAccessToken token) {
  return WriteCleartextKeyset(writer, keyset_handle);
}

// static
absl::Status CleartextKeysetHandle::Write(KeysetWriter* writer,
                                          const KeysetHandle& keyset_handle) {
  return WriteCleartextKeyset(writer, keyset_handle);
}

// static
absl::StatusOr<KeysetHandle> CleartextKeysetHandle::GetKeysetHandleOrError(
    const Keyset& keyset, SecretKeyAccessToken token) {
  // Note: this can not error yet, but will later. Do not rely on this fact.
  return internal::KeysetHandleAccess::Create(
      util::SecretProto<Keyset>(keyset));
}

// static
absl::StatusOr<Keyset> CleartextKeysetHandle::GetKeysetOrError(
    const KeysetHandle& keyset_handle, SecretKeyAccessToken token) {
  // Note: this can not error yet, but will later. Do not rely on this fact.
  return internal::KeysetHandleAccess::GetKeyset(keyset_handle);
}

}  // namespace tink
}  // namespace crypto
