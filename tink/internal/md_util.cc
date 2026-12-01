// Copyright 2021 Google LLC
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
#include "tink/internal/md_util.h"

#include <stdint.h>

#include <string>

#include "absl/status/status.h"
#include "absl/status/statusor.h"
#include "absl/strings/str_cat.h"
#include "absl/strings/string_view.h"
#include "openssl/evp.h"
#include "tink/internal/err_util.h"
#include "tink/internal/ssl_unique_ptr.h"
#include "tink/internal/util.h"
#include "tink/subtle/common_enums.h"
#include "tink/subtle/subtle_util.h"

namespace crypto {
namespace tink {
namespace internal {

absl::StatusOr<const EVP_MD *> EvpHashFromHashType(subtle::HashType hash_type) {
  switch (hash_type) {
    case subtle::HashType::SHA1:
      return EVP_sha1();
    case subtle::HashType::SHA224:
      return EVP_sha224();
    case subtle::HashType::SHA256:
      return EVP_sha256();
    case subtle::HashType::SHA384:
      return EVP_sha384();
    case subtle::HashType::SHA512:
      return EVP_sha512();
    default:
      return absl::Status(
          absl::StatusCode::kUnimplemented,
          absl::StrCat("Unsupported hash ", subtle::EnumToString(hash_type)));
  }
}

absl::Status IsHashTypeSafeForSignature(subtle::HashType sig_hash) {
  switch (sig_hash) {
    case subtle::HashType::SHA256:
    case subtle::HashType::SHA384:
    case subtle::HashType::SHA512:
      return absl::OkStatus();
    case subtle::HashType::SHA1:
    case subtle::HashType::SHA224:
      return absl::Status(
          absl::StatusCode::kInvalidArgument,
          absl::StrCat("Hash function ", subtle::EnumToString(sig_hash),
                       " is not safe for digital signature"));
    default:
      return absl::Status(absl::StatusCode::kInvalidArgument,
                          "Unsupported hash function");
  }
}

absl::StatusOr<std::string> ComputeHash(absl::string_view input,
                                        const EVP_MD &hasher) {
  input = EnsureStringNonNull(input);
  std::string digest;
  subtle::ResizeStringUninitialized(&digest, EVP_MAX_MD_SIZE);
  uint32_t digest_length = 0;
  if (EVP_Digest(input.data(), input.length(),
                 reinterpret_cast<uint8_t *>(&digest[0]), &digest_length,
                 &hasher, /*impl=*/nullptr) != 1) {
    return absl::Status(absl::StatusCode::kInternal,
                        absl::StrCat("Openssl internal error computing hash: ",
                                     internal::GetSslErrors()));
  }
  digest.resize(digest_length);
  return digest;
}

#ifdef OPENSSL_IS_BORINGSSL
Hasher::Hasher() = default;
#else
Hasher::Hasher() : ctx_(EVP_MD_CTX_new()) {}
#endif

absl::StatusOr<Hasher> Hasher::Create(const EVP_MD& md) {
  Hasher hasher;
#ifndef OPENSSL_IS_BORINGSSL
  if (hasher.ctx_ == nullptr) {
    return absl::InternalError("Could not create EVP_MD_CTX.");
  }
#endif
  if (EVP_DigestInit_ex(hasher.ctx_.get(), &md, /*impl=*/nullptr) != 1) {
    return absl::InternalError(
        absl::StrCat("Openssl internal error initializing digest: ",
                     internal::GetSslErrors()));
  }
  return hasher;
}

absl::Status Hasher::Update(absl::string_view data) {
  if (finalized_) {
    return absl::FailedPreconditionError("Update() called after Finalize().");
  }
  if (data.empty()) {
    return absl::OkStatus();
  }
  if (EVP_DigestUpdate(ctx_.get(), data.data(), data.size()) != 1) {
    return absl::InternalError(absl::StrCat(
        "Openssl internal error updating digest: ", internal::GetSslErrors()));
  }
  return absl::OkStatus();
}

absl::StatusOr<absl::string_view> Hasher::Finalize() {
  if (finalized_) {
    return absl::FailedPreconditionError("Finalize() called twice.");
  }
  finalized_ = true;
  unsigned int digest_size = 0;
  if (EVP_DigestFinal_ex(ctx_.get(), reinterpret_cast<uint8_t*>(digest_.data()),
                         &digest_size) != 1) {
    return absl::InternalError(absl::StrCat(
        "Openssl internal error computing digest: ", internal::GetSslErrors()));
  }
  return absl::string_view(digest_.data(), digest_.size())
      .substr(0, digest_size);
}

}  // namespace internal
}  // namespace tink
}  // namespace crypto
