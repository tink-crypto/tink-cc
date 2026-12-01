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
#ifndef TINK_INTERNAL_MD_UTIL_H_
#define TINK_INTERNAL_MD_UTIL_H_

#include <array>
#include <string>
#include <vector>

#include "absl/base/attributes.h"
#include "absl/status/status.h"
#include "absl/status/statusor.h"
#include "absl/strings/string_view.h"
#include "openssl/evp.h"
#include "tink/internal/ssl_unique_ptr.h"
#include "tink/subtle/common_enums.h"
#include "tink/util/status.h"
#include "tink/util/statusor.h"

namespace crypto {
namespace tink {
namespace internal {

// Returns an EVP structure for a hash function type `hash_type`.
// Note: EVP_MD instances are sigletons owned by BoringSSL/OpenSSL.
absl::StatusOr<const EVP_MD *> EvpHashFromHashType(
    crypto::tink::subtle::HashType hash_type);

// Validates whether `sig_hash` is safe to use for digital signature.
absl::Status IsHashTypeSafeForSignature(
    crypto::tink::subtle::HashType sig_hash);

// Returns the hash of `input` using the hash function `hasher`.
absl::StatusOr<std::string> ComputeHash(absl::string_view input,
                                        const EVP_MD &hasher);

// Incremental message digest computation.
//
// Not thread-safe; intended to be used as a short-lived stack object. When
// BoringSSL is used, no heap allocation is needed for the digest context
// itself. Example:
//
//   ABSL_ASSIGN_OR_RETURN(Hasher hasher, Hasher::Create(*EVP_sha256()));
//   ABSL_RETURN_IF_ERROR(hasher.Update(part1));
//   ABSL_RETURN_IF_ERROR(hasher.Update(part2));
//   ABSL_ASSIGN_OR_RETURN(absl::string_view digest, hasher.Finalize());
class Hasher {
 public:
  // Creates a new Hasher that computes a digest using `md`.
  static absl::StatusOr<Hasher> Create(const EVP_MD& md);

  // Movable but not copyable. A moved-from Hasher must not be used.
  Hasher(Hasher&& other) = default;
  Hasher& operator=(Hasher&& other) = default;
  Hasher(const Hasher&) = delete;
  Hasher& operator=(const Hasher&) = delete;

  // Adds `data` to the digest computation. Fails if Finalize() was called.
  absl::Status Update(absl::string_view data);

  // Finishes the digest computation and returns a view of the digest. The
  // returned view is valid for the lifetime of `*this`. Update() and
  // Finalize() must not be called afterwards; they return an error if so.
  absl::StatusOr<absl::string_view> Finalize() ABSL_ATTRIBUTE_LIFETIME_BOUND;

 private:
  Hasher();

#ifdef OPENSSL_IS_BORINGSSL
  bssl::ScopedEVP_MD_CTX ctx_;
#else
  SslUniquePtr<EVP_MD_CTX> ctx_;
#endif
  bool finalized_ = false;
  std::array<char, EVP_MAX_MD_SIZE> digest_;
};

}  // namespace internal
}  // namespace tink
}  // namespace crypto

#endif  // TINK_INTERNAL_MD_UTIL_H_
