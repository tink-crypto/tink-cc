// Copyright 2026 Google LLC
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

#ifndef TINK_KEYDERIVATION_INTERNAL_CREATE_PRF_BASED_DERIVER_H_
#define TINK_KEYDERIVATION_INTERNAL_CREATE_PRF_BASED_DERIVER_H_

#include <memory>

#include "absl/status/statusor.h"
#include "tink/keyderivation/keyset_deriver.h"
#include "tink/keyderivation/prf_based_key_derivation_key.h"

namespace crypto {
namespace tink {
namespace internal {

// Returns a `KeysetDeriver` that derives a single-key `KeysetHandle` from `key`
// using `DeriveKey()`.
//
// Only `HkdfPrfKey` with at least 32 bytes and SHA-256 or SHA-512 is supported
// (returning `kNotFound` for other PRF key types and `kInvalidArgument` for
// unsupported HKDF parameters). Preserves
// `key.GetParameters().GetDerivedKeyParameters()` and `key.GetIdRequirement()`
// on the derived key, and validates at construction time that key derivation
// succeeds. Not compatible with FIPS-only mode.
absl::StatusOr<std::unique_ptr<KeysetDeriver>> CreatePrfBasedDeriver(
    const PrfBasedKeyDerivationKey& key);

}  // namespace internal
}  // namespace tink
}  // namespace crypto

#endif  // TINK_KEYDERIVATION_INTERNAL_CREATE_PRF_BASED_DERIVER_H_
