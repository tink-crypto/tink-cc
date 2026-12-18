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

#ifndef TINK_PRF_INTERNAL_CREATE_HKDF_STREAMING_PRF_H_
#define TINK_PRF_INTERNAL_CREATE_HKDF_STREAMING_PRF_H_

#include <memory>

#include "absl/status/statusor.h"
#include "tink/prf/hkdf_prf_key.h"
#include "tink/subtle/prf/streaming_prf.h"

namespace crypto {
namespace tink {
namespace internal {

// Returns a `StreamingPrf` that computes HKDF (RFC 5869) with `key`.
//
// Accepts SHA-1, SHA-256, and SHA-512 with any key length permitted by
// `HkdfPrfParameters`. Callers that enforce stricter configuration-level
// policies (such as a 32-byte minimum key size or disallowing SHA-1) must
// validate `key` before calling this function.
absl::StatusOr<std::unique_ptr<StreamingPrf>> CreateHkdfStreamingPrf(
    const HkdfPrfKey& key);

}  // namespace internal
}  // namespace tink
}  // namespace crypto

#endif  // TINK_PRF_INTERNAL_CREATE_HKDF_STREAMING_PRF_H_
