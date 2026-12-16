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
///////////////////////////////////////////////////////////////////////////////

#ifndef TINK_AEAD_INTERNAL_ZERO_COPY_AES_CTR_HMAC_BORINGSSL_H_
#define TINK_AEAD_INTERNAL_ZERO_COPY_AES_CTR_HMAC_BORINGSSL_H_

#include <memory>

#include "absl/status/statusor.h"
#include "tink/aead/aes_ctr_hmac_aead_key.h"
#include "tink/aead/internal/zero_copy_aead.h"

namespace crypto {
namespace tink {
namespace internal {

// Constructs a new ZeroCopyAead cipher for AES-CTR-HMAC using BoringSSL.
// Supports 16- and 32-byte AES keys (24-byte keys are rejected) and requires
// BoringCrypto in FIPS-only mode.
absl::StatusOr<std::unique_ptr<ZeroCopyAead>> NewZeroCopyAesCtrHmacBoringSsl(
    const AesCtrHmacAeadKey& key);

}  // namespace internal
}  // namespace tink
}  // namespace crypto

#endif  // TINK_AEAD_INTERNAL_ZERO_COPY_AES_CTR_HMAC_BORINGSSL_H_
