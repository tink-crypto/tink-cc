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

#ifndef TINK_CONFIG_INTERNAL_TESTING_FIPS_140_2_TEST_VECTORS_H_
#define TINK_CONFIG_INTERNAL_TESTING_FIPS_140_2_TEST_VECTORS_H_

#include <memory>
#include <string>
#include <vector>

#include "absl/status/status.h"
#include "absl/status/statusor.h"
#include "tink/aead/internal/testing/aead_test_vector.h"
#include "tink/internal/serialization_registry.h"
#include "tink/key.h"
#include "tink/mac/internal/hmac_test_vectors.h"
#include "tink/parameters.h"
#include "tink/prf/internal/hmac_prf_test_vectors.h"
#include "tink/signature/internal/testing/signature_test_vector.h"

namespace crypto::tink::internal {

// Returns static AEAD test vectors supported by `ConfigFips140_2()` (AES-GCM
// and AES-CTR-HMAC-AEAD with 16- and 32-byte AES keys).
const std::vector<AeadTestVector>& CreateFips1402AeadTestVectors();

// Returns static HMAC test vectors supported by `ConfigFips140_2()`.
const std::vector<HmacTestVector>& CreateFips1402HmacTestVectors();

// Returns static HMAC-PRF test vectors supported by `ConfigFips140_2()`.
const std::vector<HmacPrfTestVector>& CreateFips1402HmacPrfTestVectors();

// Returns static deterministic signature test vectors (RSA-SSA-PKCS1)
// supported by `ConfigFips140_2()`.
const std::vector<SignatureTestVector>&
CreateFips1402DeterministicSignatureTestVectors();

// Returns static randomized signature test vectors (ECDSA and RSA-SSA-PSS)
// supported by `ConfigFips140_2()`.
const std::vector<SignatureTestVector>&
CreateFips1402RandomizedSignatureTestVectors();

// A single test case for `ConfigFips140_2()` / `KeyGenConfigFips140_2()`.
struct Fips1402TestCase {
  // Human readable, unique name; only contains [A-Za-z0-9_] so that it can be
  // used as a gtest parameter name.
  std::string name;
  std::shared_ptr<const Parameters> params;
};

// A single key serialization test case for `ConfigFips140_2()` /
// `KeyGenConfigFips140_2()`.
struct Fips1402KeyTestCase {
  // Human readable, unique name; only contains [A-Za-z0-9_] so that it can be
  // used as a gtest parameter name.
  std::string name;
  std::shared_ptr<const Key> key;
};

// The tables below are the authoritative list of parameters that are allowed
// (resp. not allowed) by `ConfigFips140_2()` and `KeyGenConfigFips140_2()`.

// Parameters for which key generation and primitive creation must succeed.
std::vector<Fips1402TestCase> AllowedAeadParameters();
std::vector<Fips1402TestCase> AllowedMacParameters();
std::vector<Fips1402TestCase> AllowedPrfParameters();
std::vector<Fips1402TestCase> AllowedSignatureParameters();

// Parameters for which key generation and primitive creation must fail.
//
// All of these parameters are valid and supported by Tink outside of the FIPS
// configs (e.g. by `KeyGenConfig2026()` / `Config2026()`).
std::vector<Fips1402TestCase> DeniedAeadParameters();
std::vector<Fips1402TestCase> DeniedMacParameters();
std::vector<Fips1402TestCase> DeniedPrfParameters();
std::vector<Fips1402TestCase> DeniedSignatureParameters();

// Representative keys (symmetric, asymmetric private, and asymmetric public)
// from static test vectors for every key type in `ConfigFips140_2()` and
// `KeyGenConfigFips140_2()`.
std::vector<Fips1402KeyTestCase> AllowedFips1402Keys();

// Serializes `key` to `ProtoKeySerialization` and parses it back using
// `registry`.
absl::StatusOr<std::unique_ptr<Key>> RoundTripKey(
    const SerializationRegistry& registry, const Key& key);

// Registers the proto serializations of all the parameters and keys used in
// the tables above in the global serialization registry.
absl::Status RegisterFips1402TestProtoSerializations();

}  // namespace crypto::tink::internal

#endif  // TINK_CONFIG_INTERNAL_TESTING_FIPS_140_2_TEST_VECTORS_H_
