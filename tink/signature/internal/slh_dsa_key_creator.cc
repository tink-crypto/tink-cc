// Copyright 2024 Google LLC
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

#include "tink/signature/internal/slh_dsa_key_creator.h"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <utility>

#include "absl/memory/memory.h"
#include "absl/status/status.h"
#include "absl/status/status_macros.h"
#include "absl/status/statusor.h"
#include "absl/strings/string_view.h"
#include "absl/types/optional.h"
#include "openssl/slhdsa.h"
#include "tink/internal/call_with_core_dump_protection.h"
#include "tink/internal/dfsan_forwarders.h"
#include "tink/internal/fips_utils.h"
#include "tink/internal/internal_insecure_secret_key_access.h"
#include "tink/internal/secret_buffer.h"
#include "tink/partial_key_access.h"
#include "tink/restricted_data.h"
#include "tink/secret_data.h"
#include "tink/signature/internal/slh_dsa_parameter_set.h"
#include "tink/signature/slh_dsa_parameters.h"
#include "tink/signature/slh_dsa_private_key.h"
#include "tink/signature/slh_dsa_public_key.h"

namespace crypto {
namespace tink {
namespace internal {

absl::StatusOr<std::unique_ptr<SlhDsaPrivateKey>> CreateSlhDsaKey(
    const SlhDsaParameters& params, absl::optional<int> id_requirement) {
  ABSL_RETURN_IF_ERROR(
      ChecksFipsCompatibility(FipsCompatibility::kRequiresBoringCrypto));

  absl::StatusOr<SlhDsaParameterSet> parameter_set =
      GetSlhDsaParameterSet(params);
  if (!parameter_set.ok()) {
    return parameter_set.status();
  }
  // BoringCrypto only FIPS-approves SLH-DSA-SHA2-128s.
  if (IsFipsModeEnabled() &&
      *parameter_set != SlhDsaParameterSet::Sha2_128s()) {
    return absl::Status(absl::StatusCode::kInternal,
                        "Only SLH-DSA-SHA2-128s is supported in FIPS mode.");
  }

  using GenerateKeyFunc = void (*)(uint8_t*, uint8_t*);
  GenerateKeyFunc generate_key_func = nullptr;
  size_t public_key_size = 0;
  size_t private_key_size = 0;

  if (*parameter_set == SlhDsaParameterSet::Sha2_128s()) {
    generate_key_func = SLHDSA_SHA2_128S_generate_key;
    private_key_size = SLHDSA_SHA2_128S_PRIVATE_KEY_BYTES;
  } else if (*parameter_set == SlhDsaParameterSet::Shake_256f()) {
    generate_key_func = SLHDSA_SHAKE_256F_generate_key;
    private_key_size = SLHDSA_SHAKE_256F_PRIVATE_KEY_BYTES;
  } else {
    return absl::Status(
        absl::StatusCode::kInvalidArgument,
        "SLH-DSA parameter combination is not supported by BoringSSL.");
  }
  public_key_size = parameter_set->GetPublicKeySizeInBytes();

  std::string public_key_bytes;
  public_key_bytes.resize(public_key_size);
  SecretBuffer private_key_bytes(private_key_size);

  CallWithCoreDumpProtection([&]() {
    ScopedAssumeRegionCoreDumpSafe scope(&public_key_bytes[0], public_key_size);
    generate_key_func(reinterpret_cast<uint8_t*>(&public_key_bytes[0]),
                      private_key_bytes.data());
    DfsanClearLabel(&public_key_bytes[0], public_key_size);
  });

  absl::StatusOr<SlhDsaPublicKey> public_key = SlhDsaPublicKey::Create(
      params, absl::string_view(public_key_bytes.data(), public_key_size),
      id_requirement, GetPartialKeyAccess());
  if (!public_key.ok()) {
    return public_key.status();
  }

  absl::StatusOr<SlhDsaPrivateKey> private_key = SlhDsaPrivateKey::Create(
      *public_key,
      RestrictedData(SecretData(std::move(private_key_bytes)),
                     GetInsecureSecretKeyAccessInternal()),
      GetPartialKeyAccess());
  if (!private_key.ok()) {
    return private_key.status();
  }

  return std::make_unique<SlhDsaPrivateKey>(*private_key);
}

}  // namespace internal
}  // namespace tink
}  // namespace crypto
