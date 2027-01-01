// Copyright 2024 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
////////////////////////////////////////////////////////////////////////////////

#include "tink/signature/slh_dsa_private_key.h"

#include <cstddef>
#include <cstdint>
#include <string>

#include "absl/status/status.h"
#include "absl/status/statusor.h"
#include "absl/strings/string_view.h"
#include "absl/types/optional.h"
#include "openssl/mem.h"
#include "openssl/slhdsa.h"
#include "tink/insecure_secret_key_access.h"
#include "tink/internal/call_with_core_dump_protection.h"
#include "tink/internal/dfsan_forwarders.h"
#include "tink/internal/secret_buffer.h"
#include "tink/key.h"
#include "tink/partial_key_access_token.h"
#include "tink/restricted_data.h"
#include "tink/rtti.h"
#include "tink/secret_data.h"
#include "tink/signature/internal/slh_dsa_parameter_set.h"
#include "tink/signature/slh_dsa_parameters.h"
#include "tink/signature/slh_dsa_public_key.h"
#include "tink/util/secret_data.h"

namespace crypto {
namespace tink {

namespace {

absl::Status GetPublicFromPrivate(
    const internal::SlhDsaParameterSet& parameter_set,
    std::string& public_key_bytes, const SecretData& private_key_bytes) {
  if (parameter_set == internal::SlhDsaParameterSet::Sha2_128s()) {
    if (public_key_bytes.size() != SLHDSA_SHA2_128S_PUBLIC_KEY_BYTES ||
        private_key_bytes.size() != SLHDSA_SHA2_128S_PRIVATE_KEY_BYTES) {
      return absl::Status(absl::StatusCode::kInternal,
                          "Unexpected SLH-DSA-SHA2-128s key buffer size.");
    }
    SLHDSA_SHA2_128S_public_from_private(
        reinterpret_cast<uint8_t*>(public_key_bytes.data()),
        private_key_bytes.data());
    return absl::OkStatus();
  }
  if (parameter_set == internal::SlhDsaParameterSet::Shake_256f()) {
    if (public_key_bytes.size() != SLHDSA_SHAKE_256F_PUBLIC_KEY_BYTES ||
        private_key_bytes.size() != SLHDSA_SHAKE_256F_PRIVATE_KEY_BYTES) {
      return absl::Status(absl::StatusCode::kInternal,
                          "Unexpected SLH-DSA-SHAKE-256f key buffer size.");
    }
    SLHDSA_SHAKE_256F_public_from_private(
        reinterpret_cast<uint8_t*>(public_key_bytes.data()),
        private_key_bytes.data());
    return absl::OkStatus();
  }
  return absl::Status(
      absl::StatusCode::kInvalidArgument,
      "SLH-DSA parameter combination is not supported by BoringSSL.");
}

absl::Status GetKeyPairFromSeed(
    const internal::SlhDsaParameterSet& parameter_set,
    std::string& public_key_bytes, internal::SecretBuffer& private_key_bytes,
    const SecretData& private_seed_bytes) {
  if (parameter_set == internal::SlhDsaParameterSet::Sha2_128s()) {
    if (public_key_bytes.size() != SLHDSA_SHA2_128S_PUBLIC_KEY_BYTES ||
        private_key_bytes.size() != SLHDSA_SHA2_128S_PRIVATE_KEY_BYTES ||
        private_seed_bytes.size() != SLHDSA_SHA2_128S_SEED_BYTES) {
      return absl::Status(absl::StatusCode::kInternal,
                          "Unexpected SLH-DSA-SHA2-128s seed/key buffer size.");
    }
    SLHDSA_SHA2_128S_generate_key_from_seed(
        reinterpret_cast<uint8_t*>(public_key_bytes.data()),
        private_key_bytes.data(), private_seed_bytes.data());
    return absl::OkStatus();
  }
  if (parameter_set == internal::SlhDsaParameterSet::Shake_256f()) {
    if (public_key_bytes.size() != SLHDSA_SHAKE_256F_PUBLIC_KEY_BYTES ||
        private_key_bytes.size() != SLHDSA_SHAKE_256F_PRIVATE_KEY_BYTES ||
        private_seed_bytes.size() != SLHDSA_SHAKE_256F_SEED_BYTES) {
      return absl::Status(
          absl::StatusCode::kInternal,
          "Unexpected SLH-DSA-SHAKE-256f seed/key buffer size.");
    }
    SLHDSA_SHAKE_256F_generate_key_from_seed(
        reinterpret_cast<uint8_t*>(public_key_bytes.data()),
        private_key_bytes.data(), private_seed_bytes.data());
    return absl::OkStatus();
  }
  return absl::Status(
      absl::StatusCode::kInvalidArgument,
      "SLH-DSA parameter combination is not supported by BoringSSL.");
}

}  // namespace

absl::StatusOr<SlhDsaPrivateKey> SlhDsaPrivateKey::Create(
    const SlhDsaPublicKey& public_key, const RestrictedData& private_key_bytes,
    PartialKeyAccessToken token) {
  // Only 64-byte, 96-byte and 128-byte private keys are supported.
  if (private_key_bytes.size() != 64 && private_key_bytes.size() != 96 &&
      private_key_bytes.size() != 128) {
    return absl::Status(
        absl::StatusCode::kInvalidArgument,
        "SLH-DSA private key length must be 64, 96, or 128 bytes.");
  }

  if (public_key.GetParameters().GetPrivateKeySizeInBytes() !=
      private_key_bytes.size()) {
    return absl::Status(absl::StatusCode::kInvalidArgument,
                        "Private key size does not match parameters");
  }

  absl::StatusOr<internal::SlhDsaParameterSet> parameter_set =
      internal::GetSlhDsaParameterSet(public_key.GetParameters());
  if (!parameter_set.ok()) {
    return parameter_set.status();
  }

  int public_key_size = parameter_set->GetPublicKeySizeInBytes();
  if (public_key_size <= 0) {
    return absl::Status(absl::StatusCode::kInternal,
                        "Invalid SLH-DSA public key size");
  }

  // Confirm that the private key and public key are a valid SLH-DSA key pair.
  std::string public_key_bytes_regen;
  public_key_bytes_regen.resize(static_cast<size_t>(public_key_size));

  absl::Status status = absl::OkStatus();
  internal::CallWithCoreDumpProtection([&, parameter_set = *parameter_set]() {
    internal::ScopedAssumeRegionCoreDumpSafe scope(
        public_key_bytes_regen.data(), public_key_size);

    status = GetPublicFromPrivate(
        parameter_set, public_key_bytes_regen,
        private_key_bytes.Get(InsecureSecretKeyAccess::Get()));
    internal::DfsanClearLabel(public_key_bytes_regen.data(), public_key_size);
  });
  if (!status.ok()) {
    return status;
  }

  absl::string_view expected_public_key_bytes =
      public_key.GetPublicKeyBytes(token);
  if (expected_public_key_bytes.size() !=
          static_cast<size_t>(public_key_size) ||
      CRYPTO_memcmp(expected_public_key_bytes.data(),
                    public_key_bytes_regen.data(),
                    static_cast<size_t>(public_key_size)) != 0) {
    return absl::Status(absl::StatusCode::kInvalidArgument,
                        "Invalid SLH-DSA key pair");
  }

  return SlhDsaPrivateKey(public_key, private_key_bytes);
}

absl::StatusOr<SlhDsaPrivateKey> SlhDsaPrivateKey::Create(
    const SlhDsaParameters& parameters, const RestrictedData& private_key_bytes,
    absl::optional<int> id_requirement, PartialKeyAccessToken token) {
  // Only 64-byte, 96-byte and 128-byte private keys are supported.
  if (private_key_bytes.size() != 64 && private_key_bytes.size() != 96 &&
      private_key_bytes.size() != 128) {
    return absl::Status(
        absl::StatusCode::kInvalidArgument,
        "SLH-DSA private key length must be 64, 96, or 128 bytes.");
  }

  if (parameters.GetPrivateKeySizeInBytes() != private_key_bytes.size()) {
    return absl::Status(absl::StatusCode::kInvalidArgument,
                        "Private key size does not match parameters");
  }

  absl::StatusOr<internal::SlhDsaParameterSet> parameter_set =
      internal::GetSlhDsaParameterSet(parameters);
  if (!parameter_set.ok()) {
    return parameter_set.status();
  }

  int public_key_size = parameter_set->GetPublicKeySizeInBytes();
  if (public_key_size <= 0) {
    return absl::Status(absl::StatusCode::kInternal,
                        "Invalid SLH-DSA public key size");
  }

  std::string public_key_bytes;
  public_key_bytes.resize(static_cast<size_t>(public_key_size));

  absl::Status status = absl::OkStatus();
  internal::CallWithCoreDumpProtection(
      [&, parameter_set = *parameter_set]() {
        internal::ScopedAssumeRegionCoreDumpSafe scope(public_key_bytes.data(),
                                                       public_key_size);

        status = GetPublicFromPrivate(
            parameter_set, public_key_bytes,
            private_key_bytes.Get(InsecureSecretKeyAccess::Get()));
        internal::DfsanClearLabel(public_key_bytes.data(), public_key_size);
      });
  if (!status.ok()) {
    return status;
  }

  absl::StatusOr<SlhDsaPublicKey> public_key = SlhDsaPublicKey::Create(
      parameters, public_key_bytes, id_requirement, token);
  if (!public_key.ok()) {
    return public_key.status();
  }

  return SlhDsaPrivateKey(*public_key, private_key_bytes);
}

absl::StatusOr<SlhDsaPrivateKey> SlhDsaPrivateKey::CreateFromSeed(
    const SlhDsaParameters& parameters,
    const RestrictedData& private_seed_bytes,
    absl::optional<int> id_requirement, PartialKeyAccessToken token) {
  // Only 48-byte, 72-byte and 96-byte private keys are supported.
  if (private_seed_bytes.size() != 48 && private_seed_bytes.size() != 72 &&
      private_seed_bytes.size() != 96) {
    return absl::Status(
        absl::StatusCode::kInvalidArgument,
        "SLH-DSA private seed length must be 48, 72, or 96 bytes.");
  }

  absl::StatusOr<internal::SlhDsaParameterSet> parameter_set =
      internal::GetSlhDsaParameterSet(parameters);
  if (!parameter_set.ok()) {
    return parameter_set.status();
  }

  if (parameter_set->GetPrivateSeedSizeInBytes() != private_seed_bytes.size()) {
    return absl::Status(absl::StatusCode::kInvalidArgument,
                        "Private key size does not match parameters");
  }

  int public_key_size = parameter_set->GetPublicKeySizeInBytes();
  int private_key_size = parameter_set->GetPrivateKeySizeInBytes();
  if (public_key_size <= 0 || private_key_size <= 0) {
    return absl::Status(absl::StatusCode::kInternal,
                        "Invalid SLH-DSA key size");
  }

  std::string public_key_bytes;
  public_key_bytes.resize(static_cast<size_t>(public_key_size));
  internal::SecretBuffer private_key_bytes(
      static_cast<size_t>(private_key_size));

  absl::Status status = absl::OkStatus();
  internal::CallWithCoreDumpProtection(
      [&, parameter_set = *parameter_set]() {
        internal::ScopedAssumeRegionCoreDumpSafe scope(public_key_bytes.data(),
                                                       public_key_size);

        status = GetKeyPairFromSeed(
            parameter_set, public_key_bytes, private_key_bytes,
            private_seed_bytes.Get(InsecureSecretKeyAccess::Get()));
        internal::DfsanClearLabel(public_key_bytes.data(), public_key_size);
      });
  if (!status.ok()) {
    return status;
  }

  absl::StatusOr<SlhDsaPublicKey> public_key = SlhDsaPublicKey::Create(
      parameters, public_key_bytes, id_requirement, token);
  if (!public_key.ok()) {
    return public_key.status();
  }

  return SlhDsaPrivateKey(
      *public_key,
      RestrictedData(SecretData(private_key_bytes),
                     InsecureSecretKeyAccess::Get()));
}

bool SlhDsaPrivateKey::operator==(const Key& other) const {
  const SlhDsaPrivateKey* that = DynamicCast<const SlhDsaPrivateKey*>(&other);
  if (that == nullptr) {
    return false;
  }
  return public_key_ == that->public_key_ &&
         private_key_bytes_ == that->private_key_bytes_;
}

}  // namespace tink
}  // namespace crypto
