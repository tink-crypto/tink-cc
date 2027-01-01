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
///////////////////////////////////////////////////////////////////////////////

#include "tink/signature/internal/slh_dsa_sign_boringssl.h"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <utility>

#include "absl/status/status.h"
#include "absl/status/statusor.h"
#include "absl/strings/string_view.h"
#include "absl/types/span.h"
#include "openssl/slhdsa.h"
#include "tink/insecure_secret_key_access.h"
#include "tink/internal/call_with_core_dump_protection.h"
#include "tink/internal/dfsan_forwarders.h"
#include "tink/internal/fips_utils.h"
#include "tink/internal/util.h"
#include "tink/partial_key_access.h"
#include "tink/public_key_sign.h"
#include "tink/signature/internal/slh_dsa_parameter_set.h"
#include "tink/signature/slh_dsa_private_key.h"
#include "tink/subtle/subtle_util.h"

namespace crypto {
namespace tink {
namespace internal {

namespace {

using SignFunc = int (*)(uint8_t*, const uint8_t*, const uint8_t*, size_t,
                         const uint8_t*, size_t);

absl::StatusOr<SignFunc> GetSignFunc(const SlhDsaParameterSet& parameter_set) {
  if (parameter_set == SlhDsaParameterSet::Sha2_128s()) {
    return SLHDSA_SHA2_128S_sign;
  }
  if (parameter_set == SlhDsaParameterSet::Shake_256f()) {
    return SLHDSA_SHAKE_256F_sign;
  }
  return absl::Status(
      absl::StatusCode::kInvalidArgument,
      "SLH-DSA parameter combination is not supported by BoringSSL.");
}

absl::StatusOr<size_t> GetSignatureSize(
    const SlhDsaParameterSet& parameter_set) {
  if (parameter_set == SlhDsaParameterSet::Sha2_128s()) {
    return SLHDSA_SHA2_128S_SIGNATURE_BYTES;
  }
  if (parameter_set == SlhDsaParameterSet::Shake_256f()) {
    return SLHDSA_SHAKE_256F_SIGNATURE_BYTES;
  }
  return absl::Status(
      absl::StatusCode::kInvalidArgument,
      "SLH-DSA parameter combination is not supported by BoringSSL.");
}

class SlhDsaSignBoringSsl : public PublicKeySign {
 public:
  static constexpr crypto::tink::internal::FipsCompatibility kFipsStatus
      [[maybe_unused]] =
          crypto::tink::internal::FipsCompatibility::kRequiresBoringCrypto;

  explicit SlhDsaSignBoringSsl(const SlhDsaPrivateKey& private_key)
      : private_key_(private_key) {}

  ~SlhDsaSignBoringSsl() override = default;

  // Computes the signature for 'data'.
  absl::StatusOr<std::string> Sign(absl::string_view data) const override;

 private:
  SlhDsaPrivateKey private_key_;
};

absl::StatusOr<std::string> SlhDsaSignBoringSsl::Sign(
    absl::string_view data) const {
  data = EnsureStringNonNull(data);
  absl::StatusOr<SlhDsaParameterSet> parameter_set =
      GetSlhDsaParameterSet(private_key_.GetPublicKey().GetParameters());
  if (!parameter_set.ok()) {
    return parameter_set.status();
  }

  absl::StatusOr<SignFunc> sign_func = GetSignFunc(*parameter_set);
  if (!sign_func.ok()) {
    return sign_func.status();
  }

  absl::StatusOr<size_t> signature_size = GetSignatureSize(*parameter_set);
  if (!signature_size.ok()) {
    return signature_size.status();
  }

  // The signature will be prepended with the output prefix for TINK keys.
  const size_t output_prefix_size = private_key_.GetOutputPrefix().size();
  std::string signature(private_key_.GetOutputPrefix());
  const size_t signature_buffer_size = *signature_size + output_prefix_size;
  subtle::ResizeStringUninitialized(&signature, signature_buffer_size);
  absl::Span<char> raw_signature =
      absl::MakeSpan(signature).subspan(output_prefix_size);

  absl::Status status =
      internal::CallWithCoreDumpProtection([&, sign_func_val = *sign_func]() {
        internal::ScopedAssumeRegionCoreDumpSafe scope(signature.data(),
                                                       signature_buffer_size);
        if (sign_func_val(
                reinterpret_cast<uint8_t*>(raw_signature.data()),
                private_key_.GetPrivateKeyBytes(GetPartialKeyAccess())
                    .Get(InsecureSecretKeyAccess::Get())
                    .data(),
                reinterpret_cast<const uint8_t*>(data.data()), data.size(),
                /* context = */ nullptr, /* context_len = */ 0) != 1) {
          return absl::InternalError("Failed to generate SLH-DSA signature.");
        }
        internal::DfsanClearLabel(signature.data(), signature_buffer_size);
        return absl::OkStatus();
      });
  if (!status.ok()) {
    return status;
  }

  return signature;
}

}  // namespace

absl::StatusOr<std::unique_ptr<PublicKeySign>> NewSlhDsaSignBoringSsl(
    const SlhDsaPrivateKey& private_key) {
  auto status = internal::CheckFipsCompatibility<SlhDsaSignBoringSsl>();
  if (!status.ok()) {
    return status;
  }
  absl::StatusOr<SlhDsaParameterSet> parameter_set =
      GetSlhDsaParameterSet(private_key.GetPublicKey().GetParameters());
  if (!parameter_set.ok()) {
    return parameter_set.status();
  }
  // BoringCrypto only FIPS-approves SLH-DSA-SHA2-128s.
  if (internal::IsFipsModeEnabled() &&
      *parameter_set != SlhDsaParameterSet::Sha2_128s()) {
    return absl::Status(absl::StatusCode::kInternal,
                        "Only SLH-DSA-SHA2-128s is supported in FIPS mode.");
  }

  return {std::make_unique<SlhDsaSignBoringSsl>(std::move(private_key))};
}

}  // namespace internal
}  // namespace tink
}  // namespace crypto
