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

#include "tink/keyderivation/internal/create_prf_based_deriver.h"

#include <memory>
#include <optional>
#include <utility>

#include "absl/status/status.h"
#include "absl/status/status_macros.h"
#include "absl/status/statusor.h"
#include "absl/strings/str_cat.h"
#include "absl/strings/string_view.h"
#include "tink/input_stream.h"
#include "tink/internal/fips_utils.h"
#include "tink/key.h"
#include "tink/key_status.h"
#include "tink/keyderivation/internal/key_derivers.h"
#include "tink/keyderivation/keyset_deriver.h"
#include "tink/keyderivation/prf_based_key_derivation_key.h"
#include "tink/keyset_handle.h"
#include "tink/parameters.h"
#include "tink/prf/hkdf_prf_key.h"
#include "tink/prf/hkdf_prf_parameters.h"
#include "tink/prf/internal/create_hkdf_streaming_prf.h"
#include "tink/prf/prf_key.h"
#include "tink/rtti.h"
#include "tink/subtle/prf/streaming_prf.h"

namespace crypto {
namespace tink {
namespace internal {
namespace {

// Matches HkdfPrfKeyManager::kMinKeySizeBytes.
constexpr int kHkdfPrfMinKeySizeInBytes = 32;

absl::StatusOr<std::unique_ptr<StreamingPrf>> CreateStreamingPrf(
    const PrfKey& prf_key) {
  const HkdfPrfKey* hkdf_prf_key = DynamicCast<const HkdfPrfKey*>(&prf_key);
  if (hkdf_prf_key == nullptr) {
    return absl::NotFoundError(absl::StrCat("Unsupported PRF key type: ",
                                            GetTypeIndex(prf_key).name()));
  }
  // Matches HkdfPrfKeyManager's minimum key size and SHA-256/SHA-512
  // restriction.
  if (hkdf_prf_key->GetParameters().KeySizeInBytes() <
      kHkdfPrfMinKeySizeInBytes) {
    return absl::InvalidArgumentError(absl::StrCat(
        "Invalid key size: ", hkdf_prf_key->GetParameters().KeySizeInBytes(),
        " bytes; valid keys must have at least ", kHkdfPrfMinKeySizeInBytes,
        " bytes."));
  }
  HkdfPrfParameters::HashType hash_type =
      hkdf_prf_key->GetParameters().GetHashType();
  if (hash_type != HkdfPrfParameters::HashType::kSha256 &&
      hash_type != HkdfPrfParameters::HashType::kSha512) {
    return absl::InvalidArgumentError(
        "Invalid HkdfPrfKey: only SHA-256 and SHA-512 are supported.");
  }
  return CreateHkdfStreamingPrf(*hkdf_prf_key);
}

class TypedPrfBasedDeriver : public KeysetDeriver {
 public:
  TypedPrfBasedDeriver(std::unique_ptr<StreamingPrf> streaming_prf,
                       std::unique_ptr<Parameters> derived_key_parameters,
                       std::optional<int> id_requirement)
      : streaming_prf_(std::move(streaming_prf)),
        derived_key_parameters_(std::move(derived_key_parameters)),
        id_requirement_(id_requirement) {}

  absl::StatusOr<std::unique_ptr<KeysetHandle>> DeriveKeyset(
      absl::string_view salt) const override {
    std::unique_ptr<InputStream> randomness = streaming_prf_->ComputePrf(salt);
    if (randomness == nullptr) {
      return absl::InternalError("StreamingPrf returned a null InputStream.");
    }
    ABSL_ASSIGN_OR_RETURN(
        std::unique_ptr<Key> derived_key,
        DeriveKey(*derived_key_parameters_, randomness.get(), id_requirement_));
    KeysetHandleBuilder::Entry entry =
        KeysetHandleBuilder::Entry::CreateFromKey(
            std::move(derived_key), KeyStatus::kEnabled, /*is_primary=*/true);
    ABSL_ASSIGN_OR_RETURN(
        KeysetHandle handle,
        KeysetHandleBuilder().AddEntry(std::move(entry)).Build());
    return std::make_unique<KeysetHandle>(std::move(handle));
  }

 private:
  std::unique_ptr<StreamingPrf> streaming_prf_;
  std::unique_ptr<Parameters> derived_key_parameters_;
  std::optional<int> id_requirement_;
};

}  // namespace

absl::StatusOr<std::unique_ptr<KeysetDeriver>> CreatePrfBasedDeriver(
    const PrfBasedKeyDerivationKey& key) {
  ABSL_RETURN_IF_ERROR(ChecksFipsCompatibility(FipsCompatibility::kNotFips));
  ABSL_ASSIGN_OR_RETURN(std::unique_ptr<StreamingPrf> streaming_prf,
                        CreateStreamingPrf(key.GetPrfKey()));
  std::unique_ptr<KeysetDeriver> deriver =
      std::make_unique<TypedPrfBasedDeriver>(
          std::move(streaming_prf),
          key.GetParameters().GetDerivedKeyParameters().Clone(),
          key.GetIdRequirement());
  // Validate that the derived key parameters are supported, matching
  // PrfBasedDeriver::New.
  ABSL_RETURN_IF_ERROR(deriver->DeriveKeyset("s").status());
  return deriver;
}

}  // namespace internal
}  // namespace tink
}  // namespace crypto
