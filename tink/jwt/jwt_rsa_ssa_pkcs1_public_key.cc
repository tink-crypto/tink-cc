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

#include "tink/jwt/jwt_rsa_ssa_pkcs1_public_key.h"

#include <cstdint>
#include <optional>
#include <string>
#include <utility>

#include "absl/status/status.h"
#include "absl/status/status_macros.h"
#include "absl/status/statusor.h"
#include "absl/strings/escaping.h"
#include "absl/strings/string_view.h"
#include "absl/types/optional.h"
#include "tink/big_integer.h"
#include "tink/internal/endian.h"
#include "tink/jwt/jwt_rsa_ssa_pkcs1_parameters.h"
#include "tink/key.h"
#include "tink/partial_key_access_token.h"
#include "tink/rtti.h"
#include "tink/signature/rsa_ssa_pkcs1_parameters.h"
#include "tink/signature/rsa_ssa_pkcs1_public_key.h"

namespace crypto {
namespace tink {
namespace {

absl::StatusOr<RsaSsaPkcs1Parameters::HashType> ToRsaSsaPkcs1HashType(
    JwtRsaSsaPkcs1Parameters::Algorithm algorithm) {
  switch (algorithm) {
    case JwtRsaSsaPkcs1Parameters::Algorithm::kRs256:
      return RsaSsaPkcs1Parameters::HashType::kSha256;
    case JwtRsaSsaPkcs1Parameters::Algorithm::kRs384:
      return RsaSsaPkcs1Parameters::HashType::kSha384;
    case JwtRsaSsaPkcs1Parameters::Algorithm::kRs512:
      return RsaSsaPkcs1Parameters::HashType::kSha512;
    default:
      return absl::Status(absl::StatusCode::kInvalidArgument,
                          "Unknown algorithm.");
  }
}

absl::StatusOr<RsaSsaPkcs1PublicKey> ToRsaSsaPkcs1PublicKey(
    const JwtRsaSsaPkcs1Parameters& parameters, const BigInteger& modulus,
    PartialKeyAccessToken token) {
  ABSL_ASSIGN_OR_RETURN(RsaSsaPkcs1Parameters::HashType hash_type,
                        ToRsaSsaPkcs1HashType(parameters.GetAlgorithm()));
  ABSL_ASSIGN_OR_RETURN(
      RsaSsaPkcs1Parameters rsa_ssa_pkcs1_parameters,
      RsaSsaPkcs1Parameters::Builder()
          .SetModulusSizeInBits(parameters.GetModulusSizeInBits())
          .SetPublicExponent(parameters.GetPublicExponent())
          .SetHashType(hash_type)
          .SetVariant(RsaSsaPkcs1Parameters::Variant::kNoPrefix)
          .Build());
  return RsaSsaPkcs1PublicKey::Create(rsa_ssa_pkcs1_parameters, modulus,
                                      /*id_requirement=*/std::nullopt, token);
}

}  // namespace

JwtRsaSsaPkcs1PublicKey::Builder&
JwtRsaSsaPkcs1PublicKey::Builder::SetParameters(
    const JwtRsaSsaPkcs1Parameters& parameters) {
  parameters_ = parameters;
  return *this;
}

JwtRsaSsaPkcs1PublicKey::Builder& JwtRsaSsaPkcs1PublicKey::Builder::SetModulus(
    const BigInteger& modulus) {
  modulus_ = modulus;
  return *this;
}

JwtRsaSsaPkcs1PublicKey::Builder&
JwtRsaSsaPkcs1PublicKey::Builder::SetIdRequirement(int id_requirement) {
  id_requirement_ = id_requirement;
  return *this;
}

JwtRsaSsaPkcs1PublicKey::Builder&
JwtRsaSsaPkcs1PublicKey::Builder::SetCustomKid(absl::string_view custom_kid) {
  custom_kid_ = std::string(custom_kid);
  return *this;
}

absl::StatusOr<std::optional<std::string>>
JwtRsaSsaPkcs1PublicKey::Builder::ComputeKid() {
  if (parameters_->GetKidStrategy() ==
      JwtRsaSsaPkcs1Parameters::KidStrategy::kBase64EncodedKeyId) {
    if (custom_kid_.has_value()) {
      return absl::Status(
          absl::StatusCode::kInvalidArgument,
          "Custom kid must not be set for KidStrategy::kBase64EncodedKeyId.");
    }
    std::string base64_kid;
    const crypto::tink::internal::BigEndian32 kid_bytes =
        crypto::tink::internal::EncodeBigEndian32(*id_requirement_);
    base64_kid = absl::WebSafeBase64Escape(
        crypto::tink::internal::BigEndian32AsStringView(kid_bytes));
    return base64_kid;
  }
  if (parameters_->GetKidStrategy() ==
      JwtRsaSsaPkcs1Parameters::KidStrategy::kCustom) {
    if (!custom_kid_.has_value()) {
      return absl::Status(absl::StatusCode::kInvalidArgument,
                          "Custom kid must be set for KidStrategy::kCustom.");
    }
    return custom_kid_;
  }
  if (parameters_->GetKidStrategy() ==
      JwtRsaSsaPkcs1Parameters::KidStrategy::kIgnored) {
    if (custom_kid_.has_value()) {
      return absl::Status(
          absl::StatusCode::kInvalidArgument,
          "Custom kid must not be set for KidStrategy::kIgnored.");
    }
    return std::nullopt;
  }
  return absl::Status(absl::StatusCode::kInvalidArgument,
                      "Unknown kid strategy.");
}

absl::StatusOr<JwtRsaSsaPkcs1PublicKey> JwtRsaSsaPkcs1PublicKey::Builder::Build(
    PartialKeyAccessToken token) {
  if (!parameters_.has_value()) {
    return absl::Status(absl::StatusCode::kInvalidArgument,
                        "JWT RSA-SSA-PKCS1 parameters must be specified.");
  }
  if (!modulus_.has_value()) {
    return absl::Status(absl::StatusCode::kInvalidArgument,
                        "JWT RSA-SSA-PKCS1 modulus must be specified.");
  }

  if (parameters_->HasIdRequirement() && !id_requirement_.has_value()) {
    return absl::Status(
        absl::StatusCode::kInvalidArgument,
        "Cannot create key without ID requirement with parameters with ID "
        "requirement");
  }
  if (!parameters_->HasIdRequirement() && id_requirement_.has_value()) {
    return absl::Status(
        absl::StatusCode::kInvalidArgument,
        "Cannot create key with ID requirement with parameters without ID "
        "requirement");
  }
  ABSL_ASSIGN_OR_RETURN(RsaSsaPkcs1PublicKey rsa_ssa_pkcs1_public_key,
                        ToRsaSsaPkcs1PublicKey(*parameters_, *modulus_, token));
  ABSL_ASSIGN_OR_RETURN(std::optional<std::string> kid, ComputeKid());
  return JwtRsaSsaPkcs1PublicKey(*parameters_,
                                 std::move(rsa_ssa_pkcs1_public_key),
                                 id_requirement_, std::move(kid));
}

bool JwtRsaSsaPkcs1PublicKey::operator==(const Key& other) const {
  const JwtRsaSsaPkcs1PublicKey* that =
      DynamicCast<const JwtRsaSsaPkcs1PublicKey*>(&other);
  if (that == nullptr) {
    return false;
  }
  return parameters_ == that->parameters_ &&
         rsa_ssa_pkcs1_public_key_ == that->rsa_ssa_pkcs1_public_key_ &&
         id_requirement_ == that->id_requirement_ && kid_ == that->kid_;
}

}  // namespace tink
}  // namespace crypto
