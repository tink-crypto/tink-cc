// Copyright 2018 Google Inc.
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

#include "tink/signature/rsa_ssa_pkcs1_verify_key_manager.h"

#include <memory>
#include <optional>

#include "absl/log/absl_check.h"
#include "absl/status/status.h"
#include "absl/status/status_macros.h"
#include "absl/status/statusor.h"
#include "openssl/bn.h"
#include "tink/insecure_secret_key_access.h"
#include "tink/internal/bn_util.h"
#include "tink/internal/md_util.h"
#include "tink/internal/proto_key_serialization.h"
#include "tink/internal/rsa_util.h"
#include "tink/internal/serialization_registry.h"
#include "tink/internal/ssl_unique_ptr.h"
#include "tink/key.h"
#include "tink/public_key_verify.h"
#include "tink/restricted_data.h"
#include "tink/rtti.h"
#include "tink/signature/internal/rsa_ssa_pkcs1_proto_serialization_impl.h"
#include "tink/signature/internal/rsa_ssa_pkcs1_verify_boringssl.h"
#include "tink/signature/rsa_ssa_pkcs1_public_key.h"
#include "tink/util/enums.h"
#include "tink/util/validation.h"
#include "proto/rsa_ssa_pkcs1.pb.h"
#include "proto/tink.tinkpb.h"

namespace crypto {
namespace tink {
namespace {

using ::crypto::tink::util::Enums;
using ::google::crypto::tink::RsaSsaPkcs1Params;
using RsaSsaPkcs1PublicKeyProto = ::google::crypto::tink::RsaSsaPkcs1PublicKey;

absl::StatusOr<RsaSsaPkcs1PublicKey> ParseRsaSsaPkcs1PublicKeyWithNoPrefix(
    const RsaSsaPkcs1PublicKeyProto& rsa_ssa_pkcs1_public_key) {
  static const internal::SerializationRegistry* registry = []() {
    auto* registry = new internal::SerializationRegistry();
    ABSL_CHECK_OK(
        internal::RegisterRsaSsaPkcs1ProtoSerializationWithRegistry(*registry));
    return registry;
  }();
  // KeyTypeManager primitives only receive the raw key proto (without
  // OutputPrefixType or key ID) and must produce raw (kNoPrefix) primitives;
  // the output prefix is handled by PublicKeyVerifyWrapper.
  ABSL_ASSIGN_OR_RETURN(
      internal::ProtoKeySerialization serialization,
      internal::ProtoKeySerialization::Create(
          RsaSsaPkcs1VerifyKeyManager().get_key_type(),
          RestrictedData(rsa_ssa_pkcs1_public_key.SerializeAsString(),
                         InsecureSecretKeyAccess::Get()),
          google::crypto::tink::internal::KeyDataTP::KeyMaterialTypeTP::
              kAsymmetricPublic,
          google::crypto::tink::internal::OutputPrefixTypeTP::kRaw,
          /*id_requirement=*/std::nullopt));
  ABSL_ASSIGN_OR_RETURN(
      std::unique_ptr<Key> key,
      registry->ParseKey(serialization, InsecureSecretKeyAccess::Get()));
  const auto* public_key = DynamicCast<const RsaSsaPkcs1PublicKey*>(key.get());
  if (public_key == nullptr) {
    return absl::InternalError("Failed to cast to RsaSsaPkcs1PublicKey");
  }
  return *public_key;
}

}  // namespace

absl::StatusOr<std::unique_ptr<PublicKeyVerify>>
RsaSsaPkcs1VerifyKeyManager::PublicKeyVerifyFactory::Create(
    const RsaSsaPkcs1PublicKeyProto& rsa_ssa_pkcs1_public_key) const {
  ABSL_ASSIGN_OR_RETURN(
      RsaSsaPkcs1PublicKey public_key,
      ParseRsaSsaPkcs1PublicKeyWithNoPrefix(rsa_ssa_pkcs1_public_key));
  return internal::NewRsaSsaPkcs1VerifyBoringSsl(public_key);
}

absl::Status RsaSsaPkcs1VerifyKeyManager::ValidateParams(
    const RsaSsaPkcs1Params& params) const {
  return internal::IsHashTypeSafeForSignature(
      Enums::ProtoToSubtle(params.hash_type()));
}

absl::Status RsaSsaPkcs1VerifyKeyManager::ValidateKey(
    const RsaSsaPkcs1PublicKeyProto& key) const {
  absl::Status status = ValidateVersion(key.version(), get_version());
  if (!status.ok()) return status;
  absl::StatusOr<internal::SslUniquePtr<BIGNUM>> n =
      internal::StringToBignum(key.n());
  if (!n.ok()) {
    return n.status();
  }
  absl::Status modulus_status =
      internal::ValidateRsaModulusSize(BN_num_bits(n->get()));
  if (!modulus_status.ok()) {
    return modulus_status;
  }
  absl::Status exponent_status = internal::ValidateRsaPublicExponent(key.e());
  if (!exponent_status.ok()) {
    return exponent_status;
  }
  return ValidateParams(key.params());
}

}  // namespace tink
}  // namespace crypto
