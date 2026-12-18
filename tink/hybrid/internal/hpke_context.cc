// Copyright 2022 Google LLC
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

#include "tink/hybrid/internal/hpke_context.h"

#include <cstddef>
#include <memory>
#include <string>
#include <utility>

#include "absl/memory/memory.h"
#include "absl/status/status.h"
#include "absl/status/statusor.h"
#include "absl/strings/str_cat.h"
#include "absl/strings/string_view.h"
#include "openssl/hpke.h"
#include "tink/hybrid/internal/hpke_context_boringssl.h"
#include "tink/hybrid/internal/hpke_util.h"
#include "tink/hybrid/internal/hpke_util_boringssl.h"
#include "tink/secret_data.h"

namespace crypto {
namespace tink {
namespace internal {

// Nenc values in https://www.rfc-editor.org/rfc/rfc9180.html#section-7.1,
// https://datatracker.ietf.org/doc/html/draft-connolly-cfrg-xwing-kem-09
// and https://datatracker.ietf.org/doc/html/draft-ietf-hpke-pq-01.
constexpr int kP256KemEncodingLengthInBytes = 65;
constexpr int kP384KemEncodingLengthInBytes = 97;
constexpr int kX25519KemEncodingLengthInBytes = 32;
constexpr int kXWingKemEncodingLengthInBytes = 1120;
constexpr int kMlKem768EncodingLengthInBytes = 1088;
constexpr int kMlKem1024EncodingLengthInBytes = 1568;

namespace {

// Checks that `encoded` has the length that BoringSSL expects for the KEM in
// `params`: the encapsulated key length if `is_encapsulated_key` is true, the
// public key length otherwise. The expected length is taken from BoringSSL
// rather than from a table here, so the two cannot disagree.
absl::Status CheckKemEncodedLength(const HpkeParams& params,
                                   absl::string_view encoded,
                                   bool is_encapsulated_key) {
  absl::StatusOr<const EVP_HPKE_KEM*> kem = KemParam(params);
  if (!kem.ok()) return kem.status();
  const size_t expected = is_encapsulated_key
                              ? EVP_HPKE_KEM_enc_len(*kem)
                              : EVP_HPKE_KEM_public_key_len(*kem);
  if (encoded.size() != expected) {
    return absl::InvalidArgumentError(absl::StrCat(
        is_encapsulated_key ? "Invalid encapsulated key length: expected "
                            : "Invalid recipient public key length: expected ",
        expected, " bytes, got ", encoded.size(), " bytes"));
  }
  return absl::OkStatus();
}

}  // namespace

std::string ConcatenatePayload(absl::string_view encapsulated_key,
                               absl::string_view ciphertext) {
  return absl::StrCat(encapsulated_key, ciphertext);
}

absl::StatusOr<HpkePayloadView> SplitPayload(const HpkeKem& kem,
                                             absl::string_view payload) {
  size_t encoding_length;
  switch (kem) {
    case HpkeKem::kP256HkdfSha256:
      encoding_length = kP256KemEncodingLengthInBytes;
      break;
    case HpkeKem::kP384HkdfSha384:
      encoding_length = kP384KemEncodingLengthInBytes;
      break;
    case HpkeKem::kX25519HkdfSha256:
      encoding_length = kX25519KemEncodingLengthInBytes;
      break;
    case HpkeKem::kXWing:
      encoding_length = kXWingKemEncodingLengthInBytes;
      break;
    case HpkeKem::kMlKem768:
      encoding_length = kMlKem768EncodingLengthInBytes;
      break;
    case HpkeKem::kMlKem1024:
      encoding_length = kMlKem1024EncodingLengthInBytes;
      break;
    default:
      return absl::Status(
          absl::StatusCode::kInvalidArgument,
          absl::StrCat("Unable to split HPKE payload for KEM type ", kem));
  }
  if (payload.size() < encoding_length) {
    return absl::InvalidArgumentError(
        absl::StrCat("HPKE payload is too short; expected at least ",
                     encoding_length, " bytes, got ", payload.size()));
  }
  return HpkePayloadView(payload.substr(0, encoding_length),
                         payload.substr(encoding_length));
}

absl::StatusOr<std::unique_ptr<HpkeContext>> HpkeContext::SetupSender(
    const HpkeParams& params, absl::string_view recipient_public_key,
    absl::string_view info) {
  if (recipient_public_key.empty()) {
    return absl::Status(absl::StatusCode::kInvalidArgument,
                        "Recipient public key is empty.");
  }
  absl::Status length_status =
      CheckKemEncodedLength(params, recipient_public_key,
                            /*is_encapsulated_key=*/false);
  if (!length_status.ok()) return length_status;
  absl::StatusOr<SenderHpkeContextBoringSsl> sender_context =
      HpkeContextBoringSsl::SetupSender(params, recipient_public_key, info);
  if (!sender_context.ok()) {
    return sender_context.status();
  }
  return {absl::WrapUnique(new HpkeContext(
      sender_context->encapsulated_key, std::move(sender_context->context)))};
}

absl::StatusOr<std::unique_ptr<HpkeContext>> HpkeContext::SetupRecipient(
    const HpkeParams& params, const SecretData& recipient_private_key,
    absl::string_view encapsulated_key, absl::string_view info) {
  if (recipient_private_key.empty()) {
    return absl::Status(absl::StatusCode::kInvalidArgument,
                        "Recipient private key is empty.");
  }
  if (encapsulated_key.empty()) {
    return absl::Status(absl::StatusCode::kInvalidArgument,
                        "Encapsulated key is empty.");
  }
  absl::Status length_status = CheckKemEncodedLength(
      params, encapsulated_key, /*is_encapsulated_key=*/true);
  if (!length_status.ok()) return length_status;
  absl::StatusOr<std::unique_ptr<HpkeContextBoringSsl>> context =
      HpkeContextBoringSsl::SetupRecipient(params, recipient_private_key,
                                           encapsulated_key, info);
  if (!context.ok()) {
    return context.status();
  }
  return {
      absl::WrapUnique(new HpkeContext(encapsulated_key, *std::move(context)))};
}

}  // namespace internal
}  // namespace tink
}  // namespace crypto
