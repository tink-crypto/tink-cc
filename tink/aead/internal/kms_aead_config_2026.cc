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

#include "tink/aead/internal/kms_aead_config_2026.h"

#include <memory>
#include <string>
#include <utility>

#include "absl/status/status.h"
#include "absl/status/status_macros.h"
#include "absl/status/statusor.h"
#include "absl/strings/string_view.h"
#include "tink/aead.h"
#include "tink/aead/aead_parameters.h"
#include "tink/aead/aead_wrapper.h"
#include "tink/aead/internal/full_aead_adapter.h"
#include "tink/aead/internal/legacy_kms_aead_proto_serialization_impl.h"
#include "tink/aead/internal/legacy_kms_envelope_aead_proto_serialization_impl.h"
#include "tink/aead/kms_envelope_aead.h"
#include "tink/aead/legacy_kms_aead_key.h"
#include "tink/aead/legacy_kms_aead_parameters.h"
#include "tink/aead/legacy_kms_aead_proto_serialization.h"
#include "tink/aead/legacy_kms_envelope_aead_key.h"
#include "tink/aead/legacy_kms_envelope_aead_parameters.h"
#include "tink/aead/legacy_kms_envelope_aead_proto_serialization.h"
#include "tink/configuration.h"
#include "tink/internal/configuration_impl.h"
#include "tink/internal/fips_utils.h"
#include "tink/internal/primitive_mode.h"
#include "tink/internal/proto_parameters_serialization.h"
#include "tink/internal/serialization_registry.h"
#include "tink/internal/tink_proto_struct_conversions.h"
#include "tink/kms_client.h"
#include "tink/kms_clients.h"
#include "proto/tink.pb.h"

namespace crypto {
namespace tink {
namespace internal {
namespace {

// Owning adapter that wraps a raw `Aead` with an output prefix via
// `FullAeadAdapter`.
class PrefixedAead : public Aead {
 public:
  PrefixedAead(std::unique_ptr<Aead> raw_aead, std::string output_prefix)
      : raw_aead_(std::move(raw_aead)),
        output_prefix_(std::move(output_prefix)) {}

  absl::StatusOr<std::string> Encrypt(
      absl::string_view plaintext,
      absl::string_view associated_data) const override {
    return FullAeadAdapter(raw_aead_.get(), output_prefix_)
        .Encrypt(plaintext, associated_data);
  }

  absl::StatusOr<std::string> Decrypt(
      absl::string_view ciphertext,
      absl::string_view associated_data) const override {
    return FullAeadAdapter(raw_aead_.get(), output_prefix_)
        .Decrypt(ciphertext, associated_data);
  }

 private:
  std::unique_ptr<Aead> raw_aead_;
  std::string output_prefix_;
};

std::unique_ptr<Aead> WrapWithOutputPrefix(std::unique_ptr<Aead> raw_aead,
                                           absl::string_view output_prefix) {
  if (output_prefix.empty()) {
    return raw_aead;
  }
  return std::make_unique<PrefixedAead>(std::move(raw_aead),
                                        std::string(output_prefix));
}

absl::StatusOr<std::unique_ptr<Aead>> GetRemoteAead(absl::string_view key_uri) {
  ABSL_ASSIGN_OR_RETURN(const KmsClient* kms_client, KmsClients::Get(key_uri));
  ABSL_ASSIGN_OR_RETURN(std::unique_ptr<Aead> remote_aead,
                        kms_client->GetAead(key_uri));
  if (remote_aead == nullptr) {
    return absl::InvalidArgumentError("KmsClient::GetAead returned null.");
  }
  return remote_aead;
}

absl::StatusOr<google::crypto::tink::KeyTemplate> SerializeDekParameters(
    const AeadParameters& dek_parameters) {
  ABSL_ASSIGN_OR_RETURN(
      std::unique_ptr<ProtoParametersSerialization> serialization,
      GetLegacyKmsEnvelopeAeadDekSerializationRegistry()
          .SerializeParameters<ProtoParametersSerialization>(dek_parameters));
  return ToProtoKeyTemplate(serialization->GetKeyTemplate());
}

absl::StatusOr<std::unique_ptr<Aead>> CreateLegacyKmsAead(
    const LegacyKmsAeadKey& key) {
  ABSL_RETURN_IF_ERROR(ChecksFipsCompatibility(FipsCompatibility::kNotFips));
  ABSL_ASSIGN_OR_RETURN(std::unique_ptr<Aead> remote_aead,
                        GetRemoteAead(key.GetParameters().GetKeyUri()));
  return WrapWithOutputPrefix(std::move(remote_aead), key.GetOutputPrefix());
}

absl::StatusOr<std::unique_ptr<Aead>> CreateLegacyKmsEnvelopeAead(
    const LegacyKmsEnvelopeAeadKey& key) {
  ABSL_RETURN_IF_ERROR(ChecksFipsCompatibility(FipsCompatibility::kNotFips));
  ABSL_ASSIGN_OR_RETURN(std::unique_ptr<Aead> remote_aead,
                        GetRemoteAead(key.GetParameters().GetKeyUri()));
  ABSL_ASSIGN_OR_RETURN(
      google::crypto::tink::KeyTemplate dek_template,
      SerializeDekParameters(key.GetParameters().GetDekParameters()));
  ABSL_ASSIGN_OR_RETURN(
      std::unique_ptr<Aead> envelope_aead,
      KmsEnvelopeAead::New(dek_template, std::move(remote_aead)));
  return WrapWithOutputPrefix(std::move(envelope_aead), key.GetOutputPrefix());
}

}  // namespace

absl::Status AddKmsAead2026(Configuration& config) {
  ABSL_ASSIGN_OR_RETURN(SerializationRegistry * serialization_registry,
                        ConfigurationImpl::GetSerializationRegistry(config));
  ABSL_RETURN_IF_ERROR(RegisterLegacyKmsAeadProtoSerializationWithRegistry(
      *serialization_registry));
  ABSL_RETURN_IF_ERROR(
      RegisterLegacyKmsEnvelopeAeadProtoSerializationWithRegistry(
          *serialization_registry));

  ABSL_RETURN_IF_ERROR(RegisterLegacyKmsAeadProtoSerialization());
  ABSL_RETURN_IF_ERROR(RegisterLegacyKmsEnvelopeAeadProtoSerialization());

  ABSL_RETURN_IF_ERROR(ConfigurationImpl::AddPrimitiveWrapper(
      std::make_unique<AeadWrapper>(), config, PrimitiveMode::kPreferFull));
  ABSL_RETURN_IF_ERROR(
      (ConfigurationImpl::AddPrimitiveGetter<Aead, LegacyKmsAeadKey>(
          CreateLegacyKmsAead, config)));
  return ConfigurationImpl::AddPrimitiveGetter<Aead, LegacyKmsEnvelopeAeadKey>(
      CreateLegacyKmsEnvelopeAead, config);
}

}  // namespace internal
}  // namespace tink
}  // namespace crypto
