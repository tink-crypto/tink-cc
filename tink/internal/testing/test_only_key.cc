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

#include "tink/internal/testing/test_only_key.h"

#include <memory>
#include <string>
#include <utility>

#include "absl/status/status.h"
#include "absl/status/status_macros.h"
#include "absl/status/statusor.h"
#include "absl/strings/escaping.h"
#include "absl/strings/string_view.h"
#include "absl/types/optional.h"
#include "tink/aead.h"
#include "tink/internal/internal_insecure_secret_key_access.h"
#include "tink/internal/key_parser.h"
#include "tink/internal/key_serializer.h"
#include "tink/internal/mutable_serialization_registry.h"
#include "tink/internal/output_prefix_util.h"
#include "tink/internal/parameters_parser.h"
#include "tink/internal/parameters_serializer.h"
#include "tink/internal/proto_key_serialization.h"
#include "tink/internal/proto_parameters_serialization.h"
#include "tink/internal/serialization_registry.h"
#include "tink/internal/testing/test_only_asymmetric_parameters.h"
#include "tink/internal/testing/test_only_private_key.h"
#include "tink/internal/testing/test_only_public_key.h"
#include "tink/key.h"
#include "tink/parameters.h"
#include "tink/partial_key_access.h"
#include "tink/partial_key_access_token.h"
#include "tink/restricted_data.h"
#include "tink/rtti.h"
#include "tink/secret_key_access_token.h"
#include "tink/util/test_util.h"
#include "proto/test_only_key.pb.h"
#include "proto/tink.tinkpb.h"

namespace crypto {
namespace tink {
namespace internal {
namespace {

using ::google::crypto::tink::TestOnlyKeyFormat;
using ::google::crypto::tink::internal::KeyDataTP;
using ::google::crypto::tink::internal::OutputPrefixTypeTP;
using TestOnlyKeyProto = ::google::crypto::tink::TestOnlyKey;
using TestOnlyPrivateKeyProto = ::google::crypto::tink::TestOnlyPrivateKey;
using TestOnlyPublicKeyProto = ::google::crypto::tink::TestOnlyPublicKey;
using Variant = TestOnlyParameters::Variant;

absl::StatusOr<Variant> ToVariant(OutputPrefixTypeTP output_prefix_type) {
  switch (output_prefix_type) {
    case OutputPrefixTypeTP::kTink:
      return Variant::kTink;
    case OutputPrefixTypeTP::kCrunchy:
      return Variant::kCrunchy;
    case OutputPrefixTypeTP::kLegacy:
      return Variant::kLegacy;
    case OutputPrefixTypeTP::kRaw:
      return Variant::kNoPrefix;
    default:
      return absl::InvalidArgumentError("Invalid output prefix type");
  }
}

absl::StatusOr<OutputPrefixTypeTP> ToOutputPrefixType(Variant variant) {
  switch (variant) {
    case Variant::kTink:
      return OutputPrefixTypeTP::kTink;
    case Variant::kCrunchy:
      return OutputPrefixTypeTP::kCrunchy;
    case Variant::kLegacy:
      return OutputPrefixTypeTP::kLegacy;
    case Variant::kNoPrefix:
      return OutputPrefixTypeTP::kRaw;
    default:
      return absl::InvalidArgumentError("Invalid variant");
  }
}

absl::StatusOr<TestOnlyParameters> ParseParameters(
    const ProtoParametersSerialization& serialization) {
  if (serialization.GetKeyTemplate().type_url() != kTestOnlyKeyTypeUrl) {
    return absl::InvalidArgumentError("Wrong type URL");
  }
  TestOnlyKeyFormat key_format;
  if (!key_format.ParseFromString(serialization.GetKeyTemplate().value())) {
    return absl::InvalidArgumentError("Failed to parse the key format");
  }
  if (key_format.key_size() != kTestOnlyKeySizeInBytes) {
    return absl::InvalidArgumentError("Invalid key format");
  }
  ABSL_ASSIGN_OR_RETURN(
      Variant variant,
      ToVariant(serialization.GetKeyTemplate().output_prefix_type()));
  return TestOnlyParameters::Create(variant);
}

absl::StatusOr<ProtoParametersSerialization> SerializeParameters(
    const TestOnlyParameters& parameters) {
  ABSL_ASSIGN_OR_RETURN(OutputPrefixTypeTP output_prefix_type,
                        ToOutputPrefixType(parameters.GetVariant()));
  TestOnlyKeyFormat key_format;
  key_format.set_key_size(kTestOnlyKeySizeInBytes);
  return ProtoParametersSerialization::Create(
      kTestOnlyKeyTypeUrl, output_prefix_type, key_format.SerializeAsString());
}

absl::StatusOr<TestOnlyAsymmetricParameters> ParseAsymmetricParameters(
    const ProtoParametersSerialization& serialization) {
  if (serialization.GetKeyTemplate().type_url() != kTestOnlyPrivateKeyTypeUrl) {
    return absl::InvalidArgumentError("Wrong type URL");
  }
  TestOnlyKeyFormat key_format;
  if (!key_format.ParseFromString(serialization.GetKeyTemplate().value())) {
    return absl::InvalidArgumentError("Failed to parse the key format");
  }
  if (key_format.key_size() != kTestOnlyKeySizeInBytes) {
    return absl::InvalidArgumentError("Invalid key format");
  }
  ABSL_ASSIGN_OR_RETURN(
      Variant variant,
      ToVariant(serialization.GetKeyTemplate().output_prefix_type()));
  return TestOnlyAsymmetricParameters::Create(variant);
}

absl::StatusOr<ProtoParametersSerialization> SerializeAsymmetricParameters(
    const TestOnlyAsymmetricParameters& parameters) {
  ABSL_ASSIGN_OR_RETURN(OutputPrefixTypeTP output_prefix_type,
                        ToOutputPrefixType(parameters.GetVariant()));
  TestOnlyKeyFormat key_format;
  key_format.set_key_size(kTestOnlyKeySizeInBytes);
  return ProtoParametersSerialization::Create(kTestOnlyPrivateKeyTypeUrl,
                                              output_prefix_type,
                                              key_format.SerializeAsString());
}

absl::StatusOr<TestOnlyParameters> GetParameters(
    const ProtoKeySerialization& serialization) {
  ABSL_ASSIGN_OR_RETURN(Variant variant,
                        ToVariant(serialization.GetOutputPrefixTypeTP()));
  return TestOnlyParameters::Create(variant);
}

absl::StatusOr<TestOnlyAsymmetricParameters> GetAsymmetricParameters(
    const ProtoKeySerialization& serialization) {
  ABSL_ASSIGN_OR_RETURN(Variant variant,
                        ToVariant(serialization.GetOutputPrefixTypeTP()));
  return TestOnlyAsymmetricParameters::Create(variant);
}

absl::StatusOr<ProtoKeySerialization> CreateKeySerialization(
    absl::string_view type_url, absl::string_view serialized_key,
    SecretKeyAccessToken token, KeyDataTP::KeyMaterialTypeTP key_material_type,
    Variant variant, absl::optional<int> id_requirement) {
  ABSL_ASSIGN_OR_RETURN(OutputPrefixTypeTP output_prefix_type,
                        ToOutputPrefixType(variant));
  return ProtoKeySerialization::Create(
      type_url, RestrictedData(serialized_key, token), key_material_type,
      output_prefix_type, id_requirement);
}

absl::StatusOr<TestOnlySymmetricKey> ParseKey(
    const ProtoKeySerialization& serialization,
    absl::optional<SecretKeyAccessToken> token) {
  if (serialization.TypeUrl() != kTestOnlyKeyTypeUrl) {
    return absl::InvalidArgumentError("Wrong type URL");
  }
  if (!token.has_value()) {
    return absl::PermissionDeniedError("SecretKeyAccess is required");
  }
  TestOnlyKeyProto key;
  if (!key.ParseFromString(
          serialization.SerializedKeyProto().GetSecret(*token))) {
    return absl::InvalidArgumentError("Failed to parse the key");
  }
  if (key.version() != 0) {
    return absl::InvalidArgumentError("Only version 0 keys are accepted");
  }
  ABSL_ASSIGN_OR_RETURN(TestOnlyParameters parameters,
                        GetParameters(serialization));
  return TestOnlySymmetricKey::Create(
      parameters, RestrictedData(key.key_value(), *token),
      serialization.IdRequirement(), GetPartialKeyAccess());
}

absl::StatusOr<ProtoKeySerialization> SerializeKey(
    const TestOnlySymmetricKey& key,
    absl::optional<SecretKeyAccessToken> token) {
  if (!token.has_value()) {
    return absl::PermissionDeniedError("SecretKeyAccess is required");
  }
  TestOnlyKeyProto proto_key;
  proto_key.set_version(0);
  proto_key.set_key_value(
      key.GetKeyBytes(GetPartialKeyAccess()).GetSecret(*token));
  return CreateKeySerialization(
      kTestOnlyKeyTypeUrl, proto_key.SerializeAsString(), *token,
      KeyDataTP::KeyMaterialTypeTP::kSymmetric,
      key.GetParameters().GetVariant(), key.GetIdRequirement());
}

absl::StatusOr<TestOnlyPublicKey> ParsePublicKey(
    const ProtoKeySerialization& serialization,
    absl::optional<SecretKeyAccessToken> token) {
  if (serialization.TypeUrl() != kTestOnlyPublicKeyTypeUrl) {
    return absl::InvalidArgumentError("Wrong type URL");
  }
  TestOnlyPublicKeyProto key;
  if (!key.ParseFromString(serialization.SerializedKeyProto().GetSecret(
          GetInsecureSecretKeyAccessInternal()))) {
    return absl::InvalidArgumentError("Failed to parse the key");
  }
  if (key.version() != 0) {
    return absl::InvalidArgumentError("Only version 0 keys are accepted");
  }
  ABSL_ASSIGN_OR_RETURN(TestOnlyAsymmetricParameters parameters,
                        GetAsymmetricParameters(serialization));
  return TestOnlyPublicKey::Create(parameters, key.key_value(),
                                   serialization.IdRequirement(),
                                   GetPartialKeyAccess());
}

absl::StatusOr<ProtoKeySerialization> SerializePublicKey(
    const TestOnlyPublicKey& key, absl::optional<SecretKeyAccessToken> token) {
  TestOnlyPublicKeyProto proto_key;
  proto_key.set_version(0);
  proto_key.set_key_value(key.GetPublicKeyBytes(GetPartialKeyAccess()));
  return CreateKeySerialization(
      kTestOnlyPublicKeyTypeUrl, proto_key.SerializeAsString(),
      GetInsecureSecretKeyAccessInternal(),
      KeyDataTP::KeyMaterialTypeTP::kAsymmetricPublic,
      key.GetParameters().GetVariant(), key.GetIdRequirement());
}

absl::StatusOr<TestOnlyPrivateKey> ParsePrivateKey(
    const ProtoKeySerialization& serialization,
    absl::optional<SecretKeyAccessToken> token) {
  if (serialization.TypeUrl() != kTestOnlyPrivateKeyTypeUrl) {
    return absl::InvalidArgumentError("Wrong type URL");
  }
  if (!token.has_value()) {
    return absl::PermissionDeniedError("SecretKeyAccess is required");
  }
  TestOnlyPrivateKeyProto key;
  if (!key.ParseFromString(
          serialization.SerializedKeyProto().GetSecret(*token))) {
    return absl::InvalidArgumentError("Failed to parse the key");
  }
  if (key.version() != 0 || key.public_key().version() != 0) {
    return absl::InvalidArgumentError("Only version 0 keys are accepted");
  }
  ABSL_ASSIGN_OR_RETURN(TestOnlyAsymmetricParameters parameters,
                        GetAsymmetricParameters(serialization));
  ABSL_ASSIGN_OR_RETURN(
      TestOnlyPublicKey public_key,
      TestOnlyPublicKey::Create(parameters, key.public_key().key_value(),
                                serialization.IdRequirement(),
                                GetPartialKeyAccess()));
  return TestOnlyPrivateKey::Create(public_key,
                                    RestrictedData(key.key_value(), *token),
                                    GetPartialKeyAccess());
}

absl::StatusOr<ProtoKeySerialization> SerializePrivateKey(
    const TestOnlyPrivateKey& key, absl::optional<SecretKeyAccessToken> token) {
  if (!token.has_value()) {
    return absl::PermissionDeniedError("SecretKeyAccess is required");
  }
  // `version` and `public_key.version` are 0 by default.
  TestOnlyPrivateKeyProto proto_key;
  proto_key.set_key_value(
      key.GetPrivateKeyBytes(GetPartialKeyAccess()).GetSecret(*token));
  proto_key.mutable_public_key()->set_key_value(
      key.GetPublicKey().GetPublicKeyBytes(GetPartialKeyAccess()));
  return CreateKeySerialization(
      kTestOnlyPrivateKeyTypeUrl, proto_key.SerializeAsString(), *token,
      KeyDataTP::KeyMaterialTypeTP::kAsymmetricPrivate,
      key.GetParameters().GetVariant(), key.GetIdRequirement());
}

using TestOnlyParametersParser =
    ParametersParserImpl<ProtoParametersSerialization, TestOnlyParameters>;
using TestOnlyParametersSerializer =
    ParametersSerializerImpl<TestOnlyParameters, ProtoParametersSerialization>;
using TestOnlySymmetricKeyParser =
    KeyParserImpl<ProtoKeySerialization, TestOnlySymmetricKey>;
using TestOnlySymmetricKeySerializer =
    KeySerializerImpl<TestOnlySymmetricKey, ProtoKeySerialization>;
using TestOnlyAsymmetricParametersParser =
    ParametersParserImpl<ProtoParametersSerialization,
                         TestOnlyAsymmetricParameters>;
using TestOnlyAsymmetricParametersSerializer =
    ParametersSerializerImpl<TestOnlyAsymmetricParameters,
                             ProtoParametersSerialization>;
using TestOnlyPrivateKeyParser =
    KeyParserImpl<ProtoKeySerialization, TestOnlyPrivateKey>;
using TestOnlyPrivateKeySerializer =
    KeySerializerImpl<TestOnlyPrivateKey, ProtoKeySerialization>;
using TestOnlyPublicKeyParser =
    KeyParserImpl<ProtoKeySerialization, TestOnlyPublicKey>;
using TestOnlyPublicKeySerializer =
    KeySerializerImpl<TestOnlyPublicKey, ProtoKeySerialization>;

TestOnlyParametersParser* GetParametersParser() {
  static auto* parser =
      new TestOnlyParametersParser(kTestOnlyKeyTypeUrl, ParseParameters);
  return parser;
}

TestOnlyParametersSerializer* GetParametersSerializer() {
  static auto* serializer = new TestOnlyParametersSerializer(
      kTestOnlyKeyTypeUrl, SerializeParameters);
  return serializer;
}

TestOnlySymmetricKeyParser* GetKeyParser() {
  static auto* parser =
      new TestOnlySymmetricKeyParser(kTestOnlyKeyTypeUrl, ParseKey);
  return parser;
}

TestOnlySymmetricKeySerializer* GetKeySerializer() {
  static auto* serializer = new TestOnlySymmetricKeySerializer(SerializeKey);
  return serializer;
}

TestOnlyAsymmetricParametersParser* GetAsymmetricParametersParser() {
  static auto* parser = new TestOnlyAsymmetricParametersParser(
      kTestOnlyPrivateKeyTypeUrl, ParseAsymmetricParameters);
  return parser;
}

TestOnlyAsymmetricParametersSerializer* GetAsymmetricParametersSerializer() {
  static auto* serializer = new TestOnlyAsymmetricParametersSerializer(
      kTestOnlyPrivateKeyTypeUrl, SerializeAsymmetricParameters);
  return serializer;
}

TestOnlyPrivateKeyParser* GetPrivateKeyParser() {
  static auto* parser =
      new TestOnlyPrivateKeyParser(kTestOnlyPrivateKeyTypeUrl, ParsePrivateKey);
  return parser;
}

TestOnlyPrivateKeySerializer* GetPrivateKeySerializer() {
  static auto* serializer =
      new TestOnlyPrivateKeySerializer(SerializePrivateKey);
  return serializer;
}

TestOnlyPublicKeyParser* GetPublicKeyParser() {
  static auto* parser =
      new TestOnlyPublicKeyParser(kTestOnlyPublicKeyTypeUrl, ParsePublicKey);
  return parser;
}

TestOnlyPublicKeySerializer* GetPublicKeySerializer() {
  static auto* serializer = new TestOnlyPublicKeySerializer(SerializePublicKey);
  return serializer;
}

template <typename RegistryT>
absl::Status RegisterTestOnlyProtoSerializationImpl(RegistryT& registry) {
  ABSL_RETURN_IF_ERROR(
      registry.RegisterParametersParser(GetParametersParser()));
  ABSL_RETURN_IF_ERROR(
      registry.RegisterParametersSerializer(GetParametersSerializer()));
  ABSL_RETURN_IF_ERROR(registry.RegisterKeyParser(GetKeyParser()));
  ABSL_RETURN_IF_ERROR(registry.RegisterKeySerializer(GetKeySerializer()));
  ABSL_RETURN_IF_ERROR(
      registry.RegisterParametersParser(GetAsymmetricParametersParser()));
  ABSL_RETURN_IF_ERROR(registry.RegisterParametersSerializer(
      GetAsymmetricParametersSerializer()));
  ABSL_RETURN_IF_ERROR(registry.RegisterKeyParser(GetPrivateKeyParser()));
  ABSL_RETURN_IF_ERROR(
      registry.RegisterKeySerializer(GetPrivateKeySerializer()));
  ABSL_RETURN_IF_ERROR(registry.RegisterKeyParser(GetPublicKeyParser()));
  return registry.RegisterKeySerializer(GetPublicKeySerializer());
}

}  // namespace

absl::StatusOr<TestOnlyParameters> TestOnlyParameters::Create(Variant variant) {
  switch (variant) {
    case Variant::kTink:
    case Variant::kCrunchy:
    case Variant::kLegacy:
    case Variant::kNoPrefix:
      return TestOnlyParameters(variant);
    default:
      return absl::InvalidArgumentError("Invalid variant");
  }
}

bool TestOnlyParameters::operator==(const Parameters& other) const {
  const TestOnlyParameters* that =
      DynamicCast<const TestOnlyParameters*>(&other);
  return that != nullptr && variant_ == that->variant_;
}

absl::StatusOr<std::string> ComputeTestOnlyOutputPrefix(
    TestOnlyParameters::Variant variant, absl::optional<int> id_requirement) {
  if ((variant != Variant::kNoPrefix) != id_requirement.has_value()) {
    return absl::InvalidArgumentError(
        "The ID requirement doesn't match the variant");
  }
  switch (variant) {
    case Variant::kNoPrefix:
      return std::string("");
    case Variant::kCrunchy:
    case Variant::kLegacy:
      return ComputeOutputPrefix(0, *id_requirement);
    case Variant::kTink:
      return ComputeOutputPrefix(1, *id_requirement);
    default:
      return absl::InvalidArgumentError("Invalid variant");
  }
}

absl::StatusOr<TestOnlySymmetricKey> TestOnlySymmetricKey::Create(
    const TestOnlyParameters& parameters, const RestrictedData& key_bytes,
    absl::optional<int> id_requirement, PartialKeyAccessToken token) {
  ABSL_ASSIGN_OR_RETURN(
      std::string output_prefix,
      ComputeTestOnlyOutputPrefix(parameters.GetVariant(), id_requirement));
  return TestOnlySymmetricKey(parameters, key_bytes, id_requirement,
                              std::move(output_prefix));
}

bool TestOnlySymmetricKey::operator==(const Key& other) const {
  const TestOnlySymmetricKey* that =
      DynamicCast<const TestOnlySymmetricKey*>(&other);
  return that != nullptr && parameters_ == that->parameters_ &&
         key_bytes_ == that->key_bytes_ &&
         id_requirement_ == that->id_requirement_;
}

absl::Status RegisterTestOnlyProtoSerialization() {
  return RegisterTestOnlyProtoSerializationImpl(
      MutableSerializationRegistry::GlobalInstance());
}

absl::Status RegisterTestOnlyProtoSerializationWithRegistry(
    SerializationRegistry& registry) {
  return RegisterTestOnlyProtoSerializationImpl(registry);
}

absl::StatusOr<std::unique_ptr<Key>> CreateTestOnlyKey(
    const TestOnlyParameters& parameters, absl::optional<int> id_requirement) {
  RestrictedData key_bytes(kTestOnlyKeySizeInBytes);
  ABSL_ASSIGN_OR_RETURN(
      TestOnlySymmetricKey key,
      TestOnlySymmetricKey::Create(parameters, key_bytes, id_requirement,
                                   GetPartialKeyAccess()));
  return {std::make_unique<TestOnlySymmetricKey>(std::move(key))};
}

absl::StatusOr<std::unique_ptr<Aead>> NewTestOnlyAead(
    const TestOnlySymmetricKey& key) {
  return {std::make_unique<test::DummyAead>(
      absl::BytesToHexString(
          key.GetKeyBytes(GetPartialKeyAccess())
              .GetSecret(GetInsecureSecretKeyAccessInternal())),
      key.GetOutputPrefix())};
}

}  // namespace internal
}  // namespace tink
}  // namespace crypto
