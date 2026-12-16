// Copyright 2023 Google LLC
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

#include "tink/internal/serialization_registry.h"

#include <memory>
#include <optional>
#include <string_view>
#include <utility>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/status/status.h"
#include "absl/status/status_matchers.h"
#include "absl/status/statusor.h"
#include "absl/strings/string_view.h"
#include "absl/types/optional.h"
#include "tink/insecure_secret_key_access.h"
#include "tink/internal/key_parser.h"
#include "tink/internal/key_serializer.h"
#include "tink/internal/parameters_parser.h"
#include "tink/internal/parameters_serializer.h"
#include "tink/internal/parser_index.h"
#include "tink/internal/proto_key_serialization.h"
#include "tink/internal/proto_parameters_serialization.h"
#include "tink/internal/serialization.h"
#include "tink/internal/serialization_test_util.h"
#include "tink/internal/serializer_index.h"
#include "tink/key.h"
#include "tink/parameters.h"
#include "tink/restricted_data.h"
#include "tink/rtti.h"
#include "tink/secret_key_access_token.h"
#include "proto/tink.tinkpb.h"

namespace crypto {
namespace tink {
namespace internal {
namespace {

using ::absl_testing::IsOk;
using ::absl_testing::IsOkAndHolds;
using ::absl_testing::StatusIs;
using ::google::crypto::tink::internal::KeyDataTP;
using ::google::crypto::tink::internal::OutputPrefixTypeTP;
using ::testing::Eq;
using ::testing::HasSubstr;
using ::testing::IsFalse;
using ::testing::IsNull;
using ::testing::IsTrue;
using ::testing::NotNull;

TEST(SerializationRegistryTest, ParseParameters) {
  SerializationRegistry registry;
  ParametersParserImpl<NoIdSerialization, NoIdParams> parser1(kNoIdTypeUrl,
                                                              ParseNoIdParams);
  ParametersParserImpl<IdParamsSerialization, IdParams> parser2(kIdTypeUrl,
                                                                ParseIdParams);
  ASSERT_THAT(registry.RegisterParametersParser(&parser1), IsOk());
  ASSERT_THAT(registry.RegisterParametersParser(&parser2), IsOk());

  absl::StatusOr<std::unique_ptr<Parameters>> no_id_params =
      registry.ParseParameters(NoIdSerialization());
  ASSERT_THAT(no_id_params, IsOk());
  EXPECT_THAT((*no_id_params)->HasIdRequirement(), IsFalse());
  EXPECT_THAT(GetTypeIndex(**no_id_params), GetStaticTypeIndex<NoIdParams>());

  absl::StatusOr<std::unique_ptr<Parameters>> id_params =
      registry.ParseParameters(IdParamsSerialization());
  ASSERT_THAT(id_params, IsOk());
  EXPECT_THAT((*id_params)->HasIdRequirement(), IsTrue());
  EXPECT_THAT(GetTypeIndex(**id_params), GetStaticTypeIndex<IdParams>());
}

TEST(MutableSerializationRegistryTest, ParseParametersWithLegacyFallback) {
  SerializationRegistry registry;
  ParametersParserImpl<IdParamsSerialization, IdParams> parser(kIdTypeUrl,
                                                               ParseIdParams);
  ASSERT_THAT(registry.RegisterParametersParser(&parser), IsOk());

  // Parse parameters with registered parameters parser.
  absl::StatusOr<std::unique_ptr<Parameters>> id_params =
      registry.ParseParametersWithLegacyFallback(IdParamsSerialization());
  ASSERT_THAT(id_params, IsOk());
  EXPECT_THAT((*id_params)->HasIdRequirement(), IsTrue());
  EXPECT_THAT(GetTypeIndex(**id_params), GetStaticTypeIndex<IdParams>());

  // Parse parameters without registered parameters parser.
  absl::StatusOr<ProtoParametersSerialization> serialization =
      ProtoParametersSerialization::Create(
          "type_url", OutputPrefixTypeTP::kTink, "serialized_proto");
  ASSERT_THAT(serialization, IsOk());
  EXPECT_THAT(registry.ParseParameters(*serialization).status(),
              StatusIs(absl::StatusCode::kNotFound));

  // Fall back to legacy proto parameters.
  absl::StatusOr<std::unique_ptr<Parameters>> proto_parameters =
      registry.ParseParametersWithLegacyFallback(*serialization);
  ASSERT_THAT(proto_parameters, IsOk());
  EXPECT_THAT((*proto_parameters)->HasIdRequirement(), IsTrue());
}

TEST(SerializationRegistryTest, ParseParametersPropagatesParserError) {
  SerializationRegistry registry;
  ParametersParserImpl<NoIdSerialization, NoIdParams> parser(
      kNoIdTypeUrl,
      +[](const NoIdSerialization&) -> absl::StatusOr<NoIdParams> {
        return absl::Status(absl::StatusCode::kInvalidArgument,
                            "parameters parsing failed");
      });
  ASSERT_THAT(registry.RegisterParametersParser(&parser), IsOk());

  EXPECT_THAT(registry.ParseParameters(NoIdSerialization()),
              StatusIs(absl::StatusCode::kInvalidArgument,
                       "parameters parsing failed"));
}

TEST(SerializationRegistryTest, ParseParametersPropagatesParserNotFound) {
  SerializationRegistry registry;
  ParametersParserImpl<NoIdSerialization, NoIdParams> parser(
      kNoIdTypeUrl,
      +[](const NoIdSerialization&) -> absl::StatusOr<NoIdParams> {
        return absl::NotFoundError("nested parameters parser missing");
      });
  ASSERT_THAT(registry.RegisterParametersParser(&parser), IsOk());

  EXPECT_THAT(registry.ParseParameters(NoIdSerialization()),
              StatusIs(absl::StatusCode::kNotFound,
                       "nested parameters parser missing"));
}

TEST(SerializationRegistryTest, ParseParametersReturnsNull) {
  class NullParametersParser : public ParametersParser {
   public:
    absl::StatusOr<std::unique_ptr<Parameters>> ParseParameters(
        const Serialization&) const override {
      return nullptr;
    }
    absl::string_view ObjectIdentifier() const override { return kNoIdTypeUrl; }
    ParserIndex Index() const override {
      return ParserIndex::Create<NoIdSerialization>(kNoIdTypeUrl);
    }
  };

  SerializationRegistry registry;
  NullParametersParser parser;
  ASSERT_THAT(registry.RegisterParametersParser(&parser), IsOk());

  EXPECT_THAT(registry.ParseParameters(NoIdSerialization()),
              StatusIs(absl::StatusCode::kInternal, HasSubstr("nullptr")));
}

TEST(SerializationRegistryTest, ParseParametersWithLegacyFallbackReturnsNull) {
  class NullParametersParser : public ParametersParser {
   public:
    absl::StatusOr<std::unique_ptr<Parameters>> ParseParameters(
        const Serialization&) const override {
      return nullptr;
    }
    absl::string_view ObjectIdentifier() const override { return "type_url"; }
    ParserIndex Index() const override {
      return ParserIndex::Create<ProtoParametersSerialization>("type_url");
    }
  };

  SerializationRegistry registry;
  NullParametersParser parser;
  ASSERT_THAT(registry.RegisterParametersParser(&parser), IsOk());

  absl::StatusOr<ProtoParametersSerialization> serialization =
      ProtoParametersSerialization::Create(
          "type_url", OutputPrefixTypeTP::kTink, "serialized_proto");
  ASSERT_THAT(serialization, IsOk());

  EXPECT_THAT(registry.ParseParametersWithLegacyFallback(*serialization),
              StatusIs(absl::StatusCode::kInternal, HasSubstr("nullptr")));
}

TEST(SerializationRegistryTest, ParseParametersWithoutRegistration) {
  SerializationRegistry registry;

  ASSERT_THAT(registry.ParseParameters(NoIdSerialization()).status(),
              StatusIs(absl::StatusCode::kNotFound));
}

TEST(SerializationRegistryTest, RegisterSameParametersParser) {
  SerializationRegistry registry;
  ParametersParserImpl<NoIdSerialization, NoIdParams> parser(kNoIdTypeUrl,
                                                             ParseNoIdParams);

  EXPECT_THAT(registry.RegisterParametersParser(&parser), IsOk());
  EXPECT_THAT(registry.RegisterParametersParser(&parser), IsOk());
}

TEST(SerializationRegistryTest,
     RegisterDifferentParametersParserWithSameIndex) {
  SerializationRegistry registry;
  ParametersParserImpl<NoIdSerialization, NoIdParams> parser1(kNoIdTypeUrl,
                                                              ParseNoIdParams);
  ParametersParserImpl<NoIdSerialization, NoIdParams> parser2(kNoIdTypeUrl,
                                                              ParseNoIdParams);

  EXPECT_THAT(registry.RegisterParametersParser(&parser1), IsOk());
  EXPECT_THAT(registry.RegisterParametersParser(&parser2),
              StatusIs(absl::StatusCode::kAlreadyExists));
}

TEST(SerializationRegistryTest, SerializeParameters) {
  SerializationRegistry registry;
  ParametersSerializerImpl<NoIdParams, NoIdSerialization> serializer1(
      kNoIdTypeUrl, SerializeNoIdParams);
  ParametersSerializerImpl<IdParams, IdParamsSerialization> serializer2(
      kIdTypeUrl, SerializeIdParams);
  ASSERT_THAT(registry.RegisterParametersSerializer(&serializer1), IsOk());
  ASSERT_THAT(registry.RegisterParametersSerializer(&serializer2), IsOk());

  absl::StatusOr<std::unique_ptr<NoIdSerialization>> serialization1 =
      registry.SerializeParameters<NoIdSerialization>(NoIdParams());
  ASSERT_THAT(serialization1, IsOk());
  EXPECT_THAT((*serialization1)->ObjectIdentifier(), Eq(kNoIdTypeUrl));

  absl::StatusOr<std::unique_ptr<IdParamsSerialization>> serialization2 =
      registry.SerializeParameters<IdParamsSerialization>(IdParams());
  ASSERT_THAT(serialization2, IsOk());
  EXPECT_THAT((*serialization2)->ObjectIdentifier(), Eq(kIdTypeUrl));
}

TEST(SerializationRegistryTest, SerializeParametersReturnsWrongType) {
  class WrongTypeParametersSerializer : public ParametersSerializer {
   public:
    absl::StatusOr<std::unique_ptr<Serialization>> SerializeParameters(
        const Parameters& parameters) const override {
      return std::make_unique<IdParamsSerialization>();
    }
    absl::string_view ObjectIdentifier() const override { return kNoIdTypeUrl; }
    SerializerIndex Index() const override {
      return SerializerIndex::Create<NoIdParams, NoIdSerialization>();
    }
  };

  SerializationRegistry registry;
  WrongTypeParametersSerializer serializer;
  ASSERT_THAT(registry.RegisterParametersSerializer(&serializer), IsOk());

  EXPECT_THAT(
      registry.SerializeParameters<NoIdSerialization>(NoIdParams()).status(),
      StatusIs(absl::StatusCode::kInternal));
}

TEST(SerializationRegistryTest, SerializeParametersReturnsNull) {
  class NullParametersSerializer : public ParametersSerializer {
   public:
    absl::StatusOr<std::unique_ptr<Serialization>> SerializeParameters(
        const Parameters& parameters) const override {
      return nullptr;
    }
    absl::string_view ObjectIdentifier() const override { return kNoIdTypeUrl; }
    SerializerIndex Index() const override {
      return SerializerIndex::Create<NoIdParams, NoIdSerialization>();
    }
  };

  SerializationRegistry registry;
  NullParametersSerializer serializer;
  ASSERT_THAT(registry.RegisterParametersSerializer(&serializer), IsOk());

  EXPECT_THAT(
      registry.SerializeParameters<NoIdSerialization>(NoIdParams()).status(),
      StatusIs(absl::StatusCode::kInternal));
}

TEST(SerializationRegistryTest, SerializeParametersPropagatesSerializerError) {
  ParametersSerializerImpl<NoIdParams, NoIdSerialization> serializer(
      kNoIdTypeUrl, [](NoIdParams) -> absl::StatusOr<NoIdSerialization> {
        return absl::Status(absl::StatusCode::kInvalidArgument,
                            "parameters serialization failed");
      });
  SerializationRegistry registry;
  ASSERT_THAT(registry.RegisterParametersSerializer(&serializer), IsOk());

  EXPECT_THAT(
      registry.SerializeParameters<NoIdSerialization>(NoIdParams()).status(),
      StatusIs(absl::StatusCode::kInvalidArgument,
               "parameters serialization failed"));
}

TEST(SerializationRegistryTest, SerializeParametersWithoutRegistration) {
  SerializationRegistry registry;

  ASSERT_THAT(
      registry.SerializeParameters<NoIdSerialization>(NoIdParams()).status(),
      StatusIs(absl::StatusCode::kNotFound));
}

TEST(SerializationRegistryTest, RegisterSameParametersSerializer) {
  SerializationRegistry registry;
  ParametersSerializerImpl<NoIdParams, NoIdSerialization> serializer(
      kNoIdTypeUrl, SerializeNoIdParams);

  EXPECT_THAT(registry.RegisterParametersSerializer(&serializer), IsOk());
  EXPECT_THAT(registry.RegisterParametersSerializer(&serializer), IsOk());
}

TEST(SerializationRegistryTest,
     RegisterDifferentParametersSerializerWithSameIndex) {
  SerializationRegistry registry;
  ParametersSerializerImpl<NoIdParams, NoIdSerialization> serializer1(
      kNoIdTypeUrl, SerializeNoIdParams);
  ParametersSerializerImpl<NoIdParams, NoIdSerialization> serializer2(
      kNoIdTypeUrl, SerializeNoIdParams);

  EXPECT_THAT(registry.RegisterParametersSerializer(&serializer1), IsOk());
  EXPECT_THAT(registry.RegisterParametersSerializer(&serializer2),
              StatusIs(absl::StatusCode::kAlreadyExists));
}

TEST(SerializationRegistryTest, ParseKey) {
  SerializationRegistry registry;
  KeyParserImpl<NoIdSerialization, NoIdKey> parser1(kNoIdTypeUrl, ParseNoIdKey);
  KeyParserImpl<IdKeySerialization, IdKey> parser2(kIdTypeUrl, ParseIdKey);
  ASSERT_THAT(registry.RegisterKeyParser(&parser1), IsOk());
  ASSERT_THAT(registry.RegisterKeyParser(&parser2), IsOk());

  absl::StatusOr<std::unique_ptr<Key>> no_id_key =
      registry.ParseKey(NoIdSerialization(), InsecureSecretKeyAccess::Get());
  ASSERT_THAT(no_id_key, IsOk());
  EXPECT_THAT(GetTypeIndex(**no_id_key), GetStaticTypeIndex<NoIdKey>());

  absl::StatusOr<std::unique_ptr<Key>> id_key = registry.ParseKey(
      IdKeySerialization(/*id=*/123), InsecureSecretKeyAccess::Get());
  ASSERT_THAT(id_key, IsOk());
  EXPECT_THAT(GetTypeIndex(**id_key), GetStaticTypeIndex<IdKey>());
  EXPECT_THAT((*id_key)->GetIdRequirement(), Eq(123));
}

TEST(SerializationRegistryTest, ParseKeyWithLegacyFallback) {
  SerializationRegistry registry;
  KeyParserImpl<IdKeySerialization, IdKey> parser(kIdTypeUrl, ParseIdKey);
  ASSERT_THAT(registry.RegisterKeyParser(&parser), IsOk());

  // Parse key with registered key parser.
  absl::StatusOr<std::unique_ptr<Key>> id_key =
      registry.ParseKeyWithLegacyFallback(IdKeySerialization(/*id=*/123),
                                          InsecureSecretKeyAccess::Get());
  ASSERT_THAT(id_key, IsOk());
  EXPECT_THAT(GetTypeIndex(**id_key), GetStaticTypeIndex<IdKey>());
  EXPECT_THAT((*id_key)->GetIdRequirement(), Eq(123));

  // Parse key without registered key parser.
  RestrictedData serialized_key =
      RestrictedData("serialized_key", InsecureSecretKeyAccess::Get());
  absl::StatusOr<ProtoKeySerialization> serialization =
      ProtoKeySerialization::Create("type_url", serialized_key,
                                    KeyDataTP::KeyMaterialTypeTP::kSymmetric,
                                    OutputPrefixTypeTP::kTink,
                                    /*id_requirement=*/456);
  ASSERT_THAT(serialization, IsOk());
  EXPECT_THAT(registry.ParseKey(*serialization, InsecureSecretKeyAccess::Get())
                  .status(),
              StatusIs(absl::StatusCode::kNotFound));

  // Fall back to legacy proto key.
  absl::StatusOr<std::unique_ptr<Key>> proto_key =
      registry.ParseKeyWithLegacyFallback(*serialization,
                                          InsecureSecretKeyAccess::Get());
  ASSERT_THAT(proto_key, IsOk());
  EXPECT_THAT((*proto_key)->GetIdRequirement(), Eq(456));
}

TEST(SerializationRegistryTest, ParseKeyNoSecretAccess) {
  SerializationRegistry registry;
  KeyParserImpl<NoIdSerialization, NoIdKey> parser(kNoIdTypeUrl, ParseNoIdKey);
  ASSERT_THAT(registry.RegisterKeyParser(&parser), IsOk());

  absl::StatusOr<std::unique_ptr<Key>> no_id_public_key =
      registry.ParseKey(NoIdSerialization(), std::nullopt);
  ASSERT_THAT(no_id_public_key, IsOk());
  EXPECT_THAT(GetTypeIndex(**no_id_public_key), GetStaticTypeIndex<NoIdKey>());
}

TEST(SerializationRegistryTest, ParseKeyPropagatesParserError) {
  SerializationRegistry registry;
  KeyParserImpl<NoIdSerialization, NoIdKey> parser(
      kNoIdTypeUrl,
      +[](const NoIdSerialization&,
          absl::optional<SecretKeyAccessToken>) -> absl::StatusOr<NoIdKey> {
        return absl::Status(absl::StatusCode::kInvalidArgument,
                            "key parsing failed");
      });
  ASSERT_THAT(registry.RegisterKeyParser(&parser), IsOk());

  EXPECT_THAT(
      registry.ParseKey(NoIdSerialization(), InsecureSecretKeyAccess::Get()),
      StatusIs(absl::StatusCode::kInvalidArgument, "key parsing failed"));
}

TEST(SerializationRegistryTest, ParseKeyPropagatesParserNotFound) {
  SerializationRegistry registry;
  KeyParserImpl<NoIdSerialization, NoIdKey> parser(
      kNoIdTypeUrl,
      +[](const NoIdSerialization&,
          absl::optional<SecretKeyAccessToken>) -> absl::StatusOr<NoIdKey> {
        return absl::NotFoundError("nested key parser missing");
      });
  ASSERT_THAT(registry.RegisterKeyParser(&parser), IsOk());

  EXPECT_THAT(
      registry.ParseKey(NoIdSerialization(), InsecureSecretKeyAccess::Get()),
      StatusIs(absl::StatusCode::kNotFound, "nested key parser missing"));
}

TEST(SerializationRegistryTest, ParseKeyReturnsNull) {
  class NullKeyParser : public KeyParser {
   public:
    absl::StatusOr<std::unique_ptr<Key>> ParseKey(
        const Serialization&,
        absl::optional<SecretKeyAccessToken>) const override {
      return nullptr;
    }
    absl::string_view ObjectIdentifier() const override { return kNoIdTypeUrl; }
    ParserIndex Index() const override {
      return ParserIndex::Create<NoIdSerialization>(kNoIdTypeUrl);
    }
  };

  SerializationRegistry registry;
  NullKeyParser parser;
  ASSERT_THAT(registry.RegisterKeyParser(&parser), IsOk());

  EXPECT_THAT(
      registry.ParseKey(NoIdSerialization(), InsecureSecretKeyAccess::Get()),
      StatusIs(absl::StatusCode::kInternal, HasSubstr("nullptr")));
}

TEST(SerializationRegistryTest, ParseKeyWithLegacyFallbackReturnsNull) {
  class NullKeyParser : public KeyParser {
   public:
    absl::StatusOr<std::unique_ptr<Key>> ParseKey(
        const Serialization&,
        absl::optional<SecretKeyAccessToken>) const override {
      return nullptr;
    }
    absl::string_view ObjectIdentifier() const override { return "type_url"; }
    ParserIndex Index() const override {
      return ParserIndex::Create<ProtoKeySerialization>("type_url");
    }
  };

  SerializationRegistry registry;
  NullKeyParser parser;
  ASSERT_THAT(registry.RegisterKeyParser(&parser), IsOk());

  RestrictedData serialized_key =
      RestrictedData("serialized_key", InsecureSecretKeyAccess::Get());
  absl::StatusOr<ProtoKeySerialization> serialization =
      ProtoKeySerialization::Create("type_url", serialized_key,
                                    KeyDataTP::KeyMaterialTypeTP::kSymmetric,
                                    OutputPrefixTypeTP::kTink,
                                    /*id_requirement=*/456);
  ASSERT_THAT(serialization, IsOk());

  EXPECT_THAT(registry.ParseKeyWithLegacyFallback(
                  *serialization, InsecureSecretKeyAccess::Get()),
              StatusIs(absl::StatusCode::kInternal, HasSubstr("nullptr")));
}

TEST(SerializationRegistryTest, ParseKeyWithoutRegistration) {
  SerializationRegistry registry;

  ASSERT_THAT(
      registry.ParseKey(NoIdSerialization(), InsecureSecretKeyAccess::Get())
          .status(),
      StatusIs(absl::StatusCode::kNotFound));
}

TEST(SerializationRegistryTest, RegisterSameKeyParser) {
  SerializationRegistry registry;
  KeyParserImpl<NoIdSerialization, NoIdKey> parser(kNoIdTypeUrl, ParseNoIdKey);

  EXPECT_THAT(registry.RegisterKeyParser(&parser), IsOk());
  EXPECT_THAT(registry.RegisterKeyParser(&parser), IsOk());
}

TEST(SerializationRegistryTest, RegisterDifferentKeyParserWithSameIndex) {
  SerializationRegistry registry;
  KeyParserImpl<NoIdSerialization, NoIdKey> parser1(kNoIdTypeUrl, ParseNoIdKey);
  KeyParserImpl<NoIdSerialization, NoIdKey> parser2(kNoIdTypeUrl, ParseNoIdKey);

  EXPECT_THAT(registry.RegisterKeyParser(&parser1), IsOk());
  EXPECT_THAT(registry.RegisterKeyParser(&parser2),
              StatusIs(absl::StatusCode::kAlreadyExists));
}

TEST(SerializationRegistryTest, SerializeKey) {
  SerializationRegistry registry;
  KeySerializerImpl<NoIdKey, NoIdSerialization> serializer1(SerializeNoIdKey);
  KeySerializerImpl<IdKey, IdKeySerialization> serializer2(SerializeIdKey);
  ASSERT_THAT(registry.RegisterKeySerializer(&serializer1), IsOk());
  ASSERT_THAT(registry.RegisterKeySerializer(&serializer2), IsOk());

  absl::StatusOr<std::unique_ptr<NoIdSerialization>> serialization1 =
      registry.SerializeKey<NoIdSerialization>(NoIdKey(),
                                               InsecureSecretKeyAccess::Get());
  ASSERT_THAT(serialization1, IsOk());
  EXPECT_THAT((*serialization1)->ObjectIdentifier(), Eq(kNoIdTypeUrl));

  absl::StatusOr<std::unique_ptr<IdKeySerialization>> serialization2 =
      registry.SerializeKey<IdKeySerialization>(IdKey(123),
                                                InsecureSecretKeyAccess::Get());
  ASSERT_THAT(serialization2, IsOk());
  EXPECT_THAT((*serialization2)->ObjectIdentifier(), Eq(kIdTypeUrl));
  EXPECT_THAT((*serialization2)->GetKeyId(), Eq(123));
}

TEST(SerializationRegistryTest, SerializeKeyReturnsWrongType) {
  class WrongTypeKeySerializer : public KeySerializer {
   public:
    absl::StatusOr<std::unique_ptr<Serialization>> SerializeKey(
        const Key& key,
        absl::optional<SecretKeyAccessToken> token) const override {
      return std::make_unique<IdKeySerialization>(/*id=*/123);
    }
    SerializerIndex Index() const override {
      return SerializerIndex::Create<NoIdKey, NoIdSerialization>();
    }
  };

  SerializationRegistry registry;
  WrongTypeKeySerializer serializer;
  ASSERT_THAT(registry.RegisterKeySerializer(&serializer), IsOk());

  EXPECT_THAT(registry
                  .SerializeKey<NoIdSerialization>(
                      NoIdKey(), InsecureSecretKeyAccess::Get())
                  .status(),
              StatusIs(absl::StatusCode::kInternal));
}

TEST(SerializationRegistryTest, SerializeKeyReturnsNull) {
  class NullKeySerializer : public KeySerializer {
   public:
    absl::StatusOr<std::unique_ptr<Serialization>> SerializeKey(
        const Key& key,
        absl::optional<SecretKeyAccessToken> token) const override {
      return nullptr;
    }
    SerializerIndex Index() const override {
      return SerializerIndex::Create<NoIdKey, NoIdSerialization>();
    }
  };

  SerializationRegistry registry;
  NullKeySerializer serializer;
  ASSERT_THAT(registry.RegisterKeySerializer(&serializer), IsOk());

  EXPECT_THAT(registry
                  .SerializeKey<NoIdSerialization>(
                      NoIdKey(), InsecureSecretKeyAccess::Get())
                  .status(),
              StatusIs(absl::StatusCode::kInternal));
}

TEST(SerializationRegistryTest, SerializeKeyPropagatesSerializerError) {
  KeySerializerImpl<NoIdKey, NoIdSerialization> serializer(
      +[](const NoIdKey&, absl::optional<SecretKeyAccessToken>)
          -> absl::StatusOr<NoIdSerialization> {
        return absl::Status(absl::StatusCode::kInvalidArgument,
                            "key serialization failed");
      });
  SerializationRegistry registry;
  ASSERT_THAT(registry.RegisterKeySerializer(&serializer), IsOk());

  EXPECT_THAT(
      registry
          .SerializeKey<NoIdSerialization>(NoIdKey(),
                                           InsecureSecretKeyAccess::Get())
          .status(),
      StatusIs(absl::StatusCode::kInvalidArgument, "key serialization failed"));
}

TEST(SerializationRegistryTest, SerializeKeyNoSecretAccess) {
  SerializationRegistry registry;
  KeySerializerImpl<NoIdKey, NoIdSerialization> serializer(SerializeNoIdKey);
  ASSERT_THAT(registry.RegisterKeySerializer(&serializer), IsOk());

  absl::StatusOr<std::unique_ptr<NoIdSerialization>> serialization =
      registry.SerializeKey<NoIdSerialization>(NoIdKey(), std::nullopt);
  ASSERT_THAT(serialization, IsOk());
  EXPECT_THAT((*serialization)->ObjectIdentifier(), Eq(kNoIdTypeUrl));
}

TEST(SerializationRegistryTest, SerializeKeyWithoutRegistration) {
  SerializationRegistry registry;

  ASSERT_THAT(registry
                  .SerializeKey<NoIdSerialization>(
                      NoIdKey(), InsecureSecretKeyAccess::Get())
                  .status(),
              StatusIs(absl::StatusCode::kNotFound));
}

TEST(SerializationRegistryTest, RegisterSameKeySerializer) {
  SerializationRegistry registry;
  KeySerializerImpl<NoIdKey, NoIdSerialization> serializer(SerializeNoIdKey);

  EXPECT_THAT(registry.RegisterKeySerializer(&serializer), IsOk());
  EXPECT_THAT(registry.RegisterKeySerializer(&serializer), IsOk());
}

TEST(SerializationRegistryTest, RegisterDifferentKeySerializerWithSameIndex) {
  SerializationRegistry registry;
  KeySerializerImpl<NoIdKey, NoIdSerialization> serializer1(SerializeNoIdKey);
  KeySerializerImpl<NoIdKey, NoIdSerialization> serializer2(SerializeNoIdKey);

  EXPECT_THAT(registry.RegisterKeySerializer(&serializer1), IsOk());
  EXPECT_THAT(registry.RegisterKeySerializer(&serializer2),
              StatusIs(absl::StatusCode::kAlreadyExists));
}

TEST(SerializationRegistryTest, RegistryCopy) {
  SerializationRegistry registry1;
  ParametersParserImpl<NoIdSerialization, NoIdParams> parser1(kNoIdTypeUrl,
                                                              ParseNoIdParams);
  ParametersSerializerImpl<NoIdParams, NoIdSerialization> serializer1(
      kNoIdTypeUrl, SerializeNoIdParams);
  KeyParserImpl<NoIdSerialization, NoIdKey> parser2(kNoIdTypeUrl, ParseNoIdKey);
  KeySerializerImpl<NoIdKey, NoIdSerialization> serializer2(SerializeNoIdKey);
  ASSERT_THAT(registry1.RegisterParametersParser(&parser1), IsOk());
  ASSERT_THAT(registry1.RegisterParametersSerializer(&serializer1), IsOk());
  ASSERT_THAT(registry1.RegisterKeyParser(&parser2), IsOk());
  ASSERT_THAT(registry1.RegisterKeySerializer(&serializer2), IsOk());

  SerializationRegistry registry2(registry1);

  absl::StatusOr<std::unique_ptr<Parameters>> params =
      registry2.ParseParameters(NoIdSerialization());
  ASSERT_THAT(params, IsOk());
  EXPECT_THAT((*params)->HasIdRequirement(), IsFalse());
  EXPECT_THAT(GetTypeIndex(**params), GetStaticTypeIndex<NoIdParams>());

  absl::StatusOr<std::unique_ptr<NoIdSerialization>> params_serialization =
      registry2.SerializeParameters<NoIdSerialization>(NoIdParams());
  ASSERT_THAT(params_serialization, IsOk());
  EXPECT_THAT((*params_serialization)->ObjectIdentifier(), Eq(kNoIdTypeUrl));

  absl::StatusOr<std::unique_ptr<Key>> key =
      registry2.ParseKey(NoIdSerialization(), InsecureSecretKeyAccess::Get());
  ASSERT_THAT(key, IsOk());
  EXPECT_THAT(GetTypeIndex(**key), GetStaticTypeIndex<NoIdKey>());

  absl::StatusOr<std::unique_ptr<NoIdSerialization>> key_serialization =
      registry2.SerializeKey<NoIdSerialization>(NoIdKey(),
                                                InsecureSecretKeyAccess::Get());
  ASSERT_THAT(key_serialization, IsOk());
  EXPECT_THAT((*key_serialization)->ObjectIdentifier(), Eq(kNoIdTypeUrl));

  // Mutating the copy does not affect the original registry.
  ParametersParserImpl<IdParamsSerialization, IdParams> id_params_parser(
      kIdTypeUrl, ParseIdParams);
  ParametersSerializerImpl<IdParams, IdParamsSerialization>
      id_params_serializer(kIdTypeUrl, SerializeIdParams);
  KeyParserImpl<IdKeySerialization, IdKey> id_key_parser(kIdTypeUrl,
                                                         ParseIdKey);
  KeySerializerImpl<IdKey, IdKeySerialization> id_key_serializer(
      SerializeIdKey);
  ASSERT_THAT(registry2.RegisterParametersParser(&id_params_parser), IsOk());
  ASSERT_THAT(registry2.RegisterParametersSerializer(&id_params_serializer),
              IsOk());
  ASSERT_THAT(registry2.RegisterKeyParser(&id_key_parser), IsOk());
  ASSERT_THAT(registry2.RegisterKeySerializer(&id_key_serializer), IsOk());

  EXPECT_THAT(registry2.ParseParameters(IdParamsSerialization()), IsOk());
  EXPECT_THAT(registry2.SerializeParameters<IdParamsSerialization>(IdParams()),
              IsOk());
  EXPECT_THAT(registry2.ParseKey(IdKeySerialization(/*id=*/42),
                                 InsecureSecretKeyAccess::Get()),
              IsOk());
  EXPECT_THAT(registry2.SerializeKey<IdKeySerialization>(
                  IdKey(42), InsecureSecretKeyAccess::Get()),
              IsOk());

  EXPECT_THAT(registry1.ParseParameters(IdParamsSerialization()).status(),
              StatusIs(absl::StatusCode::kNotFound));
  EXPECT_THAT(
      registry1.SerializeParameters<IdParamsSerialization>(IdParams()).status(),
      StatusIs(absl::StatusCode::kNotFound));
  EXPECT_THAT(registry1
                  .ParseKey(IdKeySerialization(/*id=*/42),
                            InsecureSecretKeyAccess::Get())
                  .status(),
              StatusIs(absl::StatusCode::kNotFound));
  EXPECT_THAT(registry1
                  .SerializeKey<IdKeySerialization>(
                      IdKey(42), InsecureSecretKeyAccess::Get())
                  .status(),
              StatusIs(absl::StatusCode::kNotFound));
}

TEST(SerializationRegistryTest, RegistryCopyAssignment) {
  SerializationRegistry registry1;
  ParametersParserImpl<NoIdSerialization, NoIdParams> parser1(kNoIdTypeUrl,
                                                              ParseNoIdParams);
  ParametersSerializerImpl<NoIdParams, NoIdSerialization> serializer1(
      kNoIdTypeUrl, SerializeNoIdParams);
  KeyParserImpl<NoIdSerialization, NoIdKey> parser2(kNoIdTypeUrl, ParseNoIdKey);
  KeySerializerImpl<NoIdKey, NoIdSerialization> serializer2(SerializeNoIdKey);
  ASSERT_THAT(registry1.RegisterParametersParser(&parser1), IsOk());
  ASSERT_THAT(registry1.RegisterParametersSerializer(&serializer1), IsOk());
  ASSERT_THAT(registry1.RegisterKeyParser(&parser2), IsOk());
  ASSERT_THAT(registry1.RegisterKeySerializer(&serializer2), IsOk());

  SerializationRegistry registry2;
  ParametersParserImpl<IdParamsSerialization, IdParams> id_params_parser(
      kIdTypeUrl, ParseIdParams);
  ParametersSerializerImpl<IdParams, IdParamsSerialization>
      id_params_serializer(kIdTypeUrl, SerializeIdParams);
  KeyParserImpl<IdKeySerialization, IdKey> id_key_parser(kIdTypeUrl,
                                                         ParseIdKey);
  KeySerializerImpl<IdKey, IdKeySerialization> id_key_serializer(
      SerializeIdKey);
  ASSERT_THAT(registry2.RegisterParametersParser(&id_params_parser), IsOk());
  ASSERT_THAT(registry2.RegisterParametersSerializer(&id_params_serializer),
              IsOk());
  ASSERT_THAT(registry2.RegisterKeyParser(&id_key_parser), IsOk());
  ASSERT_THAT(registry2.RegisterKeySerializer(&id_key_serializer), IsOk());

  registry2 = registry1;

  EXPECT_THAT(registry2.ParseParameters(NoIdSerialization()), IsOk());
  EXPECT_THAT(registry2.SerializeParameters<NoIdSerialization>(NoIdParams()),
              IsOk());
  EXPECT_THAT(
      registry2.ParseKey(NoIdSerialization(), InsecureSecretKeyAccess::Get()),
      IsOk());
  EXPECT_THAT(registry2.SerializeKey<NoIdSerialization>(
                  NoIdKey(), InsecureSecretKeyAccess::Get()),
              IsOk());

  // Prior entries in `registry2` were overwritten.
  EXPECT_THAT(registry2.ParseParameters(IdParamsSerialization()).status(),
              StatusIs(absl::StatusCode::kNotFound));
  EXPECT_THAT(
      registry2.SerializeParameters<IdParamsSerialization>(IdParams()).status(),
      StatusIs(absl::StatusCode::kNotFound));
  EXPECT_THAT(registry2
                  .ParseKey(IdKeySerialization(/*id=*/42),
                            InsecureSecretKeyAccess::Get())
                  .status(),
              StatusIs(absl::StatusCode::kNotFound));
  EXPECT_THAT(registry2
                  .SerializeKey<IdKeySerialization>(
                      IdKey(42), InsecureSecretKeyAccess::Get())
                  .status(),
              StatusIs(absl::StatusCode::kNotFound));

  // Mutating `registry2` after copy-assignment does not affect `registry1`.
  ASSERT_THAT(registry2.RegisterParametersParser(&id_params_parser), IsOk());
  EXPECT_THAT(registry2.ParseParameters(IdParamsSerialization()), IsOk());
  EXPECT_THAT(registry1.ParseParameters(IdParamsSerialization()).status(),
              StatusIs(absl::StatusCode::kNotFound));
}

TEST(SerializationRegistryTest, RegistryMove) {
  SerializationRegistry registry1;
  ParametersParserImpl<NoIdSerialization, NoIdParams> parser1(kNoIdTypeUrl,
                                                              ParseNoIdParams);
  ParametersSerializerImpl<NoIdParams, NoIdSerialization> serializer1(
      kNoIdTypeUrl, SerializeNoIdParams);
  KeyParserImpl<NoIdSerialization, NoIdKey> parser2(kNoIdTypeUrl, ParseNoIdKey);
  KeySerializerImpl<NoIdKey, NoIdSerialization> serializer2(SerializeNoIdKey);
  ASSERT_THAT(registry1.RegisterParametersParser(&parser1), IsOk());
  ASSERT_THAT(registry1.RegisterParametersSerializer(&serializer1), IsOk());
  ASSERT_THAT(registry1.RegisterKeyParser(&parser2), IsOk());
  ASSERT_THAT(registry1.RegisterKeySerializer(&serializer2), IsOk());

  SerializationRegistry registry2(std::move(registry1));

  absl::StatusOr<std::unique_ptr<Parameters>> params =
      registry2.ParseParameters(NoIdSerialization());
  ASSERT_THAT(params, IsOk());
  EXPECT_THAT((*params)->HasIdRequirement(), IsFalse());
  EXPECT_THAT(GetTypeIndex(**params), GetStaticTypeIndex<NoIdParams>());

  absl::StatusOr<std::unique_ptr<NoIdSerialization>> params_serialization =
      registry2.SerializeParameters<NoIdSerialization>(NoIdParams());
  ASSERT_THAT(params_serialization, IsOk());
  EXPECT_THAT((*params_serialization)->ObjectIdentifier(), Eq(kNoIdTypeUrl));

  absl::StatusOr<std::unique_ptr<Key>> key =
      registry2.ParseKey(NoIdSerialization(), InsecureSecretKeyAccess::Get());
  ASSERT_THAT(key, IsOk());
  EXPECT_THAT(GetTypeIndex(**key), GetStaticTypeIndex<NoIdKey>());

  absl::StatusOr<std::unique_ptr<NoIdSerialization>> key_serialization =
      registry2.SerializeKey<NoIdSerialization>(NoIdKey(),
                                                InsecureSecretKeyAccess::Get());
  ASSERT_THAT(key_serialization, IsOk());
  EXPECT_THAT((*key_serialization)->ObjectIdentifier(), Eq(kNoIdTypeUrl));

  // Registering additional entries after moving works.
  ParametersParserImpl<IdParamsSerialization, IdParams> id_params_parser(
      kIdTypeUrl, ParseIdParams);
  ParametersSerializerImpl<IdParams, IdParamsSerialization>
      id_params_serializer(kIdTypeUrl, SerializeIdParams);
  KeyParserImpl<IdKeySerialization, IdKey> id_key_parser(kIdTypeUrl,
                                                         ParseIdKey);
  KeySerializerImpl<IdKey, IdKeySerialization> id_key_serializer(
      SerializeIdKey);
  ASSERT_THAT(registry2.RegisterParametersParser(&id_params_parser), IsOk());
  ASSERT_THAT(registry2.RegisterParametersSerializer(&id_params_serializer),
              IsOk());
  ASSERT_THAT(registry2.RegisterKeyParser(&id_key_parser), IsOk());
  ASSERT_THAT(registry2.RegisterKeySerializer(&id_key_serializer), IsOk());

  EXPECT_THAT(registry2.ParseParameters(IdParamsSerialization()), IsOk());
  EXPECT_THAT(registry2.SerializeParameters<IdParamsSerialization>(IdParams()),
              IsOk());
  EXPECT_THAT(registry2.ParseKey(IdKeySerialization(/*id=*/42),
                                 InsecureSecretKeyAccess::Get()),
              IsOk());
  EXPECT_THAT(registry2.SerializeKey<IdKeySerialization>(
                  IdKey(42), InsecureSecretKeyAccess::Get()),
              IsOk());
}

TEST(SerializationRegistryTest, RegistryMoveAssignment) {
  SerializationRegistry registry1;
  ParametersParserImpl<NoIdSerialization, NoIdParams> parser1(kNoIdTypeUrl,
                                                              ParseNoIdParams);
  ParametersSerializerImpl<NoIdParams, NoIdSerialization> serializer1(
      kNoIdTypeUrl, SerializeNoIdParams);
  KeyParserImpl<NoIdSerialization, NoIdKey> parser2(kNoIdTypeUrl, ParseNoIdKey);
  KeySerializerImpl<NoIdKey, NoIdSerialization> serializer2(SerializeNoIdKey);
  ASSERT_THAT(registry1.RegisterParametersParser(&parser1), IsOk());
  ASSERT_THAT(registry1.RegisterParametersSerializer(&serializer1), IsOk());
  ASSERT_THAT(registry1.RegisterKeyParser(&parser2), IsOk());
  ASSERT_THAT(registry1.RegisterKeySerializer(&serializer2), IsOk());

  SerializationRegistry registry2;
  ParametersParserImpl<IdParamsSerialization, IdParams> id_params_parser(
      kIdTypeUrl, ParseIdParams);
  ParametersSerializerImpl<IdParams, IdParamsSerialization>
      id_params_serializer(kIdTypeUrl, SerializeIdParams);
  KeyParserImpl<IdKeySerialization, IdKey> id_key_parser(kIdTypeUrl,
                                                         ParseIdKey);
  KeySerializerImpl<IdKey, IdKeySerialization> id_key_serializer(
      SerializeIdKey);
  ASSERT_THAT(registry2.RegisterParametersParser(&id_params_parser), IsOk());
  ASSERT_THAT(registry2.RegisterParametersSerializer(&id_params_serializer),
              IsOk());
  ASSERT_THAT(registry2.RegisterKeyParser(&id_key_parser), IsOk());
  ASSERT_THAT(registry2.RegisterKeySerializer(&id_key_serializer), IsOk());

  registry2 = std::move(registry1);

  EXPECT_THAT(registry2.ParseParameters(NoIdSerialization()), IsOk());
  EXPECT_THAT(registry2.SerializeParameters<NoIdSerialization>(NoIdParams()),
              IsOk());
  EXPECT_THAT(
      registry2.ParseKey(NoIdSerialization(), InsecureSecretKeyAccess::Get()),
      IsOk());
  EXPECT_THAT(registry2.SerializeKey<NoIdSerialization>(
                  NoIdKey(), InsecureSecretKeyAccess::Get()),
              IsOk());

  // Prior entries in `registry2` were overwritten.
  EXPECT_THAT(registry2.ParseParameters(IdParamsSerialization()).status(),
              StatusIs(absl::StatusCode::kNotFound));
  EXPECT_THAT(
      registry2.SerializeParameters<IdParamsSerialization>(IdParams()).status(),
      StatusIs(absl::StatusCode::kNotFound));
  EXPECT_THAT(registry2
                  .ParseKey(IdKeySerialization(/*id=*/42),
                            InsecureSecretKeyAccess::Get())
                  .status(),
              StatusIs(absl::StatusCode::kNotFound));
  EXPECT_THAT(registry2
                  .SerializeKey<IdKeySerialization>(
                      IdKey(42), InsecureSecretKeyAccess::Get())
                  .status(),
              StatusIs(absl::StatusCode::kNotFound));

  // Registering additional entries onto `registry2` after move-assignment
  // works.
  ASSERT_THAT(registry2.RegisterParametersParser(&id_params_parser), IsOk());
  ASSERT_THAT(registry2.RegisterParametersSerializer(&id_params_serializer),
              IsOk());
  ASSERT_THAT(registry2.RegisterKeyParser(&id_key_parser), IsOk());
  ASSERT_THAT(registry2.RegisterKeySerializer(&id_key_serializer), IsOk());

  EXPECT_THAT(registry2.ParseParameters(IdParamsSerialization()), IsOk());
  EXPECT_THAT(registry2.SerializeParameters<IdParamsSerialization>(IdParams()),
              IsOk());
  EXPECT_THAT(registry2.ParseKey(IdKeySerialization(/*id=*/42),
                                 InsecureSecretKeyAccess::Get()),
              IsOk());
  EXPECT_THAT(registry2.SerializeKey<IdKeySerialization>(
                  IdKey(42), InsecureSecretKeyAccess::Get()),
              IsOk());
}

TEST(SerializationRegistryTest, DirectRegistrationAndRoundTrip) {
  SerializationRegistry registry;
  ParametersParserImpl<NoIdSerialization, NoIdParams> params_parser(
      kNoIdTypeUrl, ParseNoIdParams);
  ParametersSerializerImpl<NoIdParams, NoIdSerialization> params_serializer(
      kNoIdTypeUrl, SerializeNoIdParams);
  KeyParserImpl<IdKeySerialization, IdKey> key_parser(kIdTypeUrl, ParseIdKey);
  KeySerializerImpl<IdKey, IdKeySerialization> key_serializer(SerializeIdKey);

  ASSERT_THAT(registry.RegisterParametersParser(&params_parser), IsOk());
  ASSERT_THAT(registry.RegisterParametersSerializer(&params_serializer),
              IsOk());
  ASSERT_THAT(registry.RegisterKeyParser(&key_parser), IsOk());
  ASSERT_THAT(registry.RegisterKeySerializer(&key_serializer), IsOk());

  // Re-registering the exact same instances is idempotent.
  EXPECT_THAT(registry.RegisterParametersParser(&params_parser), IsOk());
  EXPECT_THAT(registry.RegisterParametersSerializer(&params_serializer),
              IsOk());
  EXPECT_THAT(registry.RegisterKeyParser(&key_parser), IsOk());
  EXPECT_THAT(registry.RegisterKeySerializer(&key_serializer), IsOk());

  absl::StatusOr<std::unique_ptr<Parameters>> params =
      registry.ParseParameters(NoIdSerialization());
  ASSERT_THAT(params, IsOk());
  EXPECT_THAT(GetTypeIndex(**params), Eq(GetStaticTypeIndex<NoIdParams>()));

  absl::StatusOr<std::unique_ptr<NoIdSerialization>> serialized_params =
      registry.SerializeParameters<NoIdSerialization>(NoIdParams());
  ASSERT_THAT(serialized_params, IsOk());
  EXPECT_THAT((*serialized_params)->ObjectIdentifier(), Eq(kNoIdTypeUrl));

  absl::StatusOr<std::unique_ptr<Key>> key = registry.ParseKey(
      IdKeySerialization(/*id=*/42), InsecureSecretKeyAccess::Get());
  ASSERT_THAT(key, IsOk());
  EXPECT_THAT((*key)->GetIdRequirement(), Eq(42));

  absl::StatusOr<std::unique_ptr<IdKeySerialization>> serialized_key =
      registry.SerializeKey<IdKeySerialization>(IdKey(42),
                                                InsecureSecretKeyAccess::Get());
  ASSERT_THAT(serialized_key, IsOk());
  EXPECT_THAT((*serialized_key)->ObjectIdentifier(), Eq(kIdTypeUrl));
  EXPECT_THAT((*serialized_key)->GetKeyId(), Eq(42));
}

TEST(SerializationRegistryTest, DirectRegistrationRejectsConflicts) {
  SerializationRegistry registry;
  ParametersParserImpl<NoIdSerialization, NoIdParams> params_parser1(
      kNoIdTypeUrl, ParseNoIdParams);
  ParametersParserImpl<NoIdSerialization, NoIdParams> params_parser2(
      kNoIdTypeUrl, ParseNoIdParams);
  ParametersSerializerImpl<NoIdParams, NoIdSerialization> params_serializer1(
      kNoIdTypeUrl, SerializeNoIdParams);
  ParametersSerializerImpl<NoIdParams, NoIdSerialization> params_serializer2(
      kNoIdTypeUrl, SerializeNoIdParams);
  KeyParserImpl<NoIdSerialization, NoIdKey> key_parser1(kNoIdTypeUrl,
                                                        ParseNoIdKey);
  KeyParserImpl<NoIdSerialization, NoIdKey> key_parser2(kNoIdTypeUrl,
                                                        ParseNoIdKey);
  KeySerializerImpl<NoIdKey, NoIdSerialization> key_serializer1(
      SerializeNoIdKey);
  KeySerializerImpl<NoIdKey, NoIdSerialization> key_serializer2(
      SerializeNoIdKey);

  ASSERT_THAT(registry.RegisterParametersParser(&params_parser1), IsOk());
  ASSERT_THAT(registry.RegisterParametersSerializer(&params_serializer1),
              IsOk());
  ASSERT_THAT(registry.RegisterKeyParser(&key_parser1), IsOk());
  ASSERT_THAT(registry.RegisterKeySerializer(&key_serializer1), IsOk());

  EXPECT_THAT(registry.RegisterParametersParser(&params_parser2),
              StatusIs(absl::StatusCode::kAlreadyExists));
  EXPECT_THAT(registry.RegisterParametersSerializer(&params_serializer2),
              StatusIs(absl::StatusCode::kAlreadyExists));
  EXPECT_THAT(registry.RegisterKeyParser(&key_parser2),
              StatusIs(absl::StatusCode::kAlreadyExists));
  EXPECT_THAT(registry.RegisterKeySerializer(&key_serializer2),
              StatusIs(absl::StatusCode::kAlreadyExists));
}

TEST(SerializationRegistryTest, IsEmpty) {
  SerializationRegistry empty_registry;
  EXPECT_THAT(empty_registry.IsEmpty(), IsTrue());

  ParametersParserImpl<NoIdSerialization, NoIdParams> params_parser(
      kNoIdTypeUrl, ParseNoIdParams);
  ParametersSerializerImpl<NoIdParams, NoIdSerialization> params_serializer(
      kNoIdTypeUrl, SerializeNoIdParams);
  KeyParserImpl<IdKeySerialization, IdKey> key_parser(kIdTypeUrl, ParseIdKey);
  KeySerializerImpl<IdKey, IdKeySerialization> key_serializer(SerializeIdKey);

  {
    SerializationRegistry registry;
    ASSERT_THAT(registry.RegisterParametersParser(&params_parser), IsOk());
    EXPECT_THAT(registry.IsEmpty(), IsFalse());
  }
  {
    SerializationRegistry registry;
    ASSERT_THAT(registry.RegisterParametersSerializer(&params_serializer),
                IsOk());
    EXPECT_THAT(registry.IsEmpty(), IsFalse());
  }
  {
    SerializationRegistry registry;
    ASSERT_THAT(registry.RegisterKeyParser(&key_parser), IsOk());
    EXPECT_THAT(registry.IsEmpty(), IsFalse());
  }
  {
    SerializationRegistry registry;
    ASSERT_THAT(registry.RegisterKeySerializer(&key_serializer), IsOk());
    EXPECT_THAT(registry.IsEmpty(), IsFalse());
  }
}

TEST(SerializationRegistryTest,
     ParseParametersWithLegacyFallbackInvalidSerializationType) {
  SerializationRegistry registry;

  EXPECT_THAT(
      registry.ParseParametersWithLegacyFallback(NoIdSerialization()).status(),
      StatusIs(absl::StatusCode::kInternal));
}

TEST(SerializationRegistryTest,
     ParseKeyWithLegacyFallbackInvalidSerializationType) {
  SerializationRegistry registry;

  EXPECT_THAT(
      registry
          .ParseKeyWithLegacyFallback(NoIdSerialization(),
                                      InsecureSecretKeyAccess::Get())
          .status(),
      StatusIs(absl::StatusCode::kInternal));
}

TEST(SerializationRegistryTest, TryParseParameters) {
  SerializationRegistry registry;
  EXPECT_THAT(registry.TryParseParameters(NoIdSerialization()),
              IsOkAndHolds(IsNull()));

  ParametersParserImpl<NoIdSerialization, NoIdParams> parser(kNoIdTypeUrl,
                                                             ParseNoIdParams);
  ASSERT_THAT(registry.RegisterParametersParser(&parser), IsOk());

  absl::StatusOr<std::unique_ptr<Parameters>> params =
      registry.TryParseParameters(NoIdSerialization());
  ASSERT_THAT(params, IsOkAndHolds(NotNull()));
  EXPECT_THAT(GetTypeIndex(**params), GetStaticTypeIndex<NoIdParams>());
}

TEST(SerializationRegistryTest, TryParseParametersReturnsNull) {
  class NullParametersParser : public ParametersParser {
   public:
    absl::StatusOr<std::unique_ptr<Parameters>> ParseParameters(
        const Serialization&) const override {
      return nullptr;
    }
    absl::string_view ObjectIdentifier() const override { return kNoIdTypeUrl; }
    ParserIndex Index() const override {
      return ParserIndex::Create<NoIdSerialization>(kNoIdTypeUrl);
    }
  };

  SerializationRegistry registry;
  NullParametersParser parser;
  ASSERT_THAT(registry.RegisterParametersParser(&parser), IsOk());

  EXPECT_THAT(registry.TryParseParameters(NoIdSerialization()),
              StatusIs(absl::StatusCode::kInternal, HasSubstr("nullptr")));
}

TEST(SerializationRegistryTest, TryParseParametersPropagatesParserNotFound) {
  SerializationRegistry registry;
  ParametersParserImpl<ProtoParametersSerialization, NoIdParams> parser(
      "type_url",
      +[](const ProtoParametersSerialization&) -> absl::StatusOr<NoIdParams> {
        return absl::NotFoundError("nested parameters parser missing");
      });
  ASSERT_THAT(registry.RegisterParametersParser(&parser), IsOk());

  absl::StatusOr<ProtoParametersSerialization> serialization =
      ProtoParametersSerialization::Create(
          "type_url", OutputPrefixTypeTP::kTink, "serialized_proto");
  ASSERT_THAT(serialization, IsOk());

  EXPECT_THAT(registry.TryParseParameters(*serialization),
              StatusIs(absl::StatusCode::kNotFound,
                       HasSubstr("nested parameters parser missing")));
}

TEST(SerializationRegistryTest,
     ParseParametersWithLegacyFallbackPropagatesParserNotFound) {
  SerializationRegistry registry;
  ParametersParserImpl<ProtoParametersSerialization, NoIdParams> parser(
      "type_url",
      +[](const ProtoParametersSerialization&) -> absl::StatusOr<NoIdParams> {
        return absl::NotFoundError("nested parameters parser missing");
      });
  ASSERT_THAT(registry.RegisterParametersParser(&parser), IsOk());

  absl::StatusOr<ProtoParametersSerialization> serialization =
      ProtoParametersSerialization::Create(
          "type_url", OutputPrefixTypeTP::kTink, "serialized_proto");
  ASSERT_THAT(serialization, IsOk());

  EXPECT_THAT(registry.ParseParametersWithLegacyFallback(*serialization),
              StatusIs(absl::StatusCode::kNotFound,
                       HasSubstr("nested parameters parser missing")));
}

TEST(SerializationRegistryTest, TrySerializeParameters) {
  SerializationRegistry registry;
  EXPECT_THAT(registry.TrySerializeParameters<NoIdSerialization>(NoIdParams()),
              IsOkAndHolds(IsNull()));

  ParametersSerializerImpl<NoIdParams, NoIdSerialization> serializer(
      kNoIdTypeUrl, SerializeNoIdParams);
  ASSERT_THAT(registry.RegisterParametersSerializer(&serializer), IsOk());

  absl::StatusOr<std::unique_ptr<NoIdSerialization>> serialization =
      registry.TrySerializeParameters<NoIdSerialization>(NoIdParams());
  ASSERT_THAT(serialization, IsOkAndHolds(NotNull()));
  EXPECT_THAT((*serialization)->ObjectIdentifier(), Eq(kNoIdTypeUrl));
}

TEST(SerializationRegistryTest, TrySerializeParametersReturnsWrongType) {
  class WrongTypeParametersSerializer : public ParametersSerializer {
   public:
    absl::StatusOr<std::unique_ptr<Serialization>> SerializeParameters(
        const Parameters& parameters) const override {
      return std::make_unique<IdParamsSerialization>();
    }
    absl::string_view ObjectIdentifier() const override { return kNoIdTypeUrl; }
    SerializerIndex Index() const override {
      return SerializerIndex::Create<NoIdParams, NoIdSerialization>();
    }
  };

  SerializationRegistry registry;
  WrongTypeParametersSerializer serializer;
  ASSERT_THAT(registry.RegisterParametersSerializer(&serializer), IsOk());

  EXPECT_THAT(
      registry.TrySerializeParameters<NoIdSerialization>(NoIdParams()).status(),
      StatusIs(absl::StatusCode::kInternal));
}

TEST(SerializationRegistryTest, TrySerializeParametersReturnsNull) {
  class NullParametersSerializer : public ParametersSerializer {
   public:
    absl::StatusOr<std::unique_ptr<Serialization>> SerializeParameters(
        const Parameters& parameters) const override {
      return nullptr;
    }
    absl::string_view ObjectIdentifier() const override { return kNoIdTypeUrl; }
    SerializerIndex Index() const override {
      return SerializerIndex::Create<NoIdParams, NoIdSerialization>();
    }
  };

  SerializationRegistry registry;
  NullParametersSerializer serializer;
  ASSERT_THAT(registry.RegisterParametersSerializer(&serializer), IsOk());

  EXPECT_THAT(
      registry.TrySerializeParameters<NoIdSerialization>(NoIdParams()).status(),
      StatusIs(absl::StatusCode::kInternal));
}

TEST(SerializationRegistryTest, TrySerializeParametersPropagatesNotFound) {
  SerializationRegistry registry;
  ParametersSerializerImpl<NoIdParams, NoIdSerialization> serializer(
      kNoIdTypeUrl, +[](NoIdParams) -> absl::StatusOr<NoIdSerialization> {
        return absl::NotFoundError("nested parameters serializer missing");
      });
  ASSERT_THAT(registry.RegisterParametersSerializer(&serializer), IsOk());

  EXPECT_THAT(registry.TrySerializeParameters<NoIdSerialization>(NoIdParams()),
              StatusIs(absl::StatusCode::kNotFound,
                       HasSubstr("nested parameters serializer missing")));
}

TEST(SerializationRegistryTest, TryParseKey) {
  SerializationRegistry registry;
  EXPECT_THAT(
      registry.TryParseKey(NoIdSerialization(), InsecureSecretKeyAccess::Get()),
      IsOkAndHolds(IsNull()));

  KeyParserImpl<NoIdSerialization, NoIdKey> parser(kNoIdTypeUrl, ParseNoIdKey);
  ASSERT_THAT(registry.RegisterKeyParser(&parser), IsOk());

  absl::StatusOr<std::unique_ptr<Key>> key =
      registry.TryParseKey(NoIdSerialization(), InsecureSecretKeyAccess::Get());
  ASSERT_THAT(key, IsOkAndHolds(NotNull()));
  EXPECT_THAT(GetTypeIndex(**key), GetStaticTypeIndex<NoIdKey>());
}

TEST(SerializationRegistryTest, TryParseKeyNoSecretAccess) {
  SerializationRegistry registry;
  KeyParserImpl<NoIdSerialization, NoIdKey> parser(kNoIdTypeUrl, ParseNoIdKey);
  ASSERT_THAT(registry.RegisterKeyParser(&parser), IsOk());

  absl::StatusOr<std::unique_ptr<Key>> key =
      registry.TryParseKey(NoIdSerialization(), std::nullopt);
  ASSERT_THAT(key, IsOkAndHolds(NotNull()));
  EXPECT_THAT(GetTypeIndex(**key), GetStaticTypeIndex<NoIdKey>());
}

TEST(SerializationRegistryTest, TryParseKeyForwardsSecretAccessToken) {
  SerializationRegistry registry;
  KeyParserImpl<NoIdSerialization, NoIdKey> parser(
      kNoIdTypeUrl,
      +[](const NoIdSerialization& serialization,
          std::optional<SecretKeyAccessToken> token)
          -> absl::StatusOr<NoIdKey> {
        if (!token.has_value()) {
          return absl::PermissionDeniedError("SecretKeyAccess required");
        }
        return ParseNoIdKey(serialization, token);
      });
  ASSERT_THAT(registry.RegisterKeyParser(&parser), IsOk());

  EXPECT_THAT(
      registry.TryParseKey(NoIdSerialization(), InsecureSecretKeyAccess::Get()),
      IsOkAndHolds(NotNull()));
  EXPECT_THAT(registry.TryParseKey(NoIdSerialization(), std::nullopt),
              StatusIs(absl::StatusCode::kPermissionDenied));
}

TEST(SerializationRegistryTest, TryParseKeyReturnsNull) {
  class NullKeyParser : public KeyParser {
   public:
    absl::StatusOr<std::unique_ptr<Key>> ParseKey(
        const Serialization&,
        absl::optional<SecretKeyAccessToken>) const override {
      return nullptr;
    }
    absl::string_view ObjectIdentifier() const override { return kNoIdTypeUrl; }
    ParserIndex Index() const override {
      return ParserIndex::Create<NoIdSerialization>(kNoIdTypeUrl);
    }
  };

  SerializationRegistry registry;
  NullKeyParser parser;
  ASSERT_THAT(registry.RegisterKeyParser(&parser), IsOk());

  EXPECT_THAT(
      registry.TryParseKey(NoIdSerialization(), InsecureSecretKeyAccess::Get()),
      StatusIs(absl::StatusCode::kInternal, HasSubstr("nullptr")));
}

TEST(SerializationRegistryTest, TryParseKeyPropagatesParserNotFound) {
  SerializationRegistry registry;
  KeyParserImpl<ProtoKeySerialization, NoIdKey> parser(
      "type_url",
      +[](const ProtoKeySerialization&,
          absl::optional<SecretKeyAccessToken>) -> absl::StatusOr<NoIdKey> {
        return absl::NotFoundError("nested key parser missing");
      });
  ASSERT_THAT(registry.RegisterKeyParser(&parser), IsOk());

  RestrictedData serialized_key =
      RestrictedData("serialized_key", InsecureSecretKeyAccess::Get());
  absl::StatusOr<ProtoKeySerialization> serialization =
      ProtoKeySerialization::Create("type_url", serialized_key,
                                    KeyDataTP::KeyMaterialTypeTP::kSymmetric,
                                    OutputPrefixTypeTP::kTink,
                                    /*id_requirement=*/456);
  ASSERT_THAT(serialization, IsOk());

  EXPECT_THAT(
      registry.TryParseKey(*serialization, InsecureSecretKeyAccess::Get()),
      StatusIs(absl::StatusCode::kNotFound,
               HasSubstr("nested key parser missing")));
}

TEST(SerializationRegistryTest,
     ParseKeyWithLegacyFallbackPropagatesParserNotFound) {
  SerializationRegistry registry;
  KeyParserImpl<ProtoKeySerialization, NoIdKey> parser(
      "type_url",
      +[](const ProtoKeySerialization&,
          absl::optional<SecretKeyAccessToken>) -> absl::StatusOr<NoIdKey> {
        return absl::NotFoundError("nested key parser missing");
      });
  ASSERT_THAT(registry.RegisterKeyParser(&parser), IsOk());

  RestrictedData serialized_key =
      RestrictedData("serialized_key", InsecureSecretKeyAccess::Get());
  absl::StatusOr<ProtoKeySerialization> serialization =
      ProtoKeySerialization::Create("type_url", serialized_key,
                                    KeyDataTP::KeyMaterialTypeTP::kSymmetric,
                                    OutputPrefixTypeTP::kTink,
                                    /*id_requirement=*/456);
  ASSERT_THAT(serialization, IsOk());

  EXPECT_THAT(registry.ParseKeyWithLegacyFallback(
                  *serialization, InsecureSecretKeyAccess::Get()),
              StatusIs(absl::StatusCode::kNotFound,
                       HasSubstr("nested key parser missing")));
}

TEST(SerializationRegistryTest, TrySerializeKey) {
  SerializationRegistry registry;
  EXPECT_THAT(registry.TrySerializeKey<NoIdSerialization>(
                  NoIdKey(), InsecureSecretKeyAccess::Get()),
              IsOkAndHolds(IsNull()));

  KeySerializerImpl<NoIdKey, NoIdSerialization> serializer(SerializeNoIdKey);
  ASSERT_THAT(registry.RegisterKeySerializer(&serializer), IsOk());

  absl::StatusOr<std::unique_ptr<NoIdSerialization>> serialization =
      registry.TrySerializeKey<NoIdSerialization>(
          NoIdKey(), InsecureSecretKeyAccess::Get());
  ASSERT_THAT(serialization, IsOkAndHolds(NotNull()));
  EXPECT_THAT((*serialization)->ObjectIdentifier(), Eq(kNoIdTypeUrl));
}

TEST(SerializationRegistryTest, TrySerializeKeyReturnsWrongType) {
  class WrongTypeKeySerializer : public KeySerializer {
   public:
    absl::StatusOr<std::unique_ptr<Serialization>> SerializeKey(
        const Key& key,
        std::optional<SecretKeyAccessToken> token) const override {
      return std::make_unique<IdKeySerialization>(/*id=*/123);
    }
    SerializerIndex Index() const override {
      return SerializerIndex::Create<NoIdKey, NoIdSerialization>();
    }
  };

  SerializationRegistry registry;
  WrongTypeKeySerializer serializer;
  ASSERT_THAT(registry.RegisterKeySerializer(&serializer), IsOk());

  EXPECT_THAT(registry
                  .TrySerializeKey<NoIdSerialization>(
                      NoIdKey(), InsecureSecretKeyAccess::Get())
                  .status(),
              StatusIs(absl::StatusCode::kInternal));
}

TEST(SerializationRegistryTest, TrySerializeKeyReturnsNull) {
  class NullKeySerializer : public KeySerializer {
   public:
    absl::StatusOr<std::unique_ptr<Serialization>> SerializeKey(
        const Key& key,
        std::optional<SecretKeyAccessToken> token) const override {
      return nullptr;
    }
    SerializerIndex Index() const override {
      return SerializerIndex::Create<NoIdKey, NoIdSerialization>();
    }
  };

  SerializationRegistry registry;
  NullKeySerializer serializer;
  ASSERT_THAT(registry.RegisterKeySerializer(&serializer), IsOk());

  EXPECT_THAT(registry
                  .TrySerializeKey<NoIdSerialization>(
                      NoIdKey(), InsecureSecretKeyAccess::Get())
                  .status(),
              StatusIs(absl::StatusCode::kInternal));
}

TEST(SerializationRegistryTest, TrySerializeKeyNoSecretAccess) {
  SerializationRegistry registry;
  KeySerializerImpl<NoIdKey, NoIdSerialization> serializer(SerializeNoIdKey);
  ASSERT_THAT(registry.RegisterKeySerializer(&serializer), IsOk());

  absl::StatusOr<std::unique_ptr<NoIdSerialization>> serialization =
      registry.TrySerializeKey<NoIdSerialization>(NoIdKey(), std::nullopt);
  ASSERT_THAT(serialization, IsOkAndHolds(NotNull()));
  EXPECT_THAT((*serialization)->ObjectIdentifier(), Eq(kNoIdTypeUrl));
}

TEST(SerializationRegistryTest, TrySerializeKeyForwardsSecretAccessToken) {
  SerializationRegistry registry;
  KeySerializerImpl<NoIdKey, NoIdSerialization> serializer(
      +[](const NoIdKey& key, std::optional<SecretKeyAccessToken> token)
          -> absl::StatusOr<NoIdSerialization> {
        if (!token.has_value()) {
          return absl::PermissionDeniedError("SecretKeyAccess required");
        }
        return SerializeNoIdKey(key, token);
      });
  ASSERT_THAT(registry.RegisterKeySerializer(&serializer), IsOk());

  EXPECT_THAT(registry.TrySerializeKey<NoIdSerialization>(
                  NoIdKey(), InsecureSecretKeyAccess::Get()),
              IsOkAndHolds(NotNull()));
  EXPECT_THAT(
      registry.TrySerializeKey<NoIdSerialization>(NoIdKey(), std::nullopt),
      StatusIs(absl::StatusCode::kPermissionDenied));
}

TEST(SerializationRegistryTest, TrySerializeKeyPropagatesNotFound) {
  SerializationRegistry registry;
  KeySerializerImpl<NoIdKey, NoIdSerialization> serializer(
      +[](const NoIdKey&, absl::optional<SecretKeyAccessToken>)
          -> absl::StatusOr<NoIdSerialization> {
        return absl::NotFoundError("nested key serializer missing");
      });
  ASSERT_THAT(registry.RegisterKeySerializer(&serializer), IsOk());

  EXPECT_THAT(registry.TrySerializeKey<NoIdSerialization>(
                  NoIdKey(), InsecureSecretKeyAccess::Get()),
              StatusIs(absl::StatusCode::kNotFound,
                       HasSubstr("nested key serializer missing")));
}

}  // namespace
}  // namespace internal
}  // namespace tink
}  // namespace crypto
