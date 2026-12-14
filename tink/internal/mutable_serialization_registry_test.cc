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

#include "tink/internal/mutable_serialization_registry.h"

#include <memory>
#include <optional>
#include <string_view>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/status/status.h"
#include "absl/status/status_matchers.h"
#include "absl/status/statusor.h"
#include "absl/types/optional.h"
#include "tink/insecure_secret_key_access.h"
#include "tink/internal/key_parser.h"
#include "tink/internal/key_serializer.h"
#include "tink/internal/parameters_parser.h"
#include "tink/internal/parameters_serializer.h"
#include "tink/internal/proto_key_serialization.h"
#include "tink/internal/proto_parameters_serialization.h"
#include "tink/internal/serialization_test_util.h"
#include "tink/internal/tink_proto_structs.h"
#include "tink/key.h"
#include "tink/parameters.h"
#include "tink/restricted_data.h"
#include "tink/rtti.h"
#include "tink/secret_key_access_token.h"

namespace crypto {
namespace tink {
namespace internal {

using ::absl_testing::IsOk;
using ::absl_testing::IsOkAndHolds;
using ::absl_testing::StatusIs;
using ::crypto::tink::internal::KeyMaterialTypeTP;
using ::crypto::tink::internal::OutputPrefixTypeTP;
using ::testing::Eq;
using ::testing::HasSubstr;
using ::testing::IsFalse;
using ::testing::IsTrue;
using ::testing::NotNull;
using ::testing::Optional;

TEST(MutableSerializationRegistryTest, ParseParameters) {
  MutableSerializationRegistry registry;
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
  MutableSerializationRegistry registry;
  ParametersParserImpl<IdParamsSerialization, IdParams> parser(kIdTypeUrl,
                                                               ParseIdParams);
  ASSERT_THAT(registry.RegisterParametersParser(&parser), IsOk());

  // Parse parameters with registered parameters parser.
  absl::StatusOr<std::unique_ptr<Parameters>> id_params =
      registry.ParseParameters(IdParamsSerialization());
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

TEST(MutableSerializationRegistryTest, ParseParametersWithoutRegistration) {
  MutableSerializationRegistry registry;

  ASSERT_THAT(registry.ParseParameters(NoIdSerialization()).status(),
              StatusIs(absl::StatusCode::kNotFound));
}

TEST(MutableSerializationRegistryTest, RegisterSameParametersParser) {
  MutableSerializationRegistry registry;
  ParametersParserImpl<NoIdSerialization, NoIdParams> parser(kNoIdTypeUrl,
                                                             ParseNoIdParams);

  EXPECT_THAT(registry.RegisterParametersParser(&parser), IsOk());
  EXPECT_THAT(registry.RegisterParametersParser(&parser), IsOk());
}

TEST(MutableSerializationRegistryTest,
     RegisterDifferentParametersParserWithSameIndex) {
  MutableSerializationRegistry registry;
  ParametersParserImpl<NoIdSerialization, NoIdParams> parser1(kNoIdTypeUrl,
                                                              ParseNoIdParams);
  ParametersParserImpl<NoIdSerialization, NoIdParams> parser2(kNoIdTypeUrl,
                                                              ParseNoIdParams);

  EXPECT_THAT(registry.RegisterParametersParser(&parser1), IsOk());
  EXPECT_THAT(registry.RegisterParametersParser(&parser2),
              StatusIs(absl::StatusCode::kAlreadyExists));
}

TEST(MutableSerializationRegistryTest, SerializeParameters) {
  MutableSerializationRegistry registry;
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

TEST(MutableSerializationRegistryTest, SerializeParametersWithoutRegistration) {
  MutableSerializationRegistry registry;

  ASSERT_THAT(
      registry.SerializeParameters<NoIdSerialization>(NoIdParams()).status(),
      StatusIs(absl::StatusCode::kNotFound));
}

TEST(MutableSerializationRegistryTest, RegisterSameParametersSerializer) {
  MutableSerializationRegistry registry;
  ParametersSerializerImpl<NoIdParams, NoIdSerialization> serializer(
      kNoIdTypeUrl, SerializeNoIdParams);

  EXPECT_THAT(registry.RegisterParametersSerializer(&serializer), IsOk());
  EXPECT_THAT(registry.RegisterParametersSerializer(&serializer), IsOk());
}

TEST(MutableSerializationRegistryTest,
     RegisterDifferentParametersSerializerWithSameIndex) {
  MutableSerializationRegistry registry;
  ParametersSerializerImpl<NoIdParams, NoIdSerialization> serializer1(
      kNoIdTypeUrl, SerializeNoIdParams);
  ParametersSerializerImpl<NoIdParams, NoIdSerialization> serializer2(
      kNoIdTypeUrl, SerializeNoIdParams);

  EXPECT_THAT(registry.RegisterParametersSerializer(&serializer1), IsOk());
  EXPECT_THAT(registry.RegisterParametersSerializer(&serializer2),
              StatusIs(absl::StatusCode::kAlreadyExists));
}

TEST(MutableSerializationRegistryTest, ParseKey) {
  MutableSerializationRegistry registry;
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

TEST(MutableSerializationRegistryTest, ParseKeyNoSecretAccess) {
  MutableSerializationRegistry registry;
  KeyParserImpl<NoIdSerialization, NoIdKey> parser(kNoIdTypeUrl, ParseNoIdKey);
  ASSERT_THAT(registry.RegisterKeyParser(&parser), IsOk());

  absl::StatusOr<std::unique_ptr<Key>> no_id_public_key =
      registry.ParseKey(NoIdSerialization(), std::nullopt);
  ASSERT_THAT(no_id_public_key, IsOk());
  EXPECT_THAT(GetTypeIndex(**no_id_public_key), GetStaticTypeIndex<NoIdKey>());
}

TEST(MutableSerializationRegistryTest, ParseKeyWithLegacyFallback) {
  MutableSerializationRegistry registry;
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
                                    KeyMaterialTypeTP::kSymmetric,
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

TEST(MutableSerializationRegistryTest, ParseKeyWithoutRegistration) {
  MutableSerializationRegistry registry;

  ASSERT_THAT(
      registry.ParseKey(NoIdSerialization(), InsecureSecretKeyAccess::Get())
          .status(),
      StatusIs(absl::StatusCode::kNotFound));
}

TEST(MutableSerializationRegistryTest, RegisterSameKeyParser) {
  MutableSerializationRegistry registry;
  KeyParserImpl<NoIdSerialization, NoIdKey> parser(kNoIdTypeUrl, ParseNoIdKey);

  EXPECT_THAT(registry.RegisterKeyParser(&parser), IsOk());
  EXPECT_THAT(registry.RegisterKeyParser(&parser), IsOk());
}

TEST(MutableSerializationRegistryTest,
     RegisterDifferentKeyParserWithSameIndex) {
  MutableSerializationRegistry registry;
  KeyParserImpl<NoIdSerialization, NoIdKey> parser1(kNoIdTypeUrl, ParseNoIdKey);
  KeyParserImpl<NoIdSerialization, NoIdKey> parser2(kNoIdTypeUrl, ParseNoIdKey);

  EXPECT_THAT(registry.RegisterKeyParser(&parser1), IsOk());
  EXPECT_THAT(registry.RegisterKeyParser(&parser2),
              StatusIs(absl::StatusCode::kAlreadyExists));
}

TEST(MutableSerializationRegistryTest, SerializeKey) {
  MutableSerializationRegistry registry;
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

TEST(MutableSerializationRegistryTest, SerializeKeyNoSecretAccess) {
  MutableSerializationRegistry registry;
  KeySerializerImpl<NoIdKey, NoIdSerialization> serializer(SerializeNoIdKey);
  ASSERT_THAT(registry.RegisterKeySerializer(&serializer), IsOk());

  absl::StatusOr<std::unique_ptr<NoIdSerialization>> serialization =
      registry.SerializeKey<NoIdSerialization>(NoIdKey(), std::nullopt);
  ASSERT_THAT(serialization, IsOk());
  EXPECT_THAT((*serialization)->ObjectIdentifier(), Eq(kNoIdTypeUrl));
}

TEST(MutableSerializationRegistryTest, SerializeKeyWithoutRegistration) {
  MutableSerializationRegistry registry;

  ASSERT_THAT(registry
                  .SerializeKey<NoIdSerialization>(
                      NoIdKey(), InsecureSecretKeyAccess::Get())
                  .status(),
              StatusIs(absl::StatusCode::kNotFound));
}

TEST(MutableSerializationRegistryTest, RegisterSameKeySerializer) {
  MutableSerializationRegistry registry;
  KeySerializerImpl<NoIdKey, NoIdSerialization> serializer(SerializeNoIdKey);

  EXPECT_THAT(registry.RegisterKeySerializer(&serializer), IsOk());
  EXPECT_THAT(registry.RegisterKeySerializer(&serializer), IsOk());
}

TEST(MutableSerializationRegistryTest,
     RegisterDifferentKeySerializerWithSameIndex) {
  MutableSerializationRegistry registry;
  KeySerializerImpl<NoIdKey, NoIdSerialization> serializer1(SerializeNoIdKey);
  KeySerializerImpl<NoIdKey, NoIdSerialization> serializer2(SerializeNoIdKey);

  EXPECT_THAT(registry.RegisterKeySerializer(&serializer1), IsOk());
  EXPECT_THAT(registry.RegisterKeySerializer(&serializer2),
              StatusIs(absl::StatusCode::kAlreadyExists));
}

TEST(MutableSerializationRegistryTest, Reset) {
  MutableSerializationRegistry registry;
  ParametersParserImpl<NoIdSerialization, NoIdParams> params_parser(
      kNoIdTypeUrl, ParseNoIdParams);
  ParametersSerializerImpl<NoIdParams, NoIdSerialization> params_serializer(
      kNoIdTypeUrl, SerializeNoIdParams);
  KeyParserImpl<NoIdSerialization, NoIdKey> key_parser(kNoIdTypeUrl,
                                                       ParseNoIdKey);
  KeySerializerImpl<NoIdKey, NoIdSerialization> key_serializer(
      SerializeNoIdKey);

  ASSERT_THAT(registry.RegisterParametersParser(&params_parser), IsOk());
  ASSERT_THAT(registry.RegisterParametersSerializer(&params_serializer),
              IsOk());
  ASSERT_THAT(registry.RegisterKeyParser(&key_parser), IsOk());
  ASSERT_THAT(registry.RegisterKeySerializer(&key_serializer), IsOk());

  absl::StatusOr<std::unique_ptr<Parameters>> params =
      registry.ParseParameters(NoIdSerialization());
  ASSERT_THAT(params, IsOk());
  absl::StatusOr<std::unique_ptr<NoIdSerialization>> serialization1 =
      registry.SerializeParameters<NoIdSerialization>(NoIdParams());
  ASSERT_THAT(serialization1, IsOk());
  absl::StatusOr<std::unique_ptr<Key>> key =
      registry.ParseKey(NoIdSerialization(), InsecureSecretKeyAccess::Get());
  ASSERT_THAT(key, IsOk());
  absl::StatusOr<std::unique_ptr<NoIdSerialization>> serialization2 =
      registry.SerializeKey<NoIdSerialization>(NoIdKey(),
                                               InsecureSecretKeyAccess::Get());
  ASSERT_THAT(serialization2, IsOk());

  registry.Reset();

  ASSERT_THAT(registry.ParseParameters(NoIdSerialization()).status(),
              StatusIs(absl::StatusCode::kNotFound));
  ASSERT_THAT(
      registry.SerializeParameters<NoIdSerialization>(NoIdParams()).status(),
      StatusIs(absl::StatusCode::kNotFound));
  ASSERT_THAT(
      registry.ParseKey(NoIdSerialization(), InsecureSecretKeyAccess::Get())
          .status(),
      StatusIs(absl::StatusCode::kNotFound));
  ASSERT_THAT(registry
                  .SerializeKey<NoIdSerialization>(
                      NoIdKey(), InsecureSecretKeyAccess::Get())
                  .status(),
              StatusIs(absl::StatusCode::kNotFound));
}

TEST(MutableSerializationRegistryTest, GlobalInstance) {
  MutableSerializationRegistry::GlobalInstance().Reset();
  ParametersParserImpl<NoIdSerialization, NoIdParams> parser(kNoIdTypeUrl,
                                                             ParseNoIdParams);
  ASSERT_THAT(
      MutableSerializationRegistry::GlobalInstance().RegisterParametersParser(
          &parser),
      IsOk());

  absl::StatusOr<std::unique_ptr<Parameters>> params =
      MutableSerializationRegistry::GlobalInstance().ParseParameters(
          NoIdSerialization());
  ASSERT_THAT(params, IsOk());
  EXPECT_THAT((*params)->HasIdRequirement(), IsFalse());
  EXPECT_THAT(GetTypeIndex(**params), GetStaticTypeIndex<NoIdParams>());
}

TEST(MutableSerializationRegistryTest, TryMethods) {
  MutableSerializationRegistry registry;
  EXPECT_THAT(registry.TryParseParameters(NoIdSerialization()),
              IsOkAndHolds(Eq(std::nullopt)));
  EXPECT_THAT(registry.TrySerializeParameters<NoIdSerialization>(NoIdParams()),
              IsOkAndHolds(Eq(std::nullopt)));
  EXPECT_THAT(
      registry.TryParseKey(NoIdSerialization(), InsecureSecretKeyAccess::Get()),
      IsOkAndHolds(Eq(std::nullopt)));
  EXPECT_THAT(registry.TrySerializeKey<NoIdSerialization>(
                  NoIdKey(), InsecureSecretKeyAccess::Get()),
              IsOkAndHolds(Eq(std::nullopt)));

  ParametersParserImpl<NoIdSerialization, NoIdParams> params_parser(
      kNoIdTypeUrl, ParseNoIdParams);
  ParametersSerializerImpl<NoIdParams, NoIdSerialization> params_serializer(
      kNoIdTypeUrl, SerializeNoIdParams);
  KeyParserImpl<NoIdSerialization, NoIdKey> key_parser(kNoIdTypeUrl,
                                                       ParseNoIdKey);
  KeySerializerImpl<NoIdKey, NoIdSerialization> key_serializer(
      SerializeNoIdKey);
  ASSERT_THAT(registry.RegisterParametersParser(&params_parser), IsOk());
  ASSERT_THAT(registry.RegisterParametersSerializer(&params_serializer),
              IsOk());
  ASSERT_THAT(registry.RegisterKeyParser(&key_parser), IsOk());
  ASSERT_THAT(registry.RegisterKeySerializer(&key_serializer), IsOk());

  absl::StatusOr<std::optional<std::unique_ptr<Parameters>>> params =
      registry.TryParseParameters(NoIdSerialization());
  ASSERT_THAT(params, IsOkAndHolds(Optional(NotNull())));
  EXPECT_THAT(GetTypeIndex(***params), GetStaticTypeIndex<NoIdParams>());

  absl::StatusOr<std::optional<std::unique_ptr<NoIdSerialization>>>
      serialized_params =
          registry.TrySerializeParameters<NoIdSerialization>(NoIdParams());
  ASSERT_THAT(serialized_params, IsOkAndHolds(Optional(NotNull())));
  EXPECT_THAT((**serialized_params)->ObjectIdentifier(), Eq(kNoIdTypeUrl));

  absl::StatusOr<std::optional<std::unique_ptr<Key>>> key =
      registry.TryParseKey(NoIdSerialization(), InsecureSecretKeyAccess::Get());
  ASSERT_THAT(key, IsOkAndHolds(Optional(NotNull())));
  EXPECT_THAT(GetTypeIndex(***key), GetStaticTypeIndex<NoIdKey>());

  absl::StatusOr<std::optional<std::unique_ptr<NoIdSerialization>>>
      serialized_key = registry.TrySerializeKey<NoIdSerialization>(
          NoIdKey(), InsecureSecretKeyAccess::Get());
  ASSERT_THAT(serialized_key, IsOkAndHolds(Optional(NotNull())));
  EXPECT_THAT((**serialized_key)->ObjectIdentifier(), Eq(kNoIdTypeUrl));
}

TEST(MutableSerializationRegistryTest, TryMethodsPropagateNotFound) {
  MutableSerializationRegistry registry;
  ParametersParserImpl<NoIdSerialization, NoIdParams> params_parser(
      kNoIdTypeUrl,
      +[](const NoIdSerialization&) -> absl::StatusOr<NoIdParams> {
        return absl::NotFoundError("params parser not found");
      });
  ParametersSerializerImpl<NoIdParams, NoIdSerialization> params_serializer(
      kNoIdTypeUrl, +[](NoIdParams) -> absl::StatusOr<NoIdSerialization> {
        return absl::NotFoundError("params serializer not found");
      });
  KeyParserImpl<NoIdSerialization, NoIdKey> key_parser(
      kNoIdTypeUrl,
      +[](const NoIdSerialization&,
          absl::optional<SecretKeyAccessToken>) -> absl::StatusOr<NoIdKey> {
        return absl::NotFoundError("key parser not found");
      });
  KeySerializerImpl<NoIdKey, NoIdSerialization> key_serializer(
      +[](const NoIdKey&, absl::optional<SecretKeyAccessToken>)
          -> absl::StatusOr<NoIdSerialization> {
        return absl::NotFoundError("key serializer not found");
      });
  ASSERT_THAT(registry.RegisterParametersParser(&params_parser), IsOk());
  ASSERT_THAT(registry.RegisterParametersSerializer(&params_serializer),
              IsOk());
  ASSERT_THAT(registry.RegisterKeyParser(&key_parser), IsOk());
  ASSERT_THAT(registry.RegisterKeySerializer(&key_serializer), IsOk());

  EXPECT_THAT(registry.TryParseParameters(NoIdSerialization()),
              StatusIs(absl::StatusCode::kNotFound,
                       HasSubstr("params parser not found")));
  EXPECT_THAT(registry.TrySerializeParameters<NoIdSerialization>(NoIdParams()),
              StatusIs(absl::StatusCode::kNotFound,
                       HasSubstr("params serializer not found")));
  EXPECT_THAT(
      registry.TryParseKey(NoIdSerialization(), InsecureSecretKeyAccess::Get()),
      StatusIs(absl::StatusCode::kNotFound, HasSubstr("key parser not found")));
  EXPECT_THAT(registry.TrySerializeKey<NoIdSerialization>(
                  NoIdKey(), InsecureSecretKeyAccess::Get()),
              StatusIs(absl::StatusCode::kNotFound,
                       HasSubstr("key serializer not found")));
}

}  // namespace internal
}  // namespace tink
}  // namespace crypto
