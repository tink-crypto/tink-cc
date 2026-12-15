// Copyright 2023 Google LLC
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

#include "tink/streamingaead/internal/config_2026.h"

#include <memory>
#include <optional>
#include <sstream>
#include <string>
#include <utility>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/memory/memory.h"
#include "absl/status/status_matchers.h"
#include "absl/status/statusor.h"
#include "tink/configuration.h"
#include "tink/input_stream.h"
#include "tink/insecure_secret_key_access.h"
#include "tink/internal/configuration_impl.h"
#include "tink/internal/key_gen_configuration_impl.h"
#include "tink/internal/key_type_info_store.h"
#include "tink/internal/keyset_wrapper_store.h"
#include "tink/internal/mutable_serialization_registry.h"
#include "tink/internal/proto_key_serialization.h"
#include "tink/internal/proto_parameters_serialization.h"
#include "tink/internal/serialization.h"
#include "tink/internal/serialization_registry.h"
#include "tink/key.h"
#include "tink/key_gen_configuration.h"
#include "tink/keyset_handle.h"
#include "tink/output_stream.h"
#include "tink/parameters.h"
#include "tink/streaming_aead.h"
#include "tink/streamingaead/aes_ctr_hmac_streaming_key_manager.h"
#include "tink/streamingaead/aes_gcm_hkdf_streaming_key_manager.h"
#include "tink/streamingaead/internal/key_gen_config_2026.h"
#include "tink/streamingaead/internal/testing/aes_ctr_hmac_streaming_test_vectors.h"
#include "tink/streamingaead/internal/testing/aes_gcm_hkdf_streaming_test_vectors.h"
#include "tink/streamingaead/internal/testing/streamingaead_test_vector.h"
#include "tink/streamingaead/streaming_aead_key.h"
#include "tink/streamingaead/streaming_aead_key_templates.h"
#include "tink/subtle/test_util.h"
#include "tink/util/istream_input_stream.h"
#include "tink/util/ostream_output_stream.h"
#include "tink/util/statusor.h"
#include "tink/util/test_matchers.h"
#include "proto/tink.pb.h"

namespace crypto {
namespace tink {
namespace internal {
namespace {

using ::absl_testing::IsOk;
using ::crypto::tink::subtle::test::ReadFromStream;
using ::crypto::tink::subtle::test::WriteToStream;
using ::google::crypto::tink::KeyTemplate;

TEST(StreamingAeadV0Test, PrimitiveWrappers) {
  Configuration config;
  ASSERT_THAT(AddStreamingAead2026(config), IsOk());
  absl::StatusOr<const KeysetWrapperStore*> store =
      ConfigurationImpl::GetKeysetWrapperStore(config);
  ASSERT_THAT(store, IsOk());

  EXPECT_THAT((*store)->Get<StreamingAead>(), IsOk());
}

TEST(StreamingAeadV0Test, KeyManagers) {
  Configuration config;
  ASSERT_THAT(AddStreamingAead2026(config), IsOk());
  absl::StatusOr<const KeyTypeInfoStore*> store =
      ConfigurationImpl::GetKeyTypeInfoStore(config);
  ASSERT_THAT(store, IsOk());

  EXPECT_THAT((*store)->Get(AesCtrHmacStreamingKeyManager().get_key_type()),
              IsOk());
  EXPECT_THAT((*store)->Get(AesGcmHkdfStreamingKeyManager().get_key_type()),
              IsOk());
}

TEST(StreamingAeadV0Test, GetPrimitive) {
  KeyGenConfiguration key_gen_config;
  ASSERT_THAT(AddStreamingAeadKeyGen2026(key_gen_config), IsOk());
  Configuration config;
  ASSERT_THAT(AddStreamingAead2026(config), IsOk());

  for (const KeyTemplate& temp :
       {StreamingAeadKeyTemplates::Aes128CtrHmacSha256Segment4KB(),
        StreamingAeadKeyTemplates::Aes128GcmHkdf4KB()}) {
    absl::StatusOr<std::unique_ptr<KeysetHandle>> handle =
        KeysetHandle::GenerateNew(temp, key_gen_config);
    ASSERT_THAT(handle, IsOk());

    absl::StatusOr<std::unique_ptr<StreamingAead>> saead =
        (*handle)->GetPrimitive<StreamingAead>(config);
    ASSERT_THAT(saead, IsOk());

    std::string plaintext = "plaintext";
    std::string ad = "ad";

    auto ciphertext = std::make_unique<std::stringstream>();
    std::stringbuf* const ciphertext_buf = ciphertext->rdbuf();

    auto ciphertext_out_stream =
        std::make_unique<util::OstreamOutputStream>(std::move(ciphertext));
    absl::StatusOr<std::unique_ptr<OutputStream>> encrypt =
        (*saead)->NewEncryptingStream(std::move(ciphertext_out_stream), ad);
    ASSERT_THAT(encrypt, IsOk());
    ASSERT_THAT(WriteToStream((*encrypt).get(), plaintext), IsOk());

    auto ciphertext_in =
        std::make_unique<std::stringstream>(ciphertext_buf->str());
    auto ciphertext_in_stream =
        std::make_unique<util::IstreamInputStream>(std::move(ciphertext_in));
    absl::StatusOr<std::unique_ptr<InputStream>> decrypt =
        (*saead)->NewDecryptingStream(std::move(ciphertext_in_stream), ad);
    ASSERT_THAT(decrypt, IsOk());
    std::string got;
    ASSERT_THAT(ReadFromStream((*decrypt).get(), &got), IsOk());
    EXPECT_EQ(got, plaintext);
  }
}

using StreamingAead2026SerializationTest =
    testing::TestWithParam<StreamingAeadTestVector>;

INSTANTIATE_TEST_SUITE_P(
    StreamingAead2026SerializationTestSuite, StreamingAead2026SerializationTest,
    testing::Values(
        GetAesCtrHmacStreamingTestVector(/*key_size_in_bytes=*/32),
        GetAesGcmHkdfStreamingTestVector(/*key_size_in_bytes=*/32)));

TEST_P(StreamingAead2026SerializationTest, SerializationRegistry) {
  Configuration config;
  ASSERT_THAT(AddStreamingAead2026(config), IsOk());
  absl::StatusOr<SerializationRegistry*> registry =
      ConfigurationImpl::GetSerializationRegistry(config);
  ASSERT_THAT(registry, IsOk());

  KeyGenConfiguration key_gen_config;
  ASSERT_THAT(AddStreamingAeadKeyGen2026(key_gen_config), IsOk());
  absl::StatusOr<SerializationRegistry*> key_gen_registry =
      KeyGenConfigurationImpl::GetSerializationRegistry(key_gen_config);
  ASSERT_THAT(key_gen_registry, IsOk());

  const Key& key = *GetParam().streamingaead_key;
  struct NamedRegistry {
    const char* name;
    const SerializationRegistry* registry;
  };
  for (const NamedRegistry& entry :
       {NamedRegistry{"Configuration", *registry},
        NamedRegistry{"KeyGenConfiguration", *key_gen_registry}}) {
    SCOPED_TRACE(entry.name);
    const SerializationRegistry* serialization_registry = entry.registry;
    absl::StatusOr<std::unique_ptr<Serialization>> serialized_params =
        serialization_registry
            ->SerializeParameters<ProtoParametersSerialization>(
                key.GetParameters());
    ASSERT_THAT(serialized_params, IsOk());
    absl::StatusOr<std::unique_ptr<Parameters>> parsed_params =
        serialization_registry->ParseParameters(**serialized_params);
    ASSERT_THAT(parsed_params, IsOk());
    EXPECT_EQ(**parsed_params, key.GetParameters());

    absl::StatusOr<std::unique_ptr<Serialization>> serialized_key =
        serialization_registry->SerializeKey<ProtoKeySerialization>(
            key, InsecureSecretKeyAccess::Get());
    ASSERT_THAT(serialized_key, IsOk());
    absl::StatusOr<std::unique_ptr<Key>> parsed_key =
        serialization_registry->ParseKey(**serialized_key,
                                         InsecureSecretKeyAccess::Get());
    ASSERT_THAT(parsed_key, IsOk());
    EXPECT_EQ(**parsed_key, key);
  }
}

TEST_P(StreamingAead2026SerializationTest, GlobalSerializationRegistry) {
  MutableSerializationRegistry::GlobalInstance().Reset();
  Configuration config;
  ASSERT_THAT(AddStreamingAead2026(config), IsOk());

  const Key& key = *GetParam().streamingaead_key;
  absl::StatusOr<std::unique_ptr<ProtoKeySerialization>> serialized_key =
      MutableSerializationRegistry::GlobalInstance()
          .SerializeKey<ProtoKeySerialization>(key,
                                               InsecureSecretKeyAccess::Get());
  ASSERT_THAT(serialized_key, IsOk());
  absl::StatusOr<std::unique_ptr<Key>> parsed_key =
      MutableSerializationRegistry::GlobalInstance().ParseKey(
          **serialized_key, InsecureSecretKeyAccess::Get());
  ASSERT_THAT(parsed_key, IsOk());
  EXPECT_EQ(**parsed_key, key);
}

struct NamedStreamingAeadTestVector {
  std::string test_name;
  StreamingAeadTestVector vector;
};

using StreamingAead2026KeyGenTest =
    testing::TestWithParam<NamedStreamingAeadTestVector>;

INSTANTIATE_TEST_SUITE_P(
    StreamingAead2026KeyGenTestSuite, StreamingAead2026KeyGenTest,
    testing::Values(
        NamedStreamingAeadTestVector{
            "AesCtrHmacStreaming",
            GetAesCtrHmacStreamingTestVector(/*key_size_in_bytes=*/32)},
        NamedStreamingAeadTestVector{
            "AesGcmHkdfStreaming",
            GetAesGcmHkdfStreamingTestVector(/*key_size_in_bytes=*/32)}),
    [](const testing::TestParamInfo<NamedStreamingAeadTestVector>& info) {
      return info.param.test_name;
    });

TEST_P(StreamingAead2026KeyGenTest, CreateKey) {
  KeyGenConfiguration key_gen_config;
  ASSERT_THAT(AddStreamingAeadKeyGen2026(key_gen_config), IsOk());

  const Parameters& params =
      GetParam().vector.streamingaead_key->GetParameters();
  absl::StatusOr<std::unique_ptr<Key>> key = KeyGenConfigurationImpl::CreateKey(
      params, /*id_requirement=*/std::nullopt, key_gen_config);
  ASSERT_THAT(key, IsOk());
  EXPECT_EQ((*key)->GetParameters(), params);
  EXPECT_EQ((*key)->GetIdRequirement(), std::nullopt);
}

using StreamingAead2026PrimitiveGetterTest =
    testing::TestWithParam<NamedStreamingAeadTestVector>;

INSTANTIATE_TEST_SUITE_P(
    StreamingAead2026PrimitiveGetterTestSuite,
    StreamingAead2026PrimitiveGetterTest,
    testing::Values(
        NamedStreamingAeadTestVector{
            "AesCtrHmacStreaming",
            GetAesCtrHmacStreamingTestVector(/*key_size_in_bytes=*/16)},
        NamedStreamingAeadTestVector{
            "AesGcmHkdfStreaming",
            GetAesGcmHkdfStreamingTestVector(/*key_size_in_bytes=*/16)}),
    [](const testing::TestParamInfo<NamedStreamingAeadTestVector>& info) {
      return info.param.test_name;
    });

TEST_P(StreamingAead2026PrimitiveGetterTest, GetPrimitiveFromKey) {
  Configuration config;
  ASSERT_THAT(AddStreamingAead2026(config), IsOk());

  const StreamingAeadTestVector& vector = GetParam().vector;
  absl::StatusOr<std::unique_ptr<StreamingAead>> saead =
      ConfigurationImpl::GetPrimitiveFromKey<StreamingAead>(
          config, *vector.streamingaead_key);
  ASSERT_THAT(saead, IsOk());

  auto vector_in_stream = std::make_unique<util::IstreamInputStream>(
      std::make_unique<std::stringstream>(vector.ciphertext));
  absl::StatusOr<std::unique_ptr<InputStream>> vector_decrypt =
      (*saead)->NewDecryptingStream(std::move(vector_in_stream),
                                    vector.associated_data);
  ASSERT_THAT(vector_decrypt, IsOk());
  std::string got;
  ASSERT_THAT(ReadFromStream(vector_decrypt->get(), &got), IsOk());
  EXPECT_EQ(got, vector.plaintext);

  auto ciphertext = std::make_unique<std::stringstream>();
  std::stringbuf* const ciphertext_buf = ciphertext->rdbuf();
  auto ciphertext_out_stream =
      std::make_unique<util::OstreamOutputStream>(std::move(ciphertext));
  absl::StatusOr<std::unique_ptr<OutputStream>> encrypt =
      (*saead)->NewEncryptingStream(std::move(ciphertext_out_stream),
                                    vector.associated_data);
  ASSERT_THAT(encrypt, IsOk());
  ASSERT_THAT(WriteToStream(encrypt->get(), vector.plaintext), IsOk());

  auto ciphertext_in_stream = std::make_unique<util::IstreamInputStream>(
      std::make_unique<std::stringstream>(ciphertext_buf->str()));
  absl::StatusOr<std::unique_ptr<InputStream>> decrypt =
      (*saead)->NewDecryptingStream(std::move(ciphertext_in_stream),
                                    vector.associated_data);
  ASSERT_THAT(decrypt, IsOk());
  got.clear();
  ASSERT_THAT(ReadFromStream(decrypt->get(), &got), IsOk());
  EXPECT_EQ(got, vector.plaintext);
}

}  // namespace
}  // namespace internal
}  // namespace tink
}  // namespace crypto
