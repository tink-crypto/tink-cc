// Copyright 2018 Google LLC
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

#include "tink/aead/aes_eax_key_manager.h"

#include <stdint.h>

#include <cstddef>
#include <limits>
#include <memory>
#include <optional>
#include <string>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/status/status.h"
#include "absl/status/status_matchers.h"
#include "tink/aead.h"
#include "tink/aead/aead_config.h"
#include "tink/aead/aes_eax_key.h"
#include "tink/aead/aes_eax_parameters.h"
#include "tink/aead/internal/testing/aead_test_vector.h"
#include "tink/aead/internal/testing/aes_eax_test_vectors.h"
#include "tink/config/global_registry.h"
#include "tink/insecure_secret_key_access.h"
#include "tink/key_status.h"
#include "tink/keyset_handle.h"
#include "tink/partial_key_access.h"
#include "tink/restricted_data.h"
#include "tink/subtle/aead_test_util.h"
#include "tink/subtle/aes_eax_boringssl.h"
#include "tink/util/status.h"
#include "tink/util/statusor.h"
#include "tink/util/test_matchers.h"
#include "proto/aes_eax.pb.h"
#include "proto/tink.pb.h"

namespace crypto {
namespace tink {

using ::absl_testing::IsOk;
using ::absl_testing::StatusIs;
using AesEaxKeyProto = ::google::crypto::tink::AesEaxKey;
using ::google::crypto::tink::AesEaxKeyFormat;
using ::testing::Eq;
using ::testing::Ne;
using ::testing::Not;
using ::testing::SizeIs;

namespace {

TEST(AesEaxKeyManagerTest, Basics) {
  EXPECT_THAT(AesEaxKeyManager().get_version(), Eq(0));
  EXPECT_THAT(AesEaxKeyManager().get_key_type(),
              Eq("type.googleapis.com/google.crypto.tink.AesEaxKey"));
  EXPECT_THAT(AesEaxKeyManager().key_material_type(),
              Eq(google::crypto::tink::KeyData::SYMMETRIC));
}

TEST(AesEaxKeyManagerTest, ValidateEmptyKey) {
  EXPECT_THAT(AesEaxKeyManager().ValidateKey(AesEaxKeyProto()), Not(IsOk()));
}

TEST(AesEaxKeyManagerTest, ValidateEmptyKeyFormat) {
  EXPECT_THAT(AesEaxKeyManager().ValidateKeyFormat(AesEaxKeyFormat()),
              Not(IsOk()));
}

TEST(AesEaxKeyManagerTest, ValidKeyFormat) {
  AesEaxKeyFormat format;
  format.set_key_size(32);
  format.mutable_params()->set_iv_size(16);
  EXPECT_THAT(AesEaxKeyManager().ValidateKeyFormat(format), IsOk());
}

TEST(AesEaxKeyManagerTest, ValidKeyFormatKeySize) {
  AesEaxKeyFormat format;
  format.mutable_params()->set_iv_size(16);

  for (int len = 0; len < 200; ++len) {
    format.set_key_size(len);
    if (len == 16 || len == 32) {
      EXPECT_THAT(AesEaxKeyManager().ValidateKeyFormat(format), IsOk())
          << "for len = " << len;
    } else {
      EXPECT_THAT(AesEaxKeyManager().ValidateKeyFormat(format), Not(IsOk()))
          << "for len = " << len;
    }
  }
}

TEST(AesEaxKeyManagerTest, ValidKeyFormatIvSize) {
  AesEaxKeyFormat format;
  format.set_key_size(32);

  for (int iv_size = 0; iv_size < 200; ++iv_size) {
    format.mutable_params()->set_iv_size(iv_size);
    if (iv_size == 12 || iv_size == 16) {
      EXPECT_THAT(AesEaxKeyManager().ValidateKeyFormat(format), IsOk())
          << "for iv_size = " << iv_size;
    } else {
      EXPECT_THAT(AesEaxKeyManager().ValidateKeyFormat(format), Not(IsOk()))
          << "for iv_size = " << iv_size;
    }
  }
}

TEST(AesEaxKeyManagerTest, CreateKey) {
  AesEaxKeyFormat format;
  format.set_key_size(32);
  format.mutable_params()->set_iv_size(16);
  auto key_or = AesEaxKeyManager().CreateKey(format);
  ASSERT_THAT(key_or, IsOk());
  EXPECT_THAT(key_or.value().key_value(), SizeIs(format.key_size()));
  EXPECT_THAT(key_or.value().params().iv_size(), Eq(format.params().iv_size()));
}

TEST(AesEaxKeyManagerTest, CreateKeyIsValid) {
  AesEaxKeyFormat format;
  format.set_key_size(32);
  format.mutable_params()->set_iv_size(16);
  auto key_or = AesEaxKeyManager().CreateKey(format);
  ASSERT_THAT(key_or, IsOk());
  EXPECT_THAT(AesEaxKeyManager().ValidateKey(key_or.value()), IsOk());
}

TEST(AesEaxKeyManagerTest, MultipleCreateCallsCreateDifferentKeys) {
  AesEaxKeyFormat format;
  AesEaxKeyManager manager;
  format.set_key_size(32);
  format.mutable_params()->set_iv_size(16);
  auto key1_or = manager.CreateKey(format);
  ASSERT_THAT(key1_or, IsOk());
  auto key2_or = manager.CreateKey(format);
  ASSERT_THAT(key2_or, IsOk());
  EXPECT_THAT(key1_or.value().key_value(), Ne(key2_or.value().key_value()));
}

TEST(AesEaxKeyManagerTest, ValidKey) {
  AesEaxKeyProto key;
  key.set_key_value(std::string(32, 'a'));
  key.mutable_params()->set_iv_size(16);
  EXPECT_THAT(AesEaxKeyManager().ValidateKey(key), IsOk());
}

TEST(AesEaxKeyManagerTest, ValidateKeyKeyLength) {
  AesEaxKeyProto key;
  key.mutable_params()->set_iv_size(16);

  for (int len = 0; len < 200; ++len) {
    key.set_key_value(std::string(len, 'a'));
    if (len == 16 || len == 32) {
      EXPECT_THAT(AesEaxKeyManager().ValidateKey(key), IsOk())
          << "for len = " << len;
    } else {
      EXPECT_THAT(AesEaxKeyManager().ValidateKey(key), Not(IsOk()))
          << "for len = " << len;
    }
  }
}

TEST(AesEaxKeyManagerTest, ValidateKeyIvLength) {
  AesEaxKeyProto key;
  key.set_key_value(std::string(32, 'a'));

  for (int iv_len = 0; iv_len < 200; ++iv_len) {
    key.mutable_params()->set_iv_size(iv_len);
    if (iv_len == 12 || iv_len == 16) {
      EXPECT_THAT(AesEaxKeyManager().ValidateKey(key), IsOk())
          << "for iv_size = " << iv_len;
    } else {
      EXPECT_THAT(AesEaxKeyManager().ValidateKey(key), Not(IsOk()))
          << "for iv_size = " << iv_len;
    }
  }
}

TEST(AesGcmKeyManagerTest, CreateAead) {
  AesEaxKeyFormat format;
  format.set_key_size(32);
  format.mutable_params()->set_iv_size(16);
  absl::StatusOr<AesEaxKeyProto> key_or = AesEaxKeyManager().CreateKey(format);
  ASSERT_THAT(key_or, IsOk());

  absl::StatusOr<std::unique_ptr<Aead>> aead_or =
      AesEaxKeyManager().GetPrimitive<Aead>(key_or.value());

  ASSERT_THAT(aead_or, IsOk());

  absl::StatusOr<AesEaxParameters> params =
      AesEaxParameters::Builder()
          .SetKeySizeInBytes(key_or.value().key_value().size())
          .SetIvSizeInBytes(key_or.value().params().iv_size())
          .SetTagSizeInBytes(16)
          .SetVariant(AesEaxParameters::Variant::kNoPrefix)
          .Build();
  ASSERT_THAT(params, IsOk());
  absl::StatusOr<AesEaxKey> eax_key = AesEaxKey::Create(
      *params,
      RestrictedData(key_or.value().key_value(),
                     InsecureSecretKeyAccess::Get()),
      /*id_requirement=*/std::nullopt, GetPartialKeyAccess());
  ASSERT_THAT(eax_key, IsOk());

  absl::StatusOr<std::unique_ptr<Aead>> boring_ssl_aead_or =
      subtle::AesEaxBoringSsl::New(*eax_key);
  ASSERT_THAT(boring_ssl_aead_or, IsOk());

  ASSERT_THAT(EncryptThenDecrypt(*aead_or.value(), *boring_ssl_aead_or.value(),
                                 "message", "aad"),
              IsOk());
}

TEST(AesEaxKeyManagerTest, CreateAeadAllKeyAndIvSizes) {
  for (int key_size : {16, 32}) {
    for (int iv_size : {12, 16}) {
      SCOPED_TRACE(testing::Message()
                   << "key_size=" << key_size << ", iv_size=" << iv_size);
      AesEaxKeyFormat format;
      format.set_key_size(key_size);
      format.mutable_params()->set_iv_size(iv_size);
      absl::StatusOr<AesEaxKeyProto> key = AesEaxKeyManager().CreateKey(format);
      ASSERT_THAT(key, IsOk());

      absl::StatusOr<std::unique_ptr<Aead>> aead =
          AesEaxKeyManager().GetPrimitive<Aead>(*key);
      ASSERT_THAT(aead, IsOk());

      absl::StatusOr<AesEaxParameters> parameters =
          AesEaxParameters::Builder()
              .SetKeySizeInBytes(key_size)
              .SetIvSizeInBytes(iv_size)
              .SetTagSizeInBytes(16)
              .SetVariant(AesEaxParameters::Variant::kNoPrefix)
              .Build();
      ASSERT_THAT(parameters, IsOk());
      absl::StatusOr<AesEaxKey> aes_eax_key = AesEaxKey::Create(
          *parameters,
          RestrictedData(key->key_value(), InsecureSecretKeyAccess::Get()),
          /*id_requirement=*/std::nullopt, GetPartialKeyAccess());
      ASSERT_THAT(aes_eax_key, IsOk());

      absl::StatusOr<std::unique_ptr<Aead>> boring_ssl_aead =
          subtle::AesEaxBoringSsl::New(*aes_eax_key);
      ASSERT_THAT(boring_ssl_aead, IsOk());

      EXPECT_THAT(
          EncryptThenDecrypt(**aead, **boring_ssl_aead, "message", "aad"),
          IsOk());
      EXPECT_THAT(
          EncryptThenDecrypt(**boring_ssl_aead, **aead, "message", "aad"),
          IsOk());

      const std::string message = "message";
      absl::StatusOr<std::string> ciphertext = (*aead)->Encrypt(message, "aad");
      ASSERT_THAT(ciphertext, IsOk());
      EXPECT_THAT(*ciphertext,
                  SizeIs(message.size() + static_cast<size_t>(iv_size) + 16));
    }
  }
}

TEST(AesEaxKeyManagerTest, CreateAeadFailsWithInvalidKeySize) {
  for (int invalid_key_size : {0, 1, 15, 17, 24, 31, 33, 64}) {
    for (int iv_size : {12, 16}) {
      SCOPED_TRACE(testing::Message() << "key_size=" << invalid_key_size
                                      << ", iv_size=" << iv_size);
      AesEaxKeyProto key;
      key.set_version(0);
      key.set_key_value(std::string(invalid_key_size, 'a'));
      key.mutable_params()->set_iv_size(iv_size);
      EXPECT_THAT(AesEaxKeyManager().GetPrimitive<Aead>(key),
                  StatusIs(absl::StatusCode::kInvalidArgument));
    }
  }
}

TEST(AesEaxKeyManagerTest, CreateAeadFailsWithInvalidIvSize) {
  const uint32_t invalid_iv_sizes[] = {
      0,
      1,
      11,
      13,
      15,
      17,
      32,
      static_cast<uint32_t>(std::numeric_limits<int>::max()) + 1,
      std::numeric_limits<uint32_t>::max(),
  };
  for (int key_size : {16, 32}) {
    for (uint32_t invalid_iv_size : invalid_iv_sizes) {
      SCOPED_TRACE(testing::Message() << "key_size=" << key_size
                                      << ", iv_size=" << invalid_iv_size);
      AesEaxKeyProto key;
      key.set_version(0);
      key.set_key_value(std::string(key_size, 'a'));
      key.mutable_params()->set_iv_size(invalid_iv_size);
      EXPECT_THAT(AesEaxKeyManager().GetPrimitive<Aead>(key),
                  StatusIs(absl::StatusCode::kInvalidArgument));
    }
  }
}

using AesEaxKeyManagerTestVectorTest =
    testing::TestWithParam<internal::AeadTestVector>;

TEST_P(AesEaxKeyManagerTestVectorTest, DecryptAead) {
  ASSERT_THAT(AeadConfig::Register(), IsOk());
  const internal::AeadTestVector& test_vector = GetParam();
  absl::StatusOr<KeysetHandle> handle =
      KeysetHandleBuilder()
          .AddEntry(KeysetHandleBuilder::Entry::CreateFromKey(
              test_vector.aead_key, KeyStatus::kEnabled,
              /*is_primary=*/true))
          .Build();
  ASSERT_THAT(handle, IsOk());

  absl::StatusOr<std::unique_ptr<Aead>> aead =
      handle->GetPrimitive<Aead>(ConfigGlobalRegistry());
  ASSERT_THAT(aead, IsOk());

  absl::StatusOr<std::string> plaintext =
      (*aead)->Decrypt(test_vector.ciphertext, test_vector.associated_data);
  ASSERT_THAT(plaintext, IsOk());
  EXPECT_THAT(*plaintext, Eq(test_vector.plaintext));
}

INSTANTIATE_TEST_SUITE_P(
    AesEaxKeyManagerTestVectorTestSuite, AesEaxKeyManagerTestVectorTest,
    testing::ValuesIn(internal::CreateAesEaxTestVectors()));

}  // namespace
}  // namespace tink
}  // namespace crypto
