// Copyright 2019 Google LLC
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

#include "tink/signature/ed25519_verify_key_manager.h"

#include <string>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/status/status_matchers.h"
#include "absl/status/statusor.h"
#include "tink/public_key_sign.h"
#include "tink/public_key_verify.h"
#include "tink/signature/ed25519_sign_key_manager.h"
#include "proto/ed25519.pb.h"
#include "proto/tink.pb.h"

namespace crypto {
namespace tink {

using ::absl_testing::IsOk;
using ::google::crypto::tink::Ed25519KeyFormat;
using Ed25519PrivateKeyProto = ::google::crypto::tink::Ed25519PrivateKey;
using Ed25519PublicKeyProto = ::google::crypto::tink::Ed25519PublicKey;
using ::google::crypto::tink::KeyData;
using ::testing::Eq;
using ::testing::Not;

namespace {

TEST(Ed25519VerifyKeyManagerTest, Basics) {
  EXPECT_THAT(Ed25519VerifyKeyManager().get_version(), Eq(0));
  EXPECT_THAT(Ed25519VerifyKeyManager().key_material_type(),
              Eq(KeyData::ASYMMETRIC_PUBLIC));
  EXPECT_THAT(Ed25519VerifyKeyManager().get_key_type(),
              Eq("type.googleapis.com/google.crypto.tink.Ed25519PublicKey"));
}

TEST(Ed25519VerifyKeyManagerTest, ValidateEmptyKey) {
  EXPECT_THAT(Ed25519VerifyKeyManager().ValidateKey(Ed25519PublicKeyProto()),
              Not(IsOk()));
}

Ed25519PrivateKeyProto CreateValidPrivateKey() {
  return Ed25519SignKeyManager().CreateKey(Ed25519KeyFormat()).value();
}

Ed25519PublicKeyProto CreateValidPublicKey() {
  return Ed25519SignKeyManager().GetPublicKey(CreateValidPrivateKey()).value();
}

// Checks that a public key generaed by the SignKeyManager is considered valid.
TEST(Ed25519VerifyKeyManagerTest, PublicKeyValid) {
  Ed25519PublicKeyProto key = CreateValidPublicKey();
  EXPECT_THAT(Ed25519VerifyKeyManager().ValidateKey(key), IsOk());
}

TEST(Ed25519VerifyKeyManagerTest, PublicKeyWrongVersion) {
  Ed25519PublicKeyProto key = CreateValidPublicKey();
  key.set_version(1);
  EXPECT_THAT(Ed25519VerifyKeyManager().ValidateKey(key), Not(IsOk()));
}

TEST(Ed25519VerifyKeyManagerTest, PublicKeyWrongKeyLength31) {
  Ed25519PublicKeyProto key = CreateValidPublicKey();
  key.set_key_value(std::string(31, 'a'));
  EXPECT_THAT(Ed25519VerifyKeyManager().ValidateKey(key), Not(IsOk()));
}

TEST(Ed25519VerifyKeyManagerTest, PublicKeyWrongKeyLength64) {
  Ed25519PublicKeyProto key = CreateValidPublicKey();
  key.set_key_value(std::string(64, 'a'));
  EXPECT_THAT(Ed25519VerifyKeyManager().ValidateKey(key), Not(IsOk()));
}

TEST(Ed25519SignKeyManagerTest, Create) {
  Ed25519PrivateKeyProto private_key = CreateValidPrivateKey();
  Ed25519PublicKeyProto public_key =
      Ed25519SignKeyManager().GetPublicKey(private_key).value();

  auto signer_or =
      Ed25519SignKeyManager().GetPrimitive<PublicKeySign>(private_key);
  ASSERT_THAT(signer_or, IsOk());

  auto verifier_or =
      Ed25519VerifyKeyManager().GetPrimitive<PublicKeyVerify>(public_key);
  ASSERT_THAT(verifier_or, IsOk());

  std::string message = "Some message";
  absl::StatusOr<std::string> signature = (*signer_or)->Sign(message);
  ASSERT_THAT(signature, IsOk());
  EXPECT_THAT((*verifier_or)->Verify(*signature, message), IsOk());
}

TEST(Ed25519SignKeyManagerTest, CreateDifferentPrivateKey) {
  Ed25519PrivateKeyProto private_key = CreateValidPrivateKey();
  // Note: we create a new key in the next line.
  Ed25519PublicKeyProto public_key =
      Ed25519SignKeyManager().GetPublicKey(CreateValidPrivateKey()).value();

  auto signer_or =
      Ed25519SignKeyManager().GetPrimitive<PublicKeySign>(private_key);
  ASSERT_THAT(signer_or, IsOk());

  auto verifier_or =
      Ed25519VerifyKeyManager().GetPrimitive<PublicKeyVerify>(public_key);
  ASSERT_THAT(verifier_or, IsOk());

  std::string message = "Some message";
  absl::StatusOr<std::string> signature = (*signer_or)->Sign(message);
  ASSERT_THAT(signature, IsOk());
  EXPECT_THAT((*verifier_or)->Verify(*signature, message), Not(IsOk()));
}

}  // namespace
}  // namespace tink
}  // namespace crypto
