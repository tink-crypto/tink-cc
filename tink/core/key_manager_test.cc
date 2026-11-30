// Copyright 2018 Google LLC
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
#include "tink/key_manager.h"

#include <memory>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/status/status.h"
#include "absl/status/status_matchers.h"
#include "absl/status/statusor.h"
#include "absl/strings/string_view.h"
#include "tink/util/protobuf_helper.h"
#include "tink/util/status.h"
#include "tink/util/test_matchers.h"
#include "proto/empty.pb.h"
#include "proto/tink.pb.h"

namespace crypto {
namespace tink {

namespace {

using ::absl_testing::StatusIs;
using ::testing::Eq;
using ::testing::IsNull;

class TestPrivateKeyFactory : public PrivateKeyFactory {
 public:
  absl::StatusOr<std::unique_ptr<portable_proto::MessageLite>> NewKey(
      const portable_proto::MessageLite& key_format) const override {
    return absl::UnimplementedError("unimplemented");
  }

  absl::StatusOr<std::unique_ptr<portable_proto::MessageLite>> NewKey(
      absl::string_view serialized_key_format) const override {
    return absl::UnimplementedError("unimplemented");
  }

  absl::StatusOr<std::unique_ptr<google::crypto::tink::KeyData>> NewKeyData(
      absl::string_view serialized_key_format) const override {
    return absl::UnimplementedError("unimplemented");
  }

  absl::StatusOr<std::unique_ptr<google::crypto::tink::KeyData>>
  GetPublicKeyData(absl::string_view serialized_private_key) const override {
    return absl::UnimplementedError("unimplemented");
  }
};

TEST(AlwaysFailingFactoryTest, NewKeyFromProtoLite) {
  std::unique_ptr<KeyFactory> factory = KeyFactory::AlwaysFailingFactory(
      absl::Status(absl::StatusCode::kAlreadyExists, ""));
  google::crypto::tink::Empty empty_proto;
  EXPECT_THAT(factory->NewKey(empty_proto).status(),
              StatusIs(absl::StatusCode::kAlreadyExists));
}

TEST(AlwaysFailingFactoryTest, NewKeyFromStringView) {
  std::unique_ptr<KeyFactory> factory = KeyFactory::AlwaysFailingFactory(
      absl::Status(absl::StatusCode::kAlreadyExists, ""));
  EXPECT_THAT(factory->NewKey("").status(),
              StatusIs(absl::StatusCode::kAlreadyExists));
}

TEST(AlwaysFailingFactoryTest, NewKeyData) {
  std::unique_ptr<KeyFactory> factory = KeyFactory::AlwaysFailingFactory(
      absl::Status(absl::StatusCode::kAlreadyExists, ""));
  EXPECT_THAT(factory->NewKeyData("").status(),
              StatusIs(absl::StatusCode::kAlreadyExists));
}

TEST(AsPrivateKeyFactoryTest, ReturnsNullForKeyFactory) {
  std::unique_ptr<KeyFactory> factory = KeyFactory::AlwaysFailingFactory(
      absl::Status(absl::StatusCode::kAlreadyExists, ""));
  EXPECT_THAT(internal::AsPrivateKeyFactory(*factory), IsNull());
}

TEST(AsPrivateKeyFactoryTest, ReturnsPointerForPrivateKeyFactory) {
  TestPrivateKeyFactory factory;
  const KeyFactory& base_factory = factory;
  EXPECT_THAT(internal::AsPrivateKeyFactory(base_factory), Eq(&factory));
}

}  // namespace
}  // namespace tink
}  // namespace crypto
