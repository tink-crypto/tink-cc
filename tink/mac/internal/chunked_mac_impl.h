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

#ifndef TINK_MAC_INTERNAL_CHUNKED_MAC_IMPL_H_
#define TINK_MAC_INTERNAL_CHUNKED_MAC_IMPL_H_

#include <memory>
#include <string>
#include <utility>

#include "absl/status/status.h"
#include "absl/status/statusor.h"
#include "absl/strings/string_view.h"
#include "tink/chunked_mac.h"
#include "tink/mac/aes_cmac_key.h"
#include "tink/mac/hmac_key.h"
#include "tink/mac/internal/stateful_mac.h"
#include "tink/util/status.h"
#include "tink/util/statusor.h"
#include "proto/aes_cmac.pb.h"
#include "proto/hmac.pb.h"

namespace crypto {
namespace tink {
namespace internal {

class ChunkedMacComputationImpl : public ChunkedMacComputation {
 public:
  explicit ChunkedMacComputationImpl(std::unique_ptr<StatefulMac> stateful_mac,
                                     absl::string_view output_prefix = "",
                                     absl::string_view message_suffix = "")
      : stateful_mac_(std::move(stateful_mac)),
        output_prefix_(output_prefix),
        message_suffix_(message_suffix) {}

  absl::Status Update(absl::string_view data) override;

  absl::StatusOr<std::string> ComputeMac() override;

 private:
  const std::unique_ptr<StatefulMac> stateful_mac_;
  const std::string output_prefix_;
  const std::string message_suffix_;
  absl::Status status_ = absl::OkStatus();
};

class ChunkedMacVerificationImpl : public ChunkedMacVerification {
 public:
  explicit ChunkedMacVerificationImpl(std::unique_ptr<StatefulMac> stateful_mac,
                                      absl::string_view tag,
                                      absl::string_view output_prefix = "",
                                      absl::string_view message_suffix = "")
      : stateful_mac_(std::move(stateful_mac)),
        tag_(tag),
        output_prefix_(output_prefix),
        message_suffix_(message_suffix) {}

  absl::Status Update(absl::string_view data) override;

  absl::Status VerifyMac() override;

 private:
  const std::unique_ptr<StatefulMac> stateful_mac_;
  const std::string tag_;
  const std::string output_prefix_;
  const std::string message_suffix_;
  absl::Status status_ = absl::OkStatus();
};

class ChunkedMacImpl : public ChunkedMac {
 public:
  explicit ChunkedMacImpl(
      std::unique_ptr<StatefulMacFactory> stateful_mac_factory,
      absl::string_view output_prefix = "",
      absl::string_view message_suffix = "")
      : stateful_mac_factory_(std::move(stateful_mac_factory)),
        output_prefix_(output_prefix),
        message_suffix_(message_suffix) {}

  absl::StatusOr<std::unique_ptr<ChunkedMacComputation>> CreateComputation()
      const override;

  absl::StatusOr<std::unique_ptr<ChunkedMacVerification>> CreateVerification(
      absl::string_view tag) const override;

 private:
  std::unique_ptr<StatefulMacFactory> stateful_mac_factory_;
  const std::string output_prefix_;
  const std::string message_suffix_;
};

// Create new Chunked CMAC instance from `key`.
absl::StatusOr<std::unique_ptr<ChunkedMac>> NewChunkedCmac(
    const google::crypto::tink::AesCmacKey& key);

// Create new Chunked CMAC instance from `key`.
absl::StatusOr<std::unique_ptr<ChunkedMac>> NewChunkedCmac(
    const AesCmacKey& key);

// Create new Chunked HMAC instance from `key`.
absl::StatusOr<std::unique_ptr<ChunkedMac>> NewChunkedHmac(
    const google::crypto::tink::HmacKey& key);

// Create new Chunked HMAC instance from `key`.
absl::StatusOr<std::unique_ptr<ChunkedMac>> NewChunkedHmac(const HmacKey& key);

}  // namespace internal
}  // namespace tink
}  // namespace crypto

#endif  // TINK_MAC_INTERNAL_CHUNKED_MAC_IMPL_H_
