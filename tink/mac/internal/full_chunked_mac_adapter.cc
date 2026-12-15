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

#include "tink/mac/internal/full_chunked_mac_adapter.h"

#include <memory>
#include <string>
#include <utility>

#include "absl/status/status.h"
#include "absl/status/status_macros.h"
#include "absl/status/statusor.h"
#include "absl/strings/str_cat.h"
#include "absl/strings/string_view.h"
#include "absl/strings/strip.h"
#include "tink/chunked_mac.h"

namespace crypto {
namespace tink {
namespace internal {
namespace {

class FullChunkedMacComputationAdapter : public ChunkedMacComputation {
 public:
  FullChunkedMacComputationAdapter(
      std::unique_ptr<ChunkedMacComputation> computation,
      std::string output_prefix, std::string message_suffix)
      : computation_(std::move(computation)),
        output_prefix_(std::move(output_prefix)),
        message_suffix_(std::move(message_suffix)) {}

  absl::Status Update(absl::string_view data) override {
    ABSL_RETURN_IF_ERROR(CheckNotFinalized());
    return computation_->Update(data);
  }

  absl::StatusOr<std::string> ComputeMac() override {
    ABSL_RETURN_IF_ERROR(CheckNotFinalized());
    is_finalized_ = true;
    if (!message_suffix_.empty()) {
      ABSL_RETURN_IF_ERROR(computation_->Update(message_suffix_));
    }
    ABSL_ASSIGN_OR_RETURN(std::string raw_tag, computation_->ComputeMac());
    if (output_prefix_.empty()) {
      return raw_tag;
    }
    return absl::StrCat(output_prefix_, raw_tag);
  }

 private:
  absl::Status CheckNotFinalized() {
    if (is_finalized_) {
      return absl::FailedPreconditionError(
          "MAC computation already finalized.");
    }
    return absl::OkStatus();
  }

  const std::unique_ptr<ChunkedMacComputation> computation_;
  const std::string output_prefix_;
  const std::string message_suffix_;
  absl::Status status_ = absl::OkStatus();
  bool is_finalized_ = false;
};

class PrefixMismatchVerification : public ChunkedMacVerification {
 public:
  absl::Status Update(absl::string_view data) override {
    ABSL_RETURN_IF_ERROR(CheckNotFinalized());
    return absl::OkStatus();
  }

  absl::Status VerifyMac() override {
    ABSL_RETURN_IF_ERROR(CheckNotFinalized());
    is_finalized_ = true;
    return absl::InvalidArgumentError(
        "verification failed due to output prefix mismatch");
  }

 private:
  absl::Status CheckNotFinalized() {
    if (is_finalized_) {
      return absl::FailedPreconditionError(
          "MAC verification already finalized.");
    }
    return absl::OkStatus();
  }

  bool is_finalized_ = false;
};

class FullChunkedMacVerificationAdapter : public ChunkedMacVerification {
 public:
  FullChunkedMacVerificationAdapter(
      std::unique_ptr<ChunkedMacVerification> verification,
      std::string message_suffix)
      : verification_(std::move(verification)),
        message_suffix_(std::move(message_suffix)) {}

  absl::Status Update(absl::string_view data) override {
    ABSL_RETURN_IF_ERROR(CheckNotFinalized());
    return verification_->Update(data);
  }

  absl::Status VerifyMac() override {
    ABSL_RETURN_IF_ERROR(CheckNotFinalized());
    is_finalized_ = true;
    if (!message_suffix_.empty()) {
      ABSL_RETURN_IF_ERROR(verification_->Update(message_suffix_));
    }
    return verification_->VerifyMac();
  }

 private:
  absl::Status CheckNotFinalized() {
    if (is_finalized_) {
      return absl::FailedPreconditionError(
          "MAC verification already finalized.");
    }
    return absl::OkStatus();
  }

  const std::unique_ptr<ChunkedMacVerification> verification_;
  const std::string message_suffix_;
  bool is_finalized_ = false;
};

}  // namespace

absl::StatusOr<std::unique_ptr<ChunkedMacComputation>>
FullChunkedMacAdapter::CreateComputation() const {
  ABSL_ASSIGN_OR_RETURN(std::unique_ptr<ChunkedMacComputation> computation,
                        chunked_mac_->CreateComputation());
  return std::make_unique<FullChunkedMacComputationAdapter>(
      std::move(computation), output_prefix_, message_suffix_);
}

absl::StatusOr<std::unique_ptr<ChunkedMacVerification>>
FullChunkedMacAdapter::CreateVerification(absl::string_view tag) const {
  if (!absl::ConsumePrefix(&tag, output_prefix_)) {
    return std::make_unique<PrefixMismatchVerification>();
  }
  ABSL_ASSIGN_OR_RETURN(std::unique_ptr<ChunkedMacVerification> verification,
                        chunked_mac_->CreateVerification(tag));
  return std::make_unique<FullChunkedMacVerificationAdapter>(
      std::move(verification), message_suffix_);
}

}  // namespace internal
}  // namespace tink
}  // namespace crypto
