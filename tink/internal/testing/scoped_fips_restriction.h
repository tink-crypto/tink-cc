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

#ifndef TINK_INTERNAL_TESTING_SCOPED_FIPS_RESTRICTION_H_
#define TINK_INTERNAL_TESTING_SCOPED_FIPS_RESTRICTION_H_

#include "tink/internal/fips_utils.h"

namespace crypto {
namespace tink {
namespace internal {

// Test-only RAII guard that enables Tink's runtime FIPS-only restriction for
// the duration of its scope and restores the previous state on destruction.
//
// Tink's FIPS restriction flag is process-global, so this guard must only be
// used in single-threaded test code.
class ScopedFipsRestriction {
 public:
  ScopedFipsRestriction() : was_fips_restricted_(IsFipsModeEnabled()) {
    SetFipsRestricted();
  }

  ScopedFipsRestriction(const ScopedFipsRestriction&) = delete;
  ScopedFipsRestriction& operator=(const ScopedFipsRestriction&) = delete;

  ~ScopedFipsRestriction() {
    if (!was_fips_restricted_) {
      UnSetFipsRestricted();
    }
  }

 private:
  const bool was_fips_restricted_;
};

}  // namespace internal
}  // namespace tink
}  // namespace crypto

#endif  // TINK_INTERNAL_TESTING_SCOPED_FIPS_RESTRICTION_H_
