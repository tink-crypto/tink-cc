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

#include "tink/internal/testing/scoped_fips_restriction.h"

#include "gtest/gtest.h"
#include "tink/internal/fips_utils.h"

namespace crypto {
namespace tink {
namespace internal {
namespace {

class ScopedFipsRestrictionTest : public ::testing::Test {
 protected:
  ~ScopedFipsRestrictionTest() override {
    if (initial_fips_state_) {
      SetFipsRestricted();
    } else {
      UnSetFipsRestricted();
    }
  }

 private:
  const bool initial_fips_state_ = IsFipsModeEnabled();
};

TEST_F(ScopedFipsRestrictionTest, EnablesAndRestoresDisabledState) {
  UnSetFipsRestricted();
  ASSERT_FALSE(IsFipsModeEnabled());

  {
    ScopedFipsRestriction fips_restriction;
    EXPECT_TRUE(IsFipsModeEnabled());
  }

  EXPECT_FALSE(IsFipsModeEnabled());
}

TEST_F(ScopedFipsRestrictionTest, PreservesAlreadyEnabledState) {
  SetFipsRestricted();
  ASSERT_TRUE(IsFipsModeEnabled());

  {
    ScopedFipsRestriction fips_restriction;
    EXPECT_TRUE(IsFipsModeEnabled());
  }

  EXPECT_TRUE(IsFipsModeEnabled());
}

}  // namespace
}  // namespace internal
}  // namespace tink
}  // namespace crypto
