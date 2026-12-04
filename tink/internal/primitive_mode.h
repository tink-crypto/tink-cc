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

#ifndef TINK_INTERNAL_PRIMITIVE_MODE_H_
#define TINK_INTERNAL_PRIMITIVE_MODE_H_

namespace crypto {
namespace tink {
namespace internal {

// Per-PrimitiveWrapper setting that controls how `KeysetWrapperImpl` populates
// legacy (raw) and full primitives in `PrimitiveSet` entries.
enum class PrimitiveMode {
  // Populates only the legacy primitive (using `KeyData` fallback if needed);
  // `full_primitive` is always left unset.
  kLegacyOnly,
  // Always attempts to populate `full_primitive` first via key-based primitive
  // creation (leaving `full_primitive` unset if that fails), and populates the
  // legacy primitive only if `full_primitive` could not be populated.
  //
  // Note that in this mode, `get_primitive()` is not valid to call without
  // first checking using `has_primitive()`.
  kPreferFull,
};

}  // namespace internal
}  // namespace tink
}  // namespace crypto

#endif  // TINK_INTERNAL_PRIMITIVE_MODE_H_
