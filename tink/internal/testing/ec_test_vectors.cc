// Copyright 2024 Google LLC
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

#include "tink/internal/testing/ec_test_vectors.h"

#include <string>

#include "absl/base/no_destructor.h"
#include "absl/container/flat_hash_map.h"
#include "absl/log/absl_check.h"
#include "absl/status/statusor.h"
#include "absl/strings/string_view.h"
#include "tink/big_integer.h"
#include "tink/ec_point.h"
#include "tink/insecure_secret_key_access.h"
#include "tink/internal/ec_util.h"
#include "tink/internal/util.h"
#include "tink/restricted_data.h"
#include "tink/secret_data.h"
#include "tink/subtle/common_enums.h"
#include "tink/util/test_util.h"

namespace crypto::tink::internal {

using ::crypto::tink::test::HexDecodeOrDie;

EcPoint P256Point() {
  return EcPoint(
      BigInteger(HexDecodeOrDie(
          "60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6")),
      BigInteger(HexDecodeOrDie(
          "7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299")));
}

std::string P256PointAsString() {
  absl::StatusOr<std::string> encoded = EncodeEcPointToString(
      subtle::EllipticCurveType::NIST_P256, subtle::EcPointFormat::UNCOMPRESSED,
      P256Point());
  ABSL_CHECK_OK(encoded);
  return *encoded;
}

RestrictedData P256SecretValue() {
  return RestrictedData(
      HexDecodeOrDie(
          "C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721"),
      InsecureSecretKeyAccess::Get());
}

EcPoint P384Point() {
  return EcPoint(
      BigInteger(HexDecodeOrDie("009d92e0330dfc60ba8b2be32e10f7d2f8457678a112ca"
                                "fd4544b29b7e6addf0249968f54c"
                                "732aa49bc4a38f467edb8424")),
      BigInteger(HexDecodeOrDie("0081a3a9c9e878b86755f018a8ec3c5e80921910af919b"
                                "95f18976e35acc04efa2962e277a"
                                "0b2c990ae92b62d6c75180ba")));
}

std::string P384PointAsString() {
  absl::StatusOr<std::string> encoded = EncodeEcPointToString(
      subtle::EllipticCurveType::NIST_P384, subtle::EcPointFormat::UNCOMPRESSED,
      P384Point());
  ABSL_CHECK_OK(encoded);
  return *encoded;
}

RestrictedData P384SecretValue() {
  return RestrictedData(
      HexDecodeOrDie("670dc60402d8a4fe52f4e552d2b71f0f81bcf195d8a71a6c7d84efb4f"
                     "0e4b4a5d0f60a27c94caac46bdeeb79897a3ed9"),
      InsecureSecretKeyAccess::Get());
}

EcPoint P521Point() {
  return EcPoint(
      BigInteger(HexDecodeOrDie(
          "01894550D0785932E00EAA23B694F213F8C3121F86DC97A04E5A7167DB4E5BCD3"
          "71123D46E45DB6B5D5370A7F20FB633155D38FFA16D2BD761DCAC474B9A2F502"
          "3A4")),
      BigInteger(HexDecodeOrDie(
          "493101C962CD4D2FDDF782285E64584139C2F91B47F87FF82354D6630F746A2"
          "8A0DB25741B5B34A828008B22ACC23F924FAAFBD4D33F81EA66956DFEAA2BFDF"
          "CF5")));
}

std::string P521PointAsString() {
  absl::StatusOr<std::string> encoded = EncodeEcPointToString(
      subtle::EllipticCurveType::NIST_P521, subtle::EcPointFormat::UNCOMPRESSED,
      P521Point());
  ABSL_CHECK_OK(encoded);
  return *encoded;
}

RestrictedData P521SecretValue() {
  return RestrictedData(
      HexDecodeOrDie(
          "00FAD06DAA62BA3B25D2FB40133DA757205DE67F5BB0018FEE8C86E1B68C7E75C"
          "AA896EB32F1F47C70855836A6D16FCC1466F6D8FBEC67DB89EC0C08B0E996B83"
          "538"),
      InsecureSecretKeyAccess::Get());
}

std::string X25519PublicValue() {
  return HexDecodeOrDie(
      "37fda3567bdbd628e88668c3c8d7e97d1d1253b6d4ea6d44c150f741f1bf4431");
}

RestrictedData X25519SecretValue() {
  return RestrictedData(
      HexDecodeOrDie(
          "52c4a758a802cd8b936eceea314432798d5baf2d7e9235dc084ab1b9cfa2f736"),
      InsecureSecretKeyAccess::Get());
}

// Returns a valid static EC key for the given curve type from RFC 6979.
using EcKeyMap =
    absl::flat_hash_map<subtle::EllipticCurveType, internal::EcKey>;

namespace {

SecretData ParseBigIntOrDie(absl::string_view val, int length) {
  absl::StatusOr<SecretData> result = ParseBigIntToFixedLength(val, length);
  ABSL_CHECK_OK(result);
  return *result;
}

}  // namespace

const EcKeyMap& CreateEcKeyMap() {
  static const absl::NoDestructor<EcKeyMap> ec_keys(EcKeyMap{
      {subtle::EllipticCurveType::NIST_P256,
       internal::EcKey{
           subtle::EllipticCurveType::NIST_P256,
           std::string(
               ParseBigIntOrDie(P256Point().GetX().GetValue(), 32)
                   .AsStringView()),
           std::string(
               ParseBigIntOrDie(P256Point().GetY().GetValue(), 32)
                   .AsStringView()),
           ParseBigIntOrDie(
               P256SecretValue().GetSecret(InsecureSecretKeyAccess::Get()), 32),
       }},
      {subtle::EllipticCurveType::NIST_P384,
       internal::EcKey{
           subtle::EllipticCurveType::NIST_P384,
           std::string(
               ParseBigIntOrDie(P384Point().GetX().GetValue(), 48)
                   .AsStringView()),
           std::string(
               ParseBigIntOrDie(P384Point().GetY().GetValue(), 48)
                   .AsStringView()),
           ParseBigIntOrDie(
               P384SecretValue().GetSecret(InsecureSecretKeyAccess::Get()), 48),
       }},
      {subtle::EllipticCurveType::NIST_P521,
       internal::EcKey{
           subtle::EllipticCurveType::NIST_P521,
           std::string(
               ParseBigIntOrDie(P521Point().GetX().GetValue(), 66)
                   .AsStringView()),
           std::string(
               ParseBigIntOrDie(P521Point().GetY().GetValue(), 66)
                   .AsStringView()),
           ParseBigIntOrDie(
               P521SecretValue().GetSecret(InsecureSecretKeyAccess::Get()), 66),
       }},
      {subtle::EllipticCurveType::CURVE25519,
       internal::EcKey{
           subtle::EllipticCurveType::CURVE25519,
           X25519PublicValue(),
           "",
           SecretData(
               X25519SecretValue().GetSecret(InsecureSecretKeyAccess::Get())),
       }},
  });
  return *ec_keys;
}

const internal::EcKey& GetEcKey(subtle::EllipticCurveType curve_type) {
  const EcKeyMap& ec_keys = CreateEcKeyMap();
  EcKeyMap::const_iterator it = ec_keys.find(curve_type);
  ABSL_CHECK(it != ec_keys.end())
      << "No EC key found for curve: " << curve_type;
  return it->second;
}

}  // namespace crypto::tink::internal
