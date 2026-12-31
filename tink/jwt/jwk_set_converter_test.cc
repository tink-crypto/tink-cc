// Copyright 2021 Google LLC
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

#include "tink/jwt/jwk_set_converter.h"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

#include "google/protobuf/struct.pb.h"
#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/cleanup/cleanup.h"
#include "absl/status/status.h"
#include "absl/status/status_matchers.h"
#include "absl/status/statusor.h"
#include "absl/strings/escaping.h"
#include "absl/strings/str_cat.h"
#include "absl/strings/string_view.h"
#include "google/protobuf/util/message_differencer.h"
#include "tink/cleartext_keyset_handle.h"
#include "tink/config/global_registry.h"
#include "tink/insecure_secret_key_access.h"
#include "tink/internal/mutable_serialization_registry.h"
#include "tink/json/json_keyset_reader.h"
#include "tink/jwt/internal/json_util.h"
#include "tink/jwt/internal/testing/jwt_ml_dsa_test_vectors.h"
#include "tink/jwt/jwt_ml_dsa_parameters.h"
#include "tink/jwt/jwt_ml_dsa_private_key.h"
#include "tink/jwt/jwt_ml_dsa_proto_serialization.h"
#include "tink/jwt/jwt_ml_dsa_public_key.h"
#include "tink/jwt/jwt_public_key_sign.h"
#include "tink/jwt/jwt_public_key_verify.h"
#include "tink/jwt/jwt_signature_config.h"
#include "tink/jwt/jwt_signature_config_2026.h"
#include "tink/jwt/jwt_signature_key_gen_config_2026.h"
#include "tink/jwt/jwt_validator.h"
#include "tink/jwt/raw_jwt.h"
#include "tink/jwt/verified_jwt.h"
#include "tink/key_status.h"
#include "tink/keyset_handle.h"
#include "tink/keyset_reader.h"
#include "tink/partial_key_access.h"
#include "tink/proto_keyset_format.h"
#include "tink/restricted_data.h"
#include "tink/util/test_matchers.h"
#include "proto/ecdsa.pb.h"
#include "proto/jwt_ecdsa.pb.h"
#include "proto/jwt_ml_dsa.pb.h"
#include "proto/jwt_rsa_ssa_pkcs1.pb.h"
#include "proto/tink.pb.h"

namespace crypto {
namespace tink {
namespace {

using ::absl_testing::IsOk;
using ::absl_testing::IsOkAndHolds;
using ::absl_testing::StatusIs;
using ::google::protobuf::Struct;
using ::google::protobuf::util::MessageDifferencer;
using ::testing::Eq;
using ::testing::HasSubstr;
using ::testing::Not;

constexpr absl::string_view kRs256PrivateKey = R"( {
  "primaryKeyId":1277272603,
  "key":[{
    "keyData":{
      "typeUrl":
          "type.googleapis.com/google.crypto.tink.JwtRsaSsaPkcs1PrivateKey",
      "value":"QoABP3S5U0JiFQcqcMFT0Ysqk7FK2NunBCY9o+EAE+svaQi6zWQq2ODFoxB2NU9nqa3ZbhRiCdKNLz6o+jOTIpemKx8Gh/7GufRGLFAjjMchZYs3ripiTNSMaqXgm6ECt8DqrAZbMQ7D3Ha1vArcZG97pbE9t3m4M87zhLs3wPYd/kQ6gAEFPE2GLD5ai8VYd/Q0ePZR0ttLgkJ/2yIig5T8YyJaoZEPjK+v3zVFQuGguJApnl2tC0S7OqOtqsDZ5Dux0H3Cx85FLeyB2STHlXtq9GUGI2VrC/TP3OASc6ap75WMKZRpowEVaip8wWehAOL+VIgTajiFf0yXdSodc4ZjJKreiTKAAd6ahHQiVJapNKY6XANgA+JmluAWq/Fk1LmEnTybWVelcODbppwIvhJ6Xuz6kjuEhhxsUtkPO4vuZJfEF8DWAH5L/FHjJpgP3NnDoNVzGOL5w8SdgIfgCS0UqBLSv2/KhlIEijuL9NYaqydN1cPcjdeadSMcDSIwKjNASRVaPZDJKoABx1/CfOqCbE8eh450YvGwYvII+ro8tR+uusnt2QuQZux3wvl9eto9Dr+5Iq/0bKqpMMgvYHIT+mlkgK6SYLcynZx+SYMAtbixa0nH1lJnnBodOJS6zdMRTcFkpI4g/CbCvzTp5gF5EkfBSbVToVLqICydokKnTvNK6chX3MEUjskigAH0eGwQwn174yJzJTUWH4cRxDredI6LkjADm/ikza76AHT8qRJHJkmwSXL88p3M2bYFN+g9Z/FTL21Ylc0mxn/iII3vabfZWZTWK9QGR7YjAicFyLDeu/ZccCkCXgTFzqqlZ7w4Sv05hWz57xxm81JyxftzapeflfAmjRircFXG2RqAAgub/Z28+SFSf6zSPFMKiYVWx//DI0ubbiuuu65tUse9xYq9JtHEobgYk0dJXNuY9RzPkGblZ8/SD06yRf9l8DMRAbivDfgXY5QZ2PBDk1jn6A2y0S+i80h9MILJ+/sfkljiyvtBFDQwiI9tPOOnxbWmg6bl5xYUdvjbhxBoVB1fgOtAid6gGuLstbf8ycV+DkaWg3mo4054ge9BBT4eWKGC/LHctSaQ/OBs5cbGW+UqZxIjSN9YeOTkbvNKO4l4jGTg0BUBPB3GH8KQPtE4sbBhUDyjYYgAZZcSaRq7AfhLUkiDSfIVcKAIoEOaTS63vf2BQlbW8/HuNlWNUX0M+hkSigIiAwEAARqAAr5lDmutk2K8Y+zfK2VQM6BHUp5rEUGjVgTAHQfGnRmvJ+MnBomFqBr9LmVnPLx9o5+pdz2v+9m29iB39/ig9lGk8C5Ncd8koV8mxKEuWRfW3ps659qITYsRqDezn4+8D2+tWfhdTb+d56t9PM/kSNVnsiB/vR47iHLlMWlmNFXr7F8wnoTCT+YO5Fc8peeW2HEYtvHYnZFWs681YDRt+cjTTBC99qFtVX776e4X0B7cUsJBTj8yYMyDx2yRW8QCxq64Fx7KKu1LQ0HUvb76BKePyc0IQrZwhCmoYJE8Dlsk/ejpURmIjyUhR1k7o8tUJ3ejinPCxhLKQF+KA+mZfmEQAQ==",
      "keyMaterialType":"ASYMMETRIC_PRIVATE"
    },
    "status":"ENABLED",
    "keyId":1277272603,
    "outputPrefixType":"TINK"
  }]
})";

constexpr absl::string_view kRs256JwkPublicKey = R"({
  "keys":[{
    "kty":"RSA",
    "n": "vmUOa62TYrxj7N8rZVAzoEdSnmsRQaNWBMAdB8adGa8n4ycGiYWoGv0uZWc8vH2jn6l3Pa_72bb2IHf3-KD2UaTwLk1x3yShXybEoS5ZF9bemzrn2ohNixGoN7Ofj7wPb61Z-F1Nv53nq308z-RI1WeyIH-9HjuIcuUxaWY0VevsXzCehMJP5g7kVzyl55bYcRi28didkVazrzVgNG35yNNMEL32oW1Vfvvp7hfQHtxSwkFOPzJgzIPHbJFbxALGrrgXHsoq7UtDQdS9vvoEp4_JzQhCtnCEKahgkTwOWyT96OlRGYiPJSFHWTujy1Qnd6OKc8LGEspAX4oD6Zl-YQ",
    "e":"AQAB",
    "use":"sig",
    "alg":"RS256",
    "key_ops":["verify"],
    "kid":"TCGiGw"
  }]
})";

constexpr absl::string_view kRs384PrivateKey = R"({
  "primaryKeyId":357749026,
  "key":[{
    "keyData":{
      "typeUrl":
          "type.googleapis.com/google.crypto.tink.JwtRsaSsaPkcs1PrivateKey",
      "value":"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",
      "keyMaterialType":"ASYMMETRIC_PRIVATE"
    },
    "status":"ENABLED",
    "keyId":357749026,
    "outputPrefixType":"TINK"
  }]
})";

constexpr absl::string_view kRs384JwkPublicKey = R"({
  "keys":[{
    "kty":"RSA",
    "n":"AI83_8Uy0v4xS6kDZKqcqzSbeyksy2C67ajtI41J2KMDtO9jUaEAQ9uDhMubjZzPYh1wf_gtJgAC5PSiI3fOLUG0AHCbi_yXVfH3_1U_Yl4b_e8yx_NPyuIvwHwXwE5a32hiss9PuY2-qEivH5LK4AXxPiTiUc9x4gh1OwZaSTYWT7SRO-0ROwYwCwpg4Uf0IMLtmHou_NmNw0uOlOgKfx-EFmMzV-5pspEnwsHq_ijFSxmHNAdy5S0n4u1LIKKmgXJIyUu3AKfAJMydn6nTKzrOcpX0yMnxPq9yP8xKuK_mXysFyNvmS0Sq5c-grOETFeMFScweoUpWVnYOCCSyZ93yAhsTUWnDjZd7iuji9Y7zUo4PWlKXyRRz_aSpxrsn70LOZNLLUjILVeyfCRs2JXptfxCNg3wg6FVAH0xTORmPGICgWDmwOFgP1Y6tW-p0cnK8LwVkuRclyKAMvTtYm9xZZHUSjw86rHEnB2VfsPTIn0_WAVnJ2OAKhuVMtwjB7Q",
    "e":"AQAB",
    "use":"sig",
    "alg":"RS384",
    "key_ops":["verify"],
    "kid":"FVLRIg"
  }]
})";

constexpr absl::string_view kRs512PrivateKey = R"({
  "primaryKeyId":2102918723,
  "key":[{
    "keyData":{
      "typeUrl":
          "type.googleapis.com/google.crypto.tink.JwtRsaSsaPkcs1PrivateKey",
      "value":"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",
      "keyMaterialType":"ASYMMETRIC_PRIVATE"
    },
    "status":"ENABLED",
    "keyId":2102918723,
    "outputPrefixType":"TINK"
  }]
})";

constexpr absl::string_view kRs512JwkPublicKey = R"({
  "keys":[{
    "kty":"RSA",
    "n":"AKZtuHAGYy-1Mc78sdp1gOV3jMCJtO7NmhyLSproWcBnqSN1g9mB2EdB22-WLWhB_U_JlZRCdHT6CxPHSid0c9JJc-2CmiV9zU2sVTJUkCytOVS0hrcPEz5JK6a6VVy-Skc_1-I0D2YurXd0aRByDALC8heHMok6VQXW8qwHgRyc0Jr1RcbY-CF_SMlRXn88g4e3bnk1AJiPcmHsJOcwkanwlWxq46DxPv5ff0ruXN4gPDYU-6_J6yZJreYjwrl-LhkqzOkz6e-LE4sdI5WFJQR9cGGRMf4ktgF3kqFtcFNFkGtdOvw5MdLe0eaENDzZ8TZyQDgiHYl878x8uPPpmoeif5af_ZUAsrv_bV-h3RpSoTdTP4SlQMmP-3y2R2LxvUs_CiUahoVFwTt_bRHO0Qy-QwpTvAdJX8CzrK2auqycFawYm8xYjj_epTFSwBCJuZjamxpZSa29zTDqP4AXwt2-9LO-70j5muzDQL35czpBgaXSAEJkrM9du91OjkJ2vtYFVLjWougN5uVpEBx1Isk_KgreOgl3lF1vs2EjTuihaxJhM-17alJLmDL06ZEDsht2Uhu_ZExEfPwTKaR_-kfjlamuoLUvTtVhzNZuOHD_XAOrGafMjM9WVq_D5XjqF7WFnb_t4YIOQNmGeOeIFLb4LlR5nHB1HIHUpAWazrvl",
    "e":"AQAB",
    "use":"sig",
    "alg":"RS512",
    "key_ops":["verify"],
    "kid":"fVf-Qw"
  }]
})";

constexpr absl::string_view kRawRs256PrivateKey = R"(
 {
  "primaryKeyId":234505441,
  "key":[{
    "keyData":{
      "typeUrl":
          "type.googleapis.com/google.crypto.tink.JwtRsaSsaPkcs1PrivateKey",
      "value":"EosCEAEagQIAiatQ/c8O22Ke3tqUHEp7Fj457icKPRM5nTrK4qCrtRC77cZzwonJAc7lLM+UwHLoWNxao7PP6SQ2b2x6PcCx0aFMkJw4JgOguACtgJoxCgws46MxAlNVsd6I+nJWAfO+kb1fD8hU09tEmGxPibOoe7KilQQR7FVBwWjoXdTzMTWSmnHOgy8iLPn5mbp0VfwSjOiUwPZMsOHg1kUBv7q4mzxNjNLw53pXQFWHUJ8cvUK4im8iKuSCSLZEZc0TWvntuEl8xlRa2oBRdvlIzYgWEtRyAYtX49/E/ZzFwnsceGTn6UV/nv3gKapwVriaWJHa0lGeFRHa+aWDGpSPPArccSIDAQABGoACOgE5vcbpLpxt7d3Qu97R37xWMja2xKb+BnZIF5a04jRryjJsgdIGJEHlI61Osot3xEEL25+egU/ls6rUEoLHKVk55lA8BCBRLlXyxJWzBdW9cChJNP6hw7DMrCFShb4KVGOi0waIXz8qtsIj/RP6cCwC/qBZYOdHLlOiXC6mTNv0blQ2Cb9yfZZ1Lz855DH0l2/GMdZYXwb6JElM+u/vR7lxTp4Wc6kq/31PULDH7G+Ps+QpXxHMIqghgSWyRsJ9+SHv5yo7JxA58eTQEUXkI6RCJJQ3pSXjdveBzzPyN6ZCmjz91Np3oPh36dZtknW0UspZ6Jnpc5GLphkvG8GblSKBAQC/vcua6r6FGW0VO2yD93nWgX1qepmULYGw7lv+mfOvodPUr+8EqDZXaRzUqCHynhVfb1BDEsoxP9aLoPVFZoJbL1MqBnUx6X0FXoKu2FzqsEJYw2qnl4VLhFn7xebnR+vwv+MMYf+yvnIdcMfmrZhWmCS4hTFQlJDfxji2SPSdByqBAQC3znfJnB2xC7eDUCTSH49h/xW1YWaS6nTqXvk3LJeq4tX2WGBWxfCLh6xpNpzF31xCDdYlt+yGcy6UUBKr4TteePrWf6jY9TWJZO7FvAqIIIxaQv3a/0A4/sgzYcrr2ansWzhNtfCESxOaPFVfLE1wh/PpJBzbcltRbG/mEY3UxzKBAQCfvXhN5Pm6m1c0lCAwxVE88v5QYjlmqI7en4YG062gCbsX+0au45D6O7joNfaqUSdPLcZ5SsMmSp/sDbmpCuDZJNEtNtoWLgaZHYbUMa8fWp67onpNiz9ija4Fwnc/Ab1AAi0fGNnUyTL68gWoWcGLiw80pspR7qPPui1vN9KKqzqAASl2qg8Q6KHHwt4cdjHwbKfuozcHgdwih71XL2EC7jPed+XaieEJRfoz4PDbIQKCII3GEUjw9Kpf0WIjrhKX/IyTPgKlSbGnnywfWL3CbZ3HueGiuyFr81DoKMFujhgmQe7PpSPipx8w0Hs6oQeXNuDryloNi3T1lyQHEjcUPqqBQoABcIm6r6QyTlBactKBKEqyhkXF1tCvw7YR9herJoubM/xklWzU5J8bgSQ1h4dutlANutXFqeOInUufyPChP3inQhcirp3CccJFaMP9uevRMMhUxyOyQkpOfxnAe7hvCjRsDDZZqh5bi5siNzeIEnU1s7sq/0XvzZA7G5fGZgb+dZs=",
      "keyMaterialType":"ASYMMETRIC_PRIVATE"
    },
    "status":"ENABLED",
    "keyId":234505441,
    "outputPrefixType":"RAW"
  }]
})";

constexpr absl::string_view kRs256JwkPublicKeyWithoutKid = R"({
  "keys":[{
    "kty":"RSA",
    "n":"AImrUP3PDttint7alBxKexY-Oe4nCj0TOZ06yuKgq7UQu-3Gc8KJyQHO5SzPlMBy6FjcWqOzz-kkNm9sej3AsdGhTJCcOCYDoLgArYCaMQoMLOOjMQJTVbHeiPpyVgHzvpG9Xw_IVNPbRJhsT4mzqHuyopUEEexVQcFo6F3U8zE1kppxzoMvIiz5-Zm6dFX8EozolMD2TLDh4NZFAb-6uJs8TYzS8Od6V0BVh1CfHL1CuIpvIirkgki2RGXNE1r57bhJfMZUWtqAUXb5SM2IFhLUcgGLV-PfxP2cxcJ7HHhk5-lFf5794CmqcFa4mliR2tJRnhUR2vmlgxqUjzwK3HE",
    "e":"AQAB",
    "use":"sig",
    "alg":"RS256",
    "key_ops":["verify"]
  }]
})";

constexpr absl::string_view kPs256PrivateKey = R"( {
  "primaryKeyId": 1803616132,
  "key": [
    {
      "keyData": {
        "typeUrl": "type.googleapis.com/google.crypto.tink.JwtRsaSsaPssPrivateKey",
        "value": "QoABPzsxHq7K5f91YucwaXUDk7ERgE8pqLSc8w34gEnc/wo5vk0BamvQaWRVQQdzEfK+eqVbrHmWi5mhY9QXpOv0dhuhyvo8ZS0ya60cT6DYSu2LBLDHFa68Wp6SWbIwFN4X5uGC8DYvWpJU9PCYg6XUu67T37FhGFekGHTSXDLf9Ko6gAFm7TJOM/v8MbHkCpY5NTtda7fb09XBXFDSC2XFGKvOkfQrGEKdEAvOCffpTBHsyvZAEJag/p2OZ+4W2D3upPNFkrmtS9MSGU39o0kn2fd6Cw90w5S1gjfxgWDbZpzs4AvbpU436Zy2wZYjJSIG6xbjDuYwizrflPX/sq5GUpuCuTKAAW+ovScT/DR/doxZm+xykUTTfEr2W4pd5PpLQiI1gUA2UTnY6p0svW+IbbSaj6vTE8s6+STsTGYAteUgdFBo7Ao501XbAJpJQX4ONI6o66BUvvzy0S6VLs+YQ6MWpArvNnnzRo5NbznO6IESyumWNm+8HQMaJ12sAqpWOoH4bz1xKoAB02eSVf5ZSDiYa4uF85NvvAVvEVPOPAd2gOqXzOWH+AXtTHJ8n/gcvUMnFR3W7cdZdyY2HslV0qphvkL7mCwsoOUBH5dA+F10Ebmk4hU9XEkeQvgFVgffzyqKjG521WOnAXQXudhOkJgXqGoTB/fESyRvSqA7ZKwPL1dvZnpJRv8igAH8m64q3qJFFcHWsnUb3hS58BXm8aTuk8Reju8XDXjBa9DPy5UySS0P/Chyh8HF5PAIwWSXTYDtFvdve3UN28oxTzhZ1xsz86BOeF2lFHpZ1y8/uNzwLRTIYWCXhbAS+bGpQOUR4JJDjSyivJCBqrkMCDUWAXQSqIZzHnyD+wbP8RqAAkukY+fCuoTpXOd06ASnbIsb+ZF4y++LsoulcQ//wmemVEOihJcQDgAfcL0j6HTylFG2EJJMDoLVWv6sZgrYpR1O1g97IB8KsLvyLm1JHxb9rbTDBnKSWL72NSZWPfs/Q5y5SXRxSD1gJoL/pcL5uuOosJjIvQ2olVMryYAgbnsA5UHZP7N8YpX0njZxBl9/PFNrTkWBMr15+A0VqOGh0TGnE/D4iAAduMJn1f4a3ZYVC4FgxKVxLxkB3oOLZz+QXKvs61slwRjotY3BXoKeImedOFmZoOJCA9qD+9rT01mQ113Fi9ylkBD1VGqtvIoB1CZa4tZZkRyoAeIMU7vMUpESigIiAwEAARqAAtCag5YMvymg6QloWgfeXCnS7MgRgm4fOubRxytyzNSL+apbeHqjvZ9gZ+Uef2R6zBBr1aAZsKZH51pmjMamYPuvZPIndHTeDyngbiGHjuQtiBNw9LjtVFs7D4uFx7V39wmJsGDlByeQ0/Kv44DF2Ann8rODr2JEXH0qVlbxbRdT8wUoo0GsQ0FMdK3Sb4tCWU0Dlx5eDMIM6xaBEU3WbMAF4dtTCtVGr+vAGv2fE2VN0f6mPk1+/KoQQr/E/9cK6KKaxf8WiaqcsF5LVJ0MVYLvmhuvsqKKqyAr6G3Pyx3Rf/EfkKdqWH7B0pjw0irvuSassiCKMX16S3VLKw5eBw8QAQ==",
        "keyMaterialType": "ASYMMETRIC_PRIVATE"
      },
      "status": "ENABLED",
      "keyId": 1803616132,
      "outputPrefixType": "TINK"
    }
  ]
})";

constexpr absl::string_view kPs256JwkPublicKey = R"({
  "keys":[{
    "kty":"RSA",
    "n":"0JqDlgy_KaDpCWhaB95cKdLsyBGCbh865tHHK3LM1Iv5qlt4eqO9n2Bn5R5_ZHrMEGvVoBmwpkfnWmaMxqZg-69k8id0dN4PKeBuIYeO5C2IE3D0uO1UWzsPi4XHtXf3CYmwYOUHJ5DT8q_jgMXYCefys4OvYkRcfSpWVvFtF1PzBSijQaxDQUx0rdJvi0JZTQOXHl4MwgzrFoERTdZswAXh21MK1Uav68Aa_Z8TZU3R_qY-TX78qhBCv8T_1wrooprF_xaJqpywXktUnQxVgu-aG6-yooqrICvobc_LHdF_8R-Qp2pYfsHSmPDSKu-5JqyyIIoxfXpLdUsrDl4HDw",
    "e":"AQAB",
    "use":"sig",
    "alg":"PS256",
    "key_ops":["verify"],
    "kid":"a4D_hA"
    }]
  })";

constexpr absl::string_view kPs384PrivateKey = R"( {
  "primaryKeyId": 743880559,
  "key": [
    {
      "keyData": {
        "typeUrl": "type.googleapis.com/google.crypto.tink.JwtRsaSsaPssPrivateKey",
        "value": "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",
        "keyMaterialType": "ASYMMETRIC_PRIVATE"
      },
      "status": "ENABLED",
      "keyId": 743880559,
      "outputPrefixType": "TINK"
    }
  ]
})";

constexpr absl::string_view kPs384JwkPublicKey = R"({
   "keys":[{
     "kty":"RSA",
     "n":"rMnTRrTk3zWf0ZqukmshN9GH9UsCcD0a2WlmO-0q7x_k31JIe2wtqhlQRwszfuOJmL5M4cpsvkDBT8th5yDqzzHMJRAs61Jq6ACNepj3_0hK8GszxiyxFQL3msxmu8e3F14M-V35n9aLr0meRHk9tzm968-wvp7I_IXlv1hbzHejh_gD14gy-GjdiJYGwg1oWINL6YzSv5DISxIAv9HLu5fmBLtoVyvU9iZLHfUJdq3Rlj5iCBUEFMJVb68PfWiB_xoA7nj3vpgAfGjDzQ62bVrVaOHOg2I4X2OxJBWJ8uFw6RRocpAfD_lEZBet-w6FaMHXh_iVwxPWNuNTbVHlerfdUHTMHO2jCR1JKKkI5px7aVM7fQUVtYSBk754LINhShkMCO9o--k7sZOFL_VohaCHtE9fRxIM5MYOKPyvPTf38EyCrAqreFd4ol0FCPea8n89BwV371GrXgP5C_9BdoG2uY6rxRwTzMNiLxzxWpkvlprNRxAsdRSZPEzKOI_t",
     "e":"AQAB",
     "use":"sig",
     "alg":"PS384",
     "key_ops":["verify"],
     "kid":"LFa3bw"
   }]
})";

constexpr absl::string_view kPs512PrivateKey = R"( {
  "primaryKeyId": 803396643,
  "key": [
    {
      "keyData": {
        "typeUrl": "type.googleapis.com/google.crypto.tink.JwtRsaSsaPssPrivateKey",
        "value": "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",
        "keyMaterialType": "ASYMMETRIC_PRIVATE"
      },
      "status": "ENABLED",
      "keyId": 803396643,
      "outputPrefixType": "TINK"
    }
  ]
})";

constexpr absl::string_view kPs512JwkPublicKey = R"({
  "keys":[{
    "kty":"RSA",
    "n":"ubM3lgyGn8IyKO-56q18hvuJkkxPrDXgalRWNmnA3QEseglU_9tp598dlq04eF1G4Xkrmk9OVyVSCuRdvMoko6wP4Jum-3cn42_Gsk8PdTwm3WD-yEBg_Usa_omLGiTfktyqqoZhh1TeOOBtNpD1U_p1wQxP3-bLl4__uR75CqlK9FYdBrIuqLP3nqa3_OAFuPBX77BuD1kcr5pUxPZkXBNAWpnvsW56swyIMZF2GRhfv2n2bZJgT4iybQcmEnvt1wfY3ecO5ZMSX2QNKpnRRejlIEqR9uAQa4wIJMViL8jDbAV-ZvUjMM1G0aAyMHPQzb2Hfkr9OtEi-_xyUCwqF2IUZfUb0-mCjOutpbBlSfkYULOrwd9RQTaLeNe3GhRjYWTJ-gLDS8DUWz8AcpCI7xoQSfuZLmBwxslqsObMYolxQJXej1IDmGX-Rjr4ro80EpMkv67gxYQwjP8p7FMHfK7FSDZMtT-h4mO7AD68vwHd99c9ALDJfPO7tAMG53opzD7YEZU-ySKRcMBIFRe5Kxj-m1fbN9q2ictzoQOvKh8TBlCsPLRbF5WVheUtE9anKiIik5zQInihoZidH5YJksdipMVWLeRs1Qk5J8ddv7n2dlbW7zoC60sh3ubLQ_MDm-eHlXoeKGioCMjDABRdokqal4wugvQUZyQcBBtfWT0",
    "e":"AQAB",
    "use":"sig",
    "alg":"PS512",
    "key_ops":["verify"],
    "kid":"L-LcIw"
   }]
})";

constexpr absl::string_view kRawPs256PrivateKey = R"( {
  "primaryKeyId": 1629784556,
  "key": [
    {
      "keyData": {
        "typeUrl": "type.googleapis.com/google.crypto.tink.JwtRsaSsaPssPrivateKey",
        "value": "QoABP9TTJpZ3lfj28Zh9hqHMNydjyJGup+Q8xjYubqsE+E3AlnSIvRDp9r0VVHZzsHBEdKtQQgCW4FT0I7Cy4z4W3ecKskuJWFYYn0PYOXLZoFo2MF3yZ0wI04aWhRS2+Zwl3BSr1eu84jiCm9rTsODyZ0MQORvpeBVaX9Y2IOPclvQ6gAGBpXDhI/1yKJq6vlymUBwKS2FG9Tf3as3YkH2B0b7wtv1Ir+WEa78ub52BwxnOKsf3V57WLnuQppLiw/bvHFxKVDNuWGiGTzEVhJW2qK3RgryXtqzkACm6cjL1FT22B9VmVx/GqWOOOLX4He1pq+UYkboWgXVkAdP0OaPv2hWIMTKAASnEMbcFq+ZbOJIJBwZXsSmrdSnfg8A2kwuatK2U2Of7/YCE5i11CUjWUvi99plk8g/mAinYu0Gfw6YSRgbWsAvK4GsIJ4322WT1yy4g6XuncL8MKC2rCYIkhFWpI1qcsS/PxU3zWMYodV6GjK31HXvqczlJfBYNEBo9HxeYDtchKoAB0vRt2QsYTMSVYw1gIDeKdHnhMDaakaIazjc4o+DCQSk+dU0EStSn8GHON0nIrEA8A5UHqF8/yh1mW+M0mkSaSiBp+7CLAowEu72wgdrymK/e6eIELH+joEDDgWpcF/WMEWSvls2a0q1atiYvC2ERLuSxSFjoJ8IRKVfVmjPi53EigAHUpqb3E/I863RAT2ocS5CnT7A8PBgttZqIyR1H8iC2bocre8H+8z8fVf4SeYsLhqvuBcTPXxZSUT+ZVf+LeELfmcd54savTU/yTQJ27s8WIkuLeTj+80FWCVtengLwP+Bte7nyzqbuXSWHUTUSVTCMK5PiBdWrOElVYlp3JxvTxRqAAgNrTEVGQYjy+xnFbKHHmGr7olwVAi1lqCGQDDZKMQH2fZOQqURH13MhdpPEL8LlKYuLejl5B+hzLaTWOqxx4TmD9Df3nMwAC0ELpDUAfz4e2quvuRD28+cR9u0G560ON53sJPbqPGVlbtaDmpn8nzvCOmczpoGmtzcBeZ/4GeEHThzq1sRE+tBJ6B4oS8R4LUtldg+FBUnZgqJvSC1gYYHO7oySCPC5V0R3EhpWDcVbYf7PyMC7oaxIPmCAu5Wc4DFirh13BAZI2FKW+Np/heZAjYUKa4Gtb0dMxvLwz3OcPPa/AQKSjko6aMRAQvjgd/UgQ+Sr496td45I4JGandESigIiAwEAARqAAq87vw0RbcxaTFMvrVwvfGMbcgEsvt4VbTNV/SosAKGoUn3e1X8yJSF3G591XsJGQbShgvfLBkCUkFgPhGoDozA7muKwBlQmfQo9NdTMctXto+sO6kQrnbVmjKK5nzKT+p9obetR5GZEA2SJW3Ub69tBpX9iloHfCoEqBGSkuwIyB76BmyQlOwO2o2zjcironK2KtV2LOG9XWEqkOFSGWnouTUDO/7XXWCZfpUijd5ixD4XVih1n9a1Xw2yTaGwG6jewu9K1CiUtw2ZMKPqt/kDqGZXiVyk17q3UQIU+up32vtX+4nZiDt+y8EXl/M64A1pjGT2dpqXwPOnSJZJJPPUQAQ==",
        "keyMaterialType": "ASYMMETRIC_PRIVATE"
      },
      "status": "ENABLED",
      "keyId": 1629784556,
      "outputPrefixType": "RAW"
    }
  ]
})";

constexpr absl::string_view kPs256JwkPublicKeyWithoutKid = R"({
  "keys":[{
    "kty":"RSA",
    "n":"rzu_DRFtzFpMUy-tXC98YxtyASy-3hVtM1X9KiwAoahSfd7VfzIlIXcbn3VewkZBtKGC98sGQJSQWA-EagOjMDua4rAGVCZ9Cj011Mxy1e2j6w7qRCudtWaMormfMpP6n2ht61HkZkQDZIlbdRvr20Glf2KWgd8KgSoEZKS7AjIHvoGbJCU7A7ajbONyKuicrYq1XYs4b1dYSqQ4VIZaei5NQM7_tddYJl-lSKN3mLEPhdWKHWf1rVfDbJNobAbqN7C70rUKJS3DZkwo-q3-QOoZleJXKTXurdRAhT66nfa-1f7idmIO37LwReX8zrgDWmMZPZ2mpfA86dIlkkk89Q",
    "e":"AQAB",
    "use":"sig",
    "alg":"PS256",
    "key_ops":["verify"],
    }]
  })";

// contains the public key of both kRs256PrivateKey and kRs384PrivateKey
constexpr absl::string_view kJwkPublicKeySet = R"({
  "keys":[{
    "kty":"RSA",
    "n": "vmUOa62TYrxj7N8rZVAzoEdSnmsRQaNWBMAdB8adGa8n4ycGiYWoGv0uZWc8vH2jn6l3Pa_72bb2IHf3-KD2UaTwLk1x3yShXybEoS5ZF9bemzrn2ohNixGoN7Ofj7wPb61Z-F1Nv53nq308z-RI1WeyIH-9HjuIcuUxaWY0VevsXzCehMJP5g7kVzyl55bYcRi28didkVazrzVgNG35yNNMEL32oW1Vfvvp7hfQHtxSwkFOPzJgzIPHbJFbxALGrrgXHsoq7UtDQdS9vvoEp4_JzQhCtnCEKahgkTwOWyT96OlRGYiPJSFHWTujy1Qnd6OKc8LGEspAX4oD6Zl-YQ",
    "e":"AQAB",
    "use":"sig",
    "alg":"RS256",
    "key_ops":["verify"],
    "kid":"TCGiGw"
  }, {
    "kty":"RSA",
    "n":"AI83_8Uy0v4xS6kDZKqcqzSbeyksy2C67ajtI41J2KMDtO9jUaEAQ9uDhMubjZzPYh1wf_gtJgAC5PSiI3fOLUG0AHCbi_yXVfH3_1U_Yl4b_e8yx_NPyuIvwHwXwE5a32hiss9PuY2-qEivH5LK4AXxPiTiUc9x4gh1OwZaSTYWT7SRO-0ROwYwCwpg4Uf0IMLtmHou_NmNw0uOlOgKfx-EFmMzV-5pspEnwsHq_ijFSxmHNAdy5S0n4u1LIKKmgXJIyUu3AKfAJMydn6nTKzrOcpX0yMnxPq9yP8xKuK_mXysFyNvmS0Sq5c-grOETFeMFScweoUpWVnYOCCSyZ93yAhsTUWnDjZd7iuji9Y7zUo4PWlKXyRRz_aSpxrsn70LOZNLLUjILVeyfCRs2JXptfxCNg3wg6FVAH0xTORmPGICgWDmwOFgP1Y6tW-p0cnK8LwVkuRclyKAMvTtYm9xZZHUSjw86rHEnB2VfsPTIn0_WAVnJ2OAKhuVMtwjB7Q",
    "e":"AQAB",
    "use":"sig",
    "alg":"RS384",
    "key_ops":["verify"],
    "kid":"FVLRIg"
  }]
})";

constexpr absl::string_view kEs256PrivateKey = R"(
 {
  "primaryKeyId": 303799737,
  "key": [
    {
      "keyData": {
        "typeUrl": "type.googleapis.com/google.crypto.tink.JwtEcdsaPrivateKey",
        "value": "GiA2S/eedsXqu0DhnOlCJugsHugdpPaAGr/byxXXsZBiVRJGIiDuhGJiGeaQ/qeqt1daC2xZRarm4VEsmSHJUWJY9EHbvxogwO6uIxh8SkKOO8VjZXNRTteRcwCPE4/4JElKyaa0fcQQAQ==",
        "keyMaterialType": "ASYMMETRIC_PRIVATE"
      },
      "status": "ENABLED",
      "keyId": 303799737,
      "outputPrefixType": "TINK"
    }
  ]
})";

constexpr absl::string_view kEs256JwkPublicKey = R"({
  "keys":[{
  "kty":"EC",
  "crv":"P-256",
  "x":"wO6uIxh8SkKOO8VjZXNRTteRcwCPE4_4JElKyaa0fcQ",
  "y":"7oRiYhnmkP6nqrdXWgtsWUWq5uFRLJkhyVFiWPRB278",
  "use":"sig","alg":"ES256","key_ops":["verify"],
  "kid":"EhuduQ"}]
})";

constexpr absl::string_view kEs384PrivateKey = R"(
{
  "primaryKeyId": 2145899635,
  "key": [
    {
      "keyData": {
        "typeUrl": "type.googleapis.com/google.crypto.tink.JwtEcdsaPrivateKey",
        "value": "GjCfHcFYHsiwTcBCATSyjOyJ64iy4LGa4OuFaR9wZqkYTuYrY1I3ssxO4UK11j/IUe4SZiIwwQcqkI9pV66PJFmJVyZ7BsqvFaqoWT+jAFvYNjsgdvAIpyB3MHWXkxNhlPYcpEIfGjAARQJOQqFEMSAnalOLI+hKwg4RHLCsHbGMEOBQfwsuDQCj3FPZLEpp3Et1EUivwuUQAg==",
        "keyMaterialType": "ASYMMETRIC_PRIVATE"
      },
      "status": "ENABLED",
      "keyId": 2145899635,
      "outputPrefixType": "TINK"
    }
  ]
})";

constexpr absl::string_view kEs384JwkPublicKey = R"({
    "keys":[{"kty":"EC","crv":"P-384",
    "x":"AEUCTkKhRDEgJ2pTiyPoSsIOERywrB2xjBDgUH8LLg0Ao9xT2SxKadxLdRFIr8Ll",
    "y":"wQcqkI9pV66PJFmJVyZ7BsqvFaqoWT-jAFvYNjsgdvAIpyB3MHWXkxNhlPYcpEIf",
    "use":"sig","alg":"ES384","key_ops":["verify"],"kid":"f-fUcw"}]
})";

constexpr absl::string_view kEs512PrivateKey = R"(
 {
  "primaryKeyId": 1480242041,
  "key": [
    {
      "keyData": {
        "typeUrl": "type.googleapis.com/google.crypto.tink.JwtEcdsaPrivateKey",
        "value": "GkIBnhWq6UrOj8hKwGovjSsLT+dtAGlRqoIkQ2FzMeKxIApx0dT3O4yHrmi6v5sElZHM6BsLz47IopAOajVRYGh48b0SigEiQgDWSuSY03DQCrXs5lxbw0pK8XcT4rl9rj6uqEdzNKW9sKp3wy/p1nlnCm9pwDsWEssnbK2ffG8QS+tJRK9tMdRnPxpCAKRFrHHoTaFAO+d4sCOw78KyUlZijBgqfp2rXtkLZ/QQGLtDM2nScAilkryvw3c/4fM39CEygtSunFLI9xyUyE3mEAM=",
        "keyMaterialType": "ASYMMETRIC_PRIVATE"
      },
      "status": "ENABLED",
      "keyId": 1480242041,
      "outputPrefixType": "TINK"
    }
  ]
})";

constexpr absl::string_view kEs512JwkPublicKey = R"({
"keys":[{"kty":"EC","crv":"P-521",
    "x":"AKRFrHHoTaFAO-d4sCOw78KyUlZijBgqfp2rXtkLZ_QQGLtDM2nScAilkryvw3c_4fM39CEygtSunFLI9xyUyE3m",
    "y":"ANZK5JjTcNAKtezmXFvDSkrxdxPiuX2uPq6oR3M0pb2wqnfDL-nWeWcKb2nAOxYSyydsrZ98bxBL60lEr20x1Gc_",
    "use":"sig","alg":"ES512","key_ops":["verify"],"kid":"WDqzeQ"}]
})";

constexpr absl::string_view kRawEs256PrivateKey = R"(
 {
  "primaryKeyId": 765975903,
  "key": [
    {
      "keyData": {
        "typeUrl": "type.googleapis.com/google.crypto.tink.JwtEcdsaPrivateKey",
        "value": "GiCbUAItoAVleOSwYdPWs563CCFhGHSdX4t/C2xBY2J/ERJGIiAA7lMx7mU1yMmm4aOMa0d3iBf084b12H+8b7ym2nscmxogytH8MlvqTx3X+eL0pdx4ULKUb2YOi2DPnIPpSaIk28MQAQ==",
        "keyMaterialType": "ASYMMETRIC_PRIVATE"
      },
      "status": "ENABLED",
      "keyId": 765975903,
      "outputPrefixType": "RAW"
    }
  ]
})";

constexpr absl::string_view kEs256JwkPublicKeyWithoutKid = R"({
  "keys":[{
  "kty":"EC",
  "crv":"P-256",
  "x":"ytH8MlvqTx3X-eL0pdx4ULKUb2YOi2DPnIPpSaIk28M",
  "y":"AO5TMe5lNcjJpuGjjGtHd4gX9POG9dh_vG-8ptp7HJs",
  "use":"sig","alg":"ES256","key_ops":["verify"]}],
})";

constexpr absl::string_view kEs256WithBiggerCoordinates = R"(
{
  "primaryKeyId":858766452,
  "key":[
    {
      "keyData": {
        "typeUrl":"type.googleapis.com/google.crypto.tink.JwtEcdsaPublicKey",
        "value":"EAEaIQAocb/rp/rsVlYMqlR2KB18kpSAPURySedsnfswHoqEviIhANrIMzHBtAQvDOKUf3BYVmV+AfwKyA0lq9gHOTY3gVm+",
        "keyMaterialType":"ASYMMETRIC_PUBLIC"
    },
    "status":"ENABLED",
    "keyId":858766452,
    "outputPrefixType":"TINK"}]
})";

constexpr absl::string_view kEs256JwkWithEncodedBiggerCoordinates = R"({
  "keys":[{
  "alg":"ES256",
  "crv":"P-256",
  "key_ops":["verify"],
  "kid":"My-8dA",
  "kty":"EC",
  "use":"sig",
  "x":"KHG_66f67FZWDKpUdigdfJKUgD1EcknnbJ37MB6KhL4",
  "y":"2sgzMcG0BC8M4pR_cFhWZX4B_ArIDSWr2Ac5NjeBWb4"}],
})";

constexpr absl::string_view kEs256WithSmallCoordinates = R"(
{
  "primaryKeyId": 2124611562,
  "key": [
    {
      "keyData": {
        "typeUrl": "type.googleapis.com/google.crypto.tink.JwtEcdsaPublicKey",
        "value": "EAEaH2lFjtbwLgtzRDh7dV9sYmW4IWl3ZKA+WghvrQPiCNoiIEJ8pQXMyA/JywaGWT+IHmWxuVYWqdxkPsUSHLhSQm51",
        "keyMaterialType": "ASYMMETRIC_PUBLIC"
      },
      "status": "ENABLED",
      "keyId": 2124611562,
      "outputPrefixType": "TINK"
    }
  ]
})";

constexpr absl::string_view kEs256JwkWithEncodedSmallCoordinates = R"({
  "keys":[{
  "alg":"ES256",
  "crv":"P-256",
  "key_ops":["verify"],
  "kid":"fqL_6g",
  "kty":"EC",
  "use":"sig",
  "x":"AGlFjtbwLgtzRDh7dV9sYmW4IWl3ZKA-WghvrQPiCNo",
  "y":"QnylBczID8nLBoZZP4geZbG5Vhap3GQ-xRIcuFJCbnU"}],
})";

constexpr absl::string_view kEs384WithSmallCoordinates = R"(
{
  "primaryKeyId": 4159170178,
  "key": [
    {
      "keyData": {
        "typeUrl": "type.googleapis.com/google.crypto.tink.JwtEcdsaPublicKey",
        "value": "EAIaL/bm1+e6X7gat+MJK3e65BGlZzKIf6I1q0Ro8zAKeyryUxgvZl8Ww/NlcVN2XJhEIjA3b73hm8eDfSEEUAAaJbrLZFOFGnSdTWng116r+hOvszYiov+WrsTyIgnL/9aRdN8=",
        "keyMaterialType": "ASYMMETRIC_PUBLIC"
      },
      "status": "ENABLED",
      "keyId": 4159170178,
      "outputPrefixType": "TINK"
    }
  ]
})";

constexpr absl::string_view kEs384JwkWithEncodedSmallCoordinates = R"({
  "keys":[{
  "alg":"ES384",
  "crv":"P-384",
  "key_ops":["verify"],
  "kid":"9-fmgg",
  "kty":"EC",
  "use":"sig",
  "x":"APbm1-e6X7gat-MJK3e65BGlZzKIf6I1q0Ro8zAKeyryUxgvZl8Ww_NlcVN2XJhE",
  "y":"N2-94ZvHg30hBFAAGiW6y2RThRp0nU1p4Ndeq_oTr7M2IqL_lq7E8iIJy__WkXTf"}],
})";

constexpr absl::string_view kEs512WithSmallCoordinates = R"(
{
  "primaryKeyId": 1286030637,
  "key": [
    {
      "keyData": {
        "typeUrl": "type.googleapis.com/google.crypto.tink.JwtEcdsaPublicKey",
        "value": "EAMaQUgdEssWf+tdFT3vSoy/OAotV501af+XQ6JSXDjnOPCzZnFh8fYwrJ8Yu8XYF33IeHBdAIKyicKuW884JkjYR1qJIkH2OWoa4SOmk0FtpeRBZHPbs7U8SMFXVkaV+HZtjmfl11QGiQU9hqUhoW9ock2K0xg6wdcWBe67YTVFdQbThFmtCg==",
        "keyMaterialType": "ASYMMETRIC_PUBLIC"
      },
      "status": "ENABLED",
      "keyId": 1286030637,
      "outputPrefixType": "TINK"
    }
  ]
})";

constexpr absl::string_view kEs512JwkWithEncodedSmallCoordinates = R"({
  "keys":[{
  "alg":"ES512",
  "crv":"P-521",
  "key_ops":["verify"],
  "kid":"TKdFLQ",
  "kty":"EC",
  "use":"sig",
  "x":"AEgdEssWf-tdFT3vSoy_OAotV501af-XQ6JSXDjnOPCzZnFh8fYwrJ8Yu8XYF33IeHBdAIKyicKuW884JkjYR1qJ",
  "y":"APY5ahrhI6aTQW2l5EFkc9uztTxIwVdWRpX4dm2OZ-XXVAaJBT2GpSGhb2hyTYrTGDrB1xYF7rthNUV1BtOEWa0K"}],
})";

class JwkSetConverterTest : public testing::TestWithParam<std::string> {
  void SetUp() override { ASSERT_THAT(JwtSignatureRegister(), IsOk()); }
};

TEST_P(JwkSetConverterTest, ToAndFromPublicKeysetHandleIsIdentical) {
  std::string jwk_set = GetParam();

  // Convert JWK set to KeysetHandle
  absl::StatusOr<std::unique_ptr<KeysetHandle>> keyset_handle =
      JwkSetToPublicKeysetHandle(jwk_set);
  ASSERT_THAT(keyset_handle, IsOk());

  // Convert KeysetHandle to JWK set
  absl::StatusOr<std::string> output =
      JwkSetFromPublicKeysetHandle(**keyset_handle);
  ASSERT_THAT(output, IsOk());

  // Check that output is the same as jwk_set. The order of the elements may
  // have changed.
  absl::StatusOr<google::protobuf::Struct> output_struct =
      jwt_internal::JsonStringToProtoStruct(*output);
  ASSERT_THAT(output_struct, IsOk());
  absl::StatusOr<google::protobuf::Struct> expected_struct =
      jwt_internal::JsonStringToProtoStruct(jwk_set);
  ASSERT_THAT(expected_struct, IsOk());

  std::string differences;
  MessageDifferencer message_differencer;
  message_differencer.ReportDifferencesToString(&differences);
  EXPECT_TRUE(message_differencer.Compare(*output_struct, *expected_struct))
      << differences;
}

INSTANTIATE_TEST_SUITE_P(
    JwkSetConverterTest, JwkSetConverterTest,
    testing::Values(kEs256JwkPublicKey, kEs384JwkPublicKey, kEs512JwkPublicKey,
                    kEs256JwkPublicKeyWithoutKid, kRs256JwkPublicKey,
                    kRs384JwkPublicKey, kRs512JwkPublicKey,
                    kRs256JwkPublicKeyWithoutKid, kPs256JwkPublicKey,
                    kPs384JwkPublicKey, kPs512JwkPublicKey,
                    kPs256JwkPublicKeyWithoutKid));

class JwkSetToPublicKeysetHandleTest
    : public testing::TestWithParam<std::tuple<std::string, std::string>> {
  void SetUp() override { ASSERT_THAT(JwtSignatureRegister(), IsOk()); }
};

TEST_P(JwkSetToPublicKeysetHandleTest, VerifyValidJwtWithSuccess) {
  std::string private_keyset;
  std::string jwk_public_keyset;
  std::tie(private_keyset, jwk_public_keyset) = GetParam();

  // Create a valid jwt using the private key
  absl::StatusOr<std::unique_ptr<KeysetReader>> reader =
      JsonKeysetReader::New(private_keyset);
  EXPECT_THAT(reader, IsOk());
  absl::StatusOr<std::unique_ptr<KeysetHandle>> private_handle =
      CleartextKeysetHandle::Read(std::move(*reader),
                                  InsecureSecretKeyAccess::Get());
  EXPECT_THAT(private_handle, IsOk());

  absl::StatusOr<std::unique_ptr<JwtPublicKeySign>> sign =
      (*private_handle)
          ->GetPrimitive<crypto::tink::JwtPublicKeySign>(
              ConfigGlobalRegistry());
  ASSERT_THAT(sign, IsOk());

  absl::StatusOr<RawJwt> raw_jwt =
      RawJwtBuilder().SetIssuer("issuer").WithoutExpiration().Build();
  ASSERT_THAT(raw_jwt, IsOk());

  absl::StatusOr<std::string> compact = (*sign)->SignAndEncode(*raw_jwt);
  ASSERT_THAT(compact, IsOk());

  // verify the JWT using the JWK public keys
  absl::StatusOr<std::unique_ptr<KeysetHandle>> public_handle =
      JwkSetToPublicKeysetHandle(jwk_public_keyset);
  ASSERT_THAT(public_handle, IsOk());

  absl::StatusOr<std::unique_ptr<JwtPublicKeyVerify>> verify =
      (*public_handle)
          ->GetPrimitive<crypto::tink::JwtPublicKeyVerify>(
              ConfigGlobalRegistry());
  ASSERT_THAT(verify, IsOk());

  absl::StatusOr<JwtValidator> validator = JwtValidatorBuilder()
                                               .ExpectIssuer("issuer")
                                               .AllowMissingExpiration()
                                               .Build();
  absl::StatusOr<VerifiedJwt> verified_jwt =
      (*verify)->VerifyAndDecode(*compact, *validator);
  ASSERT_THAT(verified_jwt, IsOk());
  EXPECT_THAT(verified_jwt->GetIssuer(), IsOkAndHolds("issuer"));
}

INSTANTIATE_TEST_SUITE_P(
    JwkSetToPublicKeysetHandleTest, JwkSetToPublicKeysetHandleTest,
    testing::Values(
        std::make_tuple(std::string(kRs256PrivateKey),
                        std::string(kRs256JwkPublicKey)),
        std::make_tuple(std::string(kRs384PrivateKey),
                        std::string(kRs384JwkPublicKey)),
        std::make_tuple(std::string(kRs512PrivateKey),
                        std::string(kRs512JwkPublicKey)),
        std::make_tuple(std::string(kRawRs256PrivateKey),
                        std::string(kRs256JwkPublicKeyWithoutKid)),
        std::make_tuple(std::string(kRs256PrivateKey),
                        std::string(kJwkPublicKeySet)),
        std::make_tuple(std::string(kRs384PrivateKey),
                        std::string(kJwkPublicKeySet)),
        std::make_tuple(std::string(kEs256PrivateKey),
                        std::string(kEs256JwkPublicKey)),
        std::make_tuple(std::string(kEs384PrivateKey),
                        std::string(kEs384JwkPublicKey)),
        std::make_tuple(std::string(kEs512PrivateKey),
                        std::string(kEs512JwkPublicKey)),
        std::make_tuple(std::string(kRawEs256PrivateKey),
                        std::string(kEs256JwkPublicKeyWithoutKid)),
        std::make_tuple(std::string(kPs256PrivateKey),
                        std::string(kPs256JwkPublicKey)),
        std::make_tuple(std::string(kPs384PrivateKey),
                        std::string(kPs384JwkPublicKey)),
        std::make_tuple(std::string(kPs512PrivateKey),
                        std::string(kPs512JwkPublicKey)),
        std::make_tuple(std::string(kRawPs256PrivateKey),
                        std::string(kPs256JwkPublicKeyWithoutKid))));

TEST_F(JwkSetToPublicKeysetHandleTest, InvalidJsonFails) {
  std::string invalid_json = R"({[}])";
  EXPECT_THAT(JwkSetToPublicKeysetHandle(invalid_json), Not(IsOk()));
}

TEST_F(JwkSetToPublicKeysetHandleTest, Rs256WithSmallModulusGetPrimitiveFails) {
  std::string jwt_set = R"(
    {"keys":[
      {"kty":"RSA",
       "n":"AQAB",
       "e":"AQAB",
       "use":"sig",
       "alg":"RS256",
       "key_ops":["verify"],
       "kid":"DfpE4Q"
      }]
    })";
  absl::StatusOr<std::unique_ptr<KeysetHandle>> public_handle =
      JwkSetToPublicKeysetHandle(jwt_set);
  ASSERT_THAT(public_handle, Not(IsOk()));
}

TEST_F(JwkSetToPublicKeysetHandleTest, Rs256CorrectlySetsKid) {
  std::string jwt_set = R"(
    {"keys":[
      {"kty":"RSA",
       "n":"vmUOa62TYrxj7N8rZVAzoEdSnmsRQaNWBMAdB8adGa8n4ycGiYWoGv0uZWc8vH2jn6l3Pa_72bb2IHf3-KD2UaTwLk1x3yShXybEoS5ZF9bemzrn2ohNixGoN7Ofj7wPb61Z-F1Nv53nq308z-RI1WeyIH-9HjuIcuUxaWY0VevsXzCehMJP5g7kVzyl55bYcRi28didkVazrzVgNG35yNNMEL32oW1Vfvvp7hfQHtxSwkFOPzJgzIPHbJFbxALGrrgXHsoq7UtDQdS9vvoEp4_JzQhCtnCEKahgkTwOWyT96OlRGYiPJSFHWTujy1Qnd6OKc8LGEspAX4oD6Zl-YQ",
       "e":"AQAB",
       "use":"sig",
       "alg":"RS256",
       "key_ops":["verify"],
       "kid":"DfpE4Q"
      }]
    })";
  absl::StatusOr<std::unique_ptr<KeysetHandle>> public_handle =
      JwkSetToPublicKeysetHandle(jwt_set);
  EXPECT_THAT(public_handle, IsOk());
  absl::StatusOr<google::crypto::tink::Keyset> keyset =
      CleartextKeysetHandle::GetKeysetOrError(**public_handle,
                                              InsecureSecretKeyAccess::Get());
  ASSERT_THAT(keyset, IsOk());
  ASSERT_THAT(keyset->key_size(), Eq(1));
  EXPECT_THAT(keyset->key(0).output_prefix_type(),
              Eq(google::crypto::tink::OutputPrefixType::RAW));
  google::crypto::tink::JwtRsaSsaPkcs1PublicKey key;
  ASSERT_TRUE(key.ParseFromString(keyset->key(0).key_data().value()));
  EXPECT_THAT(key.custom_kid().value(), Eq("DfpE4Q"));
}

TEST_F(JwkSetToPublicKeysetHandleTest, Rs256WithoutOptionalFieldsSucceeds) {
  std::string jwt_set = R"(
    {"keys":[
      {"kty":"RSA",
       "n":"vmUOa62TYrxj7N8rZVAzoEdSnmsRQaNWBMAdB8adGa8n4ycGiYWoGv0uZWc8vH2jn6l3Pa_72bb2IHf3-KD2UaTwLk1x3yShXybEoS5ZF9bemzrn2ohNixGoN7Ofj7wPb61Z-F1Nv53nq308z-RI1WeyIH-9HjuIcuUxaWY0VevsXzCehMJP5g7kVzyl55bYcRi28didkVazrzVgNG35yNNMEL32oW1Vfvvp7hfQHtxSwkFOPzJgzIPHbJFbxALGrrgXHsoq7UtDQdS9vvoEp4_JzQhCtnCEKahgkTwOWyT96OlRGYiPJSFHWTujy1Qnd6OKc8LGEspAX4oD6Zl-YQ",
       "e":"AQAB",
       "alg":"RS256",
      }]
    })";
  EXPECT_THAT(JwkSetToPublicKeysetHandle(jwt_set), IsOk());
}

TEST_F(JwkSetToPublicKeysetHandleTest, Rs256WithoutKtyFails) {
  std::string jwt_set = R"(
    {"keys":[
      {"n":"AQAB",
       "e":"AQAB",
       "use":"sig",
       "alg":"RS256",
       "key_ops":["verify"],
       "kid":"DfpE4Q"
      }]
    })";
  EXPECT_THAT(JwkSetToPublicKeysetHandle(jwt_set), Not(IsOk()));
}

TEST_F(JwkSetToPublicKeysetHandleTest, Rs256WithoutAlgFails) {
  std::string jwt_set = R"(
    {"keys":[
      {"kty":"RSA",
       "n":"AQAB",
       "e":"AQAB",
       "use":"sig",
       "key_ops":["verify"],
       "kid":"DfpE4Q"
      }]
    })";
  EXPECT_THAT(JwkSetToPublicKeysetHandle(jwt_set), Not(IsOk()));
}

TEST_F(JwkSetToPublicKeysetHandleTest, Rs256InvalidKtyFails) {
  std::string jwt_set = R"(
    {"keys":[
      {"kty":"EC",
       "n":"AQAB",
       "e":"AQAB",
       "use":"sig",
       "alg":"RS256",
       "key_ops":["verify"],
       "kid":"DfpE4Q"
      }]
    })";
  EXPECT_THAT(JwkSetToPublicKeysetHandle(jwt_set), Not(IsOk()));
}

TEST_F(JwkSetToPublicKeysetHandleTest, Rs256InvalidAlgFails) {
  std::string jwt_set = R"(
    {"keys":[
      {"kty":"RSA",
       "n":"AQAB",
       "e":"AQAB",
       "use":"sig",
       "alg":"RS257",
       "key_ops":["verify"],
       "kid":"DfpE4Q"
      }]
    })";
  EXPECT_THAT(JwkSetToPublicKeysetHandle(jwt_set), Not(IsOk()));
}

TEST_F(JwkSetToPublicKeysetHandleTest, Rs256InvalidKeyOpsFails) {
  std::string jwt_set = R"(
    {"keys":[
      {"kty":"RSA",
       "n":"AQAB",
       "e":"AQAB",
       "use":"sig",
       "alg":"RS256",
       "key_ops":["verify "],
       "kid":"DfpE4Q"
      }]
    })";
  EXPECT_THAT(JwkSetToPublicKeysetHandle(jwt_set), Not(IsOk()));
}

TEST_F(JwkSetToPublicKeysetHandleTest, Rs256InvalidKeyOpsTypeFails) {
  std::string jwt_set = R"(
    {"keys":[
      {"kty":"RSA",
       "n":"AQAB",
       "e":"AQAB",
       "use":"sig",
       "alg":"RS256",
       "key_ops":"verify",
       "kid":"DfpE4Q"
      }]
    })";
  EXPECT_THAT(JwkSetToPublicKeysetHandle(jwt_set), Not(IsOk()));
}

TEST_F(JwkSetToPublicKeysetHandleTest, Rs256InvalidUseFails) {
  std::string jwt_set = R"(
    {"keys":[
      {"kty":"RSA",
       "n":"AQAB",
       "e":"AQAB",
       "use":"zag",
       "alg":"RS256",
       "key_ops":["verify"],
       "kid":"DfpE4Q"
      }]
    })";
  EXPECT_THAT(JwkSetToPublicKeysetHandle(jwt_set), Not(IsOk()));
}

TEST_F(JwkSetToPublicKeysetHandleTest, Rs256WithoutModulusFails) {
  std::string jwt_set = R"(
    {"keys":[
      {"kty":"RSA",
       "e":"AQAB",
       "use":"sig",
       "alg":"RS256",
       "key_ops":["verify"],
       "kid":"DfpE4Q"
      }]
    })";
  EXPECT_THAT(JwkSetToPublicKeysetHandle(jwt_set), Not(IsOk()));
}

TEST_F(JwkSetToPublicKeysetHandleTest, Rs256WithoutExponentFails) {
  std::string jwt_set = R"(
    {"keys":[
      {"kty":"RSA",
       "n":"AQAB",
       "use":"sig",
       "alg":"RS256",
       "key_ops":["verify"],
       "kid":"DfpE4Q"
      }]
    })";
  EXPECT_THAT(JwkSetToPublicKeysetHandle(jwt_set), Not(IsOk()));
}

TEST_F(JwkSetToPublicKeysetHandleTest, Es256WithSmallXFails) {
  std::string jwt_set = R"({
    "keys":[{
    "kty":"EC",
    "crv":"P-256",
    "x":"wO6uIxh8Sk",
    "y":"7oRiYhnmkP6nqrdXWgtsWUWq5uFRLJkhyVFiWPRB278",
    "use":"sig","alg":"ES256","key_ops":["verify"]}],
    "kid":"EhuduQ"
  })";
  absl::StatusOr<std::unique_ptr<KeysetHandle>> public_handle =
      JwkSetToPublicKeysetHandle(jwt_set);
  EXPECT_THAT(public_handle, Not(IsOk()));
}

TEST_F(JwkSetToPublicKeysetHandleTest, Es256WithSmallYFails) {
  std::string jwt_set = R"({
    "keys":[{
    "kty":"EC",
    "crv":"P-256",
    "x":"wO6uIxh8SkKOO8VjZXNRTteRcwCPE4_4JElKyaa0fcQ",
    "y":"7oRiYhnmkP6nqrdXWgtsWUWq5uFRLJkhyVFiWPRB27",
    "use":"sig","alg":"ES256","key_ops":["verify"]}],
    "kid":"EhuduQ"
  })";
  absl::StatusOr<std::unique_ptr<KeysetHandle>> public_handle =
      JwkSetToPublicKeysetHandle(jwt_set);
  EXPECT_THAT(public_handle, Not(IsOk()));
}

TEST_F(JwkSetToPublicKeysetHandleTest, Es256CorrectlySetsKid) {
  std::string jwt_set = R"({
    "keys":[{
    "kty":"EC",
    "crv":"P-256",
    "x":"wO6uIxh8SkKOO8VjZXNRTteRcwCPE4_4JElKyaa0fcQ",
    "y":"7oRiYhnmkP6nqrdXWgtsWUWq5uFRLJkhyVFiWPRB278",
    "use":"sig","alg":"ES256","key_ops":["verify"],
    "kid":"EhuduQ"}]
  })";
  absl::StatusOr<std::unique_ptr<KeysetHandle>> public_handle =
      JwkSetToPublicKeysetHandle(jwt_set);
  EXPECT_THAT(public_handle, IsOk());
  absl::StatusOr<google::crypto::tink::Keyset> keyset =
      CleartextKeysetHandle::GetKeysetOrError(**public_handle,
                                              InsecureSecretKeyAccess::Get());
  ASSERT_THAT(keyset, IsOk());
  ASSERT_THAT(keyset->key_size(), Eq(1));
  EXPECT_THAT(keyset->key(0).output_prefix_type(),
              Eq(google::crypto::tink::OutputPrefixType::RAW));
  google::crypto::tink::JwtEcdsaPublicKey key;
  ASSERT_TRUE(key.ParseFromString(keyset->key(0).key_data().value()));
  EXPECT_THAT(key.custom_kid().value(), Eq("EhuduQ"));
}

TEST_F(JwkSetToPublicKeysetHandleTest, Es256WithoutOptionalFieldsSucceeds) {
  std::string jwt_set = R"({
    "keys":[{
    "kty":"EC",
    "crv":"P-256",
    "x":"wO6uIxh8SkKOO8VjZXNRTteRcwCPE4_4JElKyaa0fcQ",
    "y":"7oRiYhnmkP6nqrdXWgtsWUWq5uFRLJkhyVFiWPRB278",
    "alg":"ES256"}]
  })";
  absl::StatusOr<std::unique_ptr<KeysetHandle>> public_handle =
      JwkSetToPublicKeysetHandle(jwt_set);
  EXPECT_THAT(public_handle, IsOk());
}

TEST_F(JwkSetToPublicKeysetHandleTest, Es256WithoutKtyFails) {
  std::string jwt_set = R"({
    "keys":[{
    "crv":"P-256",
    "x":"wO6uIxh8SkKOO8VjZXNRTteRcwCPE4_4JElKyaa0fcQ",
    "y":"7oRiYhnmkP6nqrdXWgtsWUWq5uFRLJkhyVFiWPRB278",
    "use":"sig","alg":"ES256","key_ops":["verify"],
    "kid":"EhuduQ"}]
  })";
  EXPECT_THAT(JwkSetToPublicKeysetHandle(jwt_set), Not(IsOk()));
}

TEST_F(JwkSetToPublicKeysetHandleTest, Es256WithoutAlgFails) {
  std::string jwt_set = R"({
    "keys":[{
    "kty":"EC",
    "crv":"P-256",
    "x":"wO6uIxh8SkKOO8VjZXNRTteRcwCPE4_4JElKyaa0fcQ",
    "y":"7oRiYhnmkP6nqrdXWgtsWUWq5uFRLJkhyVFiWPRB278",
    "use":"sig","key_ops":["verify"],
    "kid":"EhuduQ"}]
  })";
  EXPECT_THAT(JwkSetToPublicKeysetHandle(jwt_set), Not(IsOk()));
}

TEST_F(JwkSetToPublicKeysetHandleTest, Es256WithoutCrvFails) {
  std::string jwt_set = R"({
    "keys":[{
    "kty":"EC",
    "x":"wO6uIxh8SkKOO8VjZXNRTteRcwCPE4_4JElKyaa0fcQ",
    "y":"7oRiYhnmkP6nqrdXWgtsWUWq5uFRLJkhyVFiWPRB278",
    "use":"sig","alg":"ES256","key_ops":["verify"],
    "kid":"EhuduQ"}]
  })";
  EXPECT_THAT(JwkSetToPublicKeysetHandle(jwt_set), Not(IsOk()));
}

TEST_F(JwkSetToPublicKeysetHandleTest, Es256InvalidKtyFails) {
  std::string jwt_set = R"({
    "keys":[{
    "kty":"RSA",
    "crv":"P-256",
    "x":"wO6uIxh8SkKOO8VjZXNRTteRcwCPE4_4JElKyaa0fcQ",
    "y":"7oRiYhnmkP6nqrdXWgtsWUWq5uFRLJkhyVFiWPRB278",
    "use":"sig","alg":"ES256","key_ops":["verify"],
    "kid":"EhuduQ"}]
  })";
  EXPECT_THAT(JwkSetToPublicKeysetHandle(jwt_set), Not(IsOk()));
}

TEST_F(JwkSetToPublicKeysetHandleTest, Es256InvalidAlgFails) {
  std::string jwt_set = R"({
    "keys":[{
    "kty":"EC",
    "crv":"P-256",
    "x":"wO6uIxh8SkKOO8VjZXNRTteRcwCPE4_4JElKyaa0fcQ",
    "y":"7oRiYhnmkP6nqrdXWgtsWUWq5uFRLJkhyVFiWPRB278",
    "use":"sig","alg":"ES257","key_ops":["verify"],
    "kid":"EhuduQ"}]
  })";
  EXPECT_THAT(JwkSetToPublicKeysetHandle(jwt_set), Not(IsOk()));
}

TEST_F(JwkSetToPublicKeysetHandleTest, Es256InvalidKeyOpsFails) {
  std::string jwt_set = R"({
    "keys":[{
    "kty":"EC",
    "crv":"P-256",
    "x":"wO6uIxh8SkKOO8VjZXNRTteRcwCPE4_4JElKyaa0fcQ",
    "y":"7oRiYhnmkP6nqrdXWgtsWUWq5uFRLJkhyVFiWPRB278",
    "use":"sig","alg":"ES256","key_ops":["verify "],
    "kid":"EhuduQ"}]
  })";
  EXPECT_THAT(JwkSetToPublicKeysetHandle(jwt_set), Not(IsOk()));
}

TEST_F(JwkSetToPublicKeysetHandleTest, Es256InvalidKeyOpsTypeFails) {
  std::string jwt_set = R"({
    "keys":[{
    "kty":"EC",
    "crv":"P-256",
    "x":"wO6uIxh8SkKOO8VjZXNRTteRcwCPE4_4JElKyaa0fcQ",
    "y":"7oRiYhnmkP6nqrdXWgtsWUWq5uFRLJkhyVFiWPRB278",
    "use":"sig","alg":"ES256","key_ops":"verify",
    "kid":"EhuduQ"}]
  })";
  EXPECT_THAT(JwkSetToPublicKeysetHandle(jwt_set), Not(IsOk()));
}

TEST_F(JwkSetToPublicKeysetHandleTest, Es256InvalidUseFails) {
  std::string jwt_set = R"({
    "keys":[{
    "kty":"EC",
    "crv":"P-256",
    "x":"wO6uIxh8SkKOO8VjZXNRTteRcwCPE4_4JElKyaa0fcQ",
    "y":"7oRiYhnmkP6nqrdXWgtsWUWq5uFRLJkhyVFiWPRB278",
    "use":"zag","alg":"ES256","key_ops":["verify"],
    "kid":"EhuduQ"}]
  })";
  EXPECT_THAT(JwkSetToPublicKeysetHandle(jwt_set), Not(IsOk()));
}

TEST_F(JwkSetToPublicKeysetHandleTest, Es256WithoutXFails) {
  std::string jwt_set = R"({
    "keys":[{
    "kty":"EC",
    "crv":"P-256",
    "y":"7oRiYhnmkP6nqrdXWgtsWUWq5uFRLJkhyVFiWPRB278",
    "use":"sig","alg":"ES256","key_ops":["verify"],
    "kid":"EhuduQ"}]
  })";
  EXPECT_THAT(JwkSetToPublicKeysetHandle(jwt_set), Not(IsOk()));
}

TEST_F(JwkSetToPublicKeysetHandleTest, Es256WithoutYFails) {
  std::string jwt_set = R"({
    "keys":[{
    "kty":"EC",
    "crv":"P-256",
    "x":"wO6uIxh8SkKOO8VjZXNRTteRcwCPE4_4JElKyaa0fcQ",
    "use":"sig","alg":"ES256","key_ops":["verify"],
    "kid":"EhuduQ"}]
  })";
  EXPECT_THAT(JwkSetToPublicKeysetHandle(jwt_set), Not(IsOk()));
}

TEST_F(JwkSetToPublicKeysetHandleTest, Es256PrivateKeyFails) {
  std::string jwt_set = R"({
    "keys":[{
    "kty":"EC",
    "crv":"P-256",
    "alg":"ES256",
    "x":"SVqB4JcUD6lsfvqMr-OKUNUphdNn64Eay60978ZlL74",
    "y":"lf0u0pMj4lGAzZix5u4Cm5CMQIgMNpkwy163wtKYVKI",
    "d":"0g5vAEKzugrXaRbgKG0Tj2qJ5lMP4Bezds1_sTybkfk"
  })";
  EXPECT_THAT(JwkSetToPublicKeysetHandle(jwt_set), Not(IsOk()));
}

class JwkSetFromPublicKeysetHandleTest : public testing::Test {
  void SetUp() override { ASSERT_THAT(JwtSignatureRegister(), IsOk()); }
};

TEST_F(JwkSetFromPublicKeysetHandleTest,
     EcdsaWithTinkOutputPrefixSuccessWithKid) {
  std::string public_keyset_with_tink_output_prefix = R"({
      "primaryKeyId": 303799737,
      "key": [
          {
              "keyId": 303799737,
              "status": "ENABLED",
              "outputPrefixType": "TINK",
              "keyData": {
                  "typeUrl": "type.googleapis.com/google.crypto.tink.JwtEcdsaPublicKey",
                  "keyMaterialType": "ASYMMETRIC_PUBLIC",
                  "value": "IiDuhGJiGeaQ/qeqt1daC2xZRarm4VEsmSHJUWJY9EHbvxogwO6uIxh8SkKOO8VjZXNRTteRcwCPE4/4JElKyaa0fcQQAQ=="
              }
          }
      ]
  })";
  absl::StatusOr<std::unique_ptr<KeysetReader>> reader =
      JsonKeysetReader::New(public_keyset_with_tink_output_prefix);
  ASSERT_THAT(reader, IsOk());
  absl::StatusOr<std::unique_ptr<KeysetHandle>> keyset_handle =
      CleartextKeysetHandle::Read(std::move(*reader),
                                  InsecureSecretKeyAccess::Get());
  ASSERT_THAT(keyset_handle, IsOk());

  absl::StatusOr<std::string> jwk_set =
      JwkSetFromPublicKeysetHandle(**keyset_handle);
  ASSERT_THAT(jwk_set, IsOk());

  // Check that jwk_set is equalivalent to kEs256JwkPublicKey.
  absl::StatusOr<google::protobuf::Struct> output_struct =
      jwt_internal::JsonStringToProtoStruct(*jwk_set);
  ASSERT_THAT(output_struct, IsOk());
  absl::StatusOr<google::protobuf::Struct> expected_struct =
      jwt_internal::JsonStringToProtoStruct(kEs256JwkPublicKey);
  ASSERT_THAT(expected_struct, IsOk());

  std::string differences;
  MessageDifferencer message_differencer;
  message_differencer.ReportDifferencesToString(&differences);
  EXPECT_TRUE(message_differencer.Compare(*output_struct, *expected_struct))
      << differences;
}

TEST_F(JwkSetFromPublicKeysetHandleTest,
     JwtRsaSsaPkcs1WithTinkOutputPrefixSuccessWithKid) {
  std::string public_keyset_with_tink_output_prefix = R"({
    "primaryKeyId": 1277272603,
    "key": [
      {
        "keyData": {
          "typeUrl": "type.googleapis.com/google.crypto.tink.JwtRsaSsaPkcs1PublicKey",
          "value": "IgMBAAEagAK+ZQ5rrZNivGPs3ytlUDOgR1KeaxFBo1YEwB0Hxp0ZryfjJwaJhaga/S5lZzy8faOfqXc9r/vZtvYgd/f4oPZRpPAuTXHfJKFfJsShLlkX1t6bOufaiE2LEag3s5+PvA9vrVn4XU2/neerfTzP5EjVZ7Igf70eO4hy5TFpZjRV6+xfMJ6Ewk/mDuRXPKXnlthxGLbx2J2RVrOvNWA0bfnI00wQvfahbVV+++nuF9Ae3FLCQU4/MmDMg8dskVvEAsauuBceyirtS0NB1L2++gSnj8nNCEK2cIQpqGCRPA5bJP3o6VEZiI8lIUdZO6PLVCd3o4pzwsYSykBfigPpmX5hEAE=",
          "keyMaterialType": "ASYMMETRIC_PUBLIC"
        },
        "status": "ENABLED",
        "keyId": 1277272603,
        "outputPrefixType": "TINK"
      }
    ]
  })";
  absl::StatusOr<std::unique_ptr<KeysetReader>> reader =
      JsonKeysetReader::New(public_keyset_with_tink_output_prefix);
  ASSERT_THAT(reader, IsOk());
  absl::StatusOr<std::unique_ptr<KeysetHandle>> keyset_handle =
      CleartextKeysetHandle::Read(std::move(*reader),
                                  InsecureSecretKeyAccess::Get());
  ASSERT_THAT(keyset_handle, IsOk());

  absl::StatusOr<std::string> jwk_set =
      JwkSetFromPublicKeysetHandle(**keyset_handle);
  ASSERT_THAT(jwk_set, IsOk());

  // Check that jwk_set is equalivalent to kRs256JwkPublicKey.
  absl::StatusOr<google::protobuf::Struct> output_struct =
      jwt_internal::JsonStringToProtoStruct(*jwk_set);
  ASSERT_THAT(output_struct, IsOk());
  absl::StatusOr<google::protobuf::Struct> expected_struct =
      jwt_internal::JsonStringToProtoStruct(kRs256JwkPublicKey);
  ASSERT_THAT(expected_struct, IsOk());

  std::string differences;
  MessageDifferencer message_differencer;
  message_differencer.ReportDifferencesToString(&differences);
  EXPECT_TRUE(message_differencer.Compare(*output_struct, *expected_struct))
      << differences;
}

TEST_F(JwkSetFromPublicKeysetHandleTest, WithInvalidKeyMaterialTypeFails) {
  std::string public_keyset_with_invalid_key_material_type = R"({
      "primaryKeyId": 303799737,
      "key": [
          {
              "keyId": 303799737,
              "status": "ENABLED",
              "outputPrefixType": "TINK",
              "keyData": {
                  "typeUrl": "type.googleapis.com/google.crypto.tink.JwtEcdsaPublicKey",
                  "keyMaterialType": "ASYMMETRIC_PRIVATE",
                  "value": "IiDuhGJiGeaQ/qeqt1daC2xZRarm4VEsmSHJUWJY9EHbvxogwO6uIxh8SkKOO8VjZXNRTteRcwCPE4/4JElKyaa0fcQQAQ=="
              }
          }
      ]
  })";
  absl::StatusOr<std::unique_ptr<KeysetReader>> reader =
      JsonKeysetReader::New(public_keyset_with_invalid_key_material_type);
  ASSERT_THAT(reader, IsOk());
  absl::StatusOr<std::unique_ptr<KeysetHandle>> keyset_handle =
      CleartextKeysetHandle::Read(std::move(*reader),
                                  InsecureSecretKeyAccess::Get());
  ASSERT_THAT(keyset_handle, IsOk());

  absl::StatusOr<std::string> jwk_set =
      JwkSetFromPublicKeysetHandle(**keyset_handle);
  EXPECT_THAT(jwk_set, Not(IsOk()));
}

TEST_F(JwkSetFromPublicKeysetHandleTest, WithUnknownTypeUrlFails) {
  std::string public_keyset_with_invalid_key_material_type = R"({
      "primaryKeyId": 303799737,
      "key": [
          {
              "keyId": 303799737,
              "status": "ENABLED",
              "outputPrefixType": "TINK",
              "keyData": {
                  "typeUrl": "type.googleapis.com/google.crypto.tink.Unknown",
                  "keyMaterialType": "ASYMMETRIC_PUBLIC",
                  "value": "IiDuhGJiGeaQ/qeqt1daC2xZRarm4VEsmSHJUWJY9EHbvxogwO6uIxh8SkKOO8VjZXNRTteRcwCPE4/4JElKyaa0fcQQAQ=="
              }
          }
      ]
  })";
  absl::StatusOr<std::unique_ptr<KeysetReader>> reader =
      JsonKeysetReader::New(public_keyset_with_invalid_key_material_type);
  ASSERT_THAT(reader, IsOk());
  absl::StatusOr<std::unique_ptr<KeysetHandle>> keyset_handle =
      CleartextKeysetHandle::Read(std::move(*reader),
                                  InsecureSecretKeyAccess::Get());
  ASSERT_THAT(keyset_handle, IsOk());

  absl::StatusOr<std::string> jwk_set =
      JwkSetFromPublicKeysetHandle(**keyset_handle);
  EXPECT_THAT(jwk_set, Not(IsOk()));
}

struct SmallCordinateTestCase {
  std::string name;
  std::string public_keyset;
  std::string jwk_set;
  size_t expected_encoded_size;
};

class JwkSetSmallCoordinateConverterTest
    : public testing::TestWithParam<SmallCordinateTestCase> {
  void SetUp() override { ASSERT_THAT(JwtSignatureRegister(), IsOk()); }
};

TEST_P(JwkSetSmallCoordinateConverterTest,
       convertEcdsaKeysetsEncodesFixedSizedCoordinates) {
  absl::StatusOr<std::unique_ptr<KeysetReader>> reader =
      JsonKeysetReader::New(GetParam().public_keyset);
  ASSERT_THAT(reader, IsOk());
  absl::StatusOr<std::unique_ptr<KeysetHandle>> keyset_handle =
      CleartextKeysetHandle::Read(std::move(*reader),
                                  InsecureSecretKeyAccess::Get());
  ASSERT_THAT(keyset_handle, IsOk());
  absl::StatusOr<google::crypto::tink::Keyset> public_keyset =
      CleartextKeysetHandle::GetKeysetOrError(**keyset_handle,
                                              InsecureSecretKeyAccess::Get());
  ASSERT_THAT(public_keyset, IsOk());
  google::crypto::tink::EcdsaPublicKey public_key;
  ASSERT_TRUE(public_key.ParseFromString(
      public_keyset->key().at(0).key_data().value()));
  // verify one of the coordinates is different than the field element size.
  ASSERT_FALSE(public_key.x().size() == GetParam().expected_encoded_size &&
               public_key.y().size() == GetParam().expected_encoded_size);

  absl::StatusOr<std::string> jwk_set_str =
      JwkSetFromPublicKeysetHandle(**keyset_handle);
  ASSERT_THAT(jwk_set_str, IsOk());

  absl::StatusOr<google::protobuf::Struct> output_struct =
      jwt_internal::JsonStringToProtoStruct(*jwk_set_str);
  ASSERT_THAT(output_struct, IsOk());
  absl::StatusOr<google::protobuf::Struct> expected_struct =
      jwt_internal::JsonStringToProtoStruct(GetParam().jwk_set);
  ASSERT_THAT(expected_struct, IsOk());

  std::string differences;
  MessageDifferencer message_differencer;
  message_differencer.ReportDifferencesToString(&differences);
  EXPECT_TRUE(message_differencer.Compare(*output_struct, *expected_struct))
      << differences;

  Struct key = (*expected_struct)
                   .fields()
                   .find("keys")
                   ->second.list_value()
                   .values()
                   .Get(0)
                   .struct_value();
  std::string x, y;
  EXPECT_TRUE(absl::WebSafeBase64Unescape(
      key.fields().find("x")->second.string_value(), &x));
  EXPECT_TRUE(absl::WebSafeBase64Unescape(
      key.fields().find("y")->second.string_value(), &y));
  EXPECT_EQ(x.size(), GetParam().expected_encoded_size);
  EXPECT_EQ(y.size(), GetParam().expected_encoded_size);
}

INSTANTIATE_TEST_SUITE_P(
    JwkSetSmallCoordinateConverterTests, JwkSetSmallCoordinateConverterTest,
    testing::ValuesIn<SmallCordinateTestCase>({
        {"ES256_smaller", std::string(kEs256WithSmallCoordinates),
         std::string(kEs256JwkWithEncodedSmallCoordinates), 32},
        {"ES256_larger", std::string(kEs256WithBiggerCoordinates),
         std::string(kEs256JwkWithEncodedBiggerCoordinates), 32},
        {"ES384_smaller", std::string(kEs384WithSmallCoordinates),
         std::string(kEs384JwkWithEncodedSmallCoordinates), 48},
        {"ES512_larger", std::string(kEs512WithSmallCoordinates),
         std::string(kEs512JwkWithEncodedSmallCoordinates), 66},
    }),
    [](const testing::TestParamInfo<
        JwkSetSmallCoordinateConverterTest::ParamType> &info) {
      return info.param.name;
    });

TEST_F(JwkSetFromPublicKeysetHandleTest,
     JwtRsaSsaPkcs1WithUnknownAlgorithmFails) {
  std::string public_keyset_with_unknown_algorithm = R"({
    "primaryKeyId": 1277272603,
    "key": [
      {
        "keyData": {
          "typeUrl": "type.googleapis.com/google.crypto.tink.JwtRsaSsaPkcs1PublicKey",
          "value": "IgMBAAEagAK+ZQ5rrZNivGPs3ytlUDOgR1KeaxFBo1YEwB0Hxp0ZryfjJwaJhaga/S5lZzy8faOfqXc9r/vZtvYgd/f4oPZRpPAuTXHfJKFfJsShLlkX1t6bOufaiE2LEag3s5+PvA9vrVn4XU2/neerfTzP5EjVZ7Igf70eO4hy5TFpZjRV6+xfMJ6Ewk/mDuRXPKXnlthxGLbx2J2RVrOvNWA0bfnI00wQvfahbVV+++nuF9Ae3FLCQU4/MmDMg8dskVvEAsauuBceyirtS0NB1L2++gSnj8nNCEK2cIQpqGCRPA5bJP3o6VEZiI8lIUdZO6PLVCd3o4pzwsYSykBfigPpmX5h",
          "keyMaterialType": "ASYMMETRIC_PUBLIC"
        },
        "status": "ENABLED",
        "keyId": 1277272603,
        "outputPrefixType": "TINK"
      }
    ]
  })";
  absl::StatusOr<std::unique_ptr<KeysetReader>> reader =
      JsonKeysetReader::New(public_keyset_with_unknown_algorithm);
  ASSERT_THAT(reader, IsOk());
  absl::StatusOr<std::unique_ptr<KeysetHandle>> keyset_handle =
      CleartextKeysetHandle::Read(std::move(*reader),
                                  InsecureSecretKeyAccess::Get());
  ASSERT_THAT(
      keyset_handle.status(),
      StatusIs(absl::StatusCode::kInvalidArgument,
               HasSubstr("Could not determine JwtRsaSsaPkcs1Algorithm")));
}

std::string MakeEs256Jwk(absl::string_view x, absl::string_view y) {
  return absl::StrCat(
      R"({"keys":[{"kty":"EC","crv":"P-256","alg":"ES256","use":"sig",)"
      R"("key_ops":["verify"],"x":")",
      x, R"(","y":")", y, R"("}]})");
}

absl::StatusOr<std::string> GetFieldFromFirstKeyInJwkSet(
    absl::string_view jwk_set, absl::string_view field_name) {
  absl::StatusOr<google::protobuf::Struct> proto_struct =
      jwt_internal::JsonStringToProtoStruct(jwk_set);
  if (!proto_struct.ok()) {
    return proto_struct.status();
  }
  auto keys_it = proto_struct->fields().find("keys");
  if (keys_it == proto_struct->fields().end() ||
      keys_it->second.kind_case() != google::protobuf::Value::kListValue ||
      keys_it->second.list_value().values().empty()) {
    return absl::InvalidArgumentError("keys list not found or empty");
  }
  const google::protobuf::Struct& key =
      keys_it->second.list_value().values(0).struct_value();
  auto field_it = key.fields().find(std::string(field_name));
  if (field_it == key.fields().end()) {
    return absl::InvalidArgumentError(
        absl::StrCat("field not found: ", field_name));
  }
  return field_it->second.string_value();
}

// Canonical P-256 coordinates from kEs256JwkWithEncodedSmallCoordinates whose
// x-coordinate has a leading 0x00 byte (32 bytes when decoded).
constexpr absl::string_view kCanonX =
    "AGlFjtbwLgtzRDh7dV9sYmW4IWl3ZKA-WghvrQPiCNo";
constexpr absl::string_view kCanonY =
    "QnylBczID8nLBoZZP4geZbG5Vhap3GQ-xRIcuFJCbnU";

TEST_F(JwkSetToPublicKeysetHandleTest, PaddedBase64UrlCoordinatesRejected) {
  // RFC 7515 §2 requires base64url encoding without
  // padding. JwkSetToPublicKeysetHandle must reject '='-padded coordinates.
  std::string padded_x = absl::StrCat(kCanonX, "=");
  std::string padded_y = absl::StrCat(kCanonY, "=");

  EXPECT_THAT(
      JwkSetToPublicKeysetHandle(MakeEs256Jwk(padded_x, kCanonY)).status(),
      StatusIs(absl::StatusCode::kInvalidArgument,
               HasSubstr("failed to decode x")));
  EXPECT_THAT(
      JwkSetToPublicKeysetHandle(MakeEs256Jwk(kCanonX, padded_y)).status(),
      StatusIs(absl::StatusCode::kInvalidArgument,
               HasSubstr("failed to decode y")));
}

TEST_F(JwkSetToPublicKeysetHandleTest,
       EmbeddedWhitespaceAndDotPaddingRejected) {
  // RFC 7515 §2 forbids whitespace and non-base64url
  // characters. JwkSetToPublicKeysetHandle must reject embedded whitespace and
  // '.' padding.
  std::string ws_x = std::string(kCanonX);
  ws_x.insert(10, "  ");  // embedded spaces
  ws_x += '.';            // '.' padding
  EXPECT_THAT(JwkSetToPublicKeysetHandle(MakeEs256Jwk(ws_x, kCanonY)).status(),
              StatusIs(absl::StatusCode::kInvalidArgument,
                       HasSubstr("failed to decode x")));
}

TEST_F(JwkSetToPublicKeysetHandleTest, NonUrlSafeBase64CharactersRejected) {
  // RFC 7515 §2 requires base64url encoding without padding and forbids
  // non-URL-safe characters. Standard base64 characters '+' and '/' must be
  // rejected.
  std::string plus_x = std::string(kCanonX);
  plus_x[plus_x.find('-')] = '+';
  EXPECT_THAT(
      JwkSetToPublicKeysetHandle(MakeEs256Jwk(plus_x, kCanonY)).status(),
      StatusIs(absl::StatusCode::kInvalidArgument,
               HasSubstr("failed to decode x")));

  std::string slash_x = std::string(kCanonX);
  slash_x[slash_x.find('-')] = '/';
  EXPECT_THAT(
      JwkSetToPublicKeysetHandle(MakeEs256Jwk(slash_x, kCanonY)).status(),
      StatusIs(absl::StatusCode::kInvalidArgument,
               HasSubstr("failed to decode x")));

  std::string plus_y = std::string(kCanonY);
  plus_y[plus_y.find('-')] = '+';
  EXPECT_THAT(
      JwkSetToPublicKeysetHandle(MakeEs256Jwk(kCanonX, plus_y)).status(),
      StatusIs(absl::StatusCode::kInvalidArgument,
               HasSubstr("failed to decode y")));

  std::string slash_y = std::string(kCanonY);
  slash_y[slash_y.find('-')] = '/';
  EXPECT_THAT(
      JwkSetToPublicKeysetHandle(MakeEs256Jwk(kCanonX, slash_y)).status(),
      StatusIs(absl::StatusCode::kInvalidArgument,
               HasSubstr("failed to decode y")));
}

TEST_F(JwkSetToPublicKeysetHandleTest, PaddedRsaModulusAndExponentRejected) {
  // RFC 7515 §2 requires base64url without padding for RSA members 'n' and 'e'.
  std::string padded_rsa_n = R"({
    "keys":[{
      "kty":"RSA",
      "n": "vmUOa62TYrxj7N8rZVAzoEdSnmsRQaNWBMAdB8adGa8n4ycGiYWoGv0uZWc8vH2jn6l3Pa_72bb2IHf3-KD2UaTwLk1x3yShXybEoS5ZF9bemzrn2ohNixGoN7Ofj7wPb61Z-F1Nv53nq308z-RI1WeyIH-9HjuIcuUxaWY0VevsXzCehMJP5g7kVzyl55bYcRi28didkVazrzVgNG35yNNMEL32oW1Vfvvp7hfQHtxSwkFOPzJgzIPHbJFbxALGrrgXHsoq7UtDQdS9vvoEp4_JzQhCtnCEKahgkTwOWyT96OlRGYiPJSFHWTujy1Qnd6OKc8LGEspAX4oD6Zl-YQ==",
      "e":"AQAB",
      "use":"sig",
      "alg":"RS256",
      "key_ops":["verify"],
      "kid":"TCGiGw"
    }]
  })";
  EXPECT_THAT(JwkSetToPublicKeysetHandle(padded_rsa_n).status(),
              StatusIs(absl::StatusCode::kInvalidArgument,
                       HasSubstr("failed to decode n")));

  std::string padded_rsa_e = R"({
    "keys":[{
      "kty":"RSA",
      "n": "vmUOa62TYrxj7N8rZVAzoEdSnmsRQaNWBMAdB8adGa8n4ycGiYWoGv0uZWc8vH2jn6l3Pa_72bb2IHf3-KD2UaTwLk1x3yShXybEoS5ZF9bemzrn2ohNixGoN7Ofj7wPb61Z-F1Nv53nq308z-RI1WeyIH-9HjuIcuUxaWY0VevsXzCehMJP5g7kVzyl55bYcRi28didkVazrzVgNG35yNNMEL32oW1Vfvvp7hfQHtxSwkFOPzJgzIPHbJFbxALGrrgXHsoq7UtDQdS9vvoEp4_JzQhCtnCEKahgkTwOWyT96OlRGYiPJSFHWTujy1Qnd6OKc8LGEspAX4oD6Zl-YQ",
      "e":"AQAB=",
      "use":"sig",
      "alg":"RS256",
      "key_ops":["verify"],
      "kid":"TCGiGw"
    }]
  })";
  EXPECT_THAT(JwkSetToPublicKeysetHandle(padded_rsa_e).status(),
              StatusIs(absl::StatusCode::kInvalidArgument,
                       HasSubstr("failed to decode e")));
}

TEST_F(JwkSetToPublicKeysetHandleTest,
       CanonicalCoordinatesSucceedAndRoundTripIdentically) {
  // Verifies that strictly canonical coordinates parse successfully and
  // round-trip identically through JwkSetFromPublicKeysetHandle.
  std::string jwk = MakeEs256Jwk(kCanonX, kCanonY);
  absl::StatusOr<std::unique_ptr<KeysetHandle>> handle =
      JwkSetToPublicKeysetHandle(jwk);
  ASSERT_THAT(handle, IsOk());

  absl::StatusOr<std::unique_ptr<JwtPublicKeyVerify>> verify =
      (*handle)->GetPrimitive<JwtPublicKeyVerify>(ConfigGlobalRegistry());
  EXPECT_THAT(verify, IsOk());

  absl::StatusOr<std::string> re_exported_jwk =
      JwkSetFromPublicKeysetHandle(**handle);
  ASSERT_THAT(re_exported_jwk, IsOk());
  absl::StatusOr<std::string> re_exported_x =
      GetFieldFromFirstKeyInJwkSet(*re_exported_jwk, "x");
  EXPECT_THAT(re_exported_x, IsOkAndHolds(Eq(kCanonX)));
  absl::StatusOr<std::string> re_exported_y =
      GetFieldFromFirstKeyInJwkSet(*re_exported_jwk, "y");
  EXPECT_THAT(re_exported_y, IsOkAndHolds(Eq(kCanonY)));
}

TEST_F(JwkSetToPublicKeysetHandleTest, StrippedLeadingZeroCoordinateRejected) {
  // RFC 7518 §6.2.1.2 mandates that coordinate octet
  // sequences MUST be the full size of a coordinate for the curve (32 octets
  // for P-256). JwkSetToPublicKeysetHandle must reject a 31-byte coordinate.
  std::string raw_x;
  ASSERT_TRUE(absl::WebSafeBase64Unescape(kCanonX, &raw_x));
  ASSERT_THAT(raw_x.size(), Eq(32));
  ASSERT_THAT(raw_x[0], Eq('\0'));

  std::string x_31 = raw_x.substr(1);  // 31 bytes
  std::string x_31_b64;
  x_31_b64 = absl::WebSafeBase64Escape(x_31);

  EXPECT_THAT(
      JwkSetToPublicKeysetHandle(MakeEs256Jwk(x_31_b64, kCanonY)).status(),
      StatusIs(absl::StatusCode::kInvalidArgument,
               HasSubstr("invalid length of x")));
}

TEST_F(JwkSetToPublicKeysetHandleTest, ExtraLeadingZeroCoordinateRejected) {
  // Extra leading 0x00 byte yields 33 bytes for P-256.
  // RFC 7518 §6.2.1.2 requires exactly 32 octets. JwkSetToPublicKeysetHandle
  // must reject a 33-byte coordinate.
  std::string raw_x;
  ASSERT_TRUE(absl::WebSafeBase64Unescape(kCanonX, &raw_x));
  ASSERT_THAT(raw_x.size(), Eq(32));

  std::string x_33 = absl::StrCat(std::string(1, '\0'), raw_x);  // 33 bytes
  std::string x_33_b64;
  x_33_b64 = absl::WebSafeBase64Escape(x_33);

  EXPECT_THAT(
      JwkSetToPublicKeysetHandle(MakeEs256Jwk(x_33_b64, kCanonY)).status(),
      StatusIs(absl::StatusCode::kInvalidArgument,
               HasSubstr("invalid length of x")));
}

TEST_F(JwkSetToPublicKeysetHandleTest, WrongLengthYCoordinateRejected) {
  // Verifies that coordinate length validation is also strictly enforced for y.
  std::string raw_y;
  ASSERT_TRUE(absl::WebSafeBase64Unescape(kCanonY, &raw_y));
  ASSERT_THAT(raw_y.size(), Eq(32));

  std::string y_31 = raw_y.substr(1);  // 31 bytes
  std::string y_31_b64;
  y_31_b64 = absl::WebSafeBase64Escape(y_31);

  EXPECT_THAT(
      JwkSetToPublicKeysetHandle(MakeEs256Jwk(kCanonX, y_31_b64)).status(),
      StatusIs(absl::StatusCode::kInvalidArgument,
               HasSubstr("invalid length of y")));
}

struct MlDsaTestCase {
  std::string name;
  JwtMlDsaParameters::Algorithm algorithm;
  std::string jwk_alg;
  JwtMlDsaParameters::KidStrategy kid_strategy;
  int key_id;
  std::optional<std::string> custom_kid;
  std::optional<std::string> expected_kid;
};

std::string MakeMlDsaJwkSet(
    absl::string_view alg, absl::string_view pub_b64,
    std::optional<absl::string_view> kid = std::nullopt) {
  if (!kid.has_value()) {
    return absl::StrCat(
        R"({"keys":[{"kty":"AKP","alg":")", alg,
        R"(","use":"sig","key_ops":["verify"],"pub":")", pub_b64, R"("}]})");
  }
  return absl::StrCat(
      R"({"keys":[{"kty":"AKP","alg":")", alg,
      R"(","use":"sig","key_ops":["verify"],"kid":")", *kid, R"(","pub":")",
      pub_b64, R"("}]})");
}

absl::StatusOr<KeysetHandle> CreateMlDsaPrivateKeysetHandle(
    JwtMlDsaParameters::Algorithm algorithm,
    JwtMlDsaParameters::KidStrategy kid_strategy, int key_id,
    std::optional<absl::string_view> custom_kid = std::nullopt) {
  const jwt_internal::JwtMlDsaTestVector& test_vector =
      jwt_internal::GetJwtMlDsaTestVector(algorithm);
  absl::StatusOr<JwtMlDsaParameters> params =
      JwtMlDsaParameters::Create(kid_strategy, algorithm);
  if (!params.ok()) {
    return params.status();
  }
  JwtMlDsaPublicKey::Builder pub_builder =
      JwtMlDsaPublicKey::Builder()
          .SetParameters(*params)
          .SetPublicKeyBytes(test_vector.public_key_bytes);
  if (kid_strategy == JwtMlDsaParameters::KidStrategy::kBase64EncodedKeyId) {
    pub_builder.SetIdRequirement(key_id);
  }
  if (custom_kid.has_value()) {
    pub_builder.SetCustomKid(*custom_kid);
  }
  absl::StatusOr<JwtMlDsaPublicKey> public_key =
      pub_builder.Build(GetPartialKeyAccess());
  if (!public_key.ok()) {
    return public_key.status();
  }
  absl::StatusOr<JwtMlDsaPrivateKey> private_key = JwtMlDsaPrivateKey::Create(
      *public_key,
      RestrictedData(test_vector.private_seed_bytes,
                     InsecureSecretKeyAccess::Get()),
      GetPartialKeyAccess());
  if (!private_key.ok()) {
    return private_key.status();
  }
  KeysetHandleBuilder::Entry entry =
      KeysetHandleBuilder::Entry::CreateFromCopyableKey(
          *std::move(private_key), KeyStatus::kEnabled, /*is_primary=*/true);
  entry.SetFixedId(key_id);
  return KeysetHandleBuilder()
      .AddEntry(std::move(entry))
      .Build(KeyGenConfigJwtSignature2026());
}

using JwkSetMlDsaConverterTest = testing::TestWithParam<MlDsaTestCase>;

TEST_P(JwkSetMlDsaConverterTest, ToAndFromPublicKeysetHandleRoundTrips) {
  const MlDsaTestCase& test_case = GetParam();
  const jwt_internal::JwtMlDsaTestVector& test_vector =
      jwt_internal::GetJwtMlDsaTestVector(test_case.algorithm);
  std::string pub_b64 = absl::WebSafeBase64Escape(test_vector.public_key_bytes);
  std::string jwk_set =
      MakeMlDsaJwkSet(test_case.jwk_alg, pub_b64, test_case.expected_kid);

  absl::StatusOr<std::unique_ptr<KeysetHandle>> keyset_handle =
      JwkSetToPublicKeysetHandle(jwk_set);
  ASSERT_THAT(keyset_handle, IsOk());

  absl::StatusOr<std::string> output =
      JwkSetFromPublicKeysetHandle(**keyset_handle);
  ASSERT_THAT(output, IsOk());

  absl::StatusOr<Struct> output_struct =
      jwt_internal::JsonStringToProtoStruct(*output);
  ASSERT_THAT(output_struct, IsOk());
  absl::StatusOr<Struct> expected_struct =
      jwt_internal::JsonStringToProtoStruct(jwk_set);
  ASSERT_THAT(expected_struct, IsOk());

  std::string differences;
  MessageDifferencer message_differencer;
  message_differencer.ReportDifferencesToString(&differences);
  EXPECT_TRUE(message_differencer.Compare(*output_struct, *expected_struct))
      << differences;
}

TEST_P(JwkSetMlDsaConverterTest, SignExportImportAndVerifySucceeds) {
  const MlDsaTestCase& test_case = GetParam();
  absl::StatusOr<KeysetHandle> private_handle = CreateMlDsaPrivateKeysetHandle(
      test_case.algorithm, test_case.kid_strategy, test_case.key_id,
      test_case.custom_kid);
  ASSERT_THAT(private_handle, IsOk());

  absl::StatusOr<std::unique_ptr<KeysetHandle>> public_handle =
      private_handle->GetPublicKeysetHandle(KeyGenConfigJwtSignature2026());
  ASSERT_THAT(public_handle, IsOk());

  absl::StatusOr<std::string> exported_jwk_set =
      JwkSetFromPublicKeysetHandle(**public_handle);
  ASSERT_THAT(exported_jwk_set, IsOk());
  EXPECT_THAT(GetFieldFromFirstKeyInJwkSet(*exported_jwk_set, "kty"),
              IsOkAndHolds("AKP"));
  EXPECT_THAT(GetFieldFromFirstKeyInJwkSet(*exported_jwk_set, "alg"),
              IsOkAndHolds(test_case.jwk_alg));
  if (test_case.expected_kid.has_value()) {
    EXPECT_THAT(GetFieldFromFirstKeyInJwkSet(*exported_jwk_set, "kid"),
                IsOkAndHolds(*test_case.expected_kid));
  } else {
    EXPECT_THAT(GetFieldFromFirstKeyInJwkSet(*exported_jwk_set, "kid"),
                Not(IsOk()));
  }

  absl::StatusOr<std::unique_ptr<KeysetHandle>> imported_public_handle =
      JwkSetToPublicKeysetHandle(*exported_jwk_set);
  ASSERT_THAT(imported_public_handle, IsOk());

  absl::StatusOr<std::unique_ptr<JwtPublicKeySign>> sign =
      private_handle->GetPrimitive<JwtPublicKeySign>(ConfigJwtSignature2026());
  ASSERT_THAT(sign, IsOk());
  absl::StatusOr<std::unique_ptr<JwtPublicKeyVerify>> verify =
      (*imported_public_handle)
          ->GetPrimitive<JwtPublicKeyVerify>(ConfigJwtSignature2026());
  ASSERT_THAT(verify, IsOk());

  absl::StatusOr<RawJwt> raw_jwt =
      RawJwtBuilder().SetIssuer("issuer").WithoutExpiration().Build();
  ASSERT_THAT(raw_jwt, IsOk());
  absl::StatusOr<std::string> compact = (*sign)->SignAndEncode(*raw_jwt);
  ASSERT_THAT(compact, IsOk());

  absl::StatusOr<JwtValidator> validator = JwtValidatorBuilder()
                                               .ExpectIssuer("issuer")
                                               .AllowMissingExpiration()
                                               .Build();
  ASSERT_THAT(validator, IsOk());
  absl::StatusOr<VerifiedJwt> verified_jwt =
      (*verify)->VerifyAndDecode(*compact, *validator);
  ASSERT_THAT(verified_jwt, IsOk());
  EXPECT_THAT(verified_jwt->GetIssuer(), IsOkAndHolds("issuer"));

  // A JWK for the same public key with a different kid must not verify a
  // token whose header carries the original kid.
  if (test_case.expected_kid.has_value()) {
    std::string pub_b64 = absl::WebSafeBase64Escape(
        jwt_internal::GetJwtMlDsaTestVector(test_case.algorithm)
            .public_key_bytes);
    absl::StatusOr<std::unique_ptr<KeysetHandle>> wrong_kid_handle =
        JwkSetToPublicKeysetHandle(
            MakeMlDsaJwkSet(test_case.jwk_alg, pub_b64, "wrong-kid"));
    ASSERT_THAT(wrong_kid_handle, IsOk());
    absl::StatusOr<std::unique_ptr<JwtPublicKeyVerify>> wrong_kid_verify =
        (*wrong_kid_handle)
            ->GetPrimitive<JwtPublicKeyVerify>(ConfigJwtSignature2026());
    ASSERT_THAT(wrong_kid_verify, IsOk());
    EXPECT_THAT((*wrong_kid_verify)->VerifyAndDecode(*compact, *validator),
                Not(IsOk()));
  }
}

INSTANTIATE_TEST_SUITE_P(
    JwkSetMlDsaConverterTests, JwkSetMlDsaConverterTest,
    testing::ValuesIn<MlDsaTestCase>({
        // Key ID 0x01020304 -> base64url "AQIDBA".
        {"ML_DSA_44_TinkKid", JwtMlDsaParameters::Algorithm::kMlDsa44,
         "ML-DSA-44", JwtMlDsaParameters::KidStrategy::kBase64EncodedKeyId,
         /*key_id=*/0x01020304, /*custom_kid=*/std::nullopt,
         /*expected_kid=*/"AQIDBA"},
        {"ML_DSA_44_CustomKid", JwtMlDsaParameters::Algorithm::kMlDsa44,
         "ML-DSA-44", JwtMlDsaParameters::KidStrategy::kCustom, /*key_id=*/42,
         /*custom_kid=*/"custom-pqc-kid", /*expected_kid=*/"custom-pqc-kid"},
        {"ML_DSA_44_IgnoredKid", JwtMlDsaParameters::Algorithm::kMlDsa44,
         "ML-DSA-44", JwtMlDsaParameters::KidStrategy::kIgnored, /*key_id=*/42,
         /*custom_kid=*/std::nullopt, /*expected_kid=*/std::nullopt},
        {"ML_DSA_65_TinkKid", JwtMlDsaParameters::Algorithm::kMlDsa65,
         "ML-DSA-65", JwtMlDsaParameters::KidStrategy::kBase64EncodedKeyId,
         /*key_id=*/0x01020304, /*custom_kid=*/std::nullopt,
         /*expected_kid=*/"AQIDBA"},
        {"ML_DSA_65_CustomKid", JwtMlDsaParameters::Algorithm::kMlDsa65,
         "ML-DSA-65", JwtMlDsaParameters::KidStrategy::kCustom, /*key_id=*/42,
         /*custom_kid=*/"custom-pqc-kid", /*expected_kid=*/"custom-pqc-kid"},
        {"ML_DSA_65_IgnoredKid", JwtMlDsaParameters::Algorithm::kMlDsa65,
         "ML-DSA-65", JwtMlDsaParameters::KidStrategy::kIgnored, /*key_id=*/42,
         /*custom_kid=*/std::nullopt, /*expected_kid=*/std::nullopt},
        {"ML_DSA_87_TinkKid", JwtMlDsaParameters::Algorithm::kMlDsa87,
         "ML-DSA-87", JwtMlDsaParameters::KidStrategy::kBase64EncodedKeyId,
         /*key_id=*/0x01020304, /*custom_kid=*/std::nullopt,
         /*expected_kid=*/"AQIDBA"},
        {"ML_DSA_87_CustomKid", JwtMlDsaParameters::Algorithm::kMlDsa87,
         "ML-DSA-87", JwtMlDsaParameters::KidStrategy::kCustom, /*key_id=*/42,
         /*custom_kid=*/"custom-pqc-kid", /*expected_kid=*/"custom-pqc-kid"},
        {"ML_DSA_87_IgnoredKid", JwtMlDsaParameters::Algorithm::kMlDsa87,
         "ML-DSA-87", JwtMlDsaParameters::KidStrategy::kIgnored, /*key_id=*/42,
         /*custom_kid=*/std::nullopt, /*expected_kid=*/std::nullopt},
    }),
    [](const testing::TestParamInfo<JwkSetMlDsaConverterTest::ParamType>&
           info) { return info.param.name; });

TEST(JwkSetMixedClassicalAndMlDsaTest,
     VerifyClassicalAndMlDsaJwtsAgainstMixedJwkSetSucceeds) {
  const jwt_internal::JwtMlDsaTestVector& mldsa44_vector =
      jwt_internal::CreateJwtMlDsa44TestVector();
  std::string mldsa44_pub_b64 =
      absl::WebSafeBase64Escape(mldsa44_vector.public_key_bytes);

  std::string mixed_jwk_set = absl::StrCat(
      R"({"keys":[)"
      R"({"kty":"RSA","n":"vmUOa62TYrxj7N8rZVAzoEdSnmsRQaNWBMAdB8adGa8n4ycGiYWoGv0uZWc8vH2jn6l3Pa_72bb2IHf3-KD2UaTwLk1x3yShXybEoS5ZF9bemzrn2ohNixGoN7Ofj7wPb61Z-F1Nv53nq308z-RI1WeyIH-9HjuIcuUxaWY0VevsXzCehMJP5g7kVzyl55bYcRi28didkVazrzVgNG35yNNMEL32oW1Vfvvp7hfQHtxSwkFOPzJgzIPHbJFbxALGrrgXHsoq7UtDQdS9vvoEp4_JzQhCtnCEKahgkTwOWyT96OlRGYiPJSFHWTujy1Qnd6OKc8LGEspAX4oD6Zl-YQ","e":"AQAB","use":"sig","alg":"RS256","key_ops":["verify"],"kid":"TCGiGw"},)"
      R"({"kty":"EC","crv":"P-256","x":"wO6uIxh8SkKOO8VjZXNRTteRcwCPE4_4JElKyaa0fcQ","y":"7oRiYhnmkP6nqrdXWgtsWUWq5uFRLJkhyVFiWPRB278","use":"sig","alg":"ES256","key_ops":["verify"],"kid":"EhuduQ"},)"
      R"({"kty":"AKP","alg":"ML-DSA-44","use":"sig","key_ops":["verify"],"kid":"mldsa44-kid-1","pub":")",
      mldsa44_pub_b64, R"("}]})");

  absl::StatusOr<std::unique_ptr<KeysetHandle>> mixed_public_handle =
      JwkSetToPublicKeysetHandle(mixed_jwk_set);
  ASSERT_THAT(mixed_public_handle, IsOk());

  absl::StatusOr<std::unique_ptr<JwtPublicKeyVerify>> verify =
      (*mixed_public_handle)
          ->GetPrimitive<JwtPublicKeyVerify>(ConfigJwtSignature2026());
  ASSERT_THAT(verify, IsOk());

  absl::StatusOr<RawJwt> raw_jwt =
      RawJwtBuilder().SetIssuer("mixed-issuer").WithoutExpiration().Build();
  ASSERT_THAT(raw_jwt, IsOk());
  absl::StatusOr<JwtValidator> validator = JwtValidatorBuilder()
                                               .ExpectIssuer("mixed-issuer")
                                               .AllowMissingExpiration()
                                               .Build();
  ASSERT_THAT(validator, IsOk());

  // 1. Verify RS256 and ES256 tokens against the mixed keyset.
  for (absl::string_view classical_private_key :
       {kRs256PrivateKey, kEs256PrivateKey}) {
    absl::StatusOr<std::unique_ptr<KeysetReader>> reader =
        JsonKeysetReader::New(classical_private_key);
    ASSERT_THAT(reader, IsOk());
    absl::StatusOr<std::unique_ptr<KeysetHandle>> private_handle =
        CleartextKeysetHandle::Read(std::move(*reader),
                                  InsecureSecretKeyAccess::Get());
    ASSERT_THAT(private_handle, IsOk());
    absl::StatusOr<std::unique_ptr<JwtPublicKeySign>> sign =
        (*private_handle)
            ->GetPrimitive<JwtPublicKeySign>(ConfigJwtSignature2026());
    ASSERT_THAT(sign, IsOk());
    absl::StatusOr<std::string> token = (*sign)->SignAndEncode(*raw_jwt);
    ASSERT_THAT(token, IsOk());
    EXPECT_THAT((*verify)->VerifyAndDecode(*token, *validator), IsOk());
  }

  // 2. Verify ML-DSA-44 token against the mixed keyset.
  absl::StatusOr<KeysetHandle> mldsa_private = CreateMlDsaPrivateKeysetHandle(
      JwtMlDsaParameters::Algorithm::kMlDsa44,
      JwtMlDsaParameters::KidStrategy::kCustom, /*key_id=*/7, "mldsa44-kid-1");
  ASSERT_THAT(mldsa_private, IsOk());
  absl::StatusOr<std::unique_ptr<JwtPublicKeySign>> mldsa_sign =
      mldsa_private->GetPrimitive<JwtPublicKeySign>(ConfigJwtSignature2026());
  ASSERT_THAT(mldsa_sign, IsOk());
  absl::StatusOr<std::string> mldsa_token =
      (*mldsa_sign)->SignAndEncode(*raw_jwt);
  ASSERT_THAT(mldsa_token, IsOk());
  EXPECT_THAT((*verify)->VerifyAndDecode(*mldsa_token, *validator), IsOk());

  // 3. Verify a token signed with a freshly generated (different) ML-DSA-44 key
  // fails verification.
  absl::StatusOr<JwtMlDsaParameters> other_params = JwtMlDsaParameters::Create(
      JwtMlDsaParameters::KidStrategy::kIgnored,
      JwtMlDsaParameters::Algorithm::kMlDsa44);
  ASSERT_THAT(other_params, IsOk());
  absl::StatusOr<std::unique_ptr<KeysetHandle>> other_private =
      KeysetHandle::GenerateNewFromParameters(*other_params,
                                              KeyGenConfigJwtSignature2026());
  ASSERT_THAT(other_private, IsOk());
  absl::StatusOr<std::unique_ptr<JwtPublicKeySign>> other_sign =
      (*other_private)
          ->GetPrimitive<JwtPublicKeySign>(ConfigJwtSignature2026());
  ASSERT_THAT(other_sign, IsOk());
  absl::StatusOr<std::string> other_token =
      (*other_sign)->SignAndEncode(*raw_jwt);
  ASSERT_THAT(other_token, IsOk());
  EXPECT_THAT((*verify)->VerifyAndDecode(*other_token, *validator),
              Not(IsOk()));

  // 4. Exporting the mixed KeysetHandle round-trips all 3 keys identically.
  absl::StatusOr<std::string> re_exported =
      JwkSetFromPublicKeysetHandle(**mixed_public_handle);
  ASSERT_THAT(re_exported, IsOk());
  absl::StatusOr<Struct> output_struct =
      jwt_internal::JsonStringToProtoStruct(*re_exported);
  ASSERT_THAT(output_struct, IsOk());
  absl::StatusOr<Struct> expected_struct =
      jwt_internal::JsonStringToProtoStruct(mixed_jwk_set);
  ASSERT_THAT(expected_struct, IsOk());
  std::string differences;
  MessageDifferencer message_differencer;
  message_differencer.ReportDifferencesToString(&differences);
  EXPECT_TRUE(message_differencer.Compare(*output_struct, *expected_struct))
      << differences;
}

TEST(JwkSetMlDsaValidationTest,
     MlDsa44CorrectlySetsProtoFieldsAndWithoutOptionalsSucceeds) {
  const jwt_internal::JwtMlDsaTestVector& vector =
      jwt_internal::CreateJwtMlDsa44TestVector();
  std::string pub_b64 = absl::WebSafeBase64Escape(vector.public_key_bytes);

  std::string minimal_jwk = absl::StrCat(
      R"({"keys":[{"kty":"AKP","alg":"ML-DSA-44","pub":")", pub_b64, R"("}]})");
  EXPECT_THAT(JwkSetToPublicKeysetHandle(minimal_jwk), IsOk());

  std::string with_kid_jwk =
      MakeMlDsaJwkSet("ML-DSA-44", pub_b64, "DfpE4Q-mldsa");
  absl::StatusOr<std::unique_ptr<KeysetHandle>> public_handle =
      JwkSetToPublicKeysetHandle(with_kid_jwk);
  ASSERT_THAT(public_handle, IsOk());
  absl::StatusOr<google::crypto::tink::Keyset> keyset =
      CleartextKeysetHandle::GetKeysetOrError(**public_handle,
                                              InsecureSecretKeyAccess::Get());
  ASSERT_THAT(keyset, IsOk());
  ASSERT_THAT(keyset->key_size(), Eq(1));
  EXPECT_THAT(keyset->key(0).output_prefix_type(),
              Eq(google::crypto::tink::OutputPrefixType::RAW));
  EXPECT_THAT(keyset->key(0).key_data().type_url(),
              Eq("type.googleapis.com/google.crypto.tink.JwtMlDsaPublicKey"));
  google::crypto::tink::JwtMlDsaPublicKey proto_key;
  ASSERT_TRUE(proto_key.ParseFromString(keyset->key(0).key_data().value()));
  EXPECT_THAT(proto_key.algorithm(),
              Eq(google::crypto::tink::JwtMlDsaAlgorithm::ML_DSA44));
  EXPECT_THAT(proto_key.key_value(), Eq(vector.public_key_bytes));
  EXPECT_THAT(proto_key.custom_kid().value(), Eq("DfpE4Q-mldsa"));
}

TEST(JwkSetMlDsaValidationTest, InvalidMlDsaJwkInputsRejected) {
  const jwt_internal::JwtMlDsaTestVector& mldsa44 =
      jwt_internal::CreateJwtMlDsa44TestVector();
  std::string pub44_b64 = absl::WebSafeBase64Escape(mldsa44.public_key_bytes);
  std::string seed_b64 = absl::WebSafeBase64Escape(mldsa44.private_seed_bytes);

  // Missing kty.
  EXPECT_THAT(JwkSetToPublicKeysetHandle(absl::StrCat(
                  R"({"keys":[{"alg":"ML-DSA-44","pub":")", pub44_b64,
                  R"("}]})")),
              Not(IsOk()));

  // Wrong kty ("OKP" or "RSA").
  for (absl::string_view bad_kty : {"OKP", "RSA"}) {
    EXPECT_THAT(JwkSetToPublicKeysetHandle(absl::StrCat(
                    R"({"keys":[{"kty":")", bad_kty,
                    R"(","alg":"ML-DSA-44","pub":")", pub44_b64, R"("}]})")),
                Not(IsOk()))
        << bad_kty;
  }

  // Missing alg.
  EXPECT_THAT(JwkSetToPublicKeysetHandle(absl::StrCat(
                  R"({"keys":[{"kty":"AKP","pub":")", pub44_b64, R"("}]})")),
              Not(IsOk()));

  // Algs shorter than the 2-character prefix used to dispatch on key type.
  for (absl::string_view short_alg : {"", "M"}) {
    EXPECT_THAT(JwkSetToPublicKeysetHandle(
                    MakeMlDsaJwkSet(short_alg, pub44_b64))
                    .status(),
                StatusIs(absl::StatusCode::kInvalidArgument,
                         HasSubstr("invalid alg prefix")))
        << short_alg;
  }

  // Unsupported or non-JWT "ML"-prefixed algs (including ML-KEM and Composite
  // ML-DSA) are rejected.
  for (absl::string_view bad_ml_alg :
       {"ML", "ML-DSA-99", "ML-KEM-768", "MLDSA44-RSA2048-PSS-SHA256"}) {
    EXPECT_THAT(JwkSetToPublicKeysetHandle(
                    MakeMlDsaJwkSet(bad_ml_alg, pub44_b64))
                    .status(),
                StatusIs(absl::StatusCode::kInvalidArgument,
                         HasSubstr("invalid alg")))
        << bad_ml_alg;
  }

  // Missing or non-string pub, non-string kid, private key material ("priv"),
  // and invalid use / key_ops. Each case lists the JWK members that follow
  // "kty" and "alg".
  std::string pub_member = absl::StrCat(R"("pub":")", pub44_b64, R"(")");
  struct InvalidMembersCase {
    absl::string_view name;
    std::string members;
    absl::string_view expected_error;
  };
  const std::vector<InvalidMembersCase> invalid_members_cases = {
      {"MissingPub", R"("use":"sig")", "not found"},
      {"NumberPub", R"("pub":123)", "is not a string"},
      {"NullPub", R"("pub":null)", "is not a string"},
      {"NumberKid", absl::StrCat(R"("kid":123,)", pub_member),
       "is not a string"},
      {"NullKid", absl::StrCat(R"("kid":null,)", pub_member),
       "is not a string"},
      {"PrivateKey",
       absl::StrCat(pub_member, R"(,"priv":")", seed_b64, R"(")"),
       "private keys cannot be converted"},
      {"WrongUse", absl::StrCat(R"("use":"enc",)", pub_member),
       "unexpected value"},
      {"NumberUse", absl::StrCat(R"("use":123,)", pub_member),
       "is not a string"},
      {"StringKeyOps", absl::StrCat(R"("key_ops":"verify",)", pub_member),
       "key_ops is not a list"},
      {"NumberKeyOps", absl::StrCat(R"("key_ops":123,)", pub_member),
       "key_ops is not a list"},
      {"WrongKeyOps", absl::StrCat(R"("key_ops":["sign"],)", pub_member),
       "key_ops is not equal to"},
      {"MultipleKeyOps",
       absl::StrCat(R"("key_ops":["verify","sign"],)", pub_member),
       "key_ops size is not 1"},
      {"NumberKeyOpsItem", absl::StrCat(R"("key_ops":[123],)", pub_member),
       "key_ops item is not a string"},
  };
  for (const InvalidMembersCase& test_case : invalid_members_cases) {
    SCOPED_TRACE(test_case.name);
    EXPECT_THAT(JwkSetToPublicKeysetHandle(absl::StrCat(
                                               R"({"keys":[{"kty":"AKP",)",
                                               R"("alg":"ML-DSA-44",)",
                                               test_case.members, "}]}"))
                    .status(),
                StatusIs(absl::StatusCode::kInvalidArgument,
                         HasSubstr(test_case.expected_error)));
  }

  // Wrong decoded pub lengths (1311 bytes, 1313 bytes, and cross-parameter
  // mismatch: 1312-byte ML-DSA-44 key declared as ML-DSA-65 or ML-DSA-87).
  std::string short_pub =
      absl::WebSafeBase64Escape(mldsa44.public_key_bytes.substr(1));
  std::string long_pub = absl::WebSafeBase64Escape(
      absl::StrCat(std::string(1, '\0'), mldsa44.public_key_bytes));
  for (const auto& [alg, bad_pub] :
       std::vector<std::pair<absl::string_view, absl::string_view>>{
           {"ML-DSA-44", short_pub},
           {"ML-DSA-44", long_pub},
           {"ML-DSA-65", pub44_b64},
           {"ML-DSA-87", pub44_b64},
       }) {
    EXPECT_THAT(JwkSetToPublicKeysetHandle(MakeMlDsaJwkSet(alg, bad_pub))
                    .status(),
                StatusIs(absl::StatusCode::kInvalidArgument,
                         HasSubstr("invalid length of pub")))
        << alg;
  }

  // Non-canonical base64url is rejected per RFC 7515 §2 and RFC 4648 §3.5:
  // padding ('=' or '.'), embedded whitespace, standard base64 '+' / '/', and
  // non-zero trailing pad bits.
  std::string raw_with_url_chars(1312, '\xfb');
  raw_with_url_chars[1] = '\xff';
  std::string url_b64 = absl::WebSafeBase64Escape(raw_with_url_chars);
  ASSERT_NE(url_b64.find('-'), std::string::npos);
  ASSERT_NE(url_b64.find('_'), std::string::npos);
  // 1312 bytes leave one trailing byte, so the last of the 1750 characters
  // carries 2 data bits and 4 zero pad bits: 0b110000 is 'w'.
  ASSERT_THAT(url_b64.size(), Eq(1750));
  ASSERT_THAT(url_b64.back(), Eq('w'));
  ASSERT_THAT(JwkSetToPublicKeysetHandle(MakeMlDsaJwkSet("ML-DSA-44", url_b64)),
              IsOk());

  std::string plus_b64 = url_b64;
  plus_b64[plus_b64.find('-')] = '+';
  std::string slash_b64 = url_b64;
  slash_b64[slash_b64.find('_')] = '/';
  std::string space_b64 = url_b64;
  space_b64.insert(10, " ");
  // "\\n" is a JSON escape that decodes to a newline inside the pub string.
  std::string newline_b64 = url_b64;
  newline_b64.insert(10, "\\n");
  std::string non_zero_pad_b64 = url_b64;
  non_zero_pad_b64.back() = 'x';  // 0b110001: lowest pad bit set.
  for (const auto& [name, bad_pub] :
       std::vector<std::pair<absl::string_view, std::string>>{
           {"EqualsPadding", absl::StrCat(url_b64, "==")},
           {"DotPadding", absl::StrCat(url_b64, "..")},
           {"EmbeddedSpace", space_b64},
           {"EmbeddedNewline", newline_b64},
           {"PlusCharacter", plus_b64},
           {"SlashCharacter", slash_b64},
           {"NonZeroPadBits", non_zero_pad_b64},
       }) {
    EXPECT_THAT(JwkSetToPublicKeysetHandle(
                    MakeMlDsaJwkSet("ML-DSA-44", bad_pub))
                    .status(),
                StatusIs(absl::StatusCode::kInvalidArgument,
                         HasSubstr("failed to decode pub")))
        << name;
  }
}

absl::StatusOr<KeysetHandle> MlDsaPublicKeyProtoToKeyset(
    absl::string_view serialized_public_key_proto,
    google::crypto::tink::OutputPrefixType output_prefix_type) {
  google::crypto::tink::Keyset keyset;
  keyset.set_primary_key_id(101);
  google::crypto::tink::Keyset::Key* key = keyset.add_key();
  key->set_key_id(101);
  key->set_status(google::crypto::tink::KeyStatusType::ENABLED);
  key->set_output_prefix_type(output_prefix_type);
  key->mutable_key_data()->set_type_url(
      "type.googleapis.com/google.crypto.tink.JwtMlDsaPublicKey");
  key->mutable_key_data()->set_value(serialized_public_key_proto);
  key->mutable_key_data()->set_key_material_type(
      google::crypto::tink::KeyData::ASYMMETRIC_PUBLIC);
  return ParseKeysetWithoutSecretFromProtoKeysetFormat(
      keyset.SerializeAsString());
}

TEST(JwkSetMlDsaExportValidationTest,
     MlDsaPublicKeyToKeyStructRejectsInvalidExportKeysets) {
  // Temporarily clear MutableSerializationRegistry so parsing the keyset falls
  // back to LegacyProtoKey and JwkSetFromPublicKeysetHandle directly exercises
  // MlDsaPublicKeyToKeyStruct's defensive validation branches.
  internal::MutableSerializationRegistry::GlobalInstance().Reset();
  absl::Cleanup restore_registry = [] {
    ASSERT_THAT(JwtSignatureRegister(), IsOk());
    ASSERT_THAT(RegisterJwtMlDsaProtoSerialization(), IsOk());
  };

  const jwt_internal::JwtMlDsaTestVector& mldsa44 =
      jwt_internal::CreateJwtMlDsa44TestVector();
  auto serialize_proto =
      [](uint32_t version, google::crypto::tink::JwtMlDsaAlgorithm algorithm,
         absl::string_view key_value,
         std::optional<absl::string_view> custom_kid = std::nullopt) {
        google::crypto::tink::JwtMlDsaPublicKey proto;
        proto.set_version(version);
        proto.set_algorithm(algorithm);
        proto.set_key_value(key_value);
        if (custom_kid.has_value()) {
          proto.mutable_custom_kid()->set_value(*custom_kid);
        }
        return proto.SerializeAsString();
      };

  struct InvalidExportCase {
    absl::string_view name;
    std::string serialized_proto;
    google::crypto::tink::OutputPrefixType output_prefix_type;
    absl::string_view expected_error;
  };
  const std::vector<InvalidExportCase> cases = {
      {"UnparseableProto", "not_a_valid_proto_\xff\xff",
       google::crypto::tink::OutputPrefixType::RAW,
       "parse JwtMlDsaPublicKey failed"},
      {"UnsupportedVersion",
       serialize_proto(1, google::crypto::tink::JwtMlDsaAlgorithm::ML_DSA44,
                       mldsa44.public_key_bytes),
       google::crypto::tink::OutputPrefixType::RAW,
       "only version 0 is supported"},
      {"UnknownAlgorithm",
       serialize_proto(0,
                       google::crypto::tink::JwtMlDsaAlgorithm::ML_DSA_UNKNOWN,
                       mldsa44.public_key_bytes),
       google::crypto::tink::OutputPrefixType::RAW,
       "unknown JwtMlDsaAlgorithm"},
      {"TruncatedKeyBytes",
       serialize_proto(0, google::crypto::tink::JwtMlDsaAlgorithm::ML_DSA44,
                       mldsa44.public_key_bytes.substr(1)),
       google::crypto::tink::OutputPrefixType::RAW,
       "invalid JwtMlDsaPublicKey size"},
      {"CrossAlgorithmKeySizeMismatch",
       serialize_proto(0, google::crypto::tink::JwtMlDsaAlgorithm::ML_DSA65,
                       mldsa44.public_key_bytes),
       google::crypto::tink::OutputPrefixType::RAW,
       "invalid JwtMlDsaPublicKey size"},
      {"TinkPrefixWithCustomKid",
       serialize_proto(0, google::crypto::tink::JwtMlDsaAlgorithm::ML_DSA44,
                       mldsa44.public_key_bytes, "forbidden-kid"),
       google::crypto::tink::OutputPrefixType::TINK,
       "TINK keys are not allowed to have a custom_kid"},
  };

  for (const InvalidExportCase& test_case : cases) {
    SCOPED_TRACE(test_case.name);
    absl::StatusOr<KeysetHandle> handle = MlDsaPublicKeyProtoToKeyset(
        test_case.serialized_proto, test_case.output_prefix_type);
    ASSERT_THAT(handle, IsOk());
    EXPECT_THAT(
        JwkSetFromPublicKeysetHandle(*handle).status(),
        StatusIs(absl::StatusCode::kInvalidArgument,
                 HasSubstr(test_case.expected_error)));
  }
}

}  // namespace
}  // namespace tink
}  // namespace crypto
