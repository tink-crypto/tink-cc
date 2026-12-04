tink_module(jwt)

add_subdirectory(internal)
add_subdirectory(subtle)

tink_cc_library(
  NAME raw_jwt
  SRCS
    raw_jwt.cc
    raw_jwt.h
  DEPS
    protobuf::libprotobuf
    absl::status
    absl::statusor
    absl::strings
    absl::time
    absl::optional
    tink::jwt::internal::json_util
)

tink_cc_library(
  NAME jwt_validator
  SRCS
    jwt_validator.cc
    jwt_validator.h
  DEPS
    tink::jwt::raw_jwt
    absl::algorithm_container
    absl::status
    absl::statusor
    absl::strings
    absl::time
    absl::optional
)

tink_cc_library(
  NAME verified_jwt
  SRCS
    verified_jwt.cc
    verified_jwt.h
  DEPS
    tink::jwt::raw_jwt
    absl::statusor
    absl::strings
    absl::time
)

tink_cc_library(
  NAME jwt_mac
  SRCS
    jwt_mac.h
  DEPS
    tink::jwt::jwt_validator
    tink::jwt::raw_jwt
    tink::jwt::verified_jwt
    absl::statusor
    absl::strings
    tink::core::rtti
)

tink_cc_library(
  NAME jwt_public_key_sign
  SRCS
    jwt_public_key_sign.h
  DEPS
    tink::jwt::raw_jwt
    absl::statusor
    tink::core::rtti
)

tink_cc_library(
  NAME jwt_public_key_verify
  SRCS
    jwt_public_key_verify.h
  DEPS
    tink::jwt::jwt_validator
    tink::jwt::verified_jwt
    absl::statusor
    absl::strings
    tink::core::rtti
)

tink_cc_library(
  NAME jwk_set_converter
  SRCS
    jwk_set_converter.cc
    jwk_set_converter.h
  DEPS
    protobuf::libprotobuf
    absl::absl_check
    absl::memory
    absl::status
    absl::statusor
    absl::strings
    absl::optional
    tink::internal::boringssl
    tink::core::binary_keyset_writer
    tink::core::keyset_handle
    tink::internal::ec_util
    tink::internal::ssl_unique_ptr
    tink::jwt::internal::json_util
    tink::jwt::internal::jwt_format
    tink::subtle::common_enums
    tink::util::keyset_util
    tink::proto::jwt_ecdsa_cc_proto
    tink::proto::jwt_ml_dsa_cc_proto
    tink::proto::jwt_rsa_ssa_pkcs1_cc_proto
    tink::proto::jwt_rsa_ssa_pss_cc_proto
    tink::proto::tink_cc_proto
)

tink_cc_library(
  NAME jwt_mac_config
  SRCS
    jwt_mac_config.cc
    jwt_mac_config.h
  DEPS
    tink::jwt::jwt_hmac_proto_serialization
    absl::memory
    absl::status
    tink::core::registry
    tink::config::tink_fips
    tink::jwt::internal::jwt_hmac_key_manager
    tink::jwt::internal::jwt_mac_wrapper
    tink::proto::config_cc_proto
)

tink_cc_library(
  NAME jwt_signature_config
  SRCS
    jwt_signature_config.cc
    jwt_signature_config.h
  DEPS
    tink::jwt::jwt_ecdsa_proto_serialization
    tink::jwt::jwt_rsa_ssa_pkcs1_proto_serialization
    tink::jwt::jwt_rsa_ssa_pss_proto_serialization
    absl::memory
    absl::status
    tink::core::registry
    tink::config::tink_fips
    tink::jwt::internal::jwt_ecdsa_sign_key_manager
    tink::jwt::internal::jwt_ecdsa_verify_key_manager
    tink::jwt::internal::jwt_public_key_sign_wrapper
    tink::jwt::internal::jwt_public_key_verify_wrapper
    tink::jwt::internal::jwt_rsa_ssa_pkcs1_sign_key_manager
    tink::jwt::internal::jwt_rsa_ssa_pkcs1_verify_key_manager
    tink::jwt::internal::jwt_rsa_ssa_pss_sign_key_manager
    tink::jwt::internal::jwt_rsa_ssa_pss_verify_key_manager
    tink::proto::config_cc_proto
)

tink_cc_library(
  NAME jwt_key_templates
  SRCS
    jwt_key_templates.cc
    jwt_key_templates.h
  DEPS
    absl::absl_check
    absl::statusor
    tink::internal::boringssl
    tink::internal::bn_util
    tink::internal::ssl_unique_ptr
    tink::proto::common_cc_proto
    tink::proto::jwt_ecdsa_cc_proto
    tink::proto::jwt_hmac_cc_proto
    tink::proto::jwt_rsa_ssa_pkcs1_cc_proto
    tink::proto::jwt_rsa_ssa_pss_cc_proto
    tink::proto::tink_cc_proto
)

tink_cc_library(
  NAME jwt_mac_parameters
  SRCS
    jwt_mac_parameters.h
  DEPS
    tink::core::parameters
    tink::core::rtti
)

tink_cc_library(
  NAME jwt_mac_key
  SRCS
    jwt_mac_key.h
  DEPS
    tink::jwt::jwt_mac_parameters
    absl::optional
    tink::core::key
    tink::core::rtti
)

tink_cc_library(
  NAME jwt_hmac_parameters
  SRCS
    jwt_hmac_parameters.cc
    jwt_hmac_parameters.h
  DEPS
    tink::jwt::jwt_mac_parameters
    absl::status
    absl::statusor
    absl::strings
    tink::core::parameters
    tink::core::rtti
)

tink_cc_library(
  NAME jwt_hmac_key
  SRCS
    jwt_hmac_key.cc
    jwt_hmac_key.h
  DEPS
    tink::jwt::jwt_hmac_parameters
    tink::jwt::jwt_mac_key
    absl::status
    absl::statusor
    absl::strings
    absl::string_view
    absl::optional
    tink::core::key
    tink::core::partial_key_access_token
    tink::core::restricted_data
    tink::core::rtti
    tink::internal::endian
)

tink_cc_library(
  NAME jwt_hmac_proto_serialization
  SRCS
    jwt_hmac_proto_serialization.h
  DEPS
    absl::status
    tink::internal::mutable_serialization_registry
    tink::jwt::internal::jwt_hmac_proto_serialization_impl
)

tink_cc_library(
  NAME jwt_signature_parameters
  SRCS
    jwt_signature_parameters.h
  DEPS
    tink::core::parameters
    tink::core::rtti
)

tink_cc_library(
  NAME jwt_signature_public_key
  SRCS
    jwt_signature_public_key.h
  DEPS
    tink::jwt::jwt_signature_parameters
    absl::optional
    tink::core::key
    tink::core::rtti
)

tink_cc_library(
  NAME jwt_signature_private_key
  SRCS
    jwt_signature_private_key.h
  DEPS
    tink::jwt::jwt_signature_parameters
    tink::jwt::jwt_signature_public_key
    absl::optional
    tink::core::key
    tink::core::private_key
    tink::core::rtti
)

tink_cc_library(
  NAME jwt_ecdsa_parameters
  SRCS
    jwt_ecdsa_parameters.cc
    jwt_ecdsa_parameters.h
  DEPS
    tink::jwt::jwt_signature_parameters
    absl::status
    absl::statusor
    tink::core::parameters
    tink::core::rtti
)

tink_cc_library(
  NAME jwt_ecdsa_public_key
  SRCS
    jwt_ecdsa_public_key.cc
    jwt_ecdsa_public_key.h
  DEPS
    tink::jwt::jwt_ecdsa_parameters
    tink::jwt::jwt_signature_public_key
    absl::core_headers
    absl::status
    absl::status_macros
    absl::statusor
    absl::strings
    absl::string_view
    absl::optional
    tink::core::ec_point
    tink::core::key
    tink::core::partial_key_access_token
    tink::core::rtti
    tink::internal::endian
    tink::signature::ecdsa_parameters
    tink::signature::ecdsa_public_key
)

tink_cc_library(
  NAME jwt_ecdsa_private_key
  SRCS
    jwt_ecdsa_private_key.cc
    jwt_ecdsa_private_key.h
  DEPS
    tink::jwt::jwt_ecdsa_public_key
    tink::jwt::jwt_signature_private_key
    absl::core_headers
    absl::status_macros
    absl::statusor
    absl::synchronization
    absl::optional
    tink::core::key
    tink::core::partial_key_access_token
    tink::core::restricted_data
    tink::core::rtti
    tink::signature::ecdsa_private_key
)

tink_cc_library(
  NAME jwt_ecdsa_proto_serialization
  SRCS
    jwt_ecdsa_proto_serialization.h
  DEPS
    absl::status
    tink::internal::mutable_serialization_registry
    tink::jwt::internal::jwt_ecdsa_proto_serialization_impl
)

tink_cc_library(
  NAME jwt_rsa_ssa_pkcs1_parameters
  SRCS
    jwt_rsa_ssa_pkcs1_parameters.cc
    jwt_rsa_ssa_pkcs1_parameters.h
  DEPS
    tink::jwt::jwt_signature_parameters
    absl::flat_hash_set
    absl::status
    absl::statusor
    absl::strings
    absl::string_view
    absl::optional
    tink::core::big_integer
    tink::core::parameters
    tink::core::rtti
    tink::internal::rsa_util
)

tink_cc_library(
  NAME jwt_rsa_ssa_pkcs1_public_key
  SRCS
    jwt_rsa_ssa_pkcs1_public_key.cc
    jwt_rsa_ssa_pkcs1_public_key.h
  DEPS
    tink::jwt::jwt_rsa_ssa_pkcs1_parameters
    tink::jwt::jwt_signature_public_key
    absl::core_headers
    absl::status
    absl::status_macros
    absl::statusor
    absl::strings
    absl::string_view
    absl::optional
    tink::core::big_integer
    tink::core::key
    tink::core::partial_key_access_token
    tink::core::rtti
    tink::internal::endian
    tink::signature::rsa_ssa_pkcs1_parameters
    tink::signature::rsa_ssa_pkcs1_public_key
)

tink_cc_library(
  NAME jwt_rsa_ssa_pkcs1_private_key
  SRCS
    jwt_rsa_ssa_pkcs1_private_key.cc
    jwt_rsa_ssa_pkcs1_private_key.h
  DEPS
    tink::jwt::jwt_rsa_ssa_pkcs1_public_key
    tink::jwt::jwt_signature_private_key
    absl::core_headers
    absl::status
    absl::status_macros
    absl::statusor
    absl::synchronization
    absl::optional
    tink::core::key
    tink::core::partial_key_access_token
    tink::core::restricted_data
    tink::core::rtti
    tink::signature::rsa_ssa_pkcs1_private_key
)

tink_cc_library(
  NAME jwt_rsa_ssa_pkcs1_proto_serialization
  SRCS
    jwt_rsa_ssa_pkcs1_proto_serialization.h
  DEPS
    absl::status
    tink::internal::mutable_serialization_registry
    tink::jwt::internal::jwt_rsa_ssa_pkcs1_proto_serialization_impl
)

tink_cc_library(
  NAME jwt_rsa_ssa_pss_parameters
  SRCS
    jwt_rsa_ssa_pss_parameters.cc
    jwt_rsa_ssa_pss_parameters.h
  DEPS
    tink::jwt::jwt_signature_parameters
    absl::flat_hash_set
    absl::status
    absl::statusor
    absl::strings
    absl::string_view
    absl::optional
    tink::core::big_integer
    tink::core::parameters
    tink::core::rtti
    tink::internal::rsa_util
)

tink_cc_library(
  NAME jwt_rsa_ssa_pss_public_key
  SRCS
    jwt_rsa_ssa_pss_public_key.cc
    jwt_rsa_ssa_pss_public_key.h
  DEPS
    tink::jwt::jwt_rsa_ssa_pss_parameters
    tink::jwt::jwt_signature_public_key
    absl::core_headers
    absl::status
    absl::status_macros
    absl::statusor
    absl::strings
    absl::string_view
    absl::optional
    tink::core::big_integer
    tink::core::key
    tink::core::partial_key_access_token
    tink::core::rtti
    tink::internal::endian
    tink::signature::rsa_ssa_pss_parameters
    tink::signature::rsa_ssa_pss_public_key
)

tink_cc_library(
  NAME jwt_rsa_ssa_pss_private_key
  SRCS
    jwt_rsa_ssa_pss_private_key.cc
    jwt_rsa_ssa_pss_private_key.h
  DEPS
    tink::jwt::jwt_rsa_ssa_pss_public_key
    tink::jwt::jwt_signature_private_key
    absl::core_headers
    absl::status
    absl::status_macros
    absl::statusor
    absl::synchronization
    absl::optional
    tink::core::key
    tink::core::partial_key_access_token
    tink::core::restricted_data
    tink::core::rtti
    tink::signature::rsa_ssa_pss_private_key
)

tink_cc_library(
  NAME jwt_rsa_ssa_pss_proto_serialization
  SRCS
    jwt_rsa_ssa_pss_proto_serialization.h
  DEPS
    absl::status
    tink::internal::mutable_serialization_registry
    tink::jwt::internal::jwt_rsa_ssa_pss_proto_serialization_impl
)

tink_cc_library(
  NAME jwt_mac_config_v0
  SRCS
    jwt_mac_config_v0.h
  DEPS
    tink::jwt::jwt_mac_config_2026
    absl::core_headers
    tink::core::configuration
)

tink_cc_library(
  NAME jwt_mac_key_gen_config_v0
  SRCS
    jwt_mac_key_gen_config_v0.h
  DEPS
    tink::jwt::jwt_mac_key_gen_config_2026
    absl::core_headers
    tink::core::key_gen_configuration
)

tink_cc_library(
  NAME jwt_signature_config_v0
  SRCS
    jwt_signature_config_v0.h
  DEPS
    tink::jwt::jwt_signature_config_2026
    absl::core_headers
    tink::core::configuration
)

tink_cc_library(
  NAME jwt_signature_key_gen_config_v0
  SRCS
    jwt_signature_key_gen_config_v0.h
  DEPS
    tink::jwt::jwt_signature_key_gen_config_2026
    absl::core_headers
    tink::core::key_gen_configuration
)

# tests

tink_cc_test(
  NAME raw_jwt_test
  SRCS
    raw_jwt_test.cc
  DEPS
    tink::jwt::raw_jwt
    GTest::gmock
    absl::status_matchers
    absl::statusor
    absl::time
    tink::util::test_matchers
)

tink_cc_test(
  NAME verified_jwt_test
  SRCS
    verified_jwt_test.cc
  DEPS
    tink::jwt::jwt_validator
    tink::jwt::raw_jwt
    tink::jwt::verified_jwt
    GTest::gmock
    absl::status
    absl::status_matchers
    absl::statusor
    absl::strings
    absl::time
    absl::optional
    tink::core::mac
    tink::jwt::internal::jwt_mac_impl
    tink::jwt::internal::jwt_mac_internal
    tink::subtle::hmac_boringssl
    tink::util::enums
    tink::util::secret_data
    tink::util::test_matchers
    tink::proto::common_cc_proto
)

tink_cc_test(
  NAME jwt_validator_test
  SRCS
    jwt_validator_test.cc
  DEPS
    tink::jwt::jwt_validator
    tink::jwt::raw_jwt
    GTest::gmock
    absl::status_matchers
    absl::statusor
    absl::time
    tink::util::test_matchers
)

tink_cc_test(
  NAME jwt_key_templates_test
  SRCS
    jwt_key_templates_test.cc
  DEPS
    tink::jwt::jwt_key_templates
    tink::jwt::jwt_mac
    tink::jwt::jwt_mac_config
    tink::jwt::jwt_public_key_sign
    tink::jwt::jwt_public_key_verify
    tink::jwt::jwt_signature_config
    tink::jwt::jwt_validator
    tink::jwt::raw_jwt
    tink::jwt::verified_jwt
    GTest::gmock
    absl::status_matchers
    absl::statusor
    tink::core::keyset_handle
    tink::config::global_registry
    tink::util::test_matchers
    tink::proto::tink_cc_proto
)

tink_cc_test(
  NAME jwk_set_converter_test
  SRCS
    jwk_set_converter_test.cc
  DEPS
    tink::jwt::jwk_set_converter
    tink::jwt::jwt_ml_dsa_parameters
    tink::jwt::jwt_ml_dsa_private_key
    tink::jwt::jwt_ml_dsa_proto_serialization
    tink::jwt::jwt_ml_dsa_public_key
    tink::jwt::jwt_public_key_sign
    tink::jwt::jwt_public_key_verify
    tink::jwt::jwt_signature_config
    tink::jwt::jwt_signature_config_2026
    tink::jwt::jwt_signature_key_gen_config_2026
    tink::jwt::jwt_validator
    tink::jwt::raw_jwt
    tink::jwt::verified_jwt
    protobuf::libprotobuf
    GTest::gmock
    absl::cleanup
    absl::status
    absl::status_matchers
    absl::statusor
    absl::strings
    tink::core::cleartext_keyset_handle
    tink::core::insecure_secret_key_access
    tink::core::key_status
    tink::core::keyset_handle
    tink::core::keyset_reader
    tink::core::partial_key_access
    tink::core::proto_keyset_format
    tink::core::restricted_data
    tink::config::global_registry
    tink::internal::mutable_serialization_registry
    tink::json::json_keyset_reader
    tink::jwt::internal::json_util
    tink::jwt::internal::testing::jwt_ml_dsa_test_vectors
    tink::util::test_matchers
    tink::proto::ecdsa_cc_proto
    tink::proto::jwt_ecdsa_cc_proto
    tink::proto::jwt_ml_dsa_cc_proto
    tink::proto::jwt_rsa_ssa_pkcs1_cc_proto
    tink::proto::tink_cc_proto
)

tink_cc_test(
  NAME jwt_signature_config_test
  SRCS
    jwt_signature_config_test.cc
  DEPS
    tink::jwt::jwt_ecdsa_parameters
    tink::jwt::jwt_ecdsa_private_key
    tink::jwt::jwt_ecdsa_public_key
    tink::jwt::jwt_key_templates
    tink::jwt::jwt_rsa_ssa_pkcs1_parameters
    tink::jwt::jwt_rsa_ssa_pkcs1_private_key
    tink::jwt::jwt_rsa_ssa_pkcs1_public_key
    tink::jwt::jwt_rsa_ssa_pss_parameters
    tink::jwt::jwt_rsa_ssa_pss_private_key
    tink::jwt::jwt_rsa_ssa_pss_public_key
    tink::jwt::jwt_signature_config
    GTest::gmock
    absl::absl_check
    absl::status
    absl::status_matchers
    absl::statusor
    absl::strings
    absl::string_view
    absl::optional
    tink::core::big_integer
    tink::core::ec_point
    tink::core::insecure_secret_key_access
    tink::core::keyset_handle
    tink::core::partial_key_access
    tink::core::registry
    tink::core::restricted_data
    tink::config::global_registry
    tink::internal::ec_util
    tink::internal::fips_utils
    tink::internal::mutable_serialization_registry
    tink::internal::proto_key_serialization
    tink::internal::proto_parameters_serialization
    tink::internal::tink_proto_structs
    tink::internal::testing::ec_test_vectors
    tink::subtle::common_enums
    tink::util::secret_data
    tink::proto::jwt_ecdsa_cc_proto
    tink::proto::jwt_rsa_ssa_pkcs1_cc_proto
    tink::proto::jwt_rsa_ssa_pss_cc_proto
)

tink_cc_test(
  NAME jwt_mac_config_test
  SRCS
    jwt_mac_config_test.cc
  DEPS
    tink::jwt::jwt_hmac_key
    tink::jwt::jwt_hmac_parameters
    tink::jwt::jwt_key_templates
    tink::jwt::jwt_mac_config
    GTest::gmock
    absl::status
    absl::status_matchers
    absl::statusor
    absl::optional
    tink::core::insecure_secret_key_access
    tink::core::key
    tink::core::keyset_handle
    tink::core::parameters
    tink::core::partial_key_access
    tink::core::registry
    tink::core::restricted_data
    tink::config::global_registry
    tink::internal::fips_utils
    tink::internal::mutable_serialization_registry
    tink::internal::proto_key_serialization
    tink::internal::proto_parameters_serialization
    tink::internal::serialization
    tink::internal::tink_proto_structs
    tink::subtle::random
    tink::util::test_matchers
    tink::proto::jwt_hmac_cc_proto
)

tink_cc_test(
  NAME jwt_hmac_parameters_test
  SRCS
    jwt_hmac_parameters_test.cc
  DEPS
    tink::jwt::jwt_ecdsa_parameters
    tink::jwt::jwt_hmac_parameters
    tink::jwt::jwt_mac_parameters
    GTest::gmock
    absl::status
    absl::status_matchers
    absl::statusor
    tink::core::parameters
    tink::core::rtti
)

tink_cc_test(
  NAME jwt_hmac_key_test
  SRCS
    jwt_hmac_key_test.cc
  DEPS
    tink::jwt::jwt_hmac_key
    tink::jwt::jwt_hmac_parameters
    tink::jwt::jwt_mac_key
    tink::jwt::jwt_ml_dsa_parameters
    tink::jwt::jwt_ml_dsa_public_key
    GTest::gmock
    absl::status
    absl::status_matchers
    absl::statusor
    absl::string_view
    tink::core::insecure_secret_key_access
    tink::core::key
    tink::core::partial_key_access
    tink::core::restricted_data
    tink::core::rtti
    tink::jwt::internal::testing::jwt_hmac_test_vectors
)

tink_cc_test(
  NAME jwt_hmac_proto_serialization_test
  SRCS
    jwt_hmac_proto_serialization_test.cc
  DEPS
    tink::jwt::jwt_hmac_key
    tink::jwt::jwt_hmac_parameters
    tink::jwt::jwt_hmac_proto_serialization
    GTest::gmock
    absl::status
    absl::status_matchers
    absl::statusor
    absl::string_view
    absl::optional
    tink::core::insecure_secret_key_access
    tink::core::key
    tink::core::parameters
    tink::core::partial_key_access
    tink::core::restricted_data
    tink::core::rtti
    tink::internal::mutable_serialization_registry
    tink::internal::proto_key_serialization
    tink::internal::proto_parameters_serialization
    tink::internal::serialization
    tink::internal::tink_proto_structs
    tink::subtle::random
    tink::proto::common_cc_proto
    tink::proto::jwt_hmac_cc_proto
)

tink_cc_test(
  NAME jwt_ecdsa_parameters_test
  SRCS
    jwt_ecdsa_parameters_test.cc
  DEPS
    tink::jwt::jwt_ecdsa_parameters
    tink::jwt::jwt_hmac_parameters
    tink::jwt::jwt_signature_parameters
    GTest::gmock
    absl::status
    absl::status_matchers
    absl::statusor
    tink::core::parameters
    tink::core::rtti
    tink::util::test_matchers
)

tink_cc_test(
  NAME jwt_ecdsa_public_key_test
  SRCS
    jwt_ecdsa_public_key_test.cc
  DEPS
    tink::jwt::jwt_ecdsa_parameters
    tink::jwt::jwt_ecdsa_public_key
    tink::jwt::jwt_hmac_key
    tink::jwt::jwt_hmac_parameters
    tink::jwt::jwt_signature_public_key
    GTest::gmock
    absl::status
    absl::status_matchers
    absl::statusor
    absl::string_view
    tink::core::big_integer
    tink::core::ec_point
    tink::core::key
    tink::core::partial_key_access
    tink::core::restricted_data
    tink::core::rtti
    tink::internal::ec_util
    tink::jwt::internal::testing::jwt_ecdsa_test_vectors
    tink::signature::ecdsa_parameters
    tink::signature::ecdsa_public_key
    tink::subtle::common_enums
    tink::util::test_util
)

tink_cc_test(
  NAME jwt_ecdsa_private_key_test
  SRCS
    jwt_ecdsa_private_key_test.cc
  DEPS
    tink::jwt::jwt_ecdsa_parameters
    tink::jwt::jwt_ecdsa_private_key
    tink::jwt::jwt_ecdsa_public_key
    tink::jwt::jwt_ml_dsa_private_key
    tink::jwt::jwt_signature_private_key
    GTest::gmock
    absl::status
    absl::status_matchers
    absl::statusor
    tink::core::big_integer
    tink::core::ec_point
    tink::core::insecure_secret_key_access
    tink::core::key
    tink::core::partial_key_access
    tink::core::private_key
    tink::core::restricted_data
    tink::core::rtti
    tink::jwt::internal::testing::jwt_ecdsa_test_vectors
    tink::signature::ecdsa_private_key
    tink::subtle::common_enums
    tink::util::test_util
)

tink_cc_test(
  NAME jwt_ecdsa_proto_serialization_test
  SRCS
    jwt_ecdsa_proto_serialization_test.cc
  DEPS
    tink::jwt::jwt_ecdsa_parameters
    tink::jwt::jwt_ecdsa_private_key
    tink::jwt::jwt_ecdsa_proto_serialization
    tink::jwt::jwt_ecdsa_public_key
    GTest::gmock
    absl::status
    absl::status_matchers
    absl::statusor
    absl::strings
    absl::string_view
    absl::optional
    tink::core::big_integer
    tink::core::ec_point
    tink::core::insecure_secret_key_access
    tink::core::key
    tink::core::parameters
    tink::core::partial_key_access
    tink::core::restricted_data
    tink::core::rtti
    tink::internal::ec_util
    tink::internal::mutable_serialization_registry
    tink::internal::proto_key_serialization
    tink::internal::proto_parameters_serialization
    tink::internal::serialization
    tink::internal::tink_proto_structs
    tink::internal::testing::ec_test_vectors
    tink::subtle::common_enums
    tink::util::secret_data
    tink::proto::common_cc_proto
    tink::proto::jwt_ecdsa_cc_proto
)

tink_cc_test(
  NAME jwt_rsa_ssa_pkcs1_parameters_test
  SRCS
    jwt_rsa_ssa_pkcs1_parameters_test.cc
  DEPS
    tink::jwt::jwt_hmac_parameters
    tink::jwt::jwt_rsa_ssa_pkcs1_parameters
    tink::jwt::jwt_signature_parameters
    GTest::gmock
    absl::status
    absl::status_matchers
    absl::statusor
    tink::internal::boringssl
    tink::core::big_integer
    tink::core::parameters
    tink::core::rtti
    tink::internal::bn_util
    tink::internal::ssl_unique_ptr
    tink::util::test_matchers
)

tink_cc_test(
  NAME jwt_rsa_ssa_pkcs1_public_key_test
  SRCS
    jwt_rsa_ssa_pkcs1_public_key_test.cc
  DEPS
    tink::jwt::jwt_hmac_key
    tink::jwt::jwt_hmac_parameters
    tink::jwt::jwt_rsa_ssa_pkcs1_parameters
    tink::jwt::jwt_rsa_ssa_pkcs1_public_key
    tink::jwt::jwt_signature_public_key
    GTest::gmock
    absl::no_destructor
    absl::flat_hash_map
    absl::absl_check
    absl::status
    absl::status_matchers
    absl::string_view
    tink::core::big_integer
    tink::core::key
    tink::core::partial_key_access
    tink::core::restricted_data
    tink::core::rtti
    tink::jwt::internal::testing::jwt_rsa_ssa_test_vectors
    tink::signature::rsa_ssa_pkcs1_parameters
    tink::signature::rsa_ssa_pkcs1_public_key
)

tink_cc_test(
  NAME jwt_rsa_ssa_pkcs1_private_key_test
  SRCS
    jwt_rsa_ssa_pkcs1_private_key_test.cc
  DEPS
    tink::jwt::jwt_ecdsa_private_key
    tink::jwt::jwt_rsa_ssa_pkcs1_parameters
    tink::jwt::jwt_rsa_ssa_pkcs1_private_key
    tink::jwt::jwt_rsa_ssa_pkcs1_public_key
    tink::jwt::jwt_signature_private_key
    GTest::gmock
    absl::no_destructor
    absl::flat_hash_map
    absl::absl_check
    absl::status
    absl::status_matchers
    absl::statusor
    absl::strings
    absl::string_view
    tink::internal::boringssl
    tink::core::big_integer
    tink::core::insecure_secret_key_access
    tink::core::key
    tink::core::partial_key_access
    tink::core::private_key
    tink::core::restricted_data
    tink::core::rtti
    tink::internal::bn_util
    tink::internal::ssl_unique_ptr
    tink::jwt::internal::testing::jwt_rsa_ssa_test_vectors
    tink::signature::rsa_ssa_pkcs1_private_key
    tink::util::test_util
)

tink_cc_test(
  NAME jwt_rsa_ssa_pkcs1_proto_serialization_test
  SRCS
    jwt_rsa_ssa_pkcs1_proto_serialization_test.cc
  DEPS
    tink::jwt::jwt_rsa_ssa_pkcs1_parameters
    tink::jwt::jwt_rsa_ssa_pkcs1_private_key
    tink::jwt::jwt_rsa_ssa_pkcs1_proto_serialization
    tink::jwt::jwt_rsa_ssa_pkcs1_public_key
    GTest::gmock
    absl::no_destructor
    absl::absl_log
    absl::status
    absl::status_matchers
    absl::statusor
    absl::string_view
    absl::optional
    tink::core::big_integer
    tink::core::insecure_secret_key_access
    tink::core::key
    tink::core::parameters
    tink::core::partial_key_access
    tink::core::restricted_data
    tink::core::rtti
    tink::internal::mutable_serialization_registry
    tink::internal::proto_key_serialization
    tink::internal::proto_parameters_serialization
    tink::internal::serialization
    tink::internal::tink_proto_structs
    tink::jwt::internal::testing::jwt_rsa_ssa_test_vectors
    tink::proto::common_cc_proto
    tink::proto::jwt_rsa_ssa_pkcs1_cc_proto
)

tink_cc_test(
  NAME jwt_rsa_ssa_pss_parameters_test
  SRCS
    jwt_rsa_ssa_pss_parameters_test.cc
  DEPS
    tink::jwt::jwt_hmac_parameters
    tink::jwt::jwt_rsa_ssa_pss_parameters
    tink::jwt::jwt_signature_parameters
    GTest::gmock
    absl::status
    absl::status_matchers
    absl::statusor
    tink::internal::boringssl
    tink::core::big_integer
    tink::core::parameters
    tink::core::rtti
    tink::internal::bn_util
    tink::internal::ssl_unique_ptr
    tink::util::test_matchers
)

tink_cc_test(
  NAME jwt_rsa_ssa_pss_public_key_test
  SRCS
    jwt_rsa_ssa_pss_public_key_test.cc
  DEPS
    tink::jwt::jwt_hmac_key
    tink::jwt::jwt_hmac_parameters
    tink::jwt::jwt_rsa_ssa_pss_parameters
    tink::jwt::jwt_rsa_ssa_pss_public_key
    tink::jwt::jwt_signature_public_key
    GTest::gmock
    absl::no_destructor
    absl::flat_hash_map
    absl::absl_check
    absl::status
    absl::status_matchers
    absl::string_view
    tink::core::big_integer
    tink::core::key
    tink::core::partial_key_access
    tink::core::restricted_data
    tink::core::rtti
    tink::jwt::internal::testing::jwt_rsa_ssa_test_vectors
    tink::signature::rsa_ssa_pss_parameters
    tink::signature::rsa_ssa_pss_public_key
)

tink_cc_test(
  NAME jwt_rsa_ssa_pss_private_key_test
  SRCS
    jwt_rsa_ssa_pss_private_key_test.cc
  DEPS
    tink::jwt::jwt_ecdsa_private_key
    tink::jwt::jwt_rsa_ssa_pss_parameters
    tink::jwt::jwt_rsa_ssa_pss_private_key
    tink::jwt::jwt_rsa_ssa_pss_public_key
    tink::jwt::jwt_signature_private_key
    GTest::gmock
    absl::no_destructor
    absl::flat_hash_map
    absl::absl_check
    absl::status
    absl::status_matchers
    absl::statusor
    absl::strings
    absl::string_view
    tink::internal::boringssl
    tink::core::big_integer
    tink::core::insecure_secret_key_access
    tink::core::key
    tink::core::partial_key_access
    tink::core::private_key
    tink::core::restricted_data
    tink::core::rtti
    tink::internal::bn_util
    tink::internal::ssl_unique_ptr
    tink::jwt::internal::testing::jwt_rsa_ssa_test_vectors
    tink::signature::rsa_ssa_pss_private_key
    tink::util::test_util
)

tink_cc_test(
  NAME jwt_rsa_ssa_pss_proto_serialization_test
  SRCS
    jwt_rsa_ssa_pss_proto_serialization_test.cc
  DEPS
    tink::jwt::jwt_rsa_ssa_pss_parameters
    tink::jwt::jwt_rsa_ssa_pss_private_key
    tink::jwt::jwt_rsa_ssa_pss_proto_serialization
    tink::jwt::jwt_rsa_ssa_pss_public_key
    GTest::gmock
    absl::no_destructor
    absl::absl_log
    absl::status
    absl::status_matchers
    absl::statusor
    absl::string_view
    absl::optional
    tink::core::big_integer
    tink::core::insecure_secret_key_access
    tink::core::key
    tink::core::parameters
    tink::core::partial_key_access
    tink::core::restricted_data
    tink::core::rtti
    tink::internal::mutable_serialization_registry
    tink::internal::proto_key_serialization
    tink::internal::proto_parameters_serialization
    tink::internal::serialization
    tink::internal::tink_proto_structs
    tink::jwt::internal::testing::jwt_rsa_ssa_test_vectors
    tink::proto::common_cc_proto
    tink::proto::jwt_rsa_ssa_pss_cc_proto
)

tink_cc_library(
  NAME jwt_ml_dsa_parameters
  SRCS
    jwt_ml_dsa_parameters.cc
    jwt_ml_dsa_parameters.h
  DEPS
    tink::jwt::jwt_signature_parameters
    absl::status
    absl::statusor
    tink::core::parameters
    tink::core::rtti
)

tink_cc_test(
  NAME jwt_ml_dsa_parameters_test
  SRCS
    jwt_ml_dsa_parameters_test.cc
  DEPS
    tink::jwt::jwt_hmac_parameters
    tink::jwt::jwt_ml_dsa_parameters
    tink::jwt::jwt_signature_parameters
    GTest::gmock
    absl::status
    absl::status_matchers
    absl::statusor
    tink::core::parameters
    tink::core::rtti
)

tink_cc_library(
  NAME jwt_ml_dsa_public_key
  SRCS
    jwt_ml_dsa_public_key.cc
    jwt_ml_dsa_public_key.h
  DEPS
    tink::jwt::jwt_ml_dsa_parameters
    tink::jwt::jwt_signature_public_key
    absl::core_headers
    absl::status
    absl::status_macros
    absl::statusor
    absl::strings
    absl::string_view
    absl::optional
    tink::core::key
    tink::core::partial_key_access_token
    tink::core::rtti
    tink::internal::endian
    tink::signature::ml_dsa_parameters
    tink::signature::ml_dsa_public_key
)

tink_cc_test(
  NAME jwt_ml_dsa_public_key_test
  SRCS
    jwt_ml_dsa_public_key_test.cc
  DEPS
    tink::jwt::jwt_hmac_key
    tink::jwt::jwt_hmac_parameters
    tink::jwt::jwt_ml_dsa_parameters
    tink::jwt::jwt_ml_dsa_public_key
    tink::jwt::jwt_signature_public_key
    GTest::gmock
    absl::status
    absl::status_matchers
    absl::statusor
    absl::string_view
    tink::core::key
    tink::core::partial_key_access
    tink::core::restricted_data
    tink::core::rtti
    tink::jwt::internal::testing::jwt_ml_dsa_test_vectors
    tink::signature::ml_dsa_parameters
    tink::signature::ml_dsa_public_key
)

tink_cc_library(
  NAME jwt_ml_dsa_private_key
  SRCS
    jwt_ml_dsa_private_key.cc
    jwt_ml_dsa_private_key.h
  DEPS
    tink::jwt::jwt_ml_dsa_parameters
    tink::jwt::jwt_ml_dsa_public_key
    tink::jwt::jwt_signature_private_key
    absl::core_headers
    absl::status
    absl::status_macros
    absl::statusor
    absl::strings
    tink::internal::boringssl
    tink::core::key
    tink::core::partial_key_access_token
    tink::core::restricted_data
    tink::core::rtti
    tink::signature::ml_dsa_private_key
)

tink_cc_test(
  NAME jwt_ml_dsa_private_key_test
  SRCS
    jwt_ml_dsa_private_key_test.cc
  DEPS
    tink::jwt::jwt_ecdsa_private_key
    tink::jwt::jwt_ml_dsa_parameters
    tink::jwt::jwt_ml_dsa_private_key
    tink::jwt::jwt_ml_dsa_public_key
    tink::jwt::jwt_signature_private_key
    GTest::gmock
    absl::status
    absl::status_matchers
    absl::statusor
    absl::strings
    absl::string_view
    absl::optional
    tink::core::insecure_secret_key_access_testonly
    tink::core::key
    tink::core::partial_key_access
    tink::core::private_key
    tink::core::restricted_data
    tink::core::rtti
    tink::internal::fips_utils
    tink::jwt::internal::testing::jwt_ml_dsa_test_vectors
    tink::signature::ml_dsa_private_key
)

tink_cc_library(
  NAME jwt_mac_config_2026
  SRCS
    jwt_mac_config_2026.cc
    jwt_mac_config_2026.h
  DEPS
    absl::absl_check
    tink::core::configuration
    tink::jwt::internal::jwt_mac_config_2026
)

tink_cc_test(
  NAME jwt_mac_config_2026_test
  SRCS
    jwt_mac_config_2026_test.cc
  DEPS
    tink::jwt::jwt_key_templates
    tink::jwt::jwt_mac
    tink::jwt::jwt_mac_config_2026
    tink::jwt::jwt_mac_key_gen_config_2026
    tink::jwt::jwt_validator
    tink::jwt::raw_jwt
    GTest::gmock
    absl::status_matchers
    absl::statusor
    absl::time
    tink::core::keyset_handle
)

tink_cc_library(
  NAME jwt_mac_key_gen_config_2026
  SRCS
    jwt_mac_key_gen_config_2026.cc
    jwt_mac_key_gen_config_2026.h
  DEPS
    absl::absl_check
    tink::core::key_gen_configuration
    tink::jwt::internal::jwt_mac_key_gen_config_2026
)

tink_cc_library(
  NAME jwt_signature_config_2026
  SRCS
    jwt_signature_config_2026.cc
    jwt_signature_config_2026.h
  DEPS
    absl::absl_check
    tink::core::configuration
    tink::jwt::internal::jwt_signature_config_2026
)

tink_cc_test(
  NAME jwt_signature_config_2026_test
  SRCS
    jwt_signature_config_2026_test.cc
  DEPS
    tink::jwt::jwt_key_templates
    tink::jwt::jwt_public_key_sign
    tink::jwt::jwt_public_key_verify
    tink::jwt::jwt_signature_config_2026
    tink::jwt::jwt_signature_key_gen_config_2026
    tink::jwt::jwt_validator
    tink::jwt::raw_jwt
    GTest::gmock
    absl::status_matchers
    absl::statusor
    tink::core::keyset_handle
    tink::util::test_matchers
)

tink_cc_library(
  NAME jwt_signature_key_gen_config_2026
  SRCS
    jwt_signature_key_gen_config_2026.cc
    jwt_signature_key_gen_config_2026.h
  DEPS
    absl::absl_check
    tink::core::key_gen_configuration
    tink::jwt::internal::jwt_signature_key_gen_config_2026
)

tink_cc_library(
  NAME jwt_ml_dsa_proto_serialization
  SRCS
    jwt_ml_dsa_proto_serialization.h
  DEPS
    absl::status
    tink::internal::mutable_serialization_registry
    tink::jwt::internal::jwt_ml_dsa_proto_serialization_impl
)

tink_cc_test(
  NAME jwt_ml_dsa_proto_serialization_test
  SRCS
    jwt_ml_dsa_proto_serialization_test.cc
  DEPS
    tink::jwt::jwt_ml_dsa_parameters
    tink::jwt::jwt_ml_dsa_private_key
    tink::jwt::jwt_ml_dsa_proto_serialization
    tink::jwt::jwt_ml_dsa_public_key
    GTest::gmock
    absl::status
    absl::status_matchers
    absl::statusor
    absl::string_view
    absl::optional
    tink::core::insecure_secret_key_access
    tink::core::key
    tink::core::parameters
    tink::core::partial_key_access
    tink::core::restricted_data
    tink::core::rtti
    tink::internal::mutable_serialization_registry
    tink::internal::proto_key_serialization
    tink::internal::proto_parameters_serialization
    tink::internal::serialization
    tink::internal::tink_proto_structs
    tink::util::test_util
    tink::proto::common_cc_proto
    tink::proto::jwt_ml_dsa_cc_proto
)

tink_cc_test(
  NAME jwt_rsa_ssa_parameters_benchmark
  SRCS
    jwt_rsa_ssa_parameters_benchmark.cc
  DEPS
    tink::jwt::jwt_rsa_ssa_pkcs1_parameters
    tink::jwt::jwt_rsa_ssa_pss_parameters
    GTest::gmock
    absl::absl_check
    absl::statusor
    benchmark::benchmark_main
)
