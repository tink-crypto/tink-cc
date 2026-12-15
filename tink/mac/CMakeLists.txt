tink_module(mac)

add_subdirectory(internal)
add_subdirectory(subtle)

tink_cc_library(
  NAME mac_wrapper
  SRCS
    mac_wrapper.cc
    mac_wrapper.h
  DEPS
    absl::core_headers
    absl::status
    absl::statusor
    absl::strings
    tink::core::crypto_format
    tink::core::mac
    tink::core::primitive_wrapper
    tink::internal::monitoring
    tink::internal::monitoring_context
    tink::internal::monitoring_key_set_info
    tink::internal::monitoring_util
    tink::internal::primitive_set
    tink::internal::registry_impl
    tink::internal::util
    tink::mac::internal::full_mac_adapter
    tink::util::status
    tink::util::statusor
    tink::proto::tink_cc_proto
)

tink_cc_library(
  NAME mac_config
  SRCS
    mac_config.cc
    mac_config.h
  DEPS
    tink::mac::aes_cmac_key_manager
    tink::mac::aes_cmac_proto_serialization
    tink::mac::hmac_key_manager
    tink::mac::hmac_proto_serialization
    tink::mac::mac_wrapper
    absl::core_headers
    absl::memory
    absl::status
    tink::core::registry
    tink::config::config_util
    tink::config::tink_fips
    tink::mac::internal::chunked_mac_wrapper
    tink::util::status
    tink::proto::config_cc_proto
)

tink_cc_library(
  NAME mac_key_templates
  SRCS
    mac_key_templates.cc
    mac_key_templates.h
  DEPS
    absl::absl_check
    tink::proto::aes_cmac_cc_proto
    tink::proto::common_cc_proto
    tink::proto::hmac_cc_proto
    tink::proto::tink_cc_proto
)

tink_cc_library(
  NAME aes_cmac_key_manager
  SRCS
    aes_cmac_key_manager.cc
    aes_cmac_key_manager.h
  DEPS
    tink::mac::aes_cmac_key
    tink::mac::aes_cmac_parameters
    absl::memory
    absl::status
    absl::status_macros
    absl::statusor
    absl::strings
    tink::core::chunked_mac
    tink::core::key_type_manager
    tink::core::template_util
    tink::core::insecure_secret_key_access
    tink::core::mac
    tink::core::partial_key_access
    tink::core::restricted_data
    tink::mac::internal::aes_cmac_boringssl
    tink::mac::internal::chunked_mac_impl
    tink::subtle::random
    tink::util::constants
    tink::util::secret_data
    tink::util::validation
    tink::proto::aes_cmac_cc_proto
    tink::proto::tink_cc_proto
)

tink_cc_library(
  NAME hmac_key_manager
  SRCS
    hmac_key_manager.cc
    hmac_key_manager.h
  DEPS
    absl::memory
    absl::status
    absl::statusor
    absl::strings
    tink::core::chunked_mac
    tink::core::key_type_manager
    tink::core::template_util
    tink::core::input_stream
    tink::core::mac
    tink::internal::fips_utils
    tink::mac::internal::chunked_mac_impl
    tink::subtle::hmac_boringssl
    tink::subtle::random
    tink::util::constants
    tink::util::enums
    tink::util::errors
    tink::util::input_stream_util
    tink::util::protobuf_helper
    tink::util::secret_data
    tink::util::status
    tink::util::statusor
    tink::util::validation
    tink::proto::common_cc_proto
    tink::proto::hmac_cc_proto
    tink::proto::tink_cc_proto
)

tink_cc_library(
  NAME mac_parameters
  SRCS
    mac_parameters.h
  DEPS
    tink::core::parameters
    tink::core::rtti
)

tink_cc_library(
  NAME mac_key
  SRCS
    mac_key.h
  DEPS
    tink::mac::mac_parameters
    absl::string_view
    tink::core::key
    tink::core::rtti
    tink::util::statusor
)

tink_cc_library(
  NAME failing_mac
  SRCS
    failing_mac.cc
    failing_mac.h
  DEPS
    absl::memory
    absl::status
    absl::strings
    tink::core::mac
    tink::util::status
    tink::util::statusor
  TESTONLY
)

tink_cc_library(
  NAME aes_cmac_parameters
  SRCS
    aes_cmac_parameters.cc
    aes_cmac_parameters.h
  DEPS
    tink::mac::mac_parameters
    absl::status
    absl::statusor
    absl::strings
    tink::core::crypto_format
    tink::core::parameters
    tink::core::rtti
    tink::internal::util
    tink::util::status
    tink::util::statusor
)

tink_cc_library(
  NAME aes_cmac_key
  SRCS
    aes_cmac_key.cc
    aes_cmac_key.h
  DEPS
    tink::mac::aes_cmac_parameters
    tink::mac::mac_key
    absl::core_headers
    absl::status
    absl::statusor
    absl::strings
    absl::optional
    tink::core::key
    tink::core::partial_key_access_token
    tink::core::restricted_data
    tink::core::rtti
    tink::internal::output_prefix_util
    tink::util::status
    tink::util::statusor
)

tink_cc_library(
  NAME aes_cmac_proto_serialization
  SRCS
    aes_cmac_proto_serialization.h
  DEPS
    absl::status
    tink::internal::mutable_serialization_registry
    tink::mac::internal::aes_cmac_proto_serialization_impl
    tink::util::status
)

tink_cc_library(
  NAME hmac_parameters
  SRCS
    hmac_parameters.cc
    hmac_parameters.h
  DEPS
    tink::mac::mac_parameters
    absl::status
    absl::statusor
    absl::strings
    tink::core::crypto_format
    tink::core::parameters
    tink::core::rtti
    tink::internal::util
    tink::util::statusor
)

tink_cc_library(
  NAME hmac_key
  SRCS
    hmac_key.cc
    hmac_key.h
  DEPS
    tink::mac::hmac_parameters
    tink::mac::mac_key
    absl::core_headers
    absl::status
    absl::statusor
    absl::strings
    absl::optional
    tink::core::key
    tink::core::partial_key_access_token
    tink::core::restricted_data
    tink::core::rtti
    tink::internal::output_prefix_util
    tink::util::status
    tink::util::statusor
)

tink_cc_library(
  NAME hmac_proto_serialization
  SRCS
    hmac_proto_serialization.h
  DEPS
    absl::status
    tink::internal::mutable_serialization_registry
    tink::mac::internal::hmac_proto_serialization_impl
    tink::util::status
)

tink_cc_library(
  NAME config_v0
  SRCS
    config_v0.h
  DEPS
    tink::mac::config_2026
    absl::core_headers
    tink::core::configuration
)

tink_cc_library(
  NAME key_gen_config_v0
  SRCS
    key_gen_config_v0.h
  DEPS
    tink::mac::key_gen_config_2026
    absl::core_headers
    tink::core::key_gen_configuration
)

# tests

tink_cc_test(
  NAME mac_wrapper_test
  SRCS
    mac_wrapper_test.cc
  DEPS
    tink::mac::failing_mac
    tink::mac::hmac_key
    tink::mac::hmac_parameters
    tink::mac::mac_wrapper
    GTest::gmock
    absl::flat_hash_map
    absl::absl_check
    absl::status
    absl::status_matchers
    absl::statusor
    absl::strings
    tink::core::crypto_format
    tink::core::insecure_secret_key_access_testonly
    tink::core::mac
    tink::core::partial_key_access
    tink::core::registry
    tink::core::restricted_data
    tink::internal::fips_utils
    tink::internal::monitoring
    tink::internal::monitoring_client_mocks
    tink::internal::primitive_set
    tink::internal::registry_impl
    tink::mac::internal::hmac_test_vectors
    tink::mac::subtle::create_hmac_mac
    tink::subtle::common_enums
    tink::subtle::hmac_boringssl
    tink::util::test_util
    tink::proto::tink_cc_proto
)

tink_cc_test(
  NAME mac_config_test
  SRCS
    mac_config_test.cc
  DEPS
    tink::mac::aes_cmac_key
    tink::mac::aes_cmac_key_manager
    tink::mac::aes_cmac_parameters
    tink::mac::hmac_key
    tink::mac::hmac_key_manager
    tink::mac::hmac_parameters
    tink::mac::mac_config
    tink::mac::mac_key_templates
    GTest::gmock
    absl::status
    absl::status_matchers
    absl::statusor
    absl::string_view
    tink::core::chunked_mac
    tink::core::insecure_secret_key_access
    tink::core::key
    tink::core::keyset_handle
    tink::core::mac
    tink::core::parameters
    tink::core::partial_key_access
    tink::core::registry
    tink::core::restricted_data
    tink::config::global_registry
    tink::internal::fips_utils
    tink::internal::mutable_serialization_registry
    tink::internal::primitive_set
    tink::internal::proto_key_serialization
    tink::internal::proto_parameters_serialization
    tink::internal::serialization
    tink::internal::tink_proto_structs
    tink::mac::internal::aes_cmac_test_vectors
    tink::mac::internal::hmac_test_vectors
    tink::mac::subtle::create_hmac_chunked_mac
    tink::util::test_util
    tink::proto::aes_cmac_cc_proto
    tink::proto::common_cc_proto
    tink::proto::hmac_cc_proto
    tink::proto::tink_cc_proto
    tink::proto::tink_cc_tinkpb
)

tink_cc_test(
  NAME mac_key_templates_test
  SRCS
    mac_key_templates_test.cc
  DEPS
    tink::mac::aes_cmac_key_manager
    tink::mac::hmac_key_manager
    tink::mac::mac_key_templates
    GTest::gmock
    absl::status_matchers
    tink::core::key_manager_impl
    tink::core::mac
    tink::util::test_matchers
    tink::proto::aes_cmac_cc_proto
    tink::proto::common_cc_proto
    tink::proto::hmac_cc_proto
    tink::proto::tink_cc_proto
)

tink_cc_test(
  NAME aes_cmac_key_manager_test
  SRCS
    aes_cmac_key_manager_test.cc
  DEPS
    tink::mac::aes_cmac_key
    tink::mac::aes_cmac_key_manager
    tink::mac::aes_cmac_parameters
    GTest::gmock
    absl::status_matchers
    absl::statusor
    tink::core::chunked_mac
    tink::core::insecure_secret_key_access_testonly
    tink::core::mac
    tink::core::partial_key_access
    tink::core::restricted_data
    tink::mac::internal::aes_cmac_boringssl
    tink::proto::aes_cmac_cc_proto
    tink::proto::tink_cc_proto
)

tink_cc_test(
  NAME hmac_key_manager_test
  SRCS
    hmac_key_manager_test.cc
  DEPS
    tink::mac::hmac_key_manager
    GTest::gmock
    absl::memory
    absl::status
    absl::status_matchers
    absl::statusor
    tink::core::chunked_mac
    tink::core::key_manager_impl
    tink::core::mac
    tink::subtle::hmac_boringssl
    tink::util::enums
    tink::util::istream_input_stream
    tink::util::secret_data
    tink::util::test_matchers
    tink::proto::hmac_cc_proto
    tink::proto::tink_cc_proto
)

tink_cc_test(
  NAME failing_mac_test
  SRCS
    failing_mac_test.cc
  DEPS
    tink::mac::failing_mac
    GTest::gmock
    absl::status
    absl::status_matchers
    tink::core::mac
    tink::util::test_matchers
)

tink_cc_test(
  NAME aes_cmac_parameters_test
  SRCS
    aes_cmac_parameters_test.cc
  DEPS
    tink::mac::aes_cmac_parameters
    GTest::gmock
    absl::absl_log
    absl::status
    absl::status_matchers
    tink::core::parameters
    tink::core::rtti
    tink::util::statusor
    tink::util::test_matchers
)

tink_cc_test(
  NAME aes_cmac_key_test
  SRCS
    aes_cmac_key_test.cc
  DEPS
    tink::mac::aes_cmac_key
    tink::mac::aes_cmac_parameters
    GTest::gmock
    absl::absl_log
    absl::status
    absl::status_matchers
    absl::optional
    tink::core::insecure_secret_key_access_testonly
    tink::core::key
    tink::core::partial_key_access
    tink::core::restricted_data
    tink::core::rtti
    tink::mac::internal::aes_cmac_test_vectors
    tink::util::test_util
)

tink_cc_test(
  NAME aes_cmac_proto_serialization_test
  SRCS
    aes_cmac_proto_serialization_test.cc
  DEPS
    tink::mac::aes_cmac_key
    tink::mac::aes_cmac_parameters
    tink::mac::aes_cmac_proto_serialization
    GTest::gmock
    absl::absl_check
    absl::memory
    absl::status
    absl::status_matchers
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
    tink::internal::testing::equals_proto_key_serialization
    tink::internal::testing::field_with_number
    tink::subtle::random
    tink::util::test_matchers
    tink::proto::aes_cmac_cc_proto
    tink::proto::tink_cc_tinkpb
)

tink_cc_test(
  NAME hmac_parameters_test
  SRCS
    hmac_parameters_test.cc
  DEPS
    tink::mac::hmac_parameters
    GTest::gmock
    absl::absl_log
    absl::status
    absl::status_matchers
    tink::core::parameters
    tink::core::rtti
    tink::util::statusor
    tink::util::test_matchers
)

tink_cc_test(
  NAME hmac_key_test
  SRCS
    hmac_key_test.cc
  DEPS
    tink::mac::hmac_key
    tink::mac::hmac_parameters
    GTest::gmock
    absl::absl_log
    absl::status
    absl::status_matchers
    absl::string_view
    absl::optional
    tink::core::insecure_secret_key_access_testonly
    tink::core::key
    tink::core::partial_key_access
    tink::core::restricted_data
    tink::core::rtti
    tink::core::secret_key_access_token
    tink::mac::internal::hmac_test_vectors
)

tink_cc_test(
  NAME hmac_proto_serialization_test
  SRCS
    hmac_proto_serialization_test.cc
  DEPS
    tink::mac::hmac_key
    tink::mac::hmac_parameters
    tink::mac::hmac_proto_serialization
    GTest::gmock
    absl::status
    absl::status_matchers
    absl::statusor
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
    tink::util::test_matchers
    tink::proto::common_cc_proto
    tink::proto::hmac_cc_proto
    tink::proto::tink_cc_tinkpb
)

tink_cc_library(
  NAME config_2026
  SRCS
    config_2026.cc
    config_2026.h
  DEPS
    absl::absl_check
    tink::core::configuration
    tink::mac::internal::config_2026
)

tink_cc_test(
  NAME config_2026_test
  SRCS
    config_2026_test.cc
  DEPS
    tink::mac::aes_cmac_parameters
    tink::mac::config_2026
    tink::mac::hmac_parameters
    tink::mac::key_gen_config_2026
    tink::mac::mac_key_templates
    GTest::gmock
    absl::status_matchers
    absl::statusor
    tink::core::chunked_mac
    tink::core::keyset_handle
    tink::core::mac
    tink::proto::tink_cc_proto
)

tink_cc_library(
  NAME key_gen_config_2026
  SRCS
    key_gen_config_2026.cc
    key_gen_config_2026.h
  DEPS
    absl::absl_check
    tink::core::key_gen_configuration
    tink::mac::internal::key_gen_config_2026
)
