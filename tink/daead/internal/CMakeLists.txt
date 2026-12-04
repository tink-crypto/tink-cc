tink_module(daead::internal)

tink_cc_library(
  NAME aes_siv_proto_serialization_impl
  SRCS
    aes_siv_proto_serialization_impl.cc
    aes_siv_proto_serialization_impl.h
  DEPS
    tink::daead::internal::aes_siv_proto_format
    absl::core_headers
    absl::status
    absl::statusor
    absl::string_view
    absl::optional
    tink::core::partial_key_access
    tink::core::restricted_data
    tink::core::secret_data
    tink::core::secret_key_access_token
    tink::daead::aes_siv_key
    tink::daead::aes_siv_parameters
    tink::internal::key_parser
    tink::internal::key_serializer
    tink::internal::mutable_serialization_registry
    tink::internal::parameters_parser
    tink::internal::parameters_serializer
    tink::internal::proto_key_serialization
    tink::internal::proto_parameters_serialization
    tink::internal::proto_parser_fields
    tink::internal::proto_parser_message
    tink::internal::proto_parser_secret_data_field
    tink::internal::serialization_registry
    tink::internal::tink_proto_structs
    tink::util::status
)

# tests

tink_cc_test(
  NAME aes_siv_proto_serialization_impl_test
  SRCS
    aes_siv_proto_serialization_impl_test.cc
  DEPS
    tink::daead::internal::aes_siv_proto_serialization_impl
    GTest::gmock
    absl::status
    absl::status_matchers
    absl::statusor
    absl::string_view
    absl::optional
    tink::core::insecure_secret_key_access_testonly
    tink::core::key
    tink::core::parameters
    tink::core::partial_key_access
    tink::core::restricted_data
    tink::core::rtti
    tink::daead::aes_siv_key
    tink::daead::aes_siv_parameters
    tink::internal::mutable_serialization_registry
    tink::internal::proto_key_serialization
    tink::internal::proto_parameters_serialization
    tink::internal::serialization
    tink::internal::serialization_registry
    tink::internal::tink_proto_structs
    tink::subtle::random
    tink::util::test_matchers
    tink::proto::aes_siv_cc_proto
)

tink_cc_library(
  NAME aes_siv_proto_format
  SRCS
    aes_siv_proto_format.h
  DEPS
    tink::internal::proto_parser_fields
    tink::internal::proto_parser_message
    tink::internal::proto_parser_secret_data_field
)

tink_cc_test(
  NAME aes_siv_proto_format_test
  SRCS
    aes_siv_proto_format_test.cc
  DEPS
    tink::daead::internal::aes_siv_proto_format
    GTest::gmock
    absl::strings
    tink::internal::testing::field_with_number
)

tink_cc_library(
  NAME config_2026
  SRCS
    config_2026.cc
    config_2026.h
  DEPS
    tink::daead::internal::aes_siv_proto_serialization_impl
    absl::memory
    absl::status_macros
    tink::core::configuration
    tink::daead::aes_siv_key_manager
    tink::daead::deterministic_aead_wrapper
    tink::internal::configuration_impl
    tink::internal::serialization_registry
    tink::util::status
)

tink_cc_test(
  NAME config_2026_test
  SRCS
    config_2026_test.cc
  DEPS
    tink::daead::internal::aes_siv_test_vectors
    tink::daead::internal::config_2026
    tink::daead::internal::key_gen_config_2026
    GTest::gmock
    absl::status_matchers
    tink::core::configuration
    tink::core::deterministic_aead
    tink::core::insecure_secret_key_access_testonly
    tink::core::key
    tink::core::key_gen_configuration
    tink::core::keyset_handle
    tink::core::parameters
    tink::daead::aes_siv_key
    tink::daead::aes_siv_key_manager
    tink::daead::aes_siv_parameters
    tink::daead::deterministic_aead_key_templates
    tink::internal::configuration_impl
    tink::internal::key_gen_configuration_impl
    tink::internal::key_type_info_store
    tink::internal::keyset_wrapper_store
    tink::internal::proto_key_serialization
    tink::internal::proto_parameters_serialization
    tink::internal::serialization
    tink::internal::serialization_registry
    tink::util::statusor
    tink::util::test_matchers
    tink::proto::tink_cc_proto
)

tink_cc_library(
  NAME key_gen_config_2026
  SRCS
    key_gen_config_2026.cc
    key_gen_config_2026.h
  DEPS
    tink::daead::internal::aes_siv_key_creator
    tink::daead::internal::aes_siv_proto_serialization_impl
    absl::memory
    absl::status_macros
    tink::core::key_gen_configuration
    tink::daead::aes_siv_key_manager
    tink::daead::aes_siv_parameters
    tink::internal::key_gen_configuration_impl
    tink::internal::serialization_registry
    tink::util::status
)

tink_cc_library(
  NAME aes_siv_test_vectors
  SRCS
    aes_siv_test_vectors.cc
    aes_siv_test_vectors.h
  DEPS
    absl::core_headers
    absl::no_destructor
    absl::flat_hash_map
    absl::absl_check
    absl::statusor
    absl::strings
    absl::optional
    tink::core::insecure_secret_key_access_testonly
    tink::core::partial_key_access
    tink::core::partial_key_access_token
    tink::core::restricted_data
    tink::core::secret_key_access_token
    tink::daead::aes_siv_key
    tink::daead::aes_siv_parameters
    tink::util::test_util
  TESTONLY
)

tink_cc_library(
  NAME aes_siv_boringssl
  SRCS
    aes_siv_boringssl.cc
    aes_siv_boringssl.h
  DEPS
    absl::algorithm_container
    absl::status
    absl::status_macros
    absl::statusor
    absl::strings
    absl::string_view
    absl::span
    tink::internal::boringssl
    tink::core::insecure_secret_key_access
    tink::core::partial_key_access
    tink::core::secret_data
    tink::daead::aes_siv_key
    tink::daead::subtle::deterministic_aeads
    tink::internal::aes_ctr128
    tink::internal::aes_util
    tink::internal::call_with_core_dump_protection
    tink::internal::dfsan_forwarders
    tink::internal::fips_utils
    tink::internal::safe_stringops
    tink::internal::secret_buffer
    tink::subtle::subtle_util
    tink::util::secret_data
)

tink_cc_test(
  NAME aes_siv_boringssl_test
  SRCS
    aes_siv_boringssl_test.cc
  DATA
    wycheproof::testvectors_v1
  DEPS
    tink::daead::internal::aes_siv_boringssl
    tink::daead::internal::aes_siv_test_vectors
    GTest::gmock
    absl::status
    absl::status_matchers
    absl::statusor
    absl::strings
    absl::string_view
    absl::optional
    absl::span
    tink::core::deterministic_aead
    tink::core::insecure_secret_key_access_testonly
    tink::core::partial_key_access
    tink::core::restricted_data
    tink::daead::aes_siv_key
    tink::daead::aes_siv_parameters
    tink::daead::subtle::deterministic_aeads
    tink::internal::fips_utils
    tink::internal::testing::wycheproof_util
    tink::util::test_util
)

tink_cc_library(
  NAME aes_siv_key_creator
  SRCS
    aes_siv_key_creator.cc
    aes_siv_key_creator.h
  DEPS
    absl::status_macros
    absl::statusor
    tink::core::key
    tink::core::partial_key_access
    tink::core::restricted_data
    tink::daead::aes_siv_key
    tink::daead::aes_siv_parameters
    tink::internal::fips_utils
)

tink_cc_test(
  NAME aes_siv_key_creator_test
  SRCS
    aes_siv_key_creator_test.cc
  DEPS
    tink::daead::internal::aes_siv_key_creator
    tink::daead::internal::aes_siv_test_vectors
    GTest::gmock
    absl::status
    absl::status_matchers
    absl::statusor
    tink::core::key
    tink::core::key_gen_configuration
    tink::core::rtti
    tink::daead::aes_siv_key
    tink::daead::aes_siv_parameters
    tink::internal::fips_utils
    tink::internal::key_gen_configuration_impl
    tink::internal::testing::scoped_fips_restriction
)

tink_cc_library(
  NAME full_deterministic_aead
  SRCS
    full_deterministic_aead.h
  DEPS
    absl::nullability
    absl::status
    absl::status_macros
    absl::statusor
    absl::strings
    absl::string_view
    tink::core::deterministic_aead
)

tink_cc_test(
  NAME full_deterministic_aead_test
  SRCS
    full_deterministic_aead_test.cc
  DEPS
    tink::daead::internal::full_deterministic_aead
    GTest::gmock
    absl::status
    absl::status_matchers
    absl::statusor
    absl::strings
    absl::string_view
    tink::core::deterministic_aead
    tink::util::test_util
)
