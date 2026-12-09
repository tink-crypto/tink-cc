tink_module(config)

add_subdirectory(internal)

tink_cc_library(
  NAME tink_config
  SRCS
    tink_config.cc
    tink_config.h
  DEPS
    tink::daead::deterministic_aead_config
    tink::hybrid::hybrid_config
    tink::prf::prf_config
    tink::signature::signature_config
    tink::streamingaead::streaming_aead_config
    tink::util::status
)

tink_cc_library(
  NAME config_util
  SRCS
    config_util.cc
    config_util.h
  DEPS
    tink::proto::config_cc_proto
)

tink_cc_library(
  NAME tink_fips
  SRCS
    tink_fips.cc
    tink_fips.h
  DEPS
    absl::core_headers
    tink::internal::fips_utils
    tink::internal::registry_impl
    tink::util::status
)

tink_cc_library(
  NAME global_registry
  SRCS
    global_registry.cc
    global_registry.h
  DEPS
    absl::absl_check
    tink::core::configuration
    tink::core::key_gen_configuration
    tink::internal::configuration_impl
    tink::internal::key_gen_configuration_impl
)

tink_cc_library(
  NAME fips_140_2
  SRCS
    fips_140_2.cc
    fips_140_2.h
  DEPS
    absl::absl_check
    absl::status
    absl::status_macros
    tink::core::configuration
    tink::aead::aead_wrapper
    tink::aead::aes_ctr_hmac_aead_key_manager
    tink::aead::aes_gcm_key_manager
    tink::aead::internal::aes_ctr_hmac_aead_proto_serialization_impl
    tink::aead::internal::aes_gcm_proto_serialization_impl
    tink::internal::configuration_impl
    tink::internal::fips_utils
    tink::internal::serialization_registry
    tink::mac::hmac_key_manager
    tink::mac::mac_wrapper
    tink::mac::internal::chunked_mac_wrapper
    tink::mac::internal::hmac_proto_serialization_impl
    tink::prf::hmac_prf_key_manager
    tink::prf::prf_set_wrapper
    tink::prf::internal::hmac_prf_proto_serialization_impl
    tink::signature::ecdsa_sign_key_manager
    tink::signature::ecdsa_verify_key_manager
    tink::signature::public_key_sign_wrapper
    tink::signature::public_key_verify_wrapper
    tink::signature::rsa_ssa_pkcs1_sign_key_manager
    tink::signature::rsa_ssa_pkcs1_verify_key_manager
    tink::signature::rsa_ssa_pss_sign_key_manager
    tink::signature::rsa_ssa_pss_verify_key_manager
    tink::signature::internal::ecdsa_proto_serialization_impl
    tink::signature::internal::rsa_ssa_pkcs1_proto_serialization_impl
    tink::signature::internal::rsa_ssa_pss_proto_serialization_impl
)

tink_cc_library(
  NAME key_gen_fips_140_2
  SRCS
    key_gen_fips_140_2.cc
    key_gen_fips_140_2.h
  DEPS
    absl::absl_check
    absl::status
    absl::status_macros
    tink::core::key_gen_configuration
    tink::aead::aes_ctr_hmac_aead_parameters
    tink::aead::aes_gcm_parameters
    tink::aead::internal::aes_ctr_hmac_aead_proto_serialization_impl
    tink::aead::internal::aes_ctr_hmac_key_creator
    tink::aead::internal::aes_gcm_key_creator
    tink::aead::internal::aes_gcm_proto_serialization_impl
    tink::internal::fips_utils
    tink::internal::key_gen_configuration_impl
    tink::internal::serialization_registry
    tink::mac::hmac_parameters
    tink::mac::internal::hmac_key_creator
    tink::mac::internal::hmac_proto_serialization_impl
    tink::prf::hmac_prf_parameters
    tink::prf::internal::hmac_prf_key_creator
    tink::prf::internal::hmac_prf_proto_serialization_impl
    tink::signature::ecdsa_parameters
    tink::signature::rsa_ssa_pkcs1_parameters
    tink::signature::rsa_ssa_pss_parameters
    tink::signature::internal::ecdsa_key_creator
    tink::signature::internal::ecdsa_proto_serialization_impl
    tink::signature::internal::rsa_ssa_pkcs1_key_creator
    tink::signature::internal::rsa_ssa_pkcs1_proto_serialization_impl
    tink::signature::internal::rsa_ssa_pss_key_creator
    tink::signature::internal::rsa_ssa_pss_proto_serialization_impl
)

tink_cc_library(
  NAME v0
  SRCS
    v0.h
  DEPS
    tink::config::config_2026
    absl::core_headers
    tink::core::configuration
)

tink_cc_library(
  NAME key_gen_v0
  SRCS
    key_gen_v0.h
  DEPS
    tink::config::key_gen_config_2026
    absl::core_headers
    tink::core::key_gen_configuration
)

tink_cc_library(
  NAME config_2026
  SRCS
    config_2026.cc
    config_2026.h
  DEPS
    absl::absl_check
    tink::core::configuration
    tink::aead::internal::config_2026
    tink::daead::internal::config_2026
    tink::hybrid::internal::config_2026
    tink::keyderivation::internal::config_2026
    tink::mac::internal::config_2026
    tink::prf::internal::config_2026
    tink::signature::internal::config_2026
    tink::streamingaead::internal::config_2026
)

tink_cc_library(
  NAME key_gen_config_2026
  SRCS
    key_gen_config_2026.cc
    key_gen_config_2026.h
  DEPS
    absl::absl_check
    tink::core::key_gen_configuration
    tink::aead::internal::key_gen_config_2026
    tink::daead::internal::key_gen_config_2026
    tink::hybrid::internal::key_gen_config_2026
    tink::keyderivation::internal::key_gen_config_2026
    tink::mac::internal::key_gen_config_2026
    tink::prf::internal::key_gen_config_2026
    tink::signature::internal::key_gen_config_2026
    tink::streamingaead::internal::key_gen_config_2026
)

# tests

tink_cc_test(
  NAME tink_config_test
  SRCS
    tink_config_test.cc
  DEPS
    tink::config::tink_config
    GTest::gmock
    absl::status
    absl::status_matchers
    tink::core::aead
    tink::core::deterministic_aead
    tink::core::hybrid_decrypt
    tink::core::hybrid_encrypt
    tink::core::mac
    tink::core::public_key_sign
    tink::core::public_key_verify
    tink::core::registry
    tink::core::streaming_aead
    tink::aead::aes_gcm_key_manager
    tink::util::status
    tink::util::test_matchers
)

tink_cc_test(
  NAME config_util_test
  SRCS
    config_util_test.cc
  DEPS
    tink::config::config_util
    GTest::gmock
    tink::proto::config_cc_proto
)

tink_cc_test(
  NAME tink_fips_test
  SRCS
    tink_fips_test.cc
  DEPS
    tink::config::tink_fips
    GTest::gmock
    absl::status
    absl::status_matchers
    tink::core::registry
    tink::internal::fips_utils
    tink::internal::registry_impl
    tink::util::status
    tink::util::test_matchers
)

tink_cc_test(
  NAME global_registry_test
  SRCS
    global_registry_test.cc
  DEPS
    tink::config::global_registry
    GTest::gmock
    absl::memory
    absl::status
    absl::status_matchers
    absl::string_view
    tink::core::key_type_manager
    tink::core::template_util
    tink::core::input_stream
    tink::core::keyset_handle
    tink::core::primitive_wrapper
    tink::core::registry
    tink::core::rtti
    tink::internal::primitive_set
    tink::util::status
    tink::util::statusor
    tink::util::test_matchers
    tink::proto::aes_gcm_cc_proto
    tink::proto::tink_cc_proto
)

tink_cc_test(
  NAME fips_140_2_test
  SRCS
    fips_140_2_test.cc
  DEPS
    tink::config::fips_140_2
    tink::config::key_gen_fips_140_2
    GTest::gmock
    absl::absl_check
    absl::status
    absl::status_matchers
    absl::statusor
    tink::core::aead
    tink::core::chunked_mac
    tink::core::key
    tink::core::key_gen_configuration
    tink::core::key_status
    tink::core::keyset_handle
    tink::core::mac
    tink::core::parameters
    tink::core::public_key_sign
    tink::core::public_key_verify
    tink::aead::aead_key_templates
    tink::aead::aes_ctr_hmac_aead_key_manager
    tink::aead::aes_eax_key_manager
    tink::aead::aes_gcm_key_manager
    tink::aead::aes_gcm_siv_key_manager
    tink::aead::x_aes_gcm_key_manager
    tink::aead::xchacha20_poly1305_key_manager
    tink::config::internal::fips_140_2_test_params
    tink::internal::configuration_impl
    tink::internal::fips_utils
    tink::internal::key_gen_configuration_impl
    tink::internal::key_type_info_store
    tink::internal::keyset_wrapper_store
    tink::internal::proto_parameters_serialization
    tink::internal::serialization
    tink::internal::serialization_registry
    tink::mac::aes_cmac_key_manager
    tink::mac::hmac_key_manager
    tink::prf::aes_cmac_prf_key_manager
    tink::prf::hkdf_prf_key_manager
    tink::prf::hmac_prf_key_manager
    tink::prf::prf_set
    tink::signature::ecdsa_verify_key_manager
    tink::signature::ed25519_sign_key_manager
    tink::signature::ed25519_verify_key_manager
    tink::signature::rsa_ssa_pkcs1_sign_key_manager
    tink::signature::rsa_ssa_pkcs1_verify_key_manager
    tink::signature::rsa_ssa_pss_sign_key_manager
    tink::signature::rsa_ssa_pss_verify_key_manager
)

tink_cc_test(
  NAME key_gen_fips_140_2_test
  SRCS
    key_gen_fips_140_2_test.cc
  DEPS
    tink::config::key_gen_fips_140_2
    GTest::gmock
    absl::status
    absl::status_matchers
    absl::statusor
    tink::core::key
    tink::core::key_status
    tink::core::keyset_handle
    tink::core::parameters
    tink::aead::aead_key_templates
    tink::config::internal::fips_140_2_test_params
    tink::internal::fips_utils
    tink::internal::key_gen_configuration_impl
    tink::internal::proto_parameters_serialization
    tink::internal::serialization
    tink::internal::serialization_registry
)

tink_cc_test(
  NAME key_gen_config_2026_test
  SRCS
    key_gen_config_2026_test.cc
  DEPS
    tink::config::key_gen_config_2026
    GTest::gmock
    absl::status_matchers
    absl::statusor
    tink::core::keyset_handle
    tink::aead::aes_gcm_parameters
    tink::daead::aes_siv_parameters
    tink::mac::hmac_parameters
    tink::prf::hmac_prf_parameters
    tink::signature::predefined_signature_parameters
)

tink_cc_test(
  NAME config_2026_test
  SRCS
    config_2026_test.cc
  DEPS
    tink::config::config_2026
    tink::config::key_gen_config_2026
    GTest::gmock
    absl::status_matchers
    absl::statusor
    tink::core::aead
    tink::core::chunked_mac
    tink::core::configuration
    tink::core::deterministic_aead
    tink::core::hybrid_decrypt
    tink::core::hybrid_encrypt
    tink::core::keyset_handle
    tink::core::mac
    tink::core::public_key_sign
    tink::core::public_key_verify
    tink::core::streaming_aead
    tink::aead::aead_key_templates
    tink::aead::aes_ctr_hmac_aead_key_manager
    tink::aead::aes_eax_key_manager
    tink::aead::aes_gcm_key_manager
    tink::aead::aes_gcm_siv_key_manager
    tink::aead::xchacha20_poly1305_key_manager
    tink::daead::aes_siv_key_manager
    tink::hybrid::ecies_aead_hkdf_public_key_manager
    tink::hybrid::internal::hpke_public_key_manager
    tink::internal::configuration_impl
    tink::internal::key_type_info_store
    tink::internal::keyset_wrapper_store
    tink::mac::aes_cmac_key_manager
    tink::mac::hmac_key_manager
    tink::prf::aes_cmac_prf_key_manager
    tink::prf::hkdf_prf_key_manager
    tink::prf::hmac_prf_key_manager
    tink::prf::prf_set
    tink::signature::ecdsa_verify_key_manager
    tink::signature::ed25519_verify_key_manager
    tink::signature::rsa_ssa_pkcs1_verify_key_manager
    tink::signature::rsa_ssa_pss_verify_key_manager
    tink::streamingaead::aes_ctr_hmac_streaming_key_manager
    tink::streamingaead::aes_gcm_hkdf_streaming_key_manager
)
