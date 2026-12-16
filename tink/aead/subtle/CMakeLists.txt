tink_module(aead::subtle)

tink_cc_library(
  NAME create_aes_ctr_hmac_aead
  SRCS
    create_aes_ctr_hmac_aead.cc
    create_aes_ctr_hmac_aead.h
  DEPS
    absl::status_macros
    absl::statusor
    tink::core::aead
    tink::aead::aes_ctr_hmac_aead_key
    tink::aead::internal::aead_from_zero_copy
    tink::aead::internal::zero_copy_aead
    tink::aead::internal::zero_copy_aes_ctr_hmac_boringssl
  PUBLIC
)

tink_cc_test(
  NAME create_aes_ctr_hmac_aead_test
  SRCS
    create_aes_ctr_hmac_aead_test.cc
  DEPS
    tink::aead::subtle::create_aes_ctr_hmac_aead
    GTest::gmock
    absl::status
    absl::status_matchers
    absl::statusor
    absl::string_view
    tink::core::aead
    tink::core::rtti
    tink::aead::aes_ctr_hmac_aead_key
    tink::aead::aes_ctr_hmac_aead_parameters
    tink::aead::internal::testing::aead_test_vector
    tink::aead::internal::testing::aes_ctr_hmac_aead_test_vectors
)

tink_cc_library(
  NAME create_chacha20_poly1305_aead
  SRCS
    create_chacha20_poly1305_aead.cc
    create_chacha20_poly1305_aead.h
  DEPS
    absl::status_macros
    absl::statusor
    tink::core::aead
    tink::aead::chacha20_poly1305_key
    tink::aead::internal::aead_from_zero_copy
    tink::aead::internal::zero_copy_aead
    tink::aead::internal::zero_copy_chacha20_poly1305_boringssl
  PUBLIC
)

tink_cc_test(
  NAME create_chacha20_poly1305_aead_test
  SRCS
    create_chacha20_poly1305_aead_test.cc
  DEPS
    tink::aead::subtle::create_chacha20_poly1305_aead
    GTest::gmock
    absl::status_matchers
    absl::statusor
    absl::string_view
    tink::core::aead
    tink::core::rtti
    tink::aead::chacha20_poly1305_key
    tink::aead::chacha20_poly1305_parameters
    tink::aead::internal::testing::aead_test_vector
    tink::aead::internal::testing::chacha20_poly1305_test_vectors
)

tink_cc_library(
  NAME create_aes_gcm_cord_aead
  SRCS
    create_aes_gcm_cord_aead.cc
    create_aes_gcm_cord_aead.h
  DEPS
    absl::statusor
    tink::aead::aes_gcm_key
    tink::aead::cord_aead
    tink::aead::internal::cord_aes_gcm_boringssl
  PUBLIC
)

tink_cc_test(
  NAME create_aes_gcm_cord_aead_test
  SRCS
    create_aes_gcm_cord_aead_test.cc
  DEPS
    tink::aead::subtle::create_aes_gcm_cord_aead
    GTest::gmock
    absl::status
    absl::status_matchers
    absl::statusor
    absl::cord
    absl::string_view
    tink::core::insecure_secret_key_access
    tink::core::partial_key_access
    tink::core::restricted_data
    tink::core::rtti
    tink::aead::aes_gcm_key
    tink::aead::aes_gcm_parameters
    tink::aead::cord_aead
    tink::aead::internal::testing::aead_test_vector
    tink::aead::internal::testing::aes_gcm_test_vectors
    tink::internal::fips_utils
    tink::internal::testing::scoped_fips_restriction
)

tink_cc_library(
  NAME create_aes_eax_aead
  SRCS
    create_aes_eax_aead.cc
    create_aes_eax_aead.h
  DEPS
    absl::status_macros
    absl::statusor
    tink::core::aead
    tink::aead::aes_eax_key
    tink::aead::internal::aead_from_zero_copy
    tink::aead::internal::zero_copy_aead
    tink::aead::internal::zero_copy_aes_eax_boringssl
  PUBLIC
)

tink_cc_test(
  NAME create_aes_eax_aead_test
  SRCS
    create_aes_eax_aead_test.cc
  DEPS
    tink::aead::subtle::create_aes_eax_aead
    GTest::gmock
    absl::status
    absl::status_matchers
    absl::statusor
    absl::string_view
    tink::core::aead
    tink::core::partial_key_access
    tink::core::restricted_data
    tink::core::rtti
    tink::aead::aes_eax_key
    tink::aead::aes_eax_parameters
    tink::aead::internal::testing::aead_test_vector
    tink::aead::internal::testing::aes_eax_test_vectors
)

tink_cc_library(
  NAME create_aes_gcm_aead
  SRCS
    create_aes_gcm_aead.cc
    create_aes_gcm_aead.h
  DEPS
    absl::status_macros
    absl::statusor
    tink::core::aead
    tink::aead::aes_gcm_key
    tink::aead::internal::aead_from_zero_copy
    tink::aead::internal::zero_copy_aead
    tink::aead::internal::zero_copy_aes_gcm_boringssl
  PUBLIC
)

tink_cc_test(
  NAME create_aes_gcm_aead_test
  SRCS
    create_aes_gcm_aead_test.cc
  DEPS
    tink::aead::subtle::create_aes_gcm_aead
    GTest::gmock
    absl::status
    absl::status_matchers
    absl::statusor
    absl::string_view
    tink::core::aead
    tink::core::partial_key_access
    tink::core::restricted_data
    tink::core::rtti
    tink::aead::aes_gcm_key
    tink::aead::aes_gcm_parameters
    tink::aead::internal::testing::aead_test_vector
    tink::aead::internal::testing::aes_gcm_test_vectors
    tink::internal::fips_utils
)

tink_cc_library(
  NAME create_xchacha20_poly1305_aead
  SRCS
    create_xchacha20_poly1305_aead.cc
    create_xchacha20_poly1305_aead.h
  DEPS
    absl::status_macros
    absl::statusor
    tink::core::aead
    tink::aead::xchacha20_poly1305_key
    tink::aead::internal::aead_from_zero_copy
    tink::aead::internal::zero_copy_aead
    tink::aead::internal::zero_copy_xchacha20_poly1305_boringssl
  PUBLIC
)

tink_cc_test(
  NAME create_xchacha20_poly1305_aead_test
  SRCS
    create_xchacha20_poly1305_aead_test.cc
  DEPS
    tink::aead::subtle::create_xchacha20_poly1305_aead
    GTest::gmock
    absl::status_matchers
    absl::statusor
    absl::string_view
    tink::core::aead
    tink::core::rtti
    tink::aead::xchacha20_poly1305_key
    tink::aead::xchacha20_poly1305_parameters
    tink::aead::internal::testing::aead_test_vector
    tink::aead::internal::testing::xchacha20_poly1305_test_vectors
)

tink_cc_library(
  NAME create_aes_gcm_siv_aead
  SRCS
    create_aes_gcm_siv_aead.cc
    create_aes_gcm_siv_aead.h
  DEPS
    absl::status_macros
    absl::statusor
    tink::core::aead
    tink::aead::aes_gcm_siv_key
    tink::aead::internal::aead_from_zero_copy
    tink::aead::internal::zero_copy_aead
    tink::aead::internal::zero_copy_aes_gcm_siv_boringssl
  PUBLIC
)

tink_cc_test(
  NAME create_aes_gcm_siv_aead_test
  SRCS
    create_aes_gcm_siv_aead_test.cc
  DEPS
    tink::aead::subtle::create_aes_gcm_siv_aead
    GTest::gmock
    absl::status_matchers
    absl::statusor
    absl::string_view
    tink::core::aead
    tink::core::rtti
    tink::aead::aes_gcm_siv_key
    tink::aead::aes_gcm_siv_parameters
    tink::aead::internal::testing::aead_test_vector
    tink::aead::internal::testing::aes_gcm_siv_test_vectors
)

tink_cc_library(
  NAME create_x_aes_gcm_aead
  SRCS
    create_x_aes_gcm_aead.cc
    create_x_aes_gcm_aead.h
  DEPS
    absl::status_macros
    absl::statusor
    tink::core::aead
    tink::aead::x_aes_gcm_key
    tink::aead::internal::aead_from_zero_copy
    tink::aead::internal::zero_copy_aead
    tink::aead::internal::zero_copy_x_aes_gcm_boringssl
  PUBLIC
)

tink_cc_test(
  NAME create_x_aes_gcm_aead_test
  SRCS
    create_x_aes_gcm_aead_test.cc
  DEPS
    tink::aead::subtle::create_x_aes_gcm_aead
    GTest::gmock
    absl::status_matchers
    absl::statusor
    absl::string_view
    tink::core::aead
    tink::core::rtti
    tink::aead::x_aes_gcm_key
    tink::aead::x_aes_gcm_parameters
    tink::aead::internal::testing::aead_test_vector
    tink::aead::internal::testing::x_aes_gcm_test_vectors
    tink::internal::fips_utils
)

tink_cc_library(
  NAME create_aes_gcm_siv_cord_aead
  SRCS
    create_aes_gcm_siv_cord_aead.cc
    create_aes_gcm_siv_cord_aead.h
  DEPS
    absl::statusor
    tink::aead::aes_gcm_siv_key
    tink::aead::cord_aead
    tink::aead::internal::cord_aes_gcm_siv_boringssl
  PUBLIC
)

tink_cc_test(
  NAME create_aes_gcm_siv_cord_aead_test
  SRCS
    create_aes_gcm_siv_cord_aead_test.cc
  DEPS
    tink::aead::subtle::create_aes_gcm_siv_cord_aead
    GTest::gmock
    absl::status_matchers
    absl::statusor
    absl::cord
    absl::string_view
    tink::core::rtti
    tink::aead::aes_gcm_siv_key
    tink::aead::aes_gcm_siv_parameters
    tink::aead::cord_aead
    tink::aead::internal::testing::aead_test_vector
    tink::aead::internal::testing::aes_gcm_siv_test_vectors
    tink::internal::fips_utils
)

tink_cc_library(
  NAME create_x_aes_gcm_cord_aead
  SRCS
    create_x_aes_gcm_cord_aead.cc
    create_x_aes_gcm_cord_aead.h
  DEPS
    absl::statusor
    tink::aead::cord_aead
    tink::aead::x_aes_gcm_key
    tink::aead::internal::cord_x_aes_gcm_boringssl
  PUBLIC
)

tink_cc_test(
  NAME create_x_aes_gcm_cord_aead_test
  SRCS
    create_x_aes_gcm_cord_aead_test.cc
  DEPS
    tink::aead::subtle::create_x_aes_gcm_cord_aead
    GTest::gmock
    absl::status_matchers
    absl::statusor
    absl::cord
    absl::string_view
    tink::core::rtti
    tink::aead::cord_aead
    tink::aead::x_aes_gcm_key
    tink::aead::x_aes_gcm_parameters
    tink::aead::internal::testing::aead_test_vector
    tink::aead::internal::testing::x_aes_gcm_test_vectors
    tink::internal::fips_utils
)
