#!/bin/bash
# Copyright 2022 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
################################################################################

# TESTING LOCALLY:
# First install Docker (go/installdocker). We need sudoless Docker.
# Next, the following commands install tink-cc into a new temporary directory
# and set TINK_BASE_DIR to tell the script which directory to use:
# $ export TINK_BASE_DIR="$(mktemp -d)"
# $ cd ${TINK_BASE_DIR}
# $ git clone sso://ise-crypto-internal/tink-cc tink_cc
# You can also patch a CL/PR with the command you find in the top right of the
# GOB review page.
#
# Next, set the container image to the one you want to use.
# $ export CONTAINER_IMAGE="us-docker.pkg.dev/tink-test-infrastructure/tink-ci-images/linux-tink-cc-base:latest"
# If you want to try with a new docker image, you can build it with
# $ docker buildx build <full path for folder containing Dockerfile>
# This outputs a hash you can use:
# $ export CONTAINER_IMAGE="sha256:<hash>".
# Run the script:
# $ sh tink_cc/kokoro/gcp_ubuntu/bazel_no_rtti/run_tests.sh

# Generated with openssl rand -hex 10
echo "================================================================================"
echo "Tink Script ID: 534f5ab0007021b44815 (quickly find the script from logs)"
echo "================================================================================"
set -euox pipefail

if [[ ! -v TINK_BASE_DIR ]] ; then
  TINK_BASE_DIR="$(echo "${KOKORO_ARTIFACTS_DIR}"/git*)"
fi
readonly TINK_BASE_DIR
echo "TINK_BASE_DIR is ${TINK_BASE_DIR}"
if [[ ! -v CONTAINER_IMAGE ]] ; then
  source \
    "${TINK_BASE_DIR}/tink_cc/kokoro/testutils/cc_test_container_images.sh"
  CONTAINER_IMAGE="${TINK_CC_BASE_IMAGE}"
fi
readonly CONTAINER_IMAGE
echo "CONTAINER_IMAGE is ${CONTAINER_IMAGE}"

cd "${TINK_BASE_DIR}/tink_cc"

if [[ -v TINK_REMOTE_BAZEL_CACHE_GCS_BUCKET ]]; then
  cp "${TINK_REMOTE_BAZEL_CACHE_SERVICE_KEY}" ./cache_key
  cat <<EOF > /tmp/env_variables.txt
BAZEL_REMOTE_CACHE_NAME=${TINK_REMOTE_BAZEL_CACHE_GCS_BUCKET}/bazel/${TINK_CC_BASE_IMAGE_HASH}
EOF
else
  touch /tmp/env_variables.txt
fi

### =========================================== EMBEDDED SCRIPT: _do_run_test.sh
### The _do_run_test.sh script will run as "tinkuser"
cat <<'EOF' > _do_run_test.sh
#!/bin/bash
set -euo pipefail

cd /home/tinkuser/tink_cc/

CACHE_FLAGS=()
if [[ -n "${BAZEL_REMOTE_CACHE_NAME:-}" ]]; then
  CACHE_FLAGS+=("--remote_cache=https://storage.googleapis.com/${BAZEL_REMOTE_CACHE_NAME}")
  CACHE_FLAGS+=("--google_credentials=$(realpath ./cache_key)")
  # Avoid downloading cached intermediate/top-level build outputs unless needed
  # by a local action.
  CACHE_FLAGS+=("--remote_download_minimal")
fi
readonly CACHE_FLAGS

echo "---------- CHECKING RTTI TYPE IDS"
./tools/check_rtti_type_ids.sh tink

# More targets will be added as -fno-rtti support expands, eventually replacing
# this list with '...'.
readonly TARGETS=(
  "//tink:aead"
  "//tink:annotations"
  "//tink:binary_keyset_writer_test"
  "//tink:chunked_mac"
  "//tink:cleartext_keyset_handle"
  "//tink:cleartext_keyset_handle_test"
  "//tink:configuration"
  "//tink:core/key_manager_impl"
  "//tink:core/key_type_manager"
  "//tink:core/private_key_manager_impl"
  "//tink:core/private_key_type_manager"
  "//tink:deterministic_aead"
  "//tink:hybrid_decrypt"
  "//tink:hybrid_encrypt"
  "//tink:key"
  "//tink:key_gen_configuration"
  "//tink:key_manager"
  "//tink:key_manager_test"
  "//tink:keyset_handle"
  "//tink:keyset_manager"
  "//tink:keyset_manager_test"
  "//tink:mac"
  "//tink:parameters"
  "//tink:primitive_wrapper"
  "//tink:private_key"
  "//tink:proto_keyset_format"
  "//tink:proto_keyset_format_test"
  "//tink:proto_parameters_format"
  "//tink:proto_parameters_format_test"
  "//tink:public_key_sign"
  "//tink:public_key_verify"
  "//tink:registry"
  "//tink:rtti"
  "//tink:rtti_test"
  "//tink:streaming_aead"
  "//tink:streaming_mac"
  "//tink/aead:aead_key"
  "//tink/aead:aead_parameters"
  "//tink/aead:aes_ctr_hmac_aead_key"
  "//tink/aead:aes_ctr_hmac_aead_parameters"
  "//tink/aead:aes_ctr_hmac_aead_parameters_test"
  "//tink/aead:aes_ctr_hmac_aead_proto_serialization"
  "//tink/aead:aes_eax_key"
  "//tink/aead:aes_eax_parameters"
  "//tink/aead:aes_eax_parameters_test"
  "//tink/aead:aes_eax_proto_serialization"
  "//tink/aead:aes_gcm_key"
  "//tink/aead:aes_gcm_parameters"
  "//tink/aead:aes_gcm_parameters_test"
  "//tink/aead:aes_gcm_proto_serialization"
  "//tink/aead:aes_gcm_siv_key"
  "//tink/aead:aes_gcm_siv_parameters"
  "//tink/aead:aes_gcm_siv_parameters_test"
  "//tink/aead:aes_gcm_siv_proto_serialization"
  "//tink/aead:chacha20_poly1305_key"
  "//tink/aead:chacha20_poly1305_parameters"
  "//tink/aead:chacha20_poly1305_parameters_test"
  "//tink/aead:chacha20_poly1305_proto_serialization"
  "//tink/aead:cord_aead"
  "//tink/aead:legacy_kms_aead_key"
  "//tink/aead:legacy_kms_aead_key_test"
  "//tink/aead:legacy_kms_aead_parameters"
  "//tink/aead:legacy_kms_aead_parameters_test"
  "//tink/aead:legacy_kms_aead_proto_serialization"
  "//tink/aead:legacy_kms_envelope_aead_key"
  "//tink/aead:legacy_kms_envelope_aead_key_test"
  "//tink/aead:legacy_kms_envelope_aead_parameters"
  "//tink/aead:legacy_kms_envelope_aead_parameters_test"
  "//tink/aead:legacy_kms_envelope_aead_proto_serialization"
  "//tink/aead:x_aes_gcm_key"
  "//tink/aead:x_aes_gcm_parameters"
  "//tink/aead:x_aes_gcm_parameters_test"
  "//tink/aead:x_aes_gcm_proto_serialization"
  "//tink/aead:xchacha20_poly1305_key"
  "//tink/aead:xchacha20_poly1305_parameters"
  "//tink/aead:xchacha20_poly1305_parameters_test"
  "//tink/aead:xchacha20_poly1305_proto_serialization"
  "//tink/aead/internal:aead_from_zero_copy"
  "//tink/aead/internal:aead_from_zero_copy_test"
  "//tink/aead/internal:zero_copy_aead"
  "//tink/aead/internal/testing/..."
  "//tink/config/internal/..."
  "//tink/daead:aes_siv_key"
  "//tink/daead:aes_siv_parameters"
  "//tink/daead:aes_siv_parameters_test"
  "//tink/daead:aes_siv_proto_serialization"
  "//tink/daead:deterministic_aead_key"
  "//tink/daead:deterministic_aead_parameters"
  "//tink/daead/subtle/..."
  "//tink/experimental/kem/..."
  "//tink/experimental/pqcrypto/kem:ml_kem_parameters"
  "//tink/experimental/pqcrypto/kem:ml_kem_parameters_test"
  "//tink/experimental/pqcrypto/kem:ml_kem_private_key"
  "//tink/experimental/pqcrypto/kem:ml_kem_private_key_test"
  "//tink/experimental/pqcrypto/kem:ml_kem_proto_serialization"
  "//tink/experimental/pqcrypto/kem:ml_kem_public_key"
  "//tink/experimental/pqcrypto/kem:ml_kem_public_key_test"
  "//tink/experimental/pqcrypto/kem/internal/..."
  "//tink/hybrid:ecies_parameters"
  "//tink/hybrid:ecies_private_key"
  "//tink/hybrid:ecies_proto_serialization"
  "//tink/hybrid:ecies_public_key"
  "//tink/hybrid:hpke_parameters"
  "//tink/hybrid:hpke_parameters_test"
  "//tink/hybrid:hpke_private_key"
  "//tink/hybrid:hpke_proto_serialization"
  "//tink/hybrid:hpke_public_key"
  "//tink/hybrid:hybrid_parameters"
  "//tink/hybrid:hybrid_private_key"
  "//tink/hybrid:hybrid_public_key"
  "//tink/internal:configuration_helper"
  "//tink/internal:configuration_impl"
  "//tink/internal:key_gen_configuration_impl"
  "//tink/internal:key_parser"
  "//tink/internal:key_parser_test"
  "//tink/internal:key_serializer"
  "//tink/internal:key_serializer_test"
  "//tink/internal:key_type_info_store"
  "//tink/internal:keyset_handle_access"
  "//tink/internal:keyset_handle_builder_entry"
  "//tink/internal:keyset_wrapper"
  "//tink/internal:keyset_wrapper_impl"
  "//tink/internal:keyset_wrapper_store"
  "//tink/internal:legacy_annotations"
  "//tink/internal:legacy_annotations_test"
  "//tink/internal:legacy_key_manager_impl"
  "//tink/internal:legacy_proto_key"
  "//tink/internal:legacy_proto_key_test"
  "//tink/internal:legacy_proto_parameters"
  "//tink/internal:legacy_proto_parameters_test"
  "//tink/internal:mutable_serialization_registry"
  "//tink/internal:mutable_serialization_registry_test"
  "//tink/internal:parameters_parser"
  "//tink/internal:parameters_parser_test"
  "//tink/internal:parameters_serializer"
  "//tink/internal:parameters_serializer_test"
  "//tink/internal:parser_index"
  "//tink/internal:parser_index_test"
  "//tink/internal:proto_key_serialization"
  "//tink/internal:proto_key_serialization_test"
  "//tink/internal:proto_parameters_serialization"
  "//tink/internal:proto_parameters_serialization_test"
  "//tink/internal:registry_impl"
  "//tink/internal:serialization"
  "//tink/internal:serialization_registry"
  "//tink/internal:serialization_registry_test"
  "//tink/internal:serialization_test_util"
  "//tink/internal:serialization_test_util_test"
  "//tink/internal:serializer_index"
  "//tink/internal:serializer_index_test"
  "//tink/internal:util"
  "//tink/internal/testing/..."
  "//tink/json/internal/..."
  "//tink/jwt:jwt_ecdsa_parameters"
  "//tink/jwt:jwt_ecdsa_parameters_test"
  "//tink/jwt:jwt_ecdsa_private_key"
  "//tink/jwt:jwt_ecdsa_proto_serialization"
  "//tink/jwt:jwt_ecdsa_public_key"
  "//tink/jwt:jwt_hmac_key"
  "//tink/jwt:jwt_hmac_key_test"
  "//tink/jwt:jwt_hmac_parameters"
  "//tink/jwt:jwt_hmac_parameters_test"
  "//tink/jwt:jwt_hmac_proto_serialization"
  "//tink/jwt:jwt_mac"
  "//tink/jwt:jwt_mac_key"
  "//tink/jwt:jwt_mac_parameters"
  "//tink/jwt:jwt_ml_dsa_parameters"
  "//tink/jwt:jwt_ml_dsa_parameters_test"
  "//tink/jwt:jwt_ml_dsa_private_key"
  "//tink/jwt:jwt_ml_dsa_proto_serialization"
  "//tink/jwt:jwt_ml_dsa_public_key"
  "//tink/jwt:jwt_public_key_sign"
  "//tink/jwt:jwt_public_key_verify"
  "//tink/jwt:jwt_rsa_ssa_pkcs1_parameters"
  "//tink/jwt:jwt_rsa_ssa_pkcs1_parameters_test"
  "//tink/jwt:jwt_rsa_ssa_pkcs1_private_key"
  "//tink/jwt:jwt_rsa_ssa_pkcs1_proto_serialization"
  "//tink/jwt:jwt_rsa_ssa_pkcs1_public_key"
  "//tink/jwt:jwt_rsa_ssa_pkcs1_public_key_test"
  "//tink/jwt:jwt_rsa_ssa_pss_parameters"
  "//tink/jwt:jwt_rsa_ssa_pss_parameters_test"
  "//tink/jwt:jwt_rsa_ssa_pss_private_key"
  "//tink/jwt:jwt_rsa_ssa_pss_proto_serialization"
  "//tink/jwt:jwt_rsa_ssa_pss_public_key"
  "//tink/jwt:jwt_rsa_ssa_pss_public_key_test"
  "//tink/jwt:jwt_signature_parameters"
  "//tink/jwt:jwt_signature_private_key"
  "//tink/jwt:jwt_signature_public_key"
  "//tink/jwt/internal:jwt_mac_internal"
  "//tink/jwt/internal:jwt_public_key_sign_internal"
  "//tink/jwt/internal:jwt_public_key_verify_internal"
  "//tink/jwt/internal/testing/..."
  "//tink/jwt/subtle/..."
  "//tink/kem/..."
  "//tink/keyderivation:key_derivation_key"
  "//tink/keyderivation:key_derivation_parameters"
  "//tink/keyderivation:keyset_deriver"
  "//tink/keyderivation:prf_based_key_derivation_key"
  "//tink/keyderivation:prf_based_key_derivation_parameters"
  "//tink/keyderivation:prf_based_key_derivation_parameters_test"
  "//tink/keyderivation:prf_based_key_derivation_proto_serialization"
  "//tink/keyderivation/internal:key_derivers"
  "//tink/keyderivation/internal:prf_based_key_derivation_key_creator"
  "//tink/mac:aes_cmac_key"
  "//tink/mac:aes_cmac_parameters"
  "//tink/mac:aes_cmac_parameters_test"
  "//tink/mac:aes_cmac_proto_serialization"
  "//tink/mac:hmac_key"
  "//tink/mac:hmac_parameters"
  "//tink/mac:hmac_parameters_test"
  "//tink/mac:hmac_proto_serialization"
  "//tink/mac:hmac_proto_serialization_test"
  "//tink/mac:mac_key"
  "//tink/mac:mac_parameters"
  "//tink/mac/internal:aes_cmac_proto_serialization_impl"
  "//tink/mac/internal:hmac_proto_serialization_impl"
  "//tink/mac/internal:hmac_proto_serialization_impl_test"
  "//tink/mac/subtle/..."
  "//tink/prf:aes_cmac_prf_key"
  "//tink/prf:aes_cmac_prf_parameters"
  "//tink/prf:aes_cmac_prf_parameters_test"
  "//tink/prf:aes_cmac_prf_proto_serialization"
  "//tink/prf:hkdf_prf_key"
  "//tink/prf:hkdf_prf_parameters"
  "//tink/prf:hkdf_prf_proto_serialization"
  "//tink/prf:hmac_prf_key"
  "//tink/prf:hmac_prf_parameters"
  "//tink/prf:hmac_prf_parameters_test"
  "//tink/prf:hmac_prf_proto_serialization"
  "//tink/prf:prf_key"
  "//tink/prf:prf_parameters"
  "//tink/prf:prf_set"
  "//tink/prf/subtle/..."
  "//tink/signature:chunked_prehash"
  "//tink/signature:composite_ml_dsa_parameters"
  "//tink/signature:composite_ml_dsa_parameters_test"
  "//tink/signature:composite_ml_dsa_private_key"
  "//tink/signature:composite_ml_dsa_proto_serialization"
  "//tink/signature:composite_ml_dsa_public_key"
  "//tink/signature:ecdsa_parameters"
  "//tink/signature:ecdsa_parameters_test"
  "//tink/signature:ecdsa_private_key"
  "//tink/signature:ecdsa_proto_serialization"
  "//tink/signature:ecdsa_public_key"
  "//tink/signature:ed25519_parameters"
  "//tink/signature:ed25519_parameters_test"
  "//tink/signature:ed25519_private_key"
  "//tink/signature:ed25519_proto_serialization"
  "//tink/signature:ed25519_public_key"
  "//tink/signature:ml_dsa_parameters"
  "//tink/signature:ml_dsa_parameters_test"
  "//tink/signature:ml_dsa_private_key"
  "//tink/signature:ml_dsa_private_key_test"
  "//tink/signature:ml_dsa_public_key"
  "//tink/signature:ml_dsa_public_key_test"
  "//tink/signature:predefined_signature_parameters"
  "//tink/signature:prehash"
  "//tink/signature:rsa_ssa_pkcs1_parameters"
  "//tink/signature:rsa_ssa_pkcs1_parameters_test"
  "//tink/signature:rsa_ssa_pkcs1_private_key"
  "//tink/signature:rsa_ssa_pkcs1_proto_serialization"
  "//tink/signature:rsa_ssa_pkcs1_public_key"
  "//tink/signature:rsa_ssa_pss_parameters"
  "//tink/signature:rsa_ssa_pss_parameters_test"
  "//tink/signature:rsa_ssa_pss_private_key"
  "//tink/signature:rsa_ssa_pss_proto_serialization"
  "//tink/signature:rsa_ssa_pss_public_key"
  "//tink/signature:sign_prehash"
  "//tink/signature:signature_parameters"
  "//tink/signature:signature_private_key"
  "//tink/signature:signature_public_key"
  "//tink/signature:slh_dsa_parameters"
  "//tink/signature:slh_dsa_parameters_test"
  "//tink/signature:slh_dsa_private_key"
  "//tink/signature:slh_dsa_public_key"
  "//tink/signature:slh_dsa_public_key_test"
  "//tink/signature/internal:ml_dsa_proto_serialization"
  "//tink/signature/internal:slh_dsa_proto_serialization"
  "//tink/signature/internal/testing/..."
  "//tink/streamingaead:aes_ctr_hmac_streaming_key"
  "//tink/streamingaead:aes_ctr_hmac_streaming_parameters"
  "//tink/streamingaead:aes_ctr_hmac_streaming_parameters_test"
  "//tink/streamingaead:aes_ctr_hmac_streaming_proto_serialization"
  "//tink/streamingaead:aes_gcm_hkdf_streaming_key"
  "//tink/streamingaead:aes_gcm_hkdf_streaming_parameters"
  "//tink/streamingaead:aes_gcm_hkdf_streaming_parameters_test"
  "//tink/streamingaead:aes_gcm_hkdf_streaming_proto_serialization"
  "//tink/streamingaead:streaming_aead_key"
  "//tink/streamingaead:streaming_aead_parameters"
  "//tink/streamingaead/internal/testing/..."
  "//tink/subtle/prf/..."
  "//tink/util/..."
  "//tools:check_rtti_type_ids_test"
)

# --nobuild_tests_only ensures non-test targets in TARGETS are built too.
echo "---------- BUILDING AND TESTING WITH -fno-rtti"
time bazelisk test --nobuild_tests_only \
  --cxxopt=-fno-rtti --cxxopt=-DTINK_USE_CUSTOM_RTTI \
  "${CACHE_FLAGS[@]}" -- "${TARGETS[@]}"
EOF
### ======================================================= END: _do_run_test.sh

chmod +x _do_run_test.sh

### =========================== EMBEDDED SCRIPT: _cp_switch_user_and_run_test.sh
### The _cp_switch_user_and_run_test.sh script will cp the build tree to a
### directory readable for tinkuser then execute _do_run_test.sh.
cat <<'EOF' > _cp_switch_user_and_run_test.sh
set -euo pipefail

echo "=== COPYING /tink_orig_dir to /home/tinkuser"

cp -r /tink_orig_dir/tink_cc /home/tinkuser
chown --recursive tinkuser:tinkgroup /home/tinkuser/tink_cc

su tinkuser /usr/bin/bash -c "/home/tinkuser/tink_cc/_do_run_test.sh"
exit
EOF
### ======================================= END: _cp_switch_user_and_run_test.sh


chmod +x _cp_switch_user_and_run_test.sh

if [[ ! -z "${TINK_GCR_SERVICE_KEY:-}" ]]; then
  gcloud auth activate-service-account --key-file="${TINK_GCR_SERVICE_KEY}"
  gcloud config set project tink-test-infrastructure
  gcloud auth configure-docker us-docker.pkg.dev --quiet
fi

echo "-- PULLING DOCKER IMAGE"
time docker pull "${CONTAINER_IMAGE}"

echo "-- RUNNING DOCKER"
time docker run \
  --network="host" \
  --mount type=bind,src="${TINK_BASE_DIR}",dst=/tink_orig_dir \
  --env-file /tmp/env_variables.txt \
  --rm \
  "${CONTAINER_IMAGE}" \
  bash -c "/tink_orig_dir/tink_cc/_cp_switch_user_and_run_test.sh"
