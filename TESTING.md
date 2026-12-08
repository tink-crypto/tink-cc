# Testing in Tink C++

Tink C++ uses [GoogleTest](https://google.github.io/googletest/) (and gMock) for
unit and integration tests, and
[Google Benchmark](https://github.com/google/benchmark) for benchmarks.

## GoogleTest Resources

*   [GoogleTest User's Guide](https://google.github.io/googletest/)
*   [GoogleTest Primer](https://google.github.io/googletest/primer.html)
*   [Advanced GoogleTest Topics](https://google.github.io/googletest/advanced.html)
*   [gMock for Dummies](https://google.github.io/googletest/gmock_for_dummies.html)
*   [Matchers Reference](https://google.github.io/googletest/reference/matchers.html)

Tink also provides C++ test helpers (such as `tink/util/test_matchers.h`,
`tink/util/test_util.h`, and `tink/util/test_keyset_handle.h`), available via
the `tink::testonly` target in CMake (when built with
`-DTINK_BUILD_TESTONLY=ON`) or the corresponding `testonly` targets in Bazel.

## Test and Benchmark Organization

Tests and benchmarks **must** be placed in separate source files:

*   `*_test.cc` for unit and integration tests (using GoogleTest).

    *   These should list a dependency on `GTest::gtest_main` in CMake, or
        `@googletest//:gtest_main` in Bazel.

*   `*_benchmark.cc` for benchmarks (using Google Benchmark).

    *   These should list a dependency on `benchmark::benchmark_main` in CMake,
        or `@google_benchmark//:benchmark_main` in Bazel.

This makes it easy to run tests or benchmarks separately when desired, and also
makes sure the right main function runs so they can accept the correct set of
command-line flags.

## Resilience to Separate BoringSSL Instances

Tink C++ statically embeds its own symbol-prefixed copy of BoringSSL with hidden
symbol visibility (`-fvisibility=hidden`) so that Tink insulates callers from
BoringSSL's unstable ABI and avoids symbol collisions with other OpenSSL or
BoringSSL libraries in the same binary.

When building tests (primarily with Tink compiled as a shared library), separate
instances of BoringSSL can exist in:

1.  The Tink library (`tink`),
2.  The `TESTONLY` helper library (`tink::testonly`), and
3.  The test executable itself.

Because each BoringSSL instance maintains its own global and thread-local state,
tests and helpers must follow these rules:

1.  Do not assume a shared BoringSSL error queue; always call `GetSslErrors()`
    from the failing compilation unit.

    *   Each BoringSSL instance has its own error queue, so error state cannot
        be assumed to be globally visible across compilation units.
    *   You may forward the BoringSSL errors to a caller via `absl::Status`,
        using `GetSslErrors()` as part of the error message. Be sure to follow
        best practices in cryptography to avoid leaking information this way.
    *   If the concrete error is exclusively needed for tests, you may provide a
        test-only helper that returns a detailed error, and a public wrapper
        that returns a redacted error.
    *   If the concrete error is exclusively needed for logging to possibly
        track down failures, but never is needed by callers, consider using
        `ABSL_VLOG` to log the detailed error message. The details then can be
        enabled by the command-line flag `--vmodule=...`, assuming the calling
        program uses Abseil Flags.

2.  Do not compare global BoringSSL objects using pointer equality.

    *   Separate BoringSSL instances have distinct static method tables and
        global objects. Pointer comparisons (such as `==`, `EXPECT_EQ`, or
        `IsOkAndHolds(EVP_sha256())`) on ciphers (`EVP_CIPHER*`), digests
        (`EVP_MD*`), AEADs (`EVP_AEAD*`), or other method objects can fail
        across library boundaries.
    *   Instead, inspect object identifiers or observable properties:
        *   For objects with numeric IDs (NIDs), compare the NID - for example,
            `ResultOf(EVP_MD_type, NID_sha256)` for `EVP_MD*` or
            `ResultOf(EVP_CIPHER_nid, NID_aes_128_gcm)` for `EVP_CIPHER*`.
            *   As NIDs are not guaranteed to remain the same across BoringSSL
                versions, printing their value isn't particularly useful. For
                human consumption, consider passing them through `OBJ_nid2sn` or
                `OBJ_nid2ln`, especially in test code that is expected to be
                sensitive to future code changes.
            *   This still assumes that the version of BoringSSL contained in
                the libraries is the same, which is a safe assumption in this
                case. However, for persistent or cross-process usage, the proper
                ID type is the OID. You can obtain it e.g. using `OBJ_nid2cbb`.
        *   For objects without NIDs (such as `EVP_AEAD*`), assert on their
            properties and behavior (for example, `EVP_AEAD_key_length`,
            `EVP_AEAD_nonce_length`, `EVP_AEAD_max_overhead`,
            `EVP_AEAD_max_tag_len`, and encryption or authentication behavior).
        *   In test code, feel free to use test vectors to be absolutely sure
            (obtainable from functions like `internal::GetXAesGcmTestVector()`).
