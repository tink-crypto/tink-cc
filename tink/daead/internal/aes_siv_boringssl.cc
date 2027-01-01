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

#include "tink/daead/internal/aes_siv_boringssl.h"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <memory>
#include <string>
#include <utility>

#include "absl/algorithm/container.h"
#include "absl/status/status.h"
#include "absl/status/status_macros.h"
#include "absl/status/statusor.h"
#include "absl/strings/match.h"
#include "absl/strings/str_cat.h"
#include "absl/strings/string_view.h"
#include "absl/types/span.h"
#include "openssl/aes.h"
#include "openssl/mem.h"
#include "tink/daead/aes_siv_key.h"
#include "tink/daead/subtle/deterministic_aeads.h"
#include "tink/insecure_secret_key_access.h"
#include "tink/internal/aes_ctr128.h"
#include "tink/internal/aes_util.h"
#include "tink/internal/call_with_core_dump_protection.h"
#include "tink/internal/dfsan_forwarders.h"
#include "tink/internal/fips_utils.h"
#include "tink/internal/safe_stringops.h"
#include "tink/internal/secret_buffer.h"
#include "tink/partial_key_access.h"
#include "tink/secret_data.h"
#include "tink/subtle/subtle_util.h"
#include "tink/util/secret_data.h"

namespace crypto {
namespace tink {
namespace internal {
namespace {

constexpr size_t kBlockSize = internal::AesBlockSize();
// RFC 5297 Section 7 limits the number of components passed to S2V to at most
// 127. Since the plaintext is the final component, at most 126 associated data
// components may be passed.
constexpr size_t kMaxNumAssociatedDatas = 126;

using AesBlock = std::array<uint8_t, kBlockSize>;

class ScopedBlockCleanse {
 public:
  explicit ScopedBlockCleanse(AesBlock& block) : block_(block) {}
  ~ScopedBlockCleanse() { OPENSSL_cleanse(block_.data(), block_.size()); }

  ScopedBlockCleanse(const ScopedBlockCleanse&) = delete;
  ScopedBlockCleanse& operator=(const ScopedBlockCleanse&) = delete;

 private:
  AesBlock& block_;
};

absl::Span<const uint8_t> AsUint8Span(absl::string_view s) {
  return absl::MakeSpan(reinterpret_cast<const uint8_t*>(s.data()), s.size());
}

absl::StatusOr<util::SecretUniquePtr<AES_KEY>> InitializeAesKey(
    absl::Span<const uint8_t> key) {
  util::SecretUniquePtr<AES_KEY> aes_key = util::MakeSecretUniquePtr<AES_KEY>();
  if (CallWithCoreDumpProtection([&]() {
        return AES_set_encrypt_key(key.data(), 8 * key.size(), aes_key.get());
      }) != 0) {
    return absl::Status(absl::StatusCode::kInternal,
                        "could not initialize aes key");
  }
  return aes_key;
}

class AesSivBoringSslImpl : public subtle::DeterministicAeads {
 public:
  AesSivBoringSslImpl(util::SecretUniquePtr<AES_KEY> k1,
                      util::SecretUniquePtr<AES_KEY> k2,
                      absl::string_view output_prefix)
      : k1_(std::move(k1)),
        k2_(std::move(k2)),
        cmac_k1_(ComputeCmacK1()),
        cmac_k2_(ComputeCmacK2()),
        output_prefix_(output_prefix) {}

  SecretData ComputeCmacK1() const;
  SecretData ComputeCmacK2() const;

  void EncryptBlock(absl::Span<const uint8_t> in,
                    absl::Span<uint8_t> out) const;
  void Cmac(absl::Span<const uint8_t> data, absl::Span<uint8_t> mac) const;
  void CmacLong(absl::Span<const uint8_t> data, absl::Span<const uint8_t> last,
                absl::Span<uint8_t> mac) const;
  static void MultiplyByX(absl::Span<uint8_t> block);
  static void XorBlock(absl::Span<const uint8_t> x, absl::Span<const uint8_t> y,
                       absl::Span<uint8_t> res);
  void S2v(absl::Span<const absl::string_view> associated_datas,
           absl::string_view msg, absl::Span<uint8_t> siv) const;
  absl::Status AesCtrCrypt(absl::string_view in, absl::Span<const uint8_t> siv,
                           const AES_KEY* key, absl::Span<char> out) const;

  absl::StatusOr<std::string> EncryptDeterministically(
      absl::string_view plaintext,
      absl::string_view associated_data) const override {
    return EncryptDeterministicallyWithAssociatedDatas(
        plaintext, absl::MakeConstSpan(&associated_data, 1));
  }

  absl::StatusOr<std::string> DecryptDeterministically(
      absl::string_view ciphertext,
      absl::string_view associated_data) const override {
    return DecryptDeterministicallyWithAssociatedDatas(
        ciphertext, absl::MakeConstSpan(&associated_data, 1));
  }

  absl::StatusOr<std::string> EncryptDeterministicallyWithAssociatedDatas(
      absl::string_view plaintext,
      absl::Span<const absl::string_view> associated_datas) const override;
  absl::StatusOr<std::string> DecryptDeterministicallyWithAssociatedDatas(
      absl::string_view ciphertext,
      absl::Span<const absl::string_view> associated_datas) const override;

  static constexpr FipsCompatibility kFipsStatus = FipsCompatibility::kNotFips;

 private:
  const util::SecretUniquePtr<AES_KEY> k1_;
  const util::SecretUniquePtr<AES_KEY> k2_;
  const SecretData cmac_k1_;
  const SecretData cmac_k2_;
  const std::string output_prefix_;
};

SecretData AesSivBoringSslImpl::ComputeCmacK1() const {
  internal::SecretBuffer cmac_k1(kBlockSize, 0);
  CallWithCoreDumpProtection([&]() {
    absl::Span<uint8_t> cmac_k1_span = absl::MakeSpan(cmac_k1);
    EncryptBlock(cmac_k1_span, cmac_k1_span);
    MultiplyByX(cmac_k1_span);
  });
  return SecretData(std::move(cmac_k1));
}

SecretData AesSivBoringSslImpl::ComputeCmacK2() const {
  internal::SecretBuffer cmac_k2 = cmac_k1_.AsSecretBuffer();
  CallWithCoreDumpProtection([&]() { MultiplyByX(absl::MakeSpan(cmac_k2)); });
  return SecretData(std::move(cmac_k2));
}

void AesSivBoringSslImpl::EncryptBlock(absl::Span<const uint8_t> in,
                                       absl::Span<uint8_t> out) const {
  AES_encrypt(in.data(), out.data(), k1_.get());
}

// static
void AesSivBoringSslImpl::MultiplyByX(absl::Span<uint8_t> block) {
  // Carry over 0x87 if msb is 1, 0x00 if msb is 0.
  const uint8_t carry =
      static_cast<uint8_t>(0x87u & (0u - static_cast<unsigned>(block[0] >> 7)));
  for (size_t i = 0; i < kBlockSize - 1; ++i) {
    block[i] = static_cast<uint8_t>((block[i] << 1) | (block[i + 1] >> 7));
  }
  block[kBlockSize - 1] =
      static_cast<uint8_t>((block[kBlockSize - 1] << 1) ^ carry);
}

// static
void AesSivBoringSslImpl::XorBlock(absl::Span<const uint8_t> x,
                                   absl::Span<const uint8_t> y,
                                   absl::Span<uint8_t> res) {
  for (size_t i = 0; i < kBlockSize; ++i) {
    res[i] = x[i] ^ y[i];
  }
}

void AesSivBoringSslImpl::Cmac(absl::Span<const uint8_t> data,
                               absl::Span<uint8_t> mac) const {
  const size_t blocks = data.empty() ? 1 : (data.size() - 1) / kBlockSize + 1;
  const size_t last_block_idx = kBlockSize * (blocks - 1);
  const size_t last_block_size = data.size() - last_block_idx;
  AesBlock block{};
  ScopedBlockCleanse cleanse_block(block);
  for (size_t idx = 0; idx < last_block_idx; idx += kBlockSize) {
    XorBlock(block, data.subspan(idx, kBlockSize), absl::MakeSpan(block));
    EncryptBlock(block, absl::MakeSpan(block));
  }
  for (size_t j = 0; j < last_block_size; ++j) {
    block[j] ^= data[last_block_idx + j];
  }
  if (last_block_size == kBlockSize) {
    XorBlock(block, absl::MakeConstSpan(cmac_k1_), absl::MakeSpan(block));
  } else {
    block[last_block_size] ^= 0x80;
    XorBlock(block, absl::MakeConstSpan(cmac_k2_), absl::MakeSpan(block));
  }
  EncryptBlock(block, mac);
}

// Computes Cmac(XorEnd(data, last))
void AesSivBoringSslImpl::CmacLong(absl::Span<const uint8_t> data,
                                   absl::Span<const uint8_t> last,
                                   absl::Span<uint8_t> mac) const {
  AesBlock block{};
  ScopedBlockCleanse cleanse_block(block);
  absl::c_copy(data.subspan(0, kBlockSize), block.begin());
  size_t idx = kBlockSize;
  while (kBlockSize <= data.size() - idx) {
    EncryptBlock(block, absl::MakeSpan(block));
    XorBlock(block, data.subspan(idx, kBlockSize), absl::MakeSpan(block));
    idx += kBlockSize;
  }
  size_t remaining = data.size() - idx;
  for (size_t j = 0; j < kBlockSize - remaining; ++j) {
    block[remaining + j] ^= last[j];
  }
  if (remaining == 0) {
    XorBlock(block, absl::MakeConstSpan(cmac_k1_), absl::MakeSpan(block));
  } else {
    EncryptBlock(block, absl::MakeSpan(block));
    for (size_t j = 0; j < remaining; ++j) {
      block[j] ^= last[kBlockSize - remaining + j];
      block[j] ^= data[idx + j];
    }
    block[remaining] ^= 0x80;
    XorBlock(block, absl::MakeConstSpan(cmac_k2_), absl::MakeSpan(block));
  }
  EncryptBlock(block, mac);
}

void AesSivBoringSslImpl::S2v(
    absl::Span<const absl::string_view> associated_datas, absl::string_view msg,
    absl::Span<uint8_t> siv) const {
  // This stuff could be precomputed.
  AesBlock block{};
  ScopedBlockCleanse cleanse_block(block);
  Cmac(block, absl::MakeSpan(block));

  AesBlock aad_mac{};
  ScopedBlockCleanse cleanse_aad_mac(aad_mac);
  for (absl::string_view aad : associated_datas) {
    MultiplyByX(absl::MakeSpan(block));
    Cmac(AsUint8Span(aad), absl::MakeSpan(aad_mac));
    XorBlock(block, aad_mac, absl::MakeSpan(block));
  }

  if (msg.size() >= kBlockSize) {
    CmacLong(AsUint8Span(msg), block, siv);
  } else {
    MultiplyByX(absl::MakeSpan(block));
    for (size_t i = 0; i < msg.size(); ++i) {
      block[i] ^= static_cast<uint8_t>(msg[i]);
    }
    block[msg.size()] ^= 0x80;
    Cmac(block, siv);
  }
}

absl::Status AesSivBoringSslImpl::AesCtrCrypt(absl::string_view in,
                                              absl::Span<const uint8_t> siv,
                                              const AES_KEY* key,
                                              absl::Span<char> out) const {
  if (in.empty()) {
    return absl::OkStatus();
  }
  AesBlock iv{};
  ScopedBlockCleanse cleanse_iv(iv);
  absl::c_copy(siv.subspan(0, kBlockSize), iv.begin());
  iv[8] &= 0x7f;
  iv[12] &= 0x7f;
  return internal::AesCtr128Crypt(in, iv.data(), key, out);
}

absl::StatusOr<std::string>
AesSivBoringSslImpl::EncryptDeterministicallyWithAssociatedDatas(
    absl::string_view plaintext,
    absl::Span<const absl::string_view> associated_datas) const {
  if (associated_datas.size() > kMaxNumAssociatedDatas) {
    return absl::Status(
        absl::StatusCode::kInvalidArgument,
        absl::StrCat("too many associated datas: ", associated_datas.size(),
                     ", max allowed is ", kMaxNumAssociatedDatas));
  }
  if (plaintext.size() >
      std::numeric_limits<size_t>::max() - output_prefix_.size() - kBlockSize) {
    return absl::Status(absl::StatusCode::kInvalidArgument,
                        "plaintext too large");
  }
  size_t ciphertext_size =
      output_prefix_.size() + plaintext.size() + kBlockSize;
  std::string ciphertext;
  subtle::ResizeStringUninitialized(&ciphertext, ciphertext_size);
  std::copy(output_prefix_.begin(), output_prefix_.end(), ciphertext.begin());
  absl::Span<uint8_t> siv_span(
      reinterpret_cast<uint8_t*>(&ciphertext[output_prefix_.size()]),
      kBlockSize);
  // The ciphertext will be leaked in a std::string anyhow -- this is known to
  // the user, so we can assume it isn't sensitive.
  internal::ScopedAssumeRegionCoreDumpSafe ciphertextscope(&ciphertext[0],
                                                           ciphertext_size);

  CallWithCoreDumpProtection(
      [&]() { S2v(associated_datas, plaintext, siv_span); });
  absl::Status res = CallWithCoreDumpProtection([&]() {
    return AesCtrCrypt(
        plaintext, siv_span, k2_.get(),
        absl::MakeSpan(ciphertext).subspan(output_prefix_.size() + kBlockSize));
  });
  if (!res.ok()) {
    return res;
  }
  // Declassify the ciphertext: this is now safe to give to the adversary.
  // (Note: we currently do not propagate labels of the associated data).
  crypto::tink::internal::DfsanClearLabel(&ciphertext[0], ciphertext_size);
  return ciphertext;
}

absl::StatusOr<std::string>
AesSivBoringSslImpl::DecryptDeterministicallyWithAssociatedDatas(
    absl::string_view ciphertext,
    absl::Span<const absl::string_view> associated_datas) const {
  if (associated_datas.size() > kMaxNumAssociatedDatas) {
    return absl::Status(
        absl::StatusCode::kInvalidArgument,
        absl::StrCat("too many associated datas: ", associated_datas.size(),
                     ", max allowed is ", kMaxNumAssociatedDatas));
  }
  if (ciphertext.size() < output_prefix_.size() + kBlockSize) {
    return absl::Status(absl::StatusCode::kInvalidArgument,
                        "ciphertext too short");
  }
  if (!absl::StartsWith(ciphertext, output_prefix_)) {
    return absl::Status(absl::StatusCode::kInvalidArgument,
                        "decryption failed: output prefix mismatch");
  }
  ciphertext.remove_prefix(output_prefix_.size());
  size_t plaintext_size = ciphertext.size() - kBlockSize;
  std::string plaintext;
  subtle::ResizeStringUninitialized(&plaintext, plaintext_size);
  // The plaintext region is allowed to leak. In succesful decryptions, the
  // adversary can already get the plaintext via core dumps (since the API
  // specifies that the plaintext is in a std::string, so this is the users
  // responsibility). Hence, this gives adversaries access to data which is
  // stored *during* the computation, and data which would be erased because the
  // tag is wrong. Since AES SIV is a counter mode, this means that the
  // adversary can potentially obtain key streams for IVs for which he does
  // either not know a valid tag (which seems useless if he didn't see a valid
  // ciphertext) or without querying the actual ciphertext (which does not seem
  // useful). Hence, we declare this to be sufficiently safe at the moment.
  internal::ScopedAssumeRegionCoreDumpSafe scope(plaintext.data(),
                                                 plaintext_size);
  const absl::Span<const uint8_t> siv =
      AsUint8Span(ciphertext.substr(0, kBlockSize));
  ABSL_RETURN_IF_ERROR(CallWithCoreDumpProtection([&]() {
    return AesCtrCrypt(ciphertext.substr(kBlockSize), siv, k2_.get(),
                       absl::MakeSpan(plaintext));
  }));

  internal::SecretBuffer s2v(kBlockSize);

  // Note that we very much need to protect the calculation of the IV even when
  // the plaintext may be leaked.
  CallWithCoreDumpProtection(
      [&]() { S2v(associated_datas, plaintext, absl::MakeSpan(s2v)); });

  if (!SafeCryptoMemEquals(siv.data(), s2v.data(), kBlockSize)) {
    return absl::Status(absl::StatusCode::kInvalidArgument,
                        "invalid ciphertext");
  }
  // Declassify the plaintext: this is now safe to give to the adversary
  // (since the API specifies that the plaintext is in a std::string which
  // can leak so the user is responsible for this).
  if (plaintext_size > 0) {
    crypto::tink::internal::DfsanClearLabel(plaintext.data(), plaintext_size);
  }
  return plaintext;
}

}  // namespace

absl::StatusOr<std::unique_ptr<subtle::DeterministicAeads>> NewAesSivBoringSsl(
    const AesSivKey& key) {
  ABSL_RETURN_IF_ERROR(CheckFipsCompatibility<AesSivBoringSslImpl>());

  const int key_size = key.GetParameters().KeySizeInBytes();
  if (key_size != 32 && key_size != 64) {
    return absl::Status(absl::StatusCode::kInvalidArgument, "invalid key size");
  }
  const SecretData& key_bytes = key.GetKeyBytes(GetPartialKeyAccess())
                                    .Get(InsecureSecretKeyAccess::Get());
  if (key_bytes.size() != static_cast<size_t>(key_size)) {
    return absl::Status(absl::StatusCode::kInvalidArgument, "invalid key size");
  }
  ABSL_ASSIGN_OR_RETURN(util::SecretUniquePtr<AES_KEY> k1,
                        InitializeAesKey(absl::MakeSpan(key_bytes).subspan(
                            0, key_bytes.size() / 2)));
  ABSL_ASSIGN_OR_RETURN(util::SecretUniquePtr<AES_KEY> k2,
                        InitializeAesKey(absl::MakeSpan(key_bytes).subspan(
                            key_bytes.size() / 2)));

  return std::make_unique<AesSivBoringSslImpl>(std::move(k1), std::move(k2),
                                               key.GetOutputPrefix());
}

}  // namespace internal
}  // namespace tink
}  // namespace crypto
