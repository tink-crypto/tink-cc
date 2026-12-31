// Copyright 2019 Google LLC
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

#include "tink/subtle/decrypting_random_access_stream.h"

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <limits>
#include <memory>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/memory/memory.h"
#include "absl/status/status.h"
#include "absl/status/status_matchers.h"
#include "absl/status/statusor.h"
#include "absl/strings/str_cat.h"
#include "absl/strings/string_view.h"
#include "tink/internal/test_random_access_stream.h"
#include "tink/output_stream.h"
#include "tink/random_access_stream.h"
#include "tink/streaming_aead.h"
#include "tink/subtle/random.h"
#include "tink/subtle/test_util.h"
#include "tink/util/buffer.h"
#include "tink/util/ostream_output_stream.h"

namespace crypto {
namespace tink {
namespace subtle {
namespace {

using ::absl_testing::IsOk;
using ::absl_testing::IsOkAndHolds;
using ::absl_testing::StatusIs;
using ::crypto::tink::internal::TestRandomAccessStream;
using ::crypto::tink::subtle::test::DummyStreamingAead;
using ::crypto::tink::subtle::test::DummyStreamSegmentDecrypter;
using ::crypto::tink::subtle::test::DummyStreamSegmentEncrypter;
using ::crypto::tink::subtle::test::WriteToStream;
using ::testing::HasSubstr;
using ::testing::TestParamInfo;
using ::testing::TestWithParam;
using ::testing::Values;

// A dummy RandomAccessStream that fakes its size.
class DummyRandomAccessStream : public RandomAccessStream {
 public:
  explicit DummyRandomAccessStream(int64_t size, int ct_offset)
      : size_(size), ct_offset_(ct_offset) {}

  absl::Status PRead(int64_t position, int count,
                     crypto::tink::util::Buffer* dest_buffer) override {
    if (position == ct_offset_) {
      // Someone attempts to read the header, return the same dummy value that
      // DummyStreamSegmentDecrypter expects.
      auto status = dest_buffer->set_size(count);
      if (!status.ok()) return status;
      std::memset(dest_buffer->get_mem_block(), 'h', count);
    }
    return absl::OkStatus();
  }

  absl::StatusOr<int64_t> size() override { return size_; }

 private:
  int64_t size_;
  int ct_offset_;
};

// A RandomAccessStream whose size() reports `reported_size`, while PRead()
// serves `content`. This models a ciphertext that is truncated after the
// decrypting stream has read its size.
class ShrunkRandomAccessStream : public RandomAccessStream {
 public:
  ShrunkRandomAccessStream(std::string content, int64_t reported_size)
      : stream_(std::move(content)), reported_size_(reported_size) {}

  absl::Status PRead(int64_t position, int count,
                     crypto::tink::util::Buffer* dest_buffer) override {
    return stream_.PRead(position, count, dest_buffer);
  }

  absl::StatusOr<int64_t> size() override { return reported_size_; }

 private:
  TestRandomAccessStream stream_;
  int64_t reported_size_;
};

// Returns a ciphertext resulting from encryption of 'pt' with 'aad' as
// associated data, using 'saead'.
std::string GetCiphertext(StreamingAead* saead, absl::string_view pt,
                          absl::string_view aad, int ct_offset) {
  // Prepare ciphertext destination stream.
  auto ct_stream = std::make_unique<std::stringstream>();
  // Write ct_offset 'o'-characters for the ciphertext offset.
  *ct_stream << std::string(ct_offset, 'o');
  // A reference to the ciphertext buffer.
  auto ct_buf = ct_stream->rdbuf();
  std::unique_ptr<OutputStream> ct_destination(
      std::make_unique<util::OstreamOutputStream>(std::move(ct_stream)));

  // Compute the ciphertext.
  auto enc_stream_result =
      saead->NewEncryptingStream(std::move(ct_destination), aad);
  EXPECT_THAT(enc_stream_result, IsOk());
  EXPECT_THAT(WriteToStream(enc_stream_result.value().get(), pt), IsOk());

  return ct_buf->str();
}

// Creates an RandomAccessStream that contains ciphertext resulting
// from encryption of 'pt' with 'aad' as associated data, using 'saead'.
std::unique_ptr<RandomAccessStream> GetCiphertextSource(StreamingAead* saead,
                                                        absl::string_view pt,
                                                        absl::string_view aad,
                                                        int ct_offset) {
  return std::make_unique<TestRandomAccessStream>(
      GetCiphertext(saead, pt, aad, ct_offset));
}

TEST(DecryptingRandomAccessStreamTest, NegativeCiphertextOffset) {
  int pt_segment_size = 100;
  int header_size = 20;
  int ct_offset = -1;
  auto seg_decrypter = std::make_unique<DummyStreamSegmentDecrypter>(
      pt_segment_size, header_size, ct_offset);
  int64_t ciphertext_size = 100;

  EXPECT_THAT(
      DecryptingRandomAccessStream::New(
          std::move(seg_decrypter),
          std::make_unique<DummyRandomAccessStream>(ciphertext_size, ct_offset))
          .status(),
      StatusIs(absl::StatusCode::kInvalidArgument,
               HasSubstr("The ciphertext offset must be non-negative")));
}

TEST(DecryptingRandomAccessStreamTest,
     SizeOfFirstSegmentIsSmallerOrEqualToZero) {
  int header_size = 20;
  int ct_offset = 0;
  // Make pt_segment_size equal to ct_offset + header_size. This means size of
  // the first segment is zero.
  int pt_segment_size = ct_offset + header_size;
  auto seg_decrypter = std::make_unique<DummyStreamSegmentDecrypter>(
      pt_segment_size, header_size, ct_offset);
  int64_t ciphertext_size = 100;

  EXPECT_THAT(
      DecryptingRandomAccessStream::New(
          std::move(seg_decrypter),
          std::make_unique<DummyRandomAccessStream>(ciphertext_size, ct_offset))
          .status(),
      StatusIs(absl::StatusCode::kInvalidArgument,
               HasSubstr("greater than 0")));
}

TEST(DecryptingRandomAccessStreamTest, TooManySegments) {
  int header_size = 1;
  int ct_offset = 0;
  // Use a valid pt_segment_size which is larger than ct_offset + header_size.
  int pt_segment_size = ct_offset + header_size + 1;
  auto seg_decrypter = std::make_unique<DummyStreamSegmentDecrypter>(
      pt_segment_size, header_size, ct_offset);

  // Use an invalid segment_count larger than 2^32.
  int64_t segment_count =
      static_cast<int64_t>(std::numeric_limits<uint32_t>::max()) + 2;
  // Based on this calculation:
  // segment_count = ciphertext_size / ciphertext_segment_size
  // -> ciphertext_size = segment_count * ciphertext_segment_size
  int64_t ciphertext_size =
      segment_count * seg_decrypter->get_ciphertext_segment_size();
  auto dec_stream_result = DecryptingRandomAccessStream::New(
      std::move(seg_decrypter),
      std::make_unique<DummyRandomAccessStream>(ciphertext_size, ct_offset));
  EXPECT_THAT(dec_stream_result, IsOk());
  auto dec_stream = std::move(dec_stream_result.value());

  auto result = dec_stream->size();
  EXPECT_EQ(absl::StatusCode::kInvalidArgument, result.status().code());
  EXPECT_THAT(std::string(result.status().message()),
              HasSubstr("too many segments"));
}

TEST(DecryptingRandomAccessStreamTest, ZeroCiphertextSize) {
  constexpr int kHeaderSize = 10;
  constexpr int kCtOffset = 0;
  constexpr int kPtSegmentSize = 50;
  absl::StatusOr<std::unique_ptr<RandomAccessStream>> dec_stream =
      DecryptingRandomAccessStream::New(
          std::make_unique<DummyStreamSegmentDecrypter>(
              kPtSegmentSize, kHeaderSize, kCtOffset),
          std::make_unique<DummyRandomAccessStream>(/*size=*/0, kCtOffset));
  ASSERT_THAT(dec_stream, IsOk());

  EXPECT_THAT((*dec_stream)->size(),
              StatusIs(absl::StatusCode::kInvalidArgument,
                       HasSubstr("ciphertext stream is too short")));
}

TEST(DecryptingRandomAccessStreamTest, NegativeCiphertextSize) {
  constexpr int kHeaderSize = 10;
  constexpr int kCtOffset = 0;
  constexpr int kPtSegmentSize = 50;
  absl::StatusOr<std::unique_ptr<RandomAccessStream>> dec_stream =
      DecryptingRandomAccessStream::New(
          std::make_unique<DummyStreamSegmentDecrypter>(
              kPtSegmentSize, kHeaderSize, kCtOffset),
          std::make_unique<DummyRandomAccessStream>(/*size=*/-100, kCtOffset));
  ASSERT_THAT(dec_stream, IsOk());

  EXPECT_THAT((*dec_stream)->size(),
              StatusIs(absl::StatusCode::kInvalidArgument,
                       HasSubstr("ciphertext stream is too short")));
}

TEST(DecryptingRandomAccessStreamTest, BasicDecryption) {
  for (int pt_size : {1, 5, 20, 42, 100, 1000, 10000}) {
    std::string plaintext = subtle::Random::GetRandomBytes(pt_size);
    for (int pt_segment_size : {50, 100, 123}) {
      for (int header_size : {5, 10, 15}) {
        for (int ct_offset : {0, 1, 5, 12}) {
          SCOPED_TRACE(absl::StrCat(
              "pt_size = ", pt_size, ", pt_segment_size = ", pt_segment_size,
              ", header_size = ", header_size, ", ct_offset = ", ct_offset));
          DummyStreamingAead saead(pt_segment_size, header_size, ct_offset);
          // Pre-compute the ciphertext.
          auto ciphertext =
              GetCiphertextSource(&saead, plaintext, "some aad", ct_offset);
          // Check the decryption of the pre-computed ciphertext.
          auto seg_decrypter = std::make_unique<DummyStreamSegmentDecrypter>(
              pt_segment_size, header_size, ct_offset);
          auto dec_stream_result = DecryptingRandomAccessStream::New(
              std::move(seg_decrypter), std::move(ciphertext));
          EXPECT_THAT(dec_stream_result, IsOk());
          auto dec_stream = std::move(dec_stream_result.value());
          EXPECT_EQ(pt_size, dec_stream->size().value());
          std::string decrypted;
          auto status = internal::ReadAllFromRandomAccessStream(
              dec_stream.get(), decrypted);
          EXPECT_THAT(status, StatusIs(absl::StatusCode::kOutOfRange,
                                       HasSubstr("EOF")));
          EXPECT_EQ(plaintext, decrypted);
        }
      }
    }
  }
}

TEST(DecryptingRandomAccessStreamTest, SelectiveDecryption) {
  for (int pt_size : {1, 20, 42, 100, 1000, 10000}) {
    std::string plaintext = subtle::Random::GetRandomBytes(pt_size);
    for (int pt_segment_size : {50, 100, 200}) {
      for (int header_size : {5, 10, 20}) {
        for (int ct_offset : {0, 1, 10}) {
          SCOPED_TRACE(absl::StrCat(
              "pt_size = ", pt_size, ", pt_segment_size = ", pt_segment_size,
              ", header_size = ", header_size, ", ct_offset = ", ct_offset));
          DummyStreamingAead saead(pt_segment_size, header_size, ct_offset);
          // Pre-compute the ciphertext.
          auto ciphertext =
              GetCiphertextSource(&saead, plaintext, "some aad", ct_offset);
          // Check the decryption of the pre-computed ciphertext.
          auto seg_decrypter = std::make_unique<DummyStreamSegmentDecrypter>(
              pt_segment_size, header_size, ct_offset);
          auto dec_stream_result = DecryptingRandomAccessStream::New(
              std::move(seg_decrypter), std::move(ciphertext));
          EXPECT_THAT(dec_stream_result, IsOk());
          auto dec_stream = std::move(dec_stream_result.value());
          for (int position : {0, 1, 2, pt_size / 2, pt_size - 1}) {
            for (int chunk_size : {1, pt_size / 2, pt_size}) {
              SCOPED_TRACE(absl::StrCat("position = ", position,
                                        ", chunk_size = ", chunk_size));
              auto buffer =
                  std::move(util::Buffer::New(std::max(chunk_size, 1)).value());
              auto status =
                  dec_stream->PRead(position, chunk_size, buffer.get());
              if (position <= pt_size) {
                EXPECT_TRUE(status.ok() ||
                            status.code() == absl::StatusCode::kOutOfRange);
              } else {
                EXPECT_THAT(status,
                            StatusIs(absl::StatusCode::kInvalidArgument));
              }
              EXPECT_EQ(std::min(chunk_size, std::max(pt_size - position, 0)),
                        buffer->size());
              EXPECT_EQ(0,
                        std::memcmp(plaintext.data() + position,
                                    buffer->get_mem_block(), buffer->size()));
            }
          }
        }
      }
    }
  }
}

TEST(DecryptingRandomAccessStreamTest, TruncatedCiphertextDecryption) {
  for (int pt_size : {100, 200, 1000}) {
    std::string plaintext = subtle::Random::GetRandomBytes(pt_size);
    for (int pt_segment_size : {50, 70}) {
      for (int header_size : {5, 10, 20}) {
        for (int ct_offset : {0, 1, 10}) {
          SCOPED_TRACE(absl::StrCat(
              "pt_size = ", pt_size, ", pt_segment_size = ", pt_segment_size,
              ", header_size = ", header_size, ", ct_offset = ", ct_offset));
          DummyStreamingAead saead(pt_segment_size, header_size, ct_offset);
          // Pre-compute the ciphertext.
          auto ct = GetCiphertext(&saead, plaintext, "some aad", ct_offset);
          // Check the decryption of a truncated ciphertext.
          auto seg_decrypter = std::make_unique<DummyStreamSegmentDecrypter>(
              pt_segment_size, header_size, ct_offset);
          for (int trunc_ct_size : {header_size + ct_offset,
                  static_cast<int>(ct.size()) - 1,
                  static_cast<int>(ct.size()) - pt_segment_size,
                  static_cast<int>(ct.size())
                      - seg_decrypter->get_ciphertext_segment_size()}) {
            for (int chunk_size : {pt_size}) {
              SCOPED_TRACE(absl::StrCat("ct_size = ", ct.size(),
                                        ", trunc_ct_size = ", trunc_ct_size,
                                        ", chunk_size = ", chunk_size));
              auto trunc_ct = std::make_unique<TestRandomAccessStream>(
                  ct.substr(0, trunc_ct_size));
              int position = 0;
              auto per_stream_seg_decrypter =
                  std::make_unique<DummyStreamSegmentDecrypter>(
                      pt_segment_size, header_size, ct_offset);
              auto dec_stream_result = DecryptingRandomAccessStream::New(
                  std::move(per_stream_seg_decrypter), std::move(trunc_ct));
              EXPECT_THAT(dec_stream_result, IsOk());
              auto dec_stream = std::move(dec_stream_result.value());
              auto buffer = std::move(util::Buffer::New(chunk_size).value());
              auto status =
                  dec_stream->PRead(position, chunk_size, buffer.get());
              EXPECT_THAT(status, StatusIs(absl::StatusCode::kInvalidArgument));
            }
          }
        }
      }
    }
  }
}

TEST(DecryptingRandomAccessStreamTest, OutOfRangeDecryption) {
  for (int pt_size : {0, 20, 42, 100, 1000, 10000}) {
    std::string plaintext = subtle::Random::GetRandomBytes(pt_size);
    for (int pt_segment_size : {50, 100, 123}) {
      for (int header_size : {5, 10, 20}) {
        SCOPED_TRACE(absl::StrCat("pt_size = ", pt_size,
                                  ", pt_segment_size = ", pt_segment_size,
                                  ", header_size = ", header_size));
        int ct_offset = 0;
        DummyStreamingAead saead(pt_segment_size, header_size, ct_offset);
        // Pre-compute the ciphertext.
        auto ciphertext =
            GetCiphertextSource(&saead, plaintext, "some aad", ct_offset);
        // Check the decryption of the pre-computed ciphertext.
        auto seg_decrypter = std::make_unique<DummyStreamSegmentDecrypter>(
            pt_segment_size, header_size, ct_offset);
        auto dec_stream_result = DecryptingRandomAccessStream::New(
            std::move(seg_decrypter), std::move(ciphertext));
        EXPECT_THAT(dec_stream_result, IsOk());
        auto dec_stream = std::move(dec_stream_result.value());
        int chunk_size = 1;
        auto buffer = std::move(util::Buffer::New(chunk_size).value());
        int position = pt_size;
        // Negative chunk size.
        auto status = dec_stream->PRead(position, -1, buffer.get());
        EXPECT_THAT(status, StatusIs(absl::StatusCode::kInvalidArgument));

        // Negative position.
        status = dec_stream->PRead(-1, chunk_size, buffer.get());
        EXPECT_THAT(status, StatusIs(absl::StatusCode::kInvalidArgument));

        // Reading at EOF.
        status = dec_stream->PRead(position, chunk_size, buffer.get());
        EXPECT_THAT(status, StatusIs(absl::StatusCode::kOutOfRange));

        // Reading past EOF.
        status = dec_stream->PRead(position + 1 , chunk_size, buffer.get());
        EXPECT_THAT(status, StatusIs(absl::StatusCode::kInvalidArgument));
      }
    }
  }
}

TEST(DecryptingRandomAccessStreamTest, WrongCiphertext) {
  int pt_segment_size = 42;
  int header_size = 10;
  int ct_offset = 0;
  for (int ct_size : {0, 10, 100}) {
    SCOPED_TRACE(absl::StrCat("ct_size = ", ct_size));
    // Try decrypting a wrong ciphertext.
    auto wrong_ct = std::make_unique<TestRandomAccessStream>(
        subtle::Random::GetRandomBytes(ct_size));
    auto seg_decrypter = std::make_unique<DummyStreamSegmentDecrypter>(
        pt_segment_size, header_size, ct_offset);
    auto dec_stream_result = DecryptingRandomAccessStream::New(
        std::move(seg_decrypter), std::move(wrong_ct));
    EXPECT_THAT(dec_stream_result, IsOk());
    auto dec_stream = std::move(dec_stream_result.value());
    int chunk_size = 1;
    int position = 0;
    auto buffer = std::move(util::Buffer::New(chunk_size).value());
    auto status = dec_stream->PRead(position, chunk_size, buffer.get());
    EXPECT_THAT(status, StatusIs(absl::StatusCode::kInvalidArgument));
  }
}

TEST(DecryptingRandomAccessStreamTest, CiphertextTruncatedAfterInitialization) {
  const int pt_size = 1000;
  const int pt_segment_size = 100;
  const int header_size = 10;
  const int ct_offset = 0;
  std::string plaintext = subtle::Random::GetRandomBytes(pt_size);
  DummyStreamingAead saead(pt_segment_size, header_size, ct_offset);
  std::string ct = GetCiphertext(&saead, plaintext, "some aad", ct_offset);
  int ct_segment_size =
      DummyStreamSegmentDecrypter(pt_segment_size, header_size, ct_offset)
          .get_ciphertext_segment_size();
  // Cut the ciphertext inside a segment that is not the last one, and at the
  // boundary right after a segment that is not the last one.
  for (int trunc_ct_size : {3 * ct_segment_size + 7, 3 * ct_segment_size,
                            ct_segment_size}) {
    for (int position : {0, 1, pt_segment_size, 2 * pt_segment_size + 5}) {
      SCOPED_TRACE(absl::StrCat("trunc_ct_size = ", trunc_ct_size,
                                ", position = ", position));
      auto dec_stream_result = DecryptingRandomAccessStream::New(
          std::make_unique<DummyStreamSegmentDecrypter>(
              pt_segment_size, header_size, ct_offset),
          std::make_unique<ShrunkRandomAccessStream>(
              ct.substr(0, trunc_ct_size), ct.size()));
      ASSERT_THAT(dec_stream_result, IsOk());
      auto dec_stream = std::move(dec_stream_result.value());
      ASSERT_EQ(dec_stream->size().value(), pt_size);
      int count = pt_size - position;
      auto buffer = std::move(util::Buffer::New(count).value());
      absl::Status status = dec_stream->PRead(position, count, buffer.get());
      // A truncated ciphertext must be reported as an error, and whatever was
      // written to the buffer must be the plaintext at that position.
      EXPECT_THAT(status, StatusIs(absl::StatusCode::kInvalidArgument));
      ASSERT_LE(buffer->size(), count);
      EXPECT_EQ(absl::string_view(buffer->get_mem_block(), buffer->size()),
                absl::string_view(plaintext).substr(position, buffer->size()));
    }
  }
}

TEST(DecryptingRandomAccessStreamTest, ReadAtEndAfterFullLastSegment) {
  const int pt_segment_size = 100;
  const int header_size = 10;
  for (int ct_offset : {0, 5}) {
    // The plaintext exactly fills the last segment.
    for (int pt_size : {pt_segment_size - header_size - ct_offset,
                        3 * pt_segment_size - header_size - ct_offset}) {
      SCOPED_TRACE(absl::StrCat("ct_offset = ", ct_offset,
                                ", pt_size = ", pt_size));
      std::string plaintext = subtle::Random::GetRandomBytes(pt_size);
      DummyStreamingAead saead(pt_segment_size, header_size, ct_offset);
      auto dec_stream_result = DecryptingRandomAccessStream::New(
          std::make_unique<DummyStreamSegmentDecrypter>(
              pt_segment_size, header_size, ct_offset),
          GetCiphertextSource(&saead, plaintext, "some aad", ct_offset));
      ASSERT_THAT(dec_stream_result, IsOk());
      auto dec_stream = std::move(dec_stream_result.value());
      ASSERT_EQ(dec_stream->size().value(), pt_size);
      auto buffer = std::move(util::Buffer::New(10).value());
      EXPECT_THAT(dec_stream->PRead(pt_size, 10, buffer.get()),
                  StatusIs(absl::StatusCode::kOutOfRange));
      EXPECT_EQ(buffer->size(), 0);
      EXPECT_THAT(dec_stream->PRead(pt_size - 1, 10, buffer.get()),
                  StatusIs(absl::StatusCode::kOutOfRange));
      ASSERT_EQ(buffer->size(), 1);
      EXPECT_EQ(buffer->get_mem_block()[0], plaintext.back());
    }
  }
}

TEST(DecryptingRandomAccessStreamTest, NullSegmentDecrypter) {
  auto ct_stream =
      std::make_unique<TestRandomAccessStream>("some ciphertext contents");
  auto dec_stream_result =
      DecryptingRandomAccessStream::New(nullptr, std::move(ct_stream));
  EXPECT_THAT(dec_stream_result.status(),
              StatusIs(absl::StatusCode::kInvalidArgument,
                       HasSubstr("segment_decrypter must be non-null")));
}

TEST(DecryptingRandomAccessStreamTest, NullCiphertextSource) {
  int pt_segment_size = 42;
  int header_size = 10;
  int ct_offset = 0;
  auto seg_decrypter = std::make_unique<DummyStreamSegmentDecrypter>(
      pt_segment_size, header_size, ct_offset);
  auto dec_stream_result =
      DecryptingRandomAccessStream::New(std::move(seg_decrypter), nullptr);
  EXPECT_THAT(dec_stream_result.status(),
              StatusIs(absl::StatusCode::kInvalidArgument,
                       HasSubstr("cipertext_source must be non-null")));
}

struct PReadAtEofTestCase {
  std::string test_name;
  int pt_size;
};

using DecryptingRandomAccessStreamEofTest = TestWithParam<PReadAtEofTestCase>;

TEST_P(DecryptingRandomAccessStreamEofTest,
       PReadAtEofAuthenticatesFinalSegment) {
  constexpr int kPtSegmentSize = 50;
  constexpr int kHeaderSize = 10;
  constexpr int kCtOffset = 0;
  const int pt_size = GetParam().pt_size;
  DummyStreamingAead saead(kPtSegmentSize, kHeaderSize, kCtOffset);
  std::string plaintext = subtle::Random::GetRandomBytes(pt_size);
  std::string ciphertext =
      GetCiphertext(&saead, plaintext, "some aad", kCtOffset);

  absl::StatusOr<std::unique_ptr<util::Buffer>> buffer = util::Buffer::New(4);
  ASSERT_THAT(buffer, IsOk());

  // Valid ciphertext at EOF returns OUT_OF_RANGE with 0 bytes read.
  absl::StatusOr<std::unique_ptr<RandomAccessStream>> valid_stream =
      DecryptingRandomAccessStream::New(
          std::make_unique<DummyStreamSegmentDecrypter>(
              kPtSegmentSize, kHeaderSize, kCtOffset),
          std::make_unique<TestRandomAccessStream>(ciphertext));
  ASSERT_THAT(valid_stream, IsOk());
  EXPECT_THAT((*valid_stream)->size(), IsOkAndHolds(pt_size));
  EXPECT_THAT((*valid_stream)->PRead(pt_size, 0, buffer->get()), IsOk());
  EXPECT_THAT((*valid_stream)->PRead(pt_size, 4, buffer->get()),
              StatusIs(absl::StatusCode::kOutOfRange));
  EXPECT_EQ((*buffer)->size(), 0);

  // Corrupted final segment tag at EOF must fail authentication.
  std::string corrupted_ciphertext = ciphertext;
  corrupted_ciphertext.back() ^= 0x01;
  absl::StatusOr<std::unique_ptr<RandomAccessStream>> corrupted_stream =
      DecryptingRandomAccessStream::New(
          std::make_unique<DummyStreamSegmentDecrypter>(
              kPtSegmentSize, kHeaderSize, kCtOffset),
          std::make_unique<TestRandomAccessStream>(corrupted_ciphertext));
  ASSERT_THAT(corrupted_stream, IsOk());
  EXPECT_THAT((*corrupted_stream)->PRead(pt_size, 4, buffer->get()),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

INSTANTIATE_TEST_SUITE_P(
    DecryptingRandomAccessStreamEofTests, DecryptingRandomAccessStreamEofTest,
    Values(
        // Empty stream (0B, single empty segment).
        PReadAtEofTestCase{"EmptyStream", 0},
        // Exact 2-full-segment stream (40B + 50B = 90B).
        PReadAtEofTestCase{"ExactFullSegments", 90}),
    [](const TestParamInfo<PReadAtEofTestCase>& info) {
      return info.param.test_name;
    });

TEST(DecryptingRandomAccessStreamTest, PReadPastEndWithEmptyFinalSegment) {
  constexpr int kPtSegmentSize = 50;
  constexpr int kHeaderSize = 10;
  constexpr int kCtOffset = 0;
  constexpr int kFirstPtSegmentSize = kPtSegmentSize - kHeaderSize - kCtOffset;

  // Build a 2-segment ciphertext whose final segment has 0 plaintext bytes.
  DummyStreamSegmentEncrypter encrypter(kPtSegmentSize, kHeaderSize, kCtOffset);
  std::string plaintext = subtle::Random::GetRandomBytes(kFirstPtSegmentSize);
  std::string ciphertext(encrypter.get_header().begin(),
                         encrypter.get_header().end());
  std::vector<uint8_t> ct_segment;
  ASSERT_THAT(encrypter.EncryptSegment(
                  std::vector<uint8_t>(plaintext.begin(), plaintext.end()),
                  /*is_last_segment=*/false, &ct_segment),
              IsOk());
  ciphertext.append(reinterpret_cast<const char*>(ct_segment.data()),
                    ct_segment.size());
  ASSERT_THAT(
      encrypter.EncryptSegment(/*plaintext=*/{}, /*is_last_segment=*/true,
                               &ct_segment),
      IsOk());
  ciphertext.append(reinterpret_cast<const char*>(ct_segment.data()),
                    ct_segment.size());

  absl::StatusOr<std::unique_ptr<util::Buffer>> buffer =
      util::Buffer::New(kFirstPtSegmentSize + 10);
  ASSERT_THAT(buffer, IsOk());

  absl::StatusOr<std::unique_ptr<RandomAccessStream>> valid_stream =
      DecryptingRandomAccessStream::New(
          std::make_unique<DummyStreamSegmentDecrypter>(
              kPtSegmentSize, kHeaderSize, kCtOffset),
          std::make_unique<TestRandomAccessStream>(ciphertext));
  ASSERT_THAT(valid_stream, IsOk());
  EXPECT_THAT((*valid_stream)->size(), IsOkAndHolds(kFirstPtSegmentSize));
  EXPECT_THAT(
      (*valid_stream)->PRead(0, kFirstPtSegmentSize + 10, buffer->get()),
      StatusIs(absl::StatusCode::kOutOfRange));
  EXPECT_EQ(absl::string_view(
                reinterpret_cast<const char*>((*buffer)->get_mem_block()),
                (*buffer)->size()),
            plaintext);

  // Corrupted empty final segment tag must fail authentication when read past
  // the first segment.
  std::string corrupted_ciphertext = ciphertext;
  corrupted_ciphertext.back() ^= 0x01;
  absl::StatusOr<std::unique_ptr<RandomAccessStream>> corrupted_stream =
      DecryptingRandomAccessStream::New(
          std::make_unique<DummyStreamSegmentDecrypter>(
              kPtSegmentSize, kHeaderSize, kCtOffset),
          std::make_unique<TestRandomAccessStream>(corrupted_ciphertext));
  ASSERT_THAT(corrupted_stream, IsOk());
  EXPECT_THAT(
      (*corrupted_stream)->PRead(0, kFirstPtSegmentSize + 10, buffer->get()),
      StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST(DecryptingRandomAccessStreamTest,
     TruncatedFinalPartialSegmentSmallerThanOverheadRejected) {
  constexpr int kPtSegmentSize = 50;
  constexpr int kHeaderSize = 10;
  constexpr int kCtOffset = 0;
  DummyStreamingAead saead(kPtSegmentSize, kHeaderSize, kCtOffset);
  // 120 bytes spans 3 segments: 40B + 50B + 30B plaintext
  // (59B + 59B + 39B = 157B ciphertext; per-segment overhead is 9B).
  std::string plaintext = subtle::Random::GetRandomBytes(120);
  std::string ct = GetCiphertext(&saead, plaintext, "some aad", kCtOffset);
  auto seg_decrypter = std::make_unique<DummyStreamSegmentDecrypter>(
      kPtSegmentSize, kHeaderSize, kCtOffset);
  const int ct_segment_size = seg_decrypter->get_ciphertext_segment_size();

  // Truncate to 2 full segments plus 1 byte (less than 9-byte tag overhead).
  auto trunc_ct = std::make_unique<TestRandomAccessStream>(
      ct.substr(0, 2 * ct_segment_size + 1));
  absl::StatusOr<std::unique_ptr<RandomAccessStream>> dec_stream =
      DecryptingRandomAccessStream::New(std::move(seg_decrypter),
                                        std::move(trunc_ct));
  ASSERT_THAT(dec_stream, IsOk());

  EXPECT_THAT((*dec_stream)->size(),
              StatusIs(absl::StatusCode::kInvalidArgument));
  absl::StatusOr<std::unique_ptr<util::Buffer>> buffer = util::Buffer::New(120);
  ASSERT_THAT(buffer, IsOk());
  EXPECT_THAT((*dec_stream)->PRead(0, 1, buffer->get()),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST(DecryptingRandomAccessStreamTest,
     TruncatedFinalSegmentEqualToOverheadFailsOnReadToReportedSize) {
  constexpr int kPtSegmentSize = 50;
  constexpr int kHeaderSize = 10;
  constexpr int kCtOffset = 0;
  DummyStreamingAead saead(kPtSegmentSize, kHeaderSize, kCtOffset);
  // 120 bytes spans 3 segments: 40B + 50B + 30B plaintext
  // (59B + 59B + 39B = 157B ciphertext; per-segment overhead is 9B).
  std::string plaintext = subtle::Random::GetRandomBytes(120);
  std::string ct = GetCiphertext(&saead, plaintext, "some aad", kCtOffset);
  auto seg_decrypter = std::make_unique<DummyStreamSegmentDecrypter>(
      kPtSegmentSize, kHeaderSize, kCtOffset);
  const int ct_segment_size = seg_decrypter->get_ciphertext_segment_size();

  // Truncate to 2 full segments plus kSegmentTagSize (127 bytes), matching the
  // size of a stream with an empty final segment (90 bytes of plaintext).
  auto trunc_ct = std::make_unique<TestRandomAccessStream>(ct.substr(
      0, 2 * ct_segment_size + DummyStreamSegmentEncrypter::kSegmentTagSize));
  absl::StatusOr<std::unique_ptr<RandomAccessStream>> dec_stream =
      DecryptingRandomAccessStream::New(std::move(seg_decrypter),
                                        std::move(trunc_ct));
  ASSERT_THAT(dec_stream, IsOk());

  EXPECT_THAT((*dec_stream)->size(), IsOkAndHolds(90));
  absl::StatusOr<std::unique_ptr<util::Buffer>> buffer = util::Buffer::New(90);
  ASSERT_THAT(buffer, IsOk());
  EXPECT_THAT((*dec_stream)->PRead(0, 90, buffer->get()),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST(DecryptingRandomAccessStreamTest,
     AllStrictTruncationsFailWhenReadingReportedSize) {
  constexpr int kPtSegmentSize = 50;
  constexpr int kHeaderSize = 10;
  constexpr int kCtOffset = 0;
  DummyStreamingAead saead(kPtSegmentSize, kHeaderSize, kCtOffset);
  std::string plaintext = subtle::Random::GetRandomBytes(120);
  std::string ct = GetCiphertext(&saead, plaintext, "some aad", kCtOffset);

  for (int trunc_ct_size = 0; trunc_ct_size < static_cast<int>(ct.size());
       ++trunc_ct_size) {
    SCOPED_TRACE(absl::StrCat("trunc_ct_size = ", trunc_ct_size));
    auto seg_decrypter = std::make_unique<DummyStreamSegmentDecrypter>(
        kPtSegmentSize, kHeaderSize, kCtOffset);
    auto trunc_ct = std::make_unique<TestRandomAccessStream>(
        ct.substr(0, trunc_ct_size));
    absl::StatusOr<std::unique_ptr<RandomAccessStream>> dec_stream =
        DecryptingRandomAccessStream::New(std::move(seg_decrypter),
                                          std::move(trunc_ct));
    ASSERT_THAT(dec_stream, IsOk());

    absl::StatusOr<int64_t> reported_size = (*dec_stream)->size();
    if (!reported_size.ok()) {
      EXPECT_THAT(reported_size, StatusIs(absl::StatusCode::kInvalidArgument));
      continue;
    }
    int read_len =
        *reported_size > 0 ? static_cast<int>(*reported_size) : 1;
    absl::StatusOr<std::unique_ptr<util::Buffer>> buffer =
        util::Buffer::New(read_len);
    ASSERT_THAT(buffer, IsOk());
    EXPECT_THAT((*dec_stream)->PRead(0, read_len, buffer->get()),
                StatusIs(absl::StatusCode::kInvalidArgument));
  }
}

}  // namespace
}  // namespace subtle
}  // namespace tink
}  // namespace crypto
