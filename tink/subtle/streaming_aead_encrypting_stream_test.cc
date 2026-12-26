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

#include "tink/subtle/streaming_aead_encrypting_stream.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <memory>
#include <sstream>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/memory/memory.h"
#include "absl/status/status.h"
#include "absl/status/status_matchers.h"
#include "absl/strings/str_cat.h"
#include "absl/strings/string_view.h"
#include "tink/output_stream.h"
#include "tink/subtle/random.h"
#include "tink/subtle/stream_segment_encrypter.h"
#include "tink/subtle/test_util.h"
#include "tink/util/ostream_output_stream.h"
#include "tink/util/status.h"
#include "tink/util/statusor.h"
#include "tink/util/test_matchers.h"

namespace crypto {
namespace tink {
namespace subtle {
namespace {

using ::absl_testing::IsOk;
using ::absl_testing::StatusIs;
using crypto::tink::OutputStream;
using crypto::tink::subtle::test::DummyStreamSegmentEncrypter;
using crypto::tink::util::OstreamOutputStream;
using ::testing::Not;

// References to objects used for test validation.
// The objects pointed to are not owned by this structure.
struct ValidationRefs {
  std::stringbuf* ct_buf;  // buffer that contains the resulting ciphertext
  DummyStreamSegmentEncrypter* seg_enc;  // segment encrypter
};

// A helper for creating StreamingAeadEncryptingStream together
// with references to internal objects, used for test validation.
std::unique_ptr<OutputStream> GetEncryptingStream(int pt_segment_size,
                                                  int header_size,
                                                  int ct_offset,
                                                  ValidationRefs* refs) {
  // Prepare ciphertext destination stream.
  auto ct_stream = std::make_unique<std::stringstream>();
  // A reference to the ciphertext buffer, for later validation.
  refs->ct_buf = ct_stream->rdbuf();
  std::unique_ptr<OutputStream> ct_destination(
      std::make_unique<OstreamOutputStream>(std::move(ct_stream)));
  auto seg_enc = std::make_unique<DummyStreamSegmentEncrypter>(
      pt_segment_size, header_size, ct_offset);
  // A reference to the segment encrypter, for later validation.
  refs->seg_enc = seg_enc.get();
  auto enc_stream = std::move(StreamingAeadEncryptingStream::New(
                                  std::move(seg_enc), std::move(ct_destination))
                                  .value());
  EXPECT_EQ(enc_stream->Position(), 0);
  return enc_stream;
}

class StreamingAeadEncryptingStreamTest : public ::testing::Test {};

TEST_F(StreamingAeadEncryptingStreamTest, WritingStreams) {
  std::vector<int> pt_sizes = {0, 10, 100, 1000, 10000, 100000, 1000000};
  std::vector<int> pt_segment_sizes = {64, 100, 128, 1000, 1024};
  std::vector<int> header_sizes = {5, 10, 32};
  std::vector<int> ct_offsets = {0, 1, 5, 15};
  for (auto pt_size : pt_sizes) {
    for (auto pt_segment_size : pt_segment_sizes) {
      for (auto header_size : header_sizes) {
        for (auto ct_offset : ct_offsets) {
          SCOPED_TRACE(absl::StrCat(
              "pt_size = ", pt_size, ", pt_segment_size = ", pt_segment_size,
              ", header_size = ", header_size, ", ct_offset = ", ct_offset));
          // Get an encrypting stream.
          ValidationRefs refs;
          auto enc_stream = GetEncryptingStream(pt_segment_size, header_size,
                                                ct_offset, &refs);

          // First buffer returned by Next();
          void* buffer;
          auto next_result = enc_stream->Next(&buffer);
          EXPECT_THAT(next_result, IsOk());
          int buffer_size = next_result.value();
          EXPECT_EQ(pt_segment_size - (header_size + ct_offset), buffer_size);
          EXPECT_EQ(buffer_size, enc_stream->Position());

          // Backup the entire first buffer.
          enc_stream->BackUp(buffer_size);
          EXPECT_EQ(enc_stream->Position(), 0);

          // Write plaintext to the stream, and close the stream.
          std::string pt = Random::GetRandomBytes(pt_size);
          auto status = test::WriteToStream(enc_stream.get(), pt);
          EXPECT_THAT(status, IsOk());
          EXPECT_EQ(enc_stream->Position(), pt.size());
          EXPECT_EQ(refs.seg_enc->get_generated_output_size(),
                    refs.ct_buf->str().size());
          auto exp_ciphertext = refs.seg_enc->GenerateCiphertext(pt);
          EXPECT_EQ(exp_ciphertext.size(), refs.ct_buf->str().size());
          EXPECT_EQ(exp_ciphertext, refs.ct_buf->str());

          // Try closing the stream again.
          status = enc_stream->Close();
          EXPECT_THAT(status, StatusIs(absl::StatusCode::kFailedPrecondition));
        }
      }
    }
  }
}

TEST_F(StreamingAeadEncryptingStreamTest, EmptyPlaintext) {
  int pt_segment_size = 512;
  int header_size = 64;

  // Get an encrypting stream.
  ValidationRefs refs;
  auto enc_stream = GetEncryptingStream(pt_segment_size, header_size,
                                        /* ct_offset = */ 0, &refs);

  // Close the stream.
  auto close_status = enc_stream->Close();
  EXPECT_THAT(close_status, IsOk());
  EXPECT_EQ(refs.seg_enc->get_generated_output_size(),
            refs.ct_buf->str().size());
  // Ciphertext contains only the header and an "empty" first segment.
  EXPECT_EQ(header_size + DummyStreamSegmentEncrypter::kSegmentTagSize,
            refs.ct_buf->str().size());
  // The last segment is marked as such.
  EXPECT_EQ(refs.ct_buf->str().back(),
            DummyStreamSegmentEncrypter::kLastSegment);

  // Try closing the stream again.
  close_status = enc_stream->Close();
  EXPECT_THAT(close_status, StatusIs(absl::StatusCode::kFailedPrecondition));
}

TEST_F(StreamingAeadEncryptingStreamTest, EmptyPlaintextWithBackup) {
  int pt_segment_size = 512;
  int header_size = 64;
  void* buffer;

  // Get an encrypting stream.
  ValidationRefs refs;
  auto enc_stream = GetEncryptingStream(pt_segment_size, header_size,
                                        /* ct_offset = */ 0, &refs);

  // Get the first segment.
  auto next_result = enc_stream->Next(&buffer);
  int buffer_size = pt_segment_size - header_size;
  EXPECT_THAT(next_result, IsOk());
  EXPECT_EQ(buffer_size, next_result.value());
  EXPECT_EQ(buffer_size, enc_stream->Position());

  // Backup the entire segment, and close the stream.
  enc_stream->BackUp(buffer_size);
  EXPECT_EQ(enc_stream->Position(), 0);
  auto close_status = enc_stream->Close();
  EXPECT_THAT(close_status, IsOk());
  EXPECT_EQ(refs.seg_enc->get_generated_output_size(),
            refs.ct_buf->str().size());
  // Ciphertext contains only the header and an "empty" first segment.
  EXPECT_EQ(header_size + DummyStreamSegmentEncrypter::kSegmentTagSize,
            refs.ct_buf->str().size());
  // The last segment is marked as such.
  EXPECT_EQ(refs.ct_buf->str().back(),
            DummyStreamSegmentEncrypter::kLastSegment);

  // Try closing the stream again.
  close_status = enc_stream->Close();
  EXPECT_THAT(close_status, StatusIs(absl::StatusCode::kFailedPrecondition));
}

TEST_F(StreamingAeadEncryptingStreamTest, OneSegmentPlaintext) {
  int pt_segment_size = 512;
  int header_size = 64;
  void* buffer;

  // Get an encrypting stream.
  ValidationRefs refs;
  auto enc_stream = GetEncryptingStream(pt_segment_size, header_size,
                                        /* ct_offset = */ 0, &refs);

  // Get the first segment, and close the stream.
  auto next_result = enc_stream->Next(&buffer);
  int buffer_size = pt_segment_size - header_size;
  EXPECT_THAT(next_result, IsOk());
  EXPECT_EQ(buffer_size, next_result.value());
  EXPECT_EQ(buffer_size, enc_stream->Position());
  auto close_status = enc_stream->Close();
  EXPECT_THAT(close_status, IsOk());
  EXPECT_EQ(refs.seg_enc->get_generated_output_size(),
            refs.ct_buf->str().size());
  // Ciphertext contains only header and a full first segment.
  EXPECT_EQ(pt_segment_size + DummyStreamSegmentEncrypter::kSegmentTagSize,
            refs.ct_buf->str().size());
  // The last segment is marked as such.
  EXPECT_EQ(refs.ct_buf->str().back(),
            DummyStreamSegmentEncrypter::kLastSegment);

  // Try closing the stream again.
  close_status = enc_stream->Close();
  EXPECT_THAT(close_status, StatusIs(absl::StatusCode::kFailedPrecondition));
}

TEST_F(StreamingAeadEncryptingStreamTest, NextAfterBackup) {
  int pt_segment_size = 512;
  int part1_size = 123;
  int part2_size = 74;
  int header_size = 64;
  void* buffer;

  // Get an encrypting stream.
  ValidationRefs refs;
  auto enc_stream = GetEncryptingStream(pt_segment_size, header_size,
                                        /* ct_offset = */ 0, &refs);

  // Get the first segment.
  auto next_result = enc_stream->Next(&buffer);
  int buffer_size = pt_segment_size - header_size;
  EXPECT_THAT(next_result, IsOk());
  EXPECT_EQ(buffer_size, next_result.value());
  EXPECT_EQ(buffer_size, enc_stream->Position());

  // Backup so that only part1_size bytes are written.
  enc_stream->BackUp(buffer_size - part1_size);
  EXPECT_EQ(part1_size, enc_stream->Position());

  // Get backed up space.
  void* backedup_buffer;
  next_result = enc_stream->Next(&backedup_buffer);
  EXPECT_THAT(next_result, IsOk());
  EXPECT_EQ(buffer_size - part1_size, next_result.value());
  EXPECT_EQ(reinterpret_cast<uint8_t*>(buffer) + part1_size,
            reinterpret_cast<uint8_t*>(backedup_buffer));

  // Backup so again that (part1_size + part2_size) bytes are written.
  enc_stream->BackUp(buffer_size - (part1_size + part2_size));
  EXPECT_EQ(part1_size + part2_size, enc_stream->Position());

  // Get backed up space again.
  next_result = enc_stream->Next(&backedup_buffer);
  EXPECT_THAT(next_result, IsOk());
  EXPECT_EQ(buffer_size - (part1_size + part2_size), next_result.value());
  EXPECT_EQ(reinterpret_cast<uint8_t*>(buffer) + part1_size + part2_size,
            reinterpret_cast<uint8_t*>(backedup_buffer));

  // Close the stream.
  auto close_status = enc_stream->Close();
  EXPECT_THAT(close_status, IsOk());
}

TEST_F(StreamingAeadEncryptingStreamTest, OneSegmentPlaintextWithBackup) {
  int pt_segment_size = 512;
  int pt_size = 200;
  int header_size = 64;
  void* buffer;

  // Get an encrypting stream.
  ValidationRefs refs;
  auto enc_stream = GetEncryptingStream(pt_segment_size, header_size,
                                        /* ct_offset = */ 0, &refs);

  // Get the first segment.
  auto next_result = enc_stream->Next(&buffer);
  int buffer_size = pt_segment_size - header_size;
  EXPECT_THAT(next_result, IsOk());
  EXPECT_EQ(buffer_size, next_result.value());
  EXPECT_EQ(buffer_size, enc_stream->Position());

  // Backup so that only pt_size bytes are written, and close the stream.
  enc_stream->BackUp(buffer_size - pt_size);
  EXPECT_EQ(pt_size, enc_stream->Position());
  auto close_status = enc_stream->Close();
  EXPECT_THAT(close_status, IsOk());
  EXPECT_EQ(refs.seg_enc->get_generated_output_size(),
            refs.ct_buf->str().size());
  // Ciphertext contains only the header and partial first segment.
  EXPECT_EQ(
      header_size + pt_size + DummyStreamSegmentEncrypter::kSegmentTagSize,
      refs.ct_buf->str().size());
  // The last segment is marked as such.
  EXPECT_EQ(refs.ct_buf->str().back(),
            DummyStreamSegmentEncrypter::kLastSegment);

  // Try closing the stream again.
  close_status = enc_stream->Close();
  EXPECT_THAT(close_status, StatusIs(absl::StatusCode::kFailedPrecondition));
}

TEST_F(StreamingAeadEncryptingStreamTest, ManySegmentsPlaintext) {
  int pt_segment_size = 512;
  int header_size = 64;
  void* buffer;

  // Get an encrypting stream.
  ValidationRefs refs;
  auto enc_stream = GetEncryptingStream(pt_segment_size, header_size,
                                        /* ct_offset = */ 0, &refs);

  int seg_count = 5;
  // Get the first segment.
  auto next_result = enc_stream->Next(&buffer);
  int first_buffer_size = pt_segment_size - header_size;
  EXPECT_THAT(next_result, IsOk());
  EXPECT_EQ(first_buffer_size, next_result.value());
  EXPECT_EQ(first_buffer_size, enc_stream->Position());

  // Get remaining segments.
  for (int i = 1; i < seg_count; i++) {
    next_result = enc_stream->Next(&buffer);
    EXPECT_THAT(next_result, IsOk());
    EXPECT_EQ(pt_segment_size, next_result.value());
    EXPECT_EQ(first_buffer_size + i * pt_segment_size, enc_stream->Position());
  }

  // Close the stream.
  auto close_status = enc_stream->Close();
  EXPECT_THAT(close_status, IsOk());
  EXPECT_EQ(refs.seg_enc->get_generated_output_size(),
            refs.ct_buf->str().size());
  // Ciphertext contains seg_count full segments.
  int ct_segment_size =
      pt_segment_size + DummyStreamSegmentEncrypter::kSegmentTagSize;
  EXPECT_EQ(refs.seg_enc->get_ciphertext_segment_size(), ct_segment_size);
  EXPECT_EQ(ct_segment_size * seg_count, refs.ct_buf->str().size());
  // The last segment is marked as such.
  EXPECT_EQ(refs.ct_buf->str().back(),
            DummyStreamSegmentEncrypter::kLastSegment);
  // The previous segments are marked as not-last ones.
  for (int i = 1; i < seg_count - 1; i++) {
    EXPECT_EQ(refs.ct_buf->str()[(ct_segment_size * i) - 1],
              DummyStreamSegmentEncrypter::kNotLastSegment);
  }

  // Try closing the stream again.
  close_status = enc_stream->Close();
  EXPECT_THAT(close_status, StatusIs(absl::StatusCode::kFailedPrecondition));
}

TEST_F(StreamingAeadEncryptingStreamTest, ManySegmentsPlaintextWithBackup) {
  int pt_segment_size = 512;
  int backup_size = 100;
  int header_size = 64;
  void* buffer;

  // Get an encrypting stream.
  ValidationRefs refs;
  auto enc_stream = GetEncryptingStream(pt_segment_size, header_size,
                                        /* ct_offset = */ 0, &refs);

  int seg_count = 5;
  // Get the first segment.
  auto next_result = enc_stream->Next(&buffer);
  int first_buffer_size = pt_segment_size - header_size;
  EXPECT_THAT(next_result, IsOk());
  EXPECT_EQ(first_buffer_size, next_result.value());
  EXPECT_EQ(first_buffer_size, enc_stream->Position());

  // Get remaining segments.
  for (int i = 1; i < seg_count; i++) {
    next_result = enc_stream->Next(&buffer);
    EXPECT_THAT(next_result, IsOk());
    EXPECT_EQ(pt_segment_size, next_result.value());
    EXPECT_EQ(first_buffer_size + i * pt_segment_size, enc_stream->Position());
  }
  // Backup part of the last segment, and close the stream.
  enc_stream->BackUp(backup_size);
  EXPECT_EQ(first_buffer_size + (seg_count - 1) * pt_segment_size - backup_size,
            enc_stream->Position());
  auto close_status = enc_stream->Close();
  EXPECT_THAT(close_status, IsOk());
  EXPECT_EQ(refs.seg_enc->get_generated_output_size(),
            refs.ct_buf->str().size());
  // Ciphertext contains seg_count full segments, minus the size of the backup.
  int ct_segment_size =
      pt_segment_size + DummyStreamSegmentEncrypter::kSegmentTagSize;
  EXPECT_EQ(refs.seg_enc->get_ciphertext_segment_size(), ct_segment_size);
  EXPECT_EQ(ct_segment_size * seg_count - backup_size,
            refs.ct_buf->str().size());
  // The last segment is marked as such.
  EXPECT_EQ(refs.ct_buf->str().back(),
            DummyStreamSegmentEncrypter::kLastSegment);
  // The previous segments are marked as not-last ones.
  for (int i = 1; i < seg_count - 1; i++) {
    EXPECT_EQ(refs.ct_buf->str()[(ct_segment_size * i) - 1],
              DummyStreamSegmentEncrypter::kNotLastSegment);
  }

  // Try closing the stream again.
  close_status = enc_stream->Close();
  EXPECT_THAT(close_status, StatusIs(absl::StatusCode::kFailedPrecondition));
}

TEST_F(StreamingAeadEncryptingStreamTest, ManySegmentsPlaintextWithFullBackup) {
  int pt_segment_size = 512;
  int header_size = 64;
  void* buffer;

  // Get an encrypting stream.
  ValidationRefs refs;
  auto enc_stream = GetEncryptingStream(pt_segment_size, header_size,
                                        /* ct_offset = */ 0, &refs);

  int seg_count = 5;
  // Get the first segment.
  auto next_result = enc_stream->Next(&buffer);
  int first_buffer_size = pt_segment_size - header_size;
  EXPECT_THAT(next_result, IsOk());
  EXPECT_EQ(first_buffer_size, next_result.value());
  EXPECT_EQ(first_buffer_size, enc_stream->Position());

  // Get remaining segments.
  for (int i = 1; i < seg_count; i++) {
    next_result = enc_stream->Next(&buffer);
    EXPECT_THAT(next_result, IsOk());
    EXPECT_EQ(pt_segment_size, next_result.value());
    EXPECT_EQ(first_buffer_size + i * pt_segment_size, enc_stream->Position());
  }
  // Backup the entire last segment, and close the stream.
  enc_stream->BackUp(pt_segment_size);
  EXPECT_EQ(first_buffer_size + (seg_count - 2) * pt_segment_size,
            enc_stream->Position());
  auto close_status = enc_stream->Close();
  EXPECT_THAT(close_status, IsOk());
  EXPECT_EQ(refs.seg_enc->get_generated_output_size(),
            refs.ct_buf->str().size());
  // Ciphertext contains (seg_count - 1) full segments.
  int ct_segment_size =
      pt_segment_size + DummyStreamSegmentEncrypter::kSegmentTagSize;
  EXPECT_EQ(refs.seg_enc->get_ciphertext_segment_size(), ct_segment_size);
  EXPECT_EQ(ct_segment_size * (seg_count - 1), refs.ct_buf->str().size());
  // The last segment is marked as such.
  EXPECT_EQ(refs.ct_buf->str().back(),
            DummyStreamSegmentEncrypter::kLastSegment);
  // The previous segments are marked as not-last ones.
  for (int i = 1; i < seg_count - 1; i++) {
    EXPECT_EQ(refs.ct_buf->str()[(ct_segment_size * i) - 1],
              DummyStreamSegmentEncrypter::kNotLastSegment);
  }

  // Try closing the stream again.
  close_status = enc_stream->Close();
  EXPECT_THAT(close_status, StatusIs(absl::StatusCode::kFailedPrecondition));
}

TEST_F(StreamingAeadEncryptingStreamTest, BackupAndPosition) {
  int pt_segment_size = 512;
  int header_size = 64;
  void* buffer;

  // Get an encrypting stream.
  ValidationRefs refs;
  auto enc_stream = GetEncryptingStream(pt_segment_size, header_size,
                                        /* ct_offset = */ 0, &refs);

  // The first buffer.
  auto next_result = enc_stream->Next(&buffer);
  int buffer_size = pt_segment_size - header_size;
  EXPECT_THAT(next_result, IsOk());
  EXPECT_EQ(buffer_size, next_result.value());
  EXPECT_EQ(buffer_size, enc_stream->Position());

  // BackUp several times, but in total fewer bytes than returned by Next().
  std::vector<int> backup_sizes = {0, 1, 5, 0, 10, 78, -42, 60, 120, -120};
  int total_backup_size = 0;
  for (auto backup_size : backup_sizes) {
    enc_stream->BackUp(backup_size);
    total_backup_size += std::max(0, backup_size);
    EXPECT_EQ(buffer_size - total_backup_size, enc_stream->Position());
  }
  EXPECT_LT(total_backup_size, next_result.value());

  // Call Next(), it should succeed (backuped bytes of 1st segment).
  next_result = enc_stream->Next(&buffer);
  EXPECT_THAT(next_result, IsOk());
  EXPECT_EQ(total_backup_size, next_result.value());
  EXPECT_EQ(buffer_size, enc_stream->Position());

  // BackUp() some bytes, again fewer than returned by Next().
  backup_sizes = {0, 72, -94, 37, 82};
  total_backup_size = 0;
  for (auto backup_size : backup_sizes) {
    enc_stream->BackUp(backup_size);
    total_backup_size += std::max(0, backup_size);
    EXPECT_EQ(buffer_size - total_backup_size, enc_stream->Position());
  }
  EXPECT_LT(total_backup_size, next_result.value());

  // Call Next(), it should succeed  (backuped bytes of 1st segment).
  next_result = enc_stream->Next(&buffer);
  EXPECT_THAT(next_result, IsOk());
  EXPECT_EQ(total_backup_size, next_result.value());
  EXPECT_EQ(buffer_size, enc_stream->Position());

  // Call Next() again, it should return a full segment (2nd segment).
  auto prev_position = enc_stream->Position();
  buffer_size = pt_segment_size;
  next_result = enc_stream->Next(&buffer);
  EXPECT_THAT(next_result, IsOk());
  EXPECT_EQ(buffer_size, next_result.value());
  EXPECT_EQ(prev_position + buffer_size, enc_stream->Position());

  // BackUp a few times, with total over the returned buffer_size.
  backup_sizes = {0, 72, -100, buffer_size / 2, 200, -25, buffer_size / 2, 42};
  total_backup_size = 0;
  for (auto backup_size : backup_sizes) {
    SCOPED_TRACE(absl::StrCat("backup_size = ", backup_size,
                              ", total_backup_size = ", total_backup_size));
    enc_stream->BackUp(backup_size);
    total_backup_size =
        std::min(buffer_size, total_backup_size + std::max(0, backup_size));
    EXPECT_EQ(prev_position + buffer_size - total_backup_size,
              enc_stream->Position());
  }
  EXPECT_EQ(total_backup_size, buffer_size);
  EXPECT_EQ(prev_position, enc_stream->Position());

  // Call Next() again, it should return a full segment (2nd segment);
  next_result = enc_stream->Next(&buffer);
  EXPECT_THAT(next_result, IsOk());
  EXPECT_EQ(buffer_size, next_result.value());
  EXPECT_EQ(prev_position + buffer_size, enc_stream->Position());
  EXPECT_EQ(2 * pt_segment_size - header_size, enc_stream->Position());

  // Backup the entire segment, and close the stream.
  enc_stream->BackUp(buffer_size);
  EXPECT_EQ(pt_segment_size - header_size, enc_stream->Position());
  auto close_status = enc_stream->Close();
  EXPECT_THAT(close_status, IsOk());
  EXPECT_EQ(refs.seg_enc->get_generated_output_size(),
            refs.ct_buf->str().size());
  // Ciphertext contains 1st segment (with header), and no traces
  // of the "empty" (backed-up) segment.
  EXPECT_EQ((pt_segment_size + DummyStreamSegmentEncrypter::kSegmentTagSize),
            refs.ct_buf->str().size());

  // Try closing the stream again.
  close_status = enc_stream->Close();
  EXPECT_THAT(close_status, StatusIs(absl::StatusCode::kFailedPrecondition));
}

class CustomParamsSegmentEncrypter : public StreamSegmentEncrypter {
 public:
  CustomParamsSegmentEncrypter(int pt_segment_size, int ct_offset,
                               size_t header_size)
      : pt_segment_size_(pt_segment_size),
        ct_offset_(ct_offset),
        header_(header_size, 0x42) {}

  absl::Status EncryptSegment(
      const std::vector<uint8_t>& plaintext, bool /*is_last_segment*/,
      std::vector<uint8_t>* ciphertext_buffer) override {
    *ciphertext_buffer = plaintext;
    return absl::OkStatus();
  }
  const std::vector<uint8_t>& get_header() const override { return header_; }
  int64_t get_segment_number() const override { return 0; }
  int get_plaintext_segment_size() const override { return pt_segment_size_; }
  int get_ciphertext_segment_size() const override { return pt_segment_size_; }
  int get_ciphertext_offset() const override { return ct_offset_; }

 protected:
  void IncSegmentNumber() override {}

 private:
  int pt_segment_size_;
  int ct_offset_;
  std::vector<uint8_t> header_;
};

class MalformedOutputStream : public OutputStream {
 public:
  MalformedOutputStream(int return_size, void* return_ptr)
      : return_size_(return_size), return_ptr_(return_ptr) {}

  absl::StatusOr<int> Next(void** data) override {
    *data = return_ptr_;
    return return_size_;
  }
  void BackUp(int /*count*/) override {}
  absl::Status Close() override { return absl::OkStatus(); }
  int64_t Position() const override { return 0; }

 private:
  int return_size_;
  void* return_ptr_;
};

class ZeroThenValidOutputStream : public OutputStream {
 public:
  absl::StatusOr<int> Next(void** data) override {
    if (zero_calls_ < 2) {
      ++zero_calls_;
      *data = nullptr;
      return 0;
    }
    buf_.resize(buf_.size() + 64);
    *data = buf_.data() + pos_;
    pos_ += 64;
    return 64;
  }
  void BackUp(int count) override {
    if (count > 0 && count <= pos_) {
      pos_ -= count;
    }
  }
  absl::Status Close() override {
    buf_.resize(pos_);
    return absl::OkStatus();
  }
  int64_t Position() const override { return pos_; }

 private:
  int zero_calls_ = 0;
  int pos_ = 0;
  std::vector<uint8_t> buf_;
};

TEST_F(StreamingAeadEncryptingStreamTest, NextFailsIfDataIsNull) {
  ValidationRefs refs;
  auto enc_stream = GetEncryptingStream(
      /*pt_segment_size=*/128, /*header_size=*/16, /*ct_offset=*/0, &refs);
  EXPECT_THAT(enc_stream->Next(nullptr).status(),
              StatusIs(absl::StatusCode::kInvalidArgument));
  // Stream remains usable after rejecting a null data pointer.
  EXPECT_THAT(test::WriteToStream(enc_stream.get(), "hello"), IsOk());
}

TEST_F(StreamingAeadEncryptingStreamTest,
       NewRejectsInvalidSegmentSizeAndNegativeOffset) {
  for (auto [pt_size, offset, hdr_size] :
       std::vector<std::tuple<int, int, size_t>>{
           {0, 0, 8},
           {-16, 0, 8},
           {64, -32, 8},
           {64, std::numeric_limits<int>::min(), 8},
           {64, 60, 8},
           {64, 0, 64},
       }) {
    auto ct_dest = std::make_unique<OstreamOutputStream>(
        std::make_unique<std::stringstream>());
    auto seg_enc = std::make_unique<CustomParamsSegmentEncrypter>(
        pt_size, offset, hdr_size);
    EXPECT_THAT(StreamingAeadEncryptingStream::New(std::move(seg_enc),
                                                   std::move(ct_dest))
                    .status(),
                StatusIs(absl::StatusCode::kInternal));
  }
}

TEST_F(StreamingAeadEncryptingStreamTest,
       NextFailsCleanlyOnNegativeDestinationBufferSize) {
  uint8_t scratch[16];
  auto dest = std::make_unique<MalformedOutputStream>(-8, scratch);
  auto seg_enc = std::make_unique<DummyStreamSegmentEncrypter>(128, 16, 0);
  auto enc_stream =
      StreamingAeadEncryptingStream::New(std::move(seg_enc), std::move(dest));
  ASSERT_THAT(enc_stream, IsOk());
  void* buffer = nullptr;
  EXPECT_THAT((*enc_stream)->Next(&buffer).status(),
              StatusIs(absl::StatusCode::kInternal));
}

TEST_F(StreamingAeadEncryptingStreamTest,
       NextFailsCleanlyOnNullDestinationBuffer) {
  auto dest = std::make_unique<MalformedOutputStream>(16, nullptr);
  auto seg_enc = std::make_unique<DummyStreamSegmentEncrypter>(128, 16, 0);
  auto enc_stream =
      StreamingAeadEncryptingStream::New(std::move(seg_enc), std::move(dest));
  ASSERT_THAT(enc_stream, IsOk());
  void* buffer = nullptr;
  EXPECT_THAT((*enc_stream)->Next(&buffer).status(),
              StatusIs(absl::StatusCode::kInternal));
}

TEST_F(StreamingAeadEncryptingStreamTest,
       ZeroSizedDestinationChunksAreHandledSafely) {
  auto dest = std::make_unique<ZeroThenValidOutputStream>();
  auto seg_enc = std::make_unique<DummyStreamSegmentEncrypter>(128, 16, 0);
  auto enc_stream =
      StreamingAeadEncryptingStream::New(std::move(seg_enc), std::move(dest));
  ASSERT_THAT(enc_stream, IsOk());
  EXPECT_THAT(test::WriteToStream(enc_stream->get(), "plaintext data"), IsOk());
}

}  // namespace
}  // namespace subtle
}  // namespace tink
}  // namespace crypto
