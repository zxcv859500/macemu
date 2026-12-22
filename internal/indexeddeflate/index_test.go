package indexeddeflate

import (
	"bytes"
	"compress/flate"
	"context"
	"errors"
	"hash/crc32"
	"io"
	"math/rand"
	"os"
	"sync"
	"testing"
)

type readCounter struct{ calls int }

func (reader *readCounter) Read([]byte) (int, error) {
	reader.calls++
	return 0, io.EOF
}

func TestDefaultStrideFitsObservedCryptexIndex(t *testing.T) {
	if DefaultStride != 1<<20 {
		t.Fatalf("default stride is %d bytes, want 1 MiB", DefaultStride)
	}
	const observedCryptexBytes = uint64(5_194_645_504)
	estimatedBytes := (observedCryptexBytes/DefaultStride + 2) * uint64(windowBytes+32)
	if estimatedBytes > uint64(MaxIndexBytes) {
		t.Fatalf("observed Cryptex index estimate %d exceeds %d-byte cap", estimatedBytes, MaxIndexBytes)
	}
}

func TestReaderAtCacheLimitAllowsMeasuredWorkingSetBound(t *testing.T) {
	index := Index{
		Stride: MinStride, CompressedSize: 1, UncompressedSize: 1,
		Checkpoints: []Checkpoint{{UncompressedOffset: 0, CompressedOffset: 0}},
	}
	_, err := NewReaderAtWithCache(bytes.NewReader([]byte{0}), index, MaxCacheBytes)
	if err != nil {
		t.Fatalf("create reader at maximum cache limit: %v", err)
	}
	if _, err := NewReaderAtWithCache(bytes.NewReader([]byte{0}), index, MaxCacheBytes+1); err == nil {
		t.Fatal("reader accepted a cache above the maximum limit")
	}
}

func TestBuildIndexRejectsOversizedEstimateBeforeReading(t *testing.T) {
	reader := &readCounter{}
	oversizedBytes := (uint64(MaxIndexBytes/(windowBytes+32)) + 1) * DefaultStride
	if _, err := BuildIndex(reader, 1, oversizedBytes, DefaultStride); err == nil {
		t.Fatal("BuildIndex accepted an index estimate larger than the configured cap")
	}
	if reader.calls != 0 {
		t.Fatalf("BuildIndex read the source %d times before rejecting its estimate", reader.calls)
	}
}

func rawDeflate(t *testing.T, source []byte) []byte {
	t.Helper()
	var compressed bytes.Buffer
	writer, err := flate.NewWriter(&compressed, flate.BestCompression)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Write(source); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return compressed.Bytes()
}

func TestIndexedReaderAtMatchesRawDeflateAtRandomOffsets(t *testing.T) {
	random := rand.New(rand.NewSource(73))
	plain := make([]byte, 3*(128<<10))
	for i := range plain {
		plain[i] = byte('A' + i/(128<<10))
	}
	// Generated with zlib's raw-DEFLATE Z_BLOCK flushes; block boundaries
	// deliberately leave unconsumed high bits in their final input bytes.
	compressed, err := os.ReadFile("testdata/nonbyte-blocks.rawdeflate")
	if err != nil {
		t.Fatal(err)
	}
	index, err := BuildIndex(bytes.NewReader(compressed), uint64(len(compressed)), uint64(len(plain)), 64<<10)
	if err != nil {
		t.Fatal(err)
	}
	if index.CRC32 != crc32.ChecksumIEEE(plain) {
		t.Fatalf("indexed CRC-32=%08x, want %08x", index.CRC32, crc32.ChecksumIEEE(plain))
	}
	if len(index.Checkpoints) < 3 {
		t.Fatalf("BuildIndex produced only %d checkpoints", len(index.Checkpoints))
	}
	unaligned := false
	for _, point := range index.Checkpoints {
		unaligned = unaligned || point.Bits != 0
	}
	if !unaligned {
		t.Fatal("fixture did not exercise a checkpoint with unconsumed bits")
	}

	reader, err := NewReaderAt(bytes.NewReader(compressed), index)
	if err != nil {
		t.Fatal(err)
	}
	positions := []int64{0, 37, (64 << 10) - 19, (128 << 10) - 17, 1 << 17, int64(len(plain) - 8192)}
	for n := 0; n < 32; n++ {
		positions = append(positions, int64(random.Intn(len(plain)-8192)))
	}
	for _, offset := range positions {
		got := make([]byte, 8192)
		if _, err := reader.ReadAt(got, offset); err != nil {
			t.Fatalf("ReadAt(%d): %v", offset, err)
		}
		if want := plain[offset : offset+int64(len(got))]; !bytes.Equal(got, want) {
			t.Fatalf("ReadAt(%d) returned different bytes", offset)
		}
	}
}

func TestPureGoAlignedCheckpointRegionsMatchRawDeflate(t *testing.T) {
	plain := make([]byte, 3*(128<<10))
	for i := range plain {
		plain[i] = byte('A' + i/(128<<10))
	}
	compressed, err := os.ReadFile("testdata/nonbyte-blocks.rawdeflate")
	if err != nil {
		t.Fatal(err)
	}
	index, err := BuildIndex(bytes.NewReader(compressed), uint64(len(compressed)), uint64(len(plain)), 64<<10)
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for start, point := range index.Checkpoints {
		if point.Bits != 0 {
			continue
		}
		end := len(plain)
		for next := start + 1; next < len(index.Checkpoints); next++ {
			if index.Checkpoints[next].Bits == 0 {
				end = int(index.Checkpoints[next].UncompressedOffset)
				break
			}
		}
		got, err := decodePureGoRegion(context.Background(), bytes.NewReader(compressed), point,
			uint64(len(compressed)), uint64(end)-point.UncompressedOffset)
		if err != nil {
			t.Fatalf("decode byte-aligned checkpoint %d: %v", start, err)
		}
		if !bytes.Equal(got, plain[point.UncompressedOffset:uint64(end)]) {
			t.Fatalf("pure-Go checkpoint %d produced different bytes", start)
		}
		checked++
	}
	if checked == 0 {
		t.Fatal("fixture contains no byte-aligned checkpoint")
	}
}

func TestPureGoNonByteCheckpointRegionsMatchRawDeflate(t *testing.T) {
	plain := make([]byte, 3*(128<<10))
	for i := range plain {
		plain[i] = byte('A' + i/(128<<10))
	}
	compressed, err := os.ReadFile("testdata/nonbyte-blocks.rawdeflate")
	if err != nil {
		t.Fatal(err)
	}
	index, err := BuildIndex(bytes.NewReader(compressed), uint64(len(compressed)), uint64(len(plain)), 64<<10)
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for start, point := range index.Checkpoints {
		if point.Bits == 0 {
			continue
		}
		end := len(plain)
		if start+1 < len(index.Checkpoints) {
			end = int(index.Checkpoints[start+1].UncompressedOffset)
		}
		got, err := decodePureGoRegion(context.Background(), bytes.NewReader(compressed), point,
			uint64(len(compressed)), uint64(end)-point.UncompressedOffset)
		if err != nil {
			t.Fatalf("decode non-byte-aligned checkpoint %d (bits=%d): %v", start, point.Bits, err)
		}
		if !bytes.Equal(got, plain[point.UncompressedOffset:uint64(end)]) {
			t.Fatalf("pure-Go checkpoint %d produced different bytes", start)
		}
		checked++
	}
	if checked == 0 {
		t.Fatal("fixture contains no non-byte-aligned checkpoint")
	}
}

func TestPureGoUnalignedCheckpointBeforeStoredBlock(t *testing.T) {
	reverse := func(value uint32, count uint8) uint32 {
		var result uint32
		for range count {
			result = (result << 1) | value&1
			value >>= 1
		}
		return result
	}
	payload := []byte("stored-checkpoint-data")
	for align := uint8(1); align < 8; align++ {
		highLiterals := int((align + 6) & 7)
		var writer deflateBitWriter
		writer.write(0, 1) // nonfinal fixed-Huffman block
		writer.write(1, 2)
		writer.write(reverse(0x30+uint32('A'), 8), 8)
		for range highLiterals {
			writer.write(reverse(0x190, 9), 9) // fixed-Huffman literal 144
		}
		writer.write(0, 7) // end of first block
		consumedBits := 18 + 9*highLiterals
		if writer.bits != uint8(consumedBits&7) {
			t.Fatalf("constructed checkpoint ended at bit %d, want %d", writer.bits, consumedBits&7)
		}
		plainPrefix := append([]byte{'A'}, bytes.Repeat([]byte{144}, highLiterals)...)
		point := Checkpoint{
			UncompressedOffset: uint64(len(plainPrefix)),
			CompressedOffset:   uint64(consumedBits / 8),
			Bits:               uint8(8 - (consumedBits & 7)),
			Dictionary:         append([]byte(nil), plainPrefix...),
		}
		writer.write(1, 1) // final stored block
		writer.write(0, 2)
		for writer.bits != 0 {
			writer.write(0, 1) // stored-block byte alignment
		}
		writer.write(uint32(len(payload)), 16)
		writer.write(uint32(^uint16(len(payload))), 16)
		for _, value := range payload {
			writer.write(uint32(value), 8)
		}
		compressed := writer.data
		full := flate.NewReader(bytes.NewReader(compressed))
		gotFull, err := io.ReadAll(full)
		closeErr := full.Close()
		if err != nil || closeErr != nil {
			t.Fatalf("validate raw DEFLATE stream for alignment %d: read=%v close=%v", align, err, closeErr)
		}
		wantFull := append(append([]byte(nil), plainPrefix...), payload...)
		if !bytes.Equal(gotFull, wantFull) {
			t.Fatalf("raw DEFLATE stream for alignment %d changed bytes", align)
		}
		got, err := decodePureGoRegion(context.Background(), bytes.NewReader(compressed), point,
			uint64(len(compressed)), uint64(len(payload)))
		if err != nil {
			t.Fatalf("decode stored-block checkpoint with %d preceding bits: %v", align, err)
		}
		if !bytes.Equal(got, payload) {
			t.Fatalf("stored-block checkpoint with %d preceding bits returned different bytes: got=%x want=%x", align, got, payload)
		}
	}
}

func TestIndexedReaderAtSharesConcurrentRegionDecode(t *testing.T) {
	plain := make([]byte, 3*(128<<10))
	for i := range plain {
		plain[i] = byte('A' + i/(128<<10))
	}
	compressed, err := os.ReadFile("testdata/nonbyte-blocks.rawdeflate")
	if err != nil {
		t.Fatal(err)
	}
	index, err := BuildIndex(bytes.NewReader(compressed), uint64(len(compressed)), uint64(len(plain)), 64<<10)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := NewReaderAt(bytes.NewReader(compressed), index)
	if err != nil {
		t.Fatal(err)
	}
	var wait sync.WaitGroup
	for n := 0; n < 8; n++ {
		wait.Add(1)
		go func(n int) {
			defer wait.Done()
			offset := int64(90<<10) + int64(n)
			got := make([]byte, 4096)
			if _, err := reader.ReadAt(got, offset); err != nil {
				t.Errorf("ReadAt(%d): %v", offset, err)
				return
			}
			if !bytes.Equal(got, plain[offset:offset+int64(len(got))]) {
				t.Errorf("ReadAt(%d) returned different bytes", offset)
			}
		}(n)
	}
	wait.Wait()
}

func TestIndexBinaryRoundTripAndRead(t *testing.T) {
	plain := bytes.Repeat([]byte("range-backed-deflate-index/"), 40000)
	compressed := rawDeflate(t, plain)
	index, err := BuildIndex(bytes.NewReader(compressed), uint64(len(compressed)), uint64(len(plain)), 128<<10)
	if err != nil {
		t.Fatal(err)
	}
	var serialized bytes.Buffer
	if _, err := index.WriteTo(&serialized); err != nil {
		t.Fatal(err)
	}
	decoded, err := ReadIndex(bytes.NewReader(serialized.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	reader, err := NewReaderAt(bytes.NewReader(compressed), decoded)
	if err != nil {
		t.Fatal(err)
	}
	offset := int64(len(plain) - 503)
	got := make([]byte, 503)
	if _, err := reader.ReadAt(got, offset); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, plain[offset:]) {
		t.Fatal("round-trip index changed returned bytes")
	}
	if _, err := reader.ReadAt(make([]byte, 1), int64(len(plain))); err != io.EOF {
		t.Fatalf("EOF read returned %v", err)
	}
	if _, err := ReadIndex(bytes.NewReader(append(serialized.Bytes(), 0))); !errors.Is(err, ErrInvalidIndex) {
		t.Fatalf("trailing index bytes returned %v", err)
	}
}

func TestBuildIndexSkipsTerminalBlockBoundary(t *testing.T) {
	var compressed bytes.Buffer
	writer, err := flate.NewWriter(&compressed, flate.BestSpeed)
	if err != nil {
		t.Fatal(err)
	}
	var plain []byte
	for n := 0; n < 3; n++ {
		chunk := bytes.Repeat([]byte{byte('A' + n)}, 512<<10)
		if _, err := writer.Write(chunk); err != nil {
			t.Fatal(err)
		}
		plain = append(plain, chunk...)
		if n < 2 {
			if err := writer.Flush(); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}

	index, err := BuildIndex(bytes.NewReader(compressed.Bytes()), uint64(compressed.Len()), uint64(len(plain)), MinStride)
	if err != nil {
		t.Fatal(err)
	}
	if len(index.Checkpoints) < 3 {
		t.Fatalf("BuildIndex produced only %d checkpoints", len(index.Checkpoints))
	}
	last := index.Checkpoints[len(index.Checkpoints)-1]
	if last.UncompressedOffset >= uint64(len(plain)) || last.CompressedOffset >= uint64(compressed.Len()) {
		t.Fatalf("terminal checkpoint is not a valid restart point: %+v", last)
	}
}

func TestReStridePreservesRandomReadsAndReducesIndex(t *testing.T) {
	var compressed bytes.Buffer
	var plain []byte
	writer, err := flate.NewWriter(&compressed, flate.BestSpeed)
	if err != nil {
		t.Fatal(err)
	}
	for n := 0; n < 8; n++ {
		chunk := bytes.Repeat([]byte{byte('A' + n)}, 64<<10)
		if _, err := writer.Write(chunk); err != nil {
			t.Fatal(err)
		}
		plain = append(plain, chunk...)
		if n < 7 {
			if err := writer.Flush(); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	base, err := BuildIndex(bytes.NewReader(compressed.Bytes()), uint64(compressed.Len()), uint64(len(plain)), 64<<10)
	if err != nil {
		t.Fatal(err)
	}
	coarse, err := base.ReStride(128 << 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(coarse.Checkpoints) >= len(base.Checkpoints) {
		t.Fatalf("coarser index retained %d checkpoints; base has %d", len(coarse.Checkpoints), len(base.Checkpoints))
	}
	if coarse.Stride != 128<<10 {
		t.Fatalf("coarse stride is %d, want %d", coarse.Stride, 128<<10)
	}

	baseReader, err := NewReaderAt(bytes.NewReader(compressed.Bytes()), base)
	if err != nil {
		t.Fatal(err)
	}
	coarseReader, err := NewReaderAt(bytes.NewReader(compressed.Bytes()), coarse)
	if err != nil {
		t.Fatal(err)
	}
	for _, offset := range []int64{0, 1, 65 << 10, 127<<10 + 19, 192<<10 + 7, int64(len(plain) - 509)} {
		want := make([]byte, 503)
		got := make([]byte, len(want))
		if _, err := baseReader.ReadAt(want, offset); err != nil {
			t.Fatalf("base read at %d: %v", offset, err)
		}
		if _, err := coarseReader.ReadAt(got, offset); err != nil {
			t.Fatalf("coarse read at %d: %v", offset, err)
		}
		if !bytes.Equal(got, want) || !bytes.Equal(got, plain[offset:offset+int64(len(got))]) {
			t.Fatalf("restrided read at %d differs from decoded source", offset)
		}
	}
}

func TestReStrideRejectsDenserIndex(t *testing.T) {
	index := Index{
		Stride: 128 << 10, CompressedSize: 1, UncompressedSize: 1,
		Checkpoints: []Checkpoint{{UncompressedOffset: 0, CompressedOffset: 0}},
	}
	if _, err := index.ReStride(64 << 10); err == nil {
		t.Fatal("re-stride accepted a denser target index")
	}
}

func TestBuildIndexRejectsTruncatedAndMismatchedStreams(t *testing.T) {
	plain := bytes.Repeat([]byte("macemu"), 1<<16)
	compressed := rawDeflate(t, plain)
	if _, err := BuildIndex(bytes.NewReader(compressed[:len(compressed)-1]), uint64(len(compressed)), uint64(len(plain)), 128<<10); err == nil {
		t.Fatal("truncated compressed source was accepted")
	}
	if _, err := BuildIndex(bytes.NewReader(compressed), uint64(len(compressed)), uint64(len(plain)+1), 128<<10); err == nil {
		t.Fatal("incorrect uncompressed size was accepted")
	}
}
