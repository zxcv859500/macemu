package indexeddeflate

import (
	"bytes"
	"compress/flate"
	"errors"
	"hash/crc32"
	"io"
	"math/rand"
	"os"
	"sync"
	"testing"
)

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
