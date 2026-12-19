package lzfse

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"testing"
)

func TestReadLzfseV2HeaderHonorsDeclaredFrequencySize(t *testing.T) {
	const headerSize = 202
	encoded := make([]byte, headerSize)
	binary.LittleEndian.PutUint32(encoded[20:24], headerSize)
	encoded[lzfseV2HeaderPrefixBytes] = 0xa5
	encoded[headerSize-1] = 0x5a
	reader := bytes.NewReader(encoded)

	header, gotSize, err := readLzfseV2Header(reader)
	if err != nil {
		t.Fatal(err)
	}
	if gotSize != headerSize || reader.Len() != 0 {
		t.Fatalf("header size/read remainder = %d/%d, want %d/0", gotSize, reader.Len(), headerSize)
	}
	if header.Freq[0] != 0xa5 || header.Freq[headerSize-lzfseV2HeaderPrefixBytes-1] != 0x5a {
		t.Fatal("did not read the declared frequency bytes")
	}
	if header.Freq[headerSize-lzfseV2HeaderPrefixBytes] != 0 {
		t.Fatal("read beyond the declared frequency table")
	}
}

func TestReadLzfseV2HeaderRejectsTruncatedFrequencyTable(t *testing.T) {
	const headerSize = 202
	encoded := make([]byte, headerSize-1)
	binary.LittleEndian.PutUint32(encoded[20:24], headerSize)
	_, _, err := readLzfseV2Header(bytes.NewReader(encoded))
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("truncated header error = %v, want unexpected EOF", err)
	}
}
