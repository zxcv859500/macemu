package rangebacked

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/klauspost/compress/zstd"
	"github.com/zxcv859500/macemu/internal/indexeddeflate"
)

func TestReadPrivateDeflateIndexZstd(t *testing.T) {
	root := t.TempDir()
	index := indexeddeflate.Index{
		CRC32:            0x12345678,
		CompressedSize:   1,
		UncompressedSize: 1,
		Stride:           indexeddeflate.MinStride,
		Checkpoints: []indexeddeflate.Checkpoint{{
			UncompressedOffset: 0,
			CompressedOffset:   0,
		}},
	}
	var raw bytes.Buffer
	if _, err := index.WriteTo(&raw); err != nil {
		t.Fatal(err)
	}
	encoder, err := zstd.NewWriter(nil, zstd.WithEncoderConcurrency(1))
	if err != nil {
		t.Fatal(err)
	}
	compressed := encoder.EncodeAll(raw.Bytes(), nil)
	encoder.Close()
	path := filepath.Join(root, "member.idx.zst")
	if err := os.WriteFile(path, compressed, 0o600); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(raw.Bytes())
	got, err := readPrivateDeflateIndex(root, "member.idx.zst", hex.EncodeToString(digest[:]))
	if err != nil {
		t.Fatal(err)
	}
	if got.CRC32 != index.CRC32 || got.Stride != index.Stride || got.CompressedSize != index.CompressedSize ||
		got.UncompressedSize != index.UncompressedSize || len(got.Checkpoints) != 1 {
		t.Fatalf("decoded index differs from source: %+v", got)
	}
	if _, err := readPrivateDeflateIndex(root, "member.idx.zst", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"); err == nil {
		t.Fatal("expected decoded-index digest mismatch")
	}
}

func TestReadPrivateDeflateIndexZstdRejectsTrailingDecodedBytes(t *testing.T) {
	root := t.TempDir()
	index := indexeddeflate.Index{
		CompressedSize:   1,
		UncompressedSize: 1,
		Stride:           indexeddeflate.MinStride,
		Checkpoints: []indexeddeflate.Checkpoint{{
			UncompressedOffset: 0,
			CompressedOffset:   0,
		}},
	}
	var raw bytes.Buffer
	if _, err := index.WriteTo(&raw); err != nil {
		t.Fatal(err)
	}
	withTrailing := append(append([]byte(nil), raw.Bytes()...), 0x7f)
	encoder, err := zstd.NewWriter(nil, zstd.WithEncoderConcurrency(1))
	if err != nil {
		t.Fatal(err)
	}
	compressed := encoder.EncodeAll(withTrailing, nil)
	encoder.Close()
	if err := os.WriteFile(filepath.Join(root, "member.idx.zst"), compressed, 0o600); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(withTrailing)
	if _, err := readPrivateDeflateIndex(root, "member.idx.zst", hex.EncodeToString(digest[:])); err == nil {
		t.Fatal("expected trailing decoded bytes to be rejected")
	}
}
