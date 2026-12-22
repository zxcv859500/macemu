package rangebacked

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/klauspost/compress/zstd"
	"github.com/zxcv859500/macemu/internal/indexeddeflate"
)

type memberReaderAt struct {
	source *HTTPSourceReaderAt
	start  uint64
	size   uint64
}

func (reader *memberReaderAt) Len() uint64 { return reader.size }

func (reader *memberReaderAt) ReadAt(buffer []byte, offset int64) (int, error) {
	return reader.ReadAtContext(context.Background(), buffer, offset)
}

func (reader *memberReaderAt) ReadAtContext(ctx context.Context, buffer []byte, offset int64) (int, error) {
	if ctx == nil {
		return 0, errors.New("range-backed disk: nil ZIP member read context")
	}
	if offset < 0 {
		return 0, errors.New("range-backed disk: negative ZIP member offset")
	}
	if len(buffer) == 0 {
		return 0, nil
	}
	if uint64(offset) >= reader.size {
		return 0, io.EOF
	}
	wanted := len(buffer)
	if uint64(wanted) > reader.size-uint64(offset) {
		wanted = int(reader.size - uint64(offset))
	}
	n, err := reader.source.ReadAtContext(ctx, buffer[:wanted], int64(reader.start+uint64(offset)))
	if n == wanted {
		err = nil
	} else if err == nil {
		err = io.ErrUnexpectedEOF
	}
	if wanted != len(buffer) && err == nil {
		err = io.EOF
	}
	return n, err
}

func (device *Device) openDeflatedSource(source Source) (*indexeddeflate.ReaderAt, error) {
	member := source.Deflate
	if member == nil {
		return nil, ErrInvalidManifest
	}
	indexRoot, exists := device.localDirs[member.IndexRootID]
	if !exists {
		return nil, ErrInvalidManifest
	}
	index, err := readPrivateDeflateIndex(indexRoot, member.IndexPath, member.IndexSHA256)
	if err != nil {
		return nil, fmt.Errorf("range-backed disk: load ZIP member %q index: %w", member.Name, err)
	}
	if index.CRC32 != member.CRC32 || index.CompressedSize != member.CompressedSize || index.UncompressedSize != member.UncompressedSize {
		return nil, fmt.Errorf("range-backed disk: ZIP member %q index size or CRC metadata does not match its manifest", member.Name)
	}
	rangeReader, err := device.OpenHTTPSourceReaderAt(source.ID, member.RangePageBytes, member.RangeCacheBytes)
	if err != nil {
		return nil, err
	}
	compressed := &memberReaderAt{source: rangeReader, start: member.DataOffset, size: member.CompressedSize}
	cacheBytes := member.DecodedCacheBytes
	if cacheBytes == 0 {
		cacheBytes = indexeddeflate.DefaultCacheBytes
	}
	if device.deflateCacheBytesPerSource != 0 && cacheBytes > device.deflateCacheBytesPerSource {
		cacheBytes = device.deflateCacheBytesPerSource
	}
	reader, err := indexeddeflate.NewReaderAtWithCache(compressed, index, cacheBytes)
	if err != nil {
		return nil, fmt.Errorf("range-backed disk: open indexed ZIP member %q: %w", member.Name, err)
	}
	return reader, nil
}

func readPrivateDeflateIndex(root, name, wantSHA256 string) (indexeddeflate.Index, error) {
	before, err := inspectLocalExtent(root, name)
	if err != nil || before.Size() <= 0 || before.Size() > indexeddeflate.MaxIndexBytes || before.Mode().Perm()&0o077 != 0 {
		return indexeddeflate.Index{}, ErrInvalidManifest
	}
	path := filepath.Join(root, filepath.FromSlash(name))
	file, err := os.Open(path)
	if err != nil {
		return indexeddeflate.Index{}, fmt.Errorf("open private index: %w", err)
	}
	opened, statErr := file.Stat()
	if statErr != nil || !os.SameFile(before, opened) || opened.Size() != before.Size() {
		_ = file.Close()
		return indexeddeflate.Index{}, errors.New("private index changed while opening")
	}
	var indexReader io.Reader = file
	var decoder *zstd.Decoder
	if strings.HasSuffix(name, ".zst") {
		decoder, err = zstd.NewReader(file,
			zstd.WithDecoderConcurrency(1),
			zstd.WithDecoderMaxMemory(indexeddeflate.MaxIndexBytes),
		)
		if err != nil {
			_ = file.Close()
			return indexeddeflate.Index{}, fmt.Errorf("open compressed private index: %w", err)
		}
		indexReader = decoder
	}
	hash := sha256.New()
	index, readErr := indexeddeflate.ReadIndex(io.TeeReader(indexReader, hash))
	if decoder != nil {
		decoder.Close()
	}
	after, afterErr := file.Stat()
	pathAfter, pathErr := inspectLocalExtent(root, name)
	closeErr := file.Close()
	if readErr != nil {
		return indexeddeflate.Index{}, fmt.Errorf("read private index: %w", readErr)
	}
	if afterErr != nil || pathErr != nil || !os.SameFile(opened, after) || !os.SameFile(opened, pathAfter) ||
		after.Size() != opened.Size() || after.ModTime() != opened.ModTime() {
		return indexeddeflate.Index{}, errors.New("private index changed while reading")
	}
	if closeErr != nil {
		return indexeddeflate.Index{}, fmt.Errorf("close private index: %w", closeErr)
	}
	gotSHA256 := hex.EncodeToString(hash.Sum(nil))
	if gotSHA256 != wantSHA256 {
		return indexeddeflate.Index{}, errors.New("private index SHA-256 mismatch")
	}
	return index, nil
}
