package rangebacked

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/klauspost/compress/zstd"
	"github.com/zxcv859500/macemu/internal/indexeddeflate"
)

// DeflateIndexCompressionStats reports unique local index files considered by
// CompressDeflateIndexes. InputBytes counts their original uncompressed sizes.
type DeflateIndexCompressionStats struct {
	IndexFiles        int           `json:"index_files"`
	CompressedFiles   int           `json:"compressed_files"`
	AlreadyCompressed int           `json:"already_compressed_files"`
	NoSavings         int           `json:"no_savings_files"`
	InputBytes        uint64        `json:"input_bytes"`
	CompressedBytes   uint64        `json:"compressed_bytes"`
	BytesSaved        uint64        `json:"bytes_saved"`
	Elapsed           time.Duration `json:"elapsed"`
}

// CompressDeflateIndexes writes Zstandard copies of the validated local
// Deflate indexes and a new manifest which points at copies that save space.
// Original index files and manifests are retained for existing image tuples.
// No remote source ranges are read by this operation.
func CompressDeflateIndexes(ctx context.Context, inputManifestPath, outputManifestPath string, level int) (DeflateIndexCompressionStats, error) {
	var stats DeflateIndexCompressionStats
	started := time.Now()
	if ctx == nil || level < 1 || level > 19 || !absoluteCleanPath(inputManifestPath) ||
		!absoluteCleanPath(outputManifestPath) || inputManifestPath == outputManifestPath {
		return stats, ErrInvalidManifest
	}
	input, err := readManifest(inputManifestPath)
	if err != nil {
		return stats, fmt.Errorf("read input range map: %w", err)
	}
	inputDir, outputDir := filepath.Dir(inputManifestPath), filepath.Dir(outputManifestPath)
	if err := validateManifest(input, Options{LocalDir: inputDir, CacheBytes: maxExtentBytes}); err != nil {
		return stats, fmt.Errorf("validate input range map: %w", err)
	}
	outputDirInfo, err := os.Lstat(outputDir)
	if err != nil || !outputDirInfo.IsDir() || outputDirInfo.Mode()&os.ModeSymlink != 0 || outputDirInfo.Mode().Perm()&0o077 != 0 {
		return stats, errors.New("output range-map directory must be private")
	}
	if _, err := os.Lstat(outputManifestPath); !errors.Is(err, os.ErrNotExist) {
		if err == nil {
			return stats, errors.New("output range map already exists")
		}
		return stats, fmt.Errorf("inspect output range map: %w", err)
	}

	localRoots, err := resolveLocalRoots(input, Options{LocalDir: inputDir})
	if err != nil {
		return stats, fmt.Errorf("resolve input local roots: %w", err)
	}
	if inputDir != outputDir {
		defaultRootUsed := false
		for _, extent := range input.Extents {
			if extent.LocalPath != "" && extent.LocalRootID == "" {
				defaultRootUsed = true
				break
			}
		}
		for _, source := range input.Sources {
			if source.Deflate != nil && source.Deflate.IndexRootID == "" {
				defaultRootUsed = true
				break
			}
		}
		if defaultRootUsed {
			rootID := uniqueLocalRootID(input.LocalRoots, "input-local")
			input.LocalRoots = append(input.LocalRoots, LocalRoot{ID: rootID, Path: inputDir})
			localRoots[rootID] = inputDir
			for index := range input.Extents {
				if input.Extents[index].LocalPath != "" && input.Extents[index].LocalRootID == "" {
					input.Extents[index].LocalRootID = rootID
				}
			}
			for index := range input.Sources {
				if member := input.Sources[index].Deflate; member != nil && member.IndexRootID == "" {
					member.IndexRootID = rootID
				}
			}
		}
	}

	created := make([]string, 0, len(input.Sources))
	committed := false
	defer func() {
		if !committed {
			for _, path := range created {
				_ = os.Remove(path)
			}
		}
	}()
	processed := make(map[string]string)
	for sourceIndex := range input.Sources {
		if err := ctx.Err(); err != nil {
			return stats, err
		}
		member := input.Sources[sourceIndex].Deflate
		if member == nil {
			continue
		}
		root, exists := localRoots[member.IndexRootID]
		if !exists {
			return stats, ErrInvalidManifest
		}
		if _, err := verifyDeflateIndexMember(root, member); err != nil {
			return stats, fmt.Errorf("verify index %q before compression: %w", member.IndexPath, err)
		}
		key := member.IndexRootID + "\x00" + member.IndexPath
		if compressedName, exists := processed[key]; exists {
			if compressedName != "" {
				member.IndexPath = compressedName
			}
			continue
		}
		processed[key] = ""
		stats.IndexFiles++
		if strings.HasSuffix(member.IndexPath, ".zst") {
			stats.AlreadyCompressed++
			continue
		}
		compressedName := member.IndexPath + ".zst"
		if !validLocalName(compressedName) {
			return stats, fmt.Errorf("compressed index path for %q exceeds local-path limits", member.IndexPath)
		}
		compressedPath := filepath.Join(root, filepath.FromSlash(compressedName))
		originalBytes, compressedBytes, err := compressPrivateIndex(ctx, root, member.IndexPath, compressedPath, member.IndexSHA256, level)
		if err != nil {
			return stats, fmt.Errorf("compress index %q: %w", member.IndexPath, err)
		}
		created = append(created, compressedPath)
		stats.InputBytes += uint64(originalBytes)
		if compressedBytes >= originalBytes {
			if err := os.Remove(compressedPath); err != nil {
				return stats, fmt.Errorf("remove index copy without savings: %w", err)
			}
			created = created[:len(created)-1]
			stats.NoSavings++
			continue
		}
		if err := syncDirectory(root); err != nil {
			return stats, fmt.Errorf("sync compressed index directory: %w", err)
		}
		member.IndexPath = compressedName
		processed[key] = compressedName
		stats.CompressedFiles++
		stats.CompressedBytes += uint64(compressedBytes)
		stats.BytesSaved += uint64(originalBytes - compressedBytes)
	}

	encoded, err := json.MarshalIndent(input, "", "  ")
	if err != nil {
		return stats, fmt.Errorf("encode compressed-index map: %w", err)
	}
	encoded = append(encoded, '\n')
	if len(encoded) > maxManifestFileBytes {
		return stats, errors.New("compressed-index map exceeds the manifest size limit")
	}
	if err := validateManifest(input, Options{LocalDir: outputDir, CacheBytes: maxExtentBytes}); err != nil {
		return stats, fmt.Errorf("validate compressed-index map: %w", err)
	}
	if err := writePrivateExclusive(outputManifestPath, encoded); err != nil {
		return stats, fmt.Errorf("publish compressed-index map: %w", err)
	}
	if err := syncDirectory(outputDir); err != nil {
		_ = os.Remove(outputManifestPath)
		return stats, fmt.Errorf("sync compressed-index map directory: %w", err)
	}
	committed = true
	stats.Elapsed = time.Since(started)
	return stats, nil
}

func verifyDeflateIndexMember(root string, member *DeflateMember) (indexeddeflate.Index, error) {
	index, err := readPrivateDeflateIndex(root, member.IndexPath, member.IndexSHA256)
	if err != nil {
		return indexeddeflate.Index{}, err
	}
	if index.CRC32 != member.CRC32 || index.CompressedSize != member.CompressedSize || index.UncompressedSize != member.UncompressedSize {
		return indexeddeflate.Index{}, errors.New("index size or CRC metadata does not match its manifest")
	}
	return index, nil
}

func compressPrivateIndex(ctx context.Context, root, name, outputPath, wantSHA256 string, level int) (int64, int64, error) {
	before, err := inspectLocalExtent(root, name)
	if err != nil || before.Size() <= 0 || before.Size() > indexeddeflate.MaxIndexBytes || before.Mode().Perm()&0o077 != 0 {
		return 0, 0, ErrInvalidManifest
	}
	input, err := os.Open(filepath.Join(root, filepath.FromSlash(name)))
	if err != nil {
		return 0, 0, fmt.Errorf("open index: %w", err)
	}
	opened, statErr := input.Stat()
	if statErr != nil || !os.SameFile(before, opened) || opened.Size() != before.Size() {
		_ = input.Close()
		return 0, 0, errors.New("index changed while opening")
	}
	output, err := os.OpenFile(outputPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		_ = input.Close()
		return 0, 0, fmt.Errorf("create compressed index: %w", err)
	}
	published := false
	defer func() {
		if !published {
			_ = os.Remove(outputPath)
		}
	}()
	if err := output.Chmod(0o600); err != nil {
		_ = input.Close()
		_ = output.Close()
		return 0, 0, fmt.Errorf("secure compressed index: %w", err)
	}
	encoder, err := zstd.NewWriter(output, zstd.WithEncoderConcurrency(1), zstd.WithEncoderLevel(zstd.EncoderLevelFromZstd(level)))
	if err != nil {
		_ = input.Close()
		_ = output.Close()
		return 0, 0, fmt.Errorf("create index encoder: %w", err)
	}
	hash := sha256.New()
	written, copyErr := io.Copy(encoder, io.TeeReader(&contextIndexReader{ctx: ctx, reader: input}, hash))
	encoderErr := encoder.Close()
	after, afterErr := input.Stat()
	pathAfter, pathErr := inspectLocalExtent(root, name)
	inputCloseErr := input.Close()
	syncErr := output.Sync()
	outputCloseErr := output.Close()
	if err := errors.Join(copyErr, encoderErr, afterErr, pathErr, inputCloseErr, syncErr, outputCloseErr); err != nil {
		return 0, 0, fmt.Errorf("write compressed index: %w", err)
	}
	if !os.SameFile(opened, after) || !os.SameFile(opened, pathAfter) || after.Size() != opened.Size() ||
		after.ModTime() != opened.ModTime() || written != opened.Size() || hex.EncodeToString(hash.Sum(nil)) != wantSHA256 {
		return 0, 0, errors.New("index changed or digest differed while compressing")
	}
	compressed, err := os.Lstat(outputPath)
	if err != nil || !compressed.Mode().IsRegular() || compressed.Mode()&os.ModeSymlink != 0 || compressed.Mode().Perm()&0o077 != 0 {
		return 0, 0, errors.New("compressed index changed after writing")
	}
	published = true
	return written, compressed.Size(), nil
}

type contextIndexReader struct {
	ctx    context.Context
	reader io.Reader
}

func (reader *contextIndexReader) Read(buffer []byte) (int, error) {
	if err := reader.ctx.Err(); err != nil {
		return 0, err
	}
	return reader.reader.Read(buffer)
}
