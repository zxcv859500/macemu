package rangebacked

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/klauspost/compress/zstd"
)

// LocalPackStats records the physical savings from independently compressing
// verified local restore extents into a private packed file.
type LocalPackStats struct {
	InputExtents    int           `json:"input_extents"`
	PackedExtents   int           `json:"packed_extents"`
	InputBytes      uint64        `json:"input_bytes"`
	CompressedBytes uint64        `json:"compressed_bytes"`
	BytesSaved      uint64        `json:"bytes_saved"`
	Elapsed         time.Duration `json:"elapsed"`
}

// LocalVerifyStats records an on-device read and SHA-256 verification of each
// local extent without requesting any remote source ranges.
type LocalVerifyStats struct {
	LocalExtents       int           `json:"local_extents"`
	LocalBytesVerified uint64        `json:"local_bytes_verified"`
	IO                 Stats         `json:"io"`
	Elapsed            time.Duration `json:"elapsed"`
}

// VerifyLocalExtents reads every local extent through the mapped device. This
// exercises the same cache, decompression, and digest checks used by the NBD
// path while leaving remote ranges untouched.
func (d *Device) VerifyLocalExtents(ctx context.Context) (LocalVerifyStats, error) {
	var stats LocalVerifyStats
	started := time.Now()
	if d == nil || ctx == nil {
		return stats, errors.New("range-backed disk: local extent verification requires a device and context")
	}
	for index, extent := range d.manifest.Extents {
		if err := ctx.Err(); err != nil {
			return stats, err
		}
		if extent.LocalPath == "" {
			continue
		}
		if extent.Length > uint64(int(^uint(0)>>1)) || extent.LogicalOffset > math.MaxInt64 {
			return stats, ErrInvalidManifest
		}
		buffer := make([]byte, int(extent.Length))
		read, err := d.ReadAtContext(ctx, buffer, int64(extent.LogicalOffset))
		if err != nil && !(errors.Is(err, io.EOF) && read == len(buffer)) {
			return stats, fmt.Errorf("range-backed disk: verify local extent %d at logical offset %d: %w", index, extent.LogicalOffset, err)
		}
		if read != len(buffer) {
			return stats, fmt.Errorf("range-backed disk: verify local extent %d: %w", index, io.ErrUnexpectedEOF)
		}
		stats.LocalExtents++
		stats.LocalBytesVerified += extent.Length
	}
	stats.IO = d.SnapshotStats()
	stats.Elapsed = time.Since(started)
	return stats, nil
}

// PackLocalExtents verifies and packs raw local extents into independent zstd
// frames. It writes the packed file and rewritten manifest as private,
// no-overwrite outputs. Remote source extents remain range-backed and are not
// downloaded by this operation.
func PackLocalExtents(ctx context.Context, inputManifestPath, outputManifestPath, outputPackPath string, level int) (LocalPackStats, error) {
	var stats LocalPackStats
	started := time.Now()
	if ctx == nil || level < 1 || level > 19 || !absoluteCleanPath(inputManifestPath) ||
		!absoluteCleanPath(outputManifestPath) || !absoluteCleanPath(outputPackPath) ||
		inputManifestPath == outputManifestPath || outputManifestPath == outputPackPath || strings.ContainsAny(filepath.Base(outputPackPath), "\r\n") {
		return stats, ErrInvalidManifest
	}
	manifest, err := InspectManifest(inputManifestPath, Options{CacheBytes: maxExtentBytes})
	if err != nil {
		return stats, fmt.Errorf("inspect input range map: %w", err)
	}
	localRoots, err := resolveLocalRoots(manifest, Options{LocalDir: filepath.Dir(inputManifestPath)})
	if err != nil {
		return stats, fmt.Errorf("resolve input local roots: %w", err)
	}
	var selectedRoot string
	var selectedRootID string
	for _, extent := range manifest.Extents {
		if extent.LocalPath == "" {
			continue
		}
		if extent.LocalCompressionFormat != "" {
			return stats, errors.New("range-backed disk: local pack input already contains compressed extents")
		}
		root, exists := localRoots[extent.LocalRootID]
		if !exists {
			return stats, ErrInvalidManifest
		}
		if selectedRoot == "" {
			selectedRoot, selectedRootID = root, extent.LocalRootID
		} else if selectedRoot != root || selectedRootID != extent.LocalRootID {
			return stats, errors.New("range-backed disk: local pack requires extents under one local root")
		}
	}
	if selectedRoot == "" || filepath.Dir(outputPackPath) != selectedRoot {
		return stats, errors.New("range-backed disk: packed file must be created in the local extent root")
	}
	if selectedRootID == "" {
		newID := uniqueLocalRootID(manifest.LocalRoots, "packed-local-extents")
		manifest.LocalRoots = append(manifest.LocalRoots, LocalRoot{ID: newID, Path: selectedRoot})
		localRoots[newID] = selectedRoot
		for index := range manifest.Extents {
			if manifest.Extents[index].LocalPath != "" {
				manifest.Extents[index].LocalRootID = newID
			}
		}
		selectedRootID = newID
	}
	if indexRoot, exists := localRoots[""]; exists {
		for index := range manifest.Sources {
			member := manifest.Sources[index].Deflate
			if member == nil || member.IndexRootID != "" {
				continue
			}
			if indexRoot == selectedRoot && selectedRootID != "" {
				member.IndexRootID = selectedRootID
				continue
			}
			if len(manifest.LocalRoots) >= 64 {
				return stats, ErrInvalidManifest
			}
			newID := uniqueLocalRootID(manifest.LocalRoots, "input-local-root")
			manifest.LocalRoots = append(manifest.LocalRoots, LocalRoot{ID: newID, Path: indexRoot})
			localRoots[newID] = indexRoot
			member.IndexRootID = newID
		}
	}
	rootInfo, err := os.Lstat(selectedRoot)
	if err != nil || !rootInfo.IsDir() || rootInfo.Mode()&os.ModeSymlink != 0 || rootInfo.Mode().Perm()&0o077 != 0 {
		return stats, errors.New("range-backed disk: local pack root must be a private directory")
	}
	manifestDirInfo, err := os.Lstat(filepath.Dir(outputManifestPath))
	if err != nil || !manifestDirInfo.IsDir() || manifestDirInfo.Mode()&os.ModeSymlink != 0 || manifestDirInfo.Mode().Perm()&0o077 != 0 {
		return stats, errors.New("range-backed disk: output manifest directory must be private")
	}
	if _, err := os.Lstat(outputPackPath); !errors.Is(err, os.ErrNotExist) {
		if err == nil {
			return stats, errors.New("range-backed disk: packed output already exists")
		}
		return stats, fmt.Errorf("inspect packed output: %w", err)
	}
	if _, err := os.Lstat(outputManifestPath); !errors.Is(err, os.ErrNotExist) {
		if err == nil {
			return stats, errors.New("range-backed disk: output manifest already exists")
		}
		return stats, fmt.Errorf("inspect output manifest: %w", err)
	}

	packTemp, err := os.CreateTemp(selectedRoot, ".macemu-local-pack-*")
	if err != nil {
		return stats, fmt.Errorf("create temporary packed file: %w", err)
	}
	packTempPath := packTemp.Name()
	packPublished := false
	manifestPublished := false
	defer func() {
		_ = os.Remove(packTempPath)
		if !manifestPublished {
			if packPublished {
				_ = os.Remove(outputPackPath)
			}
		}
	}()
	if err := packTemp.Chmod(0o600); err != nil {
		_ = packTemp.Close()
		return stats, fmt.Errorf("secure temporary packed file: %w", err)
	}
	encoder, err := zstd.NewWriter(nil, zstd.WithEncoderConcurrency(1), zstd.WithEncoderLevel(zstd.EncoderLevelFromZstd(level)))
	if err != nil {
		_ = packTemp.Close()
		return stats, fmt.Errorf("create zstd encoder: %w", err)
	}
	defer encoder.Close()

	packed := manifest
	packed.Extents = append([]Extent(nil), manifest.Extents...)
	for index, extent := range manifest.Extents {
		if err := ctx.Err(); err != nil {
			_ = packTemp.Close()
			return stats, err
		}
		if extent.LocalPath == "" {
			continue
		}
		stats.InputExtents++
		if extent.Length > uint64(int(^uint(0)>>1)) {
			_ = packTemp.Close()
			return stats, ErrInvalidManifest
		}
		localPath := filepath.Join(localRoots[extent.LocalRootID], filepath.FromSlash(extent.LocalPath))
		file, err := os.Open(localPath)
		if err != nil {
			_ = packTemp.Close()
			return stats, fmt.Errorf("open local extent %d: %w", index, err)
		}
		opened, statErr := file.Stat()
		pathInfo, pathErr := inspectLocalExtent(localRoots[extent.LocalRootID], extent.LocalPath)
		if statErr != nil || pathErr != nil || !os.SameFile(opened, pathInfo) || !opened.Mode().IsRegular() || opened.Mode().Perm()&0o077 != 0 ||
			extent.LocalOffset > uint64(opened.Size()) || extent.Length > uint64(opened.Size())-extent.LocalOffset {
			_ = file.Close()
			_ = packTemp.Close()
			return stats, fmt.Errorf("local extent %d changed after validation", index)
		}
		data := make([]byte, int(extent.Length))
		read, readErr := file.ReadAt(data, int64(extent.LocalOffset))
		closeErr := file.Close()
		if (readErr != nil && !(errors.Is(readErr, io.EOF) && read == len(data))) || read != len(data) || closeErr != nil {
			_ = packTemp.Close()
			readFailure := fmt.Errorf("read local extent %d: got %d of %d bytes", index, read, len(data))
			return stats, errors.Join(readFailure, readErr, closeErr)
		}
		want, _ := decodeDigest(extent.SHA256)
		got := sha256.Sum256(data)
		if got != want {
			_ = packTemp.Close()
			return stats, fmt.Errorf("local extent %d SHA-256 mismatch", index)
		}
		frame := encoder.EncodeAll(data, nil)
		if len(frame) == 0 || uint64(len(frame)) > maxLocalCompressedExtentBytes {
			_ = packTemp.Close()
			return stats, fmt.Errorf("local extent %d compressed frame exceeds the supported bound", index)
		}
		frameOffset, err := packTemp.Seek(0, io.SeekCurrent)
		if err != nil || frameOffset < 0 {
			_ = packTemp.Close()
			return stats, errors.Join(errors.New("determine packed extent offset"), err)
		}
		if _, err := packTemp.Write(frame); err != nil {
			_ = packTemp.Close()
			return stats, fmt.Errorf("write compressed local extent %d: %w", index, err)
		}
		packed.Extents[index].LocalPath = filepath.Base(outputPackPath)
		packed.Extents[index].LocalOffset = 0
		packed.Extents[index].LocalCompressionFormat = "zstd"
		packed.Extents[index].LocalCompressedOffset = uint64(frameOffset)
		packed.Extents[index].LocalCompressedLength = uint64(len(frame))
		stats.PackedExtents++
		stats.InputBytes += extent.Length
		stats.CompressedBytes += uint64(len(frame))
	}
	if stats.PackedExtents == 0 {
		_ = packTemp.Close()
		return stats, errors.New("range-backed disk: input map contains no local extents")
	}
	if stats.InputBytes > stats.CompressedBytes {
		stats.BytesSaved = stats.InputBytes - stats.CompressedBytes
	}
	if err := packTemp.Sync(); err != nil {
		_ = packTemp.Close()
		return stats, fmt.Errorf("sync packed extents: %w", err)
	}
	if err := packTemp.Close(); err != nil {
		return stats, fmt.Errorf("close packed extents: %w", err)
	}
	if err := os.Link(packTempPath, outputPackPath); err != nil {
		return stats, fmt.Errorf("publish packed extents: %w", err)
	}
	packPublished = true
	if err := syncDirectory(selectedRoot); err != nil {
		return stats, fmt.Errorf("sync packed extent directory: %w", err)
	}
	if err := validateManifest(packed, Options{LocalDir: filepath.Dir(outputManifestPath), CacheBytes: maxExtentBytes}); err != nil {
		return stats, fmt.Errorf("packed range map is invalid: %w", err)
	}
	encoded, err := json.MarshalIndent(packed, "", "  ")
	if err != nil {
		return stats, fmt.Errorf("encode packed range map: %w", err)
	}
	encoded = append(encoded, '\n')
	if len(encoded) > maxManifestFileBytes {
		return stats, errors.New("packed range map exceeds the manifest size limit")
	}
	if err := writePrivateExclusive(outputManifestPath, encoded); err != nil {
		return stats, fmt.Errorf("publish packed range map: %w", err)
	}
	if err := syncDirectory(filepath.Dir(outputManifestPath)); err != nil {
		_ = os.Remove(outputManifestPath)
		return stats, fmt.Errorf("sync packed range map directory: %w", err)
	}
	manifestPublished = true
	stats.Elapsed = time.Since(started)
	return stats, nil
}

func absoluteCleanPath(path string) bool {
	return path != "" && filepath.IsAbs(path) && filepath.Clean(path) == path
}

func uniqueLocalRootID(roots []LocalRoot, prefix string) string {
	for suffix := 1; ; suffix++ {
		candidate := prefix
		if suffix > 1 {
			candidate = fmt.Sprintf("%s-%d", prefix, suffix)
		}
		used := false
		for _, root := range roots {
			if root.ID == candidate {
				used = true
				break
			}
		}
		if !used {
			return candidate
		}
	}
}

func writePrivateExclusive(path string, data []byte) error {
	directory := filepath.Dir(path)
	file, err := os.CreateTemp(directory, ".macemu-manifest-*")
	if err != nil {
		return err
	}
	temporary := file.Name()
	defer os.Remove(temporary)
	if err := file.Chmod(0o600); err != nil {
		_ = file.Close()
		return err
	}
	_, writeErr := file.Write(data)
	syncErr := file.Sync()
	closeErr := file.Close()
	if err := errors.Join(writeErr, syncErr, closeErr); err != nil {
		return err
	}
	if err := os.Link(temporary, path); err != nil {
		return err
	}
	return nil
}
