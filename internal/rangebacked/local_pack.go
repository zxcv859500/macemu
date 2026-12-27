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
	"syscall"
	"time"

	"github.com/klauspost/compress/zstd"
)

// LocalPackStats records the physical savings from independently compressing
// verified local restore extents into a private packed file.
type LocalPackStats struct {
	InputExtents          int           `json:"input_extents"`
	PackedExtents         int           `json:"packed_extents"`
	InputBytes            uint64        `json:"input_bytes"`
	CompressedBytes       uint64        `json:"compressed_bytes"`
	BytesSaved            uint64        `json:"bytes_saved"`
	PackReused            bool          `json:"pack_reused,omitempty"`
	ReusedExtents         int           `json:"reused_extents,omitempty"`
	ReusedBytes           uint64        `json:"reused_bytes,omitempty"`
	ReusedCompressedBytes uint64        `json:"reused_compressed_bytes,omitempty"`
	NewPackedExtents      int           `json:"new_packed_extents,omitempty"`
	NewCompressedBytes    uint64        `json:"new_compressed_bytes,omitempty"`
	Elapsed               time.Duration `json:"elapsed"`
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

// ReusePackedLocalExtents reuses exact local extent frames from an immutable
// packed map and zstd-packs only raw extents that changed. The existing pack
// is hard-linked when the output shares its filesystem, or copied with a
// bounded buffer across filesystems; changed frames use a separate bounded
// delta file. Every raw and reused extent is hash-verified.
func ReusePackedLocalExtents(ctx context.Context, inputManifestPath, reusableManifestPath, outputManifestPath, outputPackPath string) (LocalPackStats, error) {
	var stats LocalPackStats
	started := time.Now()
	if ctx == nil || !absoluteCleanPath(inputManifestPath) || !absoluteCleanPath(reusableManifestPath) ||
		!absoluteCleanPath(outputManifestPath) || !absoluteCleanPath(outputPackPath) ||
		inputManifestPath == reusableManifestPath || inputManifestPath == outputManifestPath ||
		inputManifestPath == outputPackPath || reusableManifestPath == outputManifestPath ||
		outputManifestPath == outputPackPath {
		return stats, ErrInvalidManifest
	}
	input, err := InspectManifest(inputManifestPath, Options{CacheBytes: maxExtentBytes})
	if err != nil {
		return stats, fmt.Errorf("inspect raw input range map: %w", err)
	}
	reusable, err := InspectManifest(reusableManifestPath, Options{LocalDir: filepath.Dir(reusableManifestPath), CacheBytes: maxExtentBytes})
	if err != nil {
		return stats, fmt.Errorf("inspect reusable packed range map: %w", err)
	}
	localRoots, err := resolveLocalRoots(input, Options{LocalDir: filepath.Dir(inputManifestPath)})
	if err != nil {
		return stats, fmt.Errorf("resolve raw input local roots: %w", err)
	}
	reusableRoots, err := resolveLocalRoots(reusable, Options{LocalDir: filepath.Dir(reusableManifestPath)})
	if err != nil {
		return stats, fmt.Errorf("resolve reusable packed local roots: %w", err)
	}

	type extentKey struct {
		offset uint64
		length uint64
		sha256 string
	}
	keyFor := func(extent Extent) extentKey {
		return extentKey{offset: extent.LogicalOffset, length: extent.Length, sha256: extent.SHA256}
	}
	reusableByKey := make(map[extentKey]Extent)
	reusableLocalCount := 0
	var reusableLocalBytes uint64
	for _, extent := range reusable.Extents {
		if extent.LocalPath == "" {
			continue
		}
		if extent.LocalCompressionFormat != "zstd" || extent.LocalCompressedLength == 0 {
			return stats, errors.New("range-backed disk: reusable pack contains a non-zstd local extent")
		}
		if extent.SHA256 == "" {
			return stats, errors.New("range-backed disk: reusable pack contains an unhashed local extent")
		}
		key := keyFor(extent)
		if _, exists := reusableByKey[key]; exists {
			return stats, errors.New("range-backed disk: reusable pack contains duplicate local extent identities")
		}
		reusableByKey[key] = extent
		reusableLocalCount++
		if extent.Length > ^uint64(0)-reusableLocalBytes {
			return stats, ErrInvalidManifest
		}
		reusableLocalBytes += extent.Length
	}
	inputIndexes := make([]int, 0)
	selectedRoot := ""
	selectedRootID := ""
	reuseCount := 0
	var sourcePackPath string
	for index, extent := range input.Extents {
		if extent.LocalPath == "" {
			continue
		}
		if extent.LocalCompressionFormat != "" {
			return stats, errors.New("range-backed disk: reusable-pack input must contain raw local extents")
		}
		root, exists := localRoots[extent.LocalRootID]
		if !exists {
			return stats, ErrInvalidManifest
		}
		if selectedRoot == "" {
			selectedRoot, selectedRootID = root, extent.LocalRootID
		} else if selectedRoot != root || selectedRootID != extent.LocalRootID {
			return stats, errors.New("range-backed disk: reusable-pack input requires extents under one local root")
		}
		inputIndexes = append(inputIndexes, index)
		if extent.SHA256 == "" {
			return stats, errors.New("range-backed disk: raw local extent is missing SHA-256")
		}
		if packed, matched := reusableByKey[keyFor(extent)]; matched {
			packedRoot, ok := reusableRoots[packed.LocalRootID]
			if !ok {
				return stats, ErrInvalidManifest
			}
			candidate := filepath.Join(packedRoot, filepath.FromSlash(packed.LocalPath))
			if sourcePackPath == "" {
				sourcePackPath = candidate
			} else if sourcePackPath != candidate {
				return stats, errors.New("range-backed disk: matching reusable extents span multiple packed files")
			}
			reuseCount++
		}
	}
	if len(inputIndexes) == 0 || filepath.Dir(outputPackPath) != selectedRoot {
		return stats, errors.New("range-backed disk: reusable-pack input has no raw local extents or output root differs")
	}
	if reuseCount == 0 {
		return PackLocalExtents(ctx, inputManifestPath, outputManifestPath, outputPackPath, 6)
	}
	if sourcePackPath == "" {
		return stats, ErrInvalidManifest
	}
	device, err := New(reusable, Options{LocalDir: filepath.Dir(reusableManifestPath), CacheBytes: maxExtentBytes})
	if err != nil {
		return stats, fmt.Errorf("open reusable packed map: %w", err)
	}
	verifyStats, verifyErr := device.VerifyLocalExtents(ctx)
	closeErr := device.Close()
	if verifyErr != nil {
		return stats, errors.Join(fmt.Errorf("verify reusable packed extents: %w", verifyErr), closeErr)
	}
	if closeErr != nil {
		return stats, fmt.Errorf("close reusable packed map after verification: %w", closeErr)
	}
	if verifyStats.LocalExtents != reusableLocalCount || verifyStats.LocalBytesVerified != reusableLocalBytes {
		return stats, errors.New("range-backed disk: reusable pack verification did not cover every local extent")
	}

	outputRoot := filepath.Dir(outputPackPath)
	outputRootInfo, err := os.Lstat(outputRoot)
	if err != nil || !outputRootInfo.IsDir() || outputRootInfo.Mode()&os.ModeSymlink != 0 || outputRootInfo.Mode().Perm()&0o077 != 0 {
		return stats, errors.New("range-backed disk: reusable pack output root must be a private directory")
	}
	outputManifestDirInfo, err := os.Lstat(filepath.Dir(outputManifestPath))
	if err != nil || !outputManifestDirInfo.IsDir() || outputManifestDirInfo.Mode()&os.ModeSymlink != 0 || outputManifestDirInfo.Mode().Perm()&0o077 != 0 {
		return stats, errors.New("range-backed disk: reusable map output root must be a private directory")
	}
	if filepath.Dir(outputManifestPath) != outputRoot {
		return stats, errors.New("range-backed disk: reusable map and packed output must share a directory")
	}
	deltaPath := outputPackPath + ".delta"
	for _, path := range []string{outputManifestPath, outputPackPath, deltaPath} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			if err == nil {
				return stats, fmt.Errorf("range-backed disk: reusable output already exists: %s", filepath.Base(path))
			}
			return stats, fmt.Errorf("inspect reusable output %q: %w", filepath.Base(path), err)
		}
	}
	packInfo, err := os.Lstat(sourcePackPath)
	if err != nil || packInfo.Mode()&os.ModeSymlink != 0 || !packInfo.Mode().IsRegular() || packInfo.Mode().Perm()&0o077 != 0 {
		return stats, errors.New("range-backed disk: reusable packed file must be a private regular file")
	}

	packed := input
	packed.Extents = append([]Extent(nil), input.Extents...)
	outputRootID := selectedRootID
	if outputRootID == "" {
		outputRootID = uniqueLocalRootID(packed.LocalRoots, "packed-local-extents")
		packed.LocalRoots = append(packed.LocalRoots, LocalRoot{ID: outputRootID, Path: outputRoot})
	}
	for index := range packed.Sources {
		member := packed.Sources[index].Deflate
		if member != nil && member.IndexRootID == "" {
			member.IndexRootID = outputRootID
		}
	}
	deltaTemp, err := os.CreateTemp(outputRoot, ".macemu-local-pack-delta-*")
	if err != nil {
		return stats, fmt.Errorf("create reusable-pack delta: %w", err)
	}
	deltaTempPath := deltaTemp.Name()
	if err := deltaTemp.Chmod(0o600); err != nil {
		_ = deltaTemp.Close()
		_ = os.Remove(deltaTempPath)
		return stats, fmt.Errorf("secure reusable-pack delta: %w", err)
	}
	defer os.Remove(deltaTempPath)
	var encoder *zstd.Encoder
	encoderClosed := false
	defer func() {
		if encoder != nil && !encoderClosed {
			_ = encoder.Close()
		}
	}()
	var deltaOffset uint64
	var deltaPublished bool
	var packLinked bool
	var manifestPublished bool
	defer func() {
		if !manifestPublished {
			if packLinked {
				_ = os.Remove(outputPackPath)
			}
			if deltaPublished {
				_ = os.Remove(deltaPath)
			}
		}
	}()

	for _, inputIndex := range inputIndexes {
		if err := ctx.Err(); err != nil {
			_ = deltaTemp.Close()
			return stats, err
		}
		raw := input.Extents[inputIndex]
		root := localRoots[raw.LocalRootID]
		rawPath := filepath.Join(root, filepath.FromSlash(raw.LocalPath))
		file, openErr := os.Open(rawPath)
		if openErr != nil {
			_ = deltaTemp.Close()
			return stats, fmt.Errorf("open raw local extent at %d: %w", raw.LogicalOffset, openErr)
		}
		info, statErr := file.Stat()
		pathInfo, pathErr := inspectLocalExtent(root, raw.LocalPath)
		if statErr != nil || pathErr != nil || !os.SameFile(info, pathInfo) || !info.Mode().IsRegular() ||
			info.Mode().Perm()&0o077 != 0 || raw.LocalOffset > uint64(info.Size()) ||
			raw.Length > uint64(info.Size())-raw.LocalOffset || raw.Length > uint64(int(^uint(0)>>1)) {
			_ = file.Close()
			_ = deltaTemp.Close()
			return stats, fmt.Errorf("raw local extent at %d changed after validation", raw.LogicalOffset)
		}
		data := make([]byte, int(raw.Length))
		read, readErr := file.ReadAt(data, int64(raw.LocalOffset))
		closeErr := file.Close()
		if (readErr != nil && !(errors.Is(readErr, io.EOF) && read == len(data))) || read != len(data) || closeErr != nil {
			_ = deltaTemp.Close()
			return stats, errors.Join(fmt.Errorf("read raw local extent at %d: got %d of %d bytes", raw.LogicalOffset, read, raw.Length), readErr, closeErr)
		}
		want, decodeErr := decodeDigest(raw.SHA256)
		got := sha256.Sum256(data)
		if decodeErr != nil || got != want {
			_ = deltaTemp.Close()
			return stats, fmt.Errorf("raw local extent at %d SHA-256 mismatch", raw.LogicalOffset)
		}

		to := &packed.Extents[inputIndex]
		stats.InputExtents++
		stats.PackedExtents++
		stats.InputBytes += raw.Length
		if from, matched := reusableByKey[keyFor(raw)]; matched {
			to.LocalPath = filepath.Base(outputPackPath)
			to.LocalRootID = outputRootID
			to.LocalOffset = 0
			to.LocalCompressionFormat = "zstd"
			to.LocalCompressedOffset = from.LocalCompressedOffset
			to.LocalCompressedLength = from.LocalCompressedLength
			stats.ReusedExtents++
			stats.ReusedBytes += raw.Length
			stats.ReusedCompressedBytes += from.LocalCompressedLength
			stats.CompressedBytes += from.LocalCompressedLength
			continue
		}
		if encoder == nil {
			encoder, err = zstd.NewWriter(nil, zstd.WithEncoderConcurrency(1), zstd.WithEncoderLevel(zstd.EncoderLevelFromZstd(6)))
			if err != nil {
				_ = deltaTemp.Close()
				return stats, fmt.Errorf("create reusable-pack delta encoder: %w", err)
			}
		}
		frame := encoder.EncodeAll(data, nil)
		if uint64(len(frame)) > ^uint64(0)-deltaOffset {
			_ = deltaTemp.Close()
			return stats, ErrInvalidManifest
		}
		written, writeErr := deltaTemp.Write(frame)
		if writeErr != nil || written != len(frame) {
			_ = deltaTemp.Close()
			return stats, errors.Join(fmt.Errorf("write reusable-pack delta: wrote %d of %d bytes", written, len(frame)), writeErr)
		}
		to.LocalPath = filepath.Base(deltaPath)
		to.LocalRootID = outputRootID
		to.LocalOffset = 0
		to.LocalCompressionFormat = "zstd"
		to.LocalCompressedOffset = deltaOffset
		to.LocalCompressedLength = uint64(len(frame))
		deltaOffset += uint64(len(frame))
		stats.NewPackedExtents++
		stats.NewCompressedBytes += uint64(len(frame))
		stats.CompressedBytes += uint64(len(frame))
	}
	if encoder != nil {
		closeErr := encoder.Close()
		encoderClosed = true
		if closeErr != nil {
			_ = deltaTemp.Close()
			return stats, fmt.Errorf("close reusable-pack delta encoder: %w", closeErr)
		}
	}
	if stats.ReusedExtents != reuseCount {
		_ = deltaTemp.Close()
		return stats, errors.New("range-backed disk: reusable extent match count changed during packing")
	}
	if stats.NewPackedExtents > 0 {
		if err := deltaTemp.Sync(); err != nil {
			_ = deltaTemp.Close()
			return stats, fmt.Errorf("sync reusable-pack delta: %w", err)
		}
		if err := deltaTemp.Close(); err != nil {
			return stats, fmt.Errorf("close reusable-pack delta: %w", err)
		}
		if err := os.Link(deltaTempPath, deltaPath); err != nil {
			return stats, fmt.Errorf("publish reusable-pack delta: %w", err)
		}
		deltaPublished = true
		if err := os.Remove(deltaTempPath); err != nil {
			return stats, fmt.Errorf("remove reusable-pack delta temporary link: %w", err)
		}
	} else {
		if err := deltaTemp.Close(); err != nil {
			return stats, fmt.Errorf("close empty reusable-pack delta: %w", err)
		}
	}
	linked, err := linkOrCopyReusablePack(ctx, sourcePackPath, outputPackPath, packInfo)
	if err != nil {
		return stats, fmt.Errorf("publish reusable packed extents into restore output: %w", err)
	}
	packLinked = true
	linkedInfo, err := os.Lstat(outputPackPath)
	if err != nil || !linkedInfo.Mode().IsRegular() || linkedInfo.Mode().Perm()&0o077 != 0 || linkedInfo.Size() != packInfo.Size() {
		return stats, errors.New("range-backed disk: published reused pack is not a private file with the source size")
	}
	if linked && !os.SameFile(packInfo, linkedInfo) {
		return stats, errors.New("range-backed disk: reused pack hard link did not preserve source identity")
	}
	if err := validateManifest(packed, Options{LocalDir: outputRoot, CacheBytes: maxExtentBytes}); err != nil {
		return stats, fmt.Errorf("reused packed range map is invalid: %w", err)
	}
	encoded, err := json.MarshalIndent(packed, "", "  ")
	if err != nil {
		return stats, fmt.Errorf("encode reused packed range map: %w", err)
	}
	encoded = append(encoded, '\n')
	if len(encoded) > maxManifestFileBytes {
		return stats, errors.New("reused packed range map exceeds the manifest size limit")
	}
	if err := writePrivateExclusive(outputManifestPath, encoded); err != nil {
		return stats, fmt.Errorf("publish reused packed range map: %w", err)
	}
	manifestPublished = true
	if err := syncDirectory(filepath.Dir(outputManifestPath)); err != nil {
		return stats, fmt.Errorf("sync reused packed range map directory: %w", err)
	}
	stats.PackReused = stats.ReusedExtents > 0
	if stats.InputBytes > stats.CompressedBytes {
		stats.BytesSaved = stats.InputBytes - stats.CompressedBytes
	}
	stats.Elapsed = time.Since(started)
	return stats, nil
}

type contextCopyReader struct {
	ctx    context.Context
	reader io.Reader
}

func (r contextCopyReader) Read(buffer []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.reader.Read(buffer)
}

func linkOrCopyReusablePack(ctx context.Context, sourcePath, outputPath string, expected os.FileInfo) (bool, error) {
	if err := os.Link(sourcePath, outputPath); err == nil {
		return true, nil
	} else if !errors.Is(err, syscall.EXDEV) {
		return false, err
	}

	source, err := os.Open(sourcePath)
	if err != nil {
		return false, err
	}
	defer source.Close()
	sourceInfo, err := source.Stat()
	if err != nil || !os.SameFile(expected, sourceInfo) || !sourceInfo.Mode().IsRegular() || sourceInfo.Mode().Perm()&0o077 != 0 {
		return false, errors.New("range-backed disk: reusable packed file changed before cross-filesystem copy")
	}

	directory := filepath.Dir(outputPath)
	temporary, err := os.CreateTemp(directory, ".macemu-reused-pack-*")
	if err != nil {
		return false, err
	}
	temporaryPath := temporary.Name()
	defer os.Remove(temporaryPath)
	if err := temporary.Chmod(0o600); err != nil {
		_ = temporary.Close()
		return false, err
	}
	copied, copyErr := io.CopyBuffer(temporary, contextCopyReader{ctx: ctx, reader: source}, make([]byte, 1<<20))
	if copyErr != nil {
		_ = temporary.Close()
		return false, copyErr
	}
	if copied != sourceInfo.Size() {
		_ = temporary.Close()
		return false, fmt.Errorf("range-backed disk: copied %d of %d reusable packed bytes", copied, sourceInfo.Size())
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return false, err
	}
	if err := temporary.Close(); err != nil {
		return false, err
	}
	if err := os.Link(temporaryPath, outputPath); err != nil {
		return false, err
	}
	return false, nil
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
