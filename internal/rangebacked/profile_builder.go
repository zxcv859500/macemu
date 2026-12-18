package rangebacked

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"

	"github.com/zxcv859500/macemu/internal/stripenbd"
)

const (
	defaultProfileExtentBytes = uint64(8 << 20)
	maxProfileExtentBytes     = uint64(maxExtentBytes)
)

// ProfileBuildOptions bounds a sparse guest-disk materialization. LocalDir
// must be a pre-created private directory. BlobName is a relative filename in
// that directory; the builder never overwrites an existing file.
type ProfileBuildOptions struct {
	LocalDir       string
	BlobName       string
	MaxExtentBytes uint64
}

// ProfileBuildStats describes the exact guest-LBA set materialized from one
// access profile. ZeroBytes were read and verified from source but need no
// local storage. Unobserved ranges remain unmapped.
type ProfileBuildStats struct {
	LogicalBytes      uint64 `json:"logical_bytes"`
	MappedBytes       uint64 `json:"mapped_bytes"`
	MaterializedBytes uint64 `json:"materialized_bytes"`
	ZeroBytes         uint64 `json:"zero_bytes"`
	ReadBlocks        uint64 `json:"read_blocks"`
	ExtentCount       int    `json:"extent_count"`
}

// BuildFromAccessProfile copies only 4 KiB blocks set in a completed guest-LBA
// access profile. It hashes every materialized extent, packs non-zero bytes
// into one private file, records verified zero ranges explicitly, and leaves
// every unobserved disk range unmapped. source must expose raw guest-disk bytes
// (not the QCOW2 container).
func BuildFromAccessProfile(ctx context.Context, profile stripenbd.AccessProfileSnapshot, source io.ReaderAt, options ProfileBuildOptions) (Manifest, ProfileBuildStats, error) {
	if ctx == nil || source == nil {
		return Manifest{}, ProfileBuildStats{}, errors.New("range-backed profile builder: context and source are required")
	}
	if err := ctx.Err(); err != nil {
		return Manifest{}, ProfileBuildStats{}, err
	}
	if profile.SchemaVersion != 2 || profile.AddressSpace != "guest_disk_bytes" ||
		profile.BlockSizeBytes != 4096 || profile.LogicalSizeBytes == 0 ||
		profile.LogicalSizeBytes > math.MaxInt64 || profile.LogicalSizeBytes%profile.BlockSizeBytes != 0 {
		return Manifest{}, ProfileBuildStats{}, errors.New("range-backed profile builder: unsupported or invalid guest-disk profile")
	}
	blockCount := profile.LogicalSizeBytes / profile.BlockSizeBytes
	wantBitmapBytes := (blockCount + 7) / 8
	if uint64(len(profile.ReadBlocks4K)) != wantBitmapBytes {
		return Manifest{}, ProfileBuildStats{}, errors.New("range-backed profile builder: access bitmap size does not match logical disk")
	}
	if remainder := blockCount % 8; remainder != 0 {
		validMask := byte((uint16(1) << remainder) - 1)
		if profile.ReadBlocks4K[len(profile.ReadBlocks4K)-1]&^validMask != 0 {
			return Manifest{}, ProfileBuildStats{}, errors.New("range-backed profile builder: access bitmap marks blocks beyond the logical disk")
		}
	}
	if !filepath.IsAbs(options.LocalDir) || filepath.Clean(options.LocalDir) != options.LocalDir || !validLocalName(options.BlobName) ||
		strings.Contains(options.BlobName, "/") {
		return Manifest{}, ProfileBuildStats{}, errors.New("range-backed profile builder: output must be a private directory and one safe filename")
	}
	info, err := os.Lstat(options.LocalDir)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm() != 0o700 {
		return Manifest{}, ProfileBuildStats{}, errors.New("range-backed profile builder: output directory must be a real mode-0700 directory")
	}
	if options.MaxExtentBytes == 0 {
		options.MaxExtentBytes = defaultProfileExtentBytes
	}
	if options.MaxExtentBytes < profile.BlockSizeBytes || options.MaxExtentBytes > maxProfileExtentBytes ||
		options.MaxExtentBytes%profile.BlockSizeBytes != 0 {
		return Manifest{}, ProfileBuildStats{}, errors.New("range-backed profile builder: extent size must be 4 KiB aligned and no larger than 64 MiB")
	}
	target := filepath.Join(options.LocalDir, options.BlobName)
	if _, err := os.Lstat(target); err == nil {
		return Manifest{}, ProfileBuildStats{}, errors.New("range-backed profile builder: output blob already exists")
	} else if !errors.Is(err, os.ErrNotExist) {
		return Manifest{}, ProfileBuildStats{}, fmt.Errorf("range-backed profile builder: inspect output blob: %w", err)
	}
	file, err := os.CreateTemp(options.LocalDir, ".macemu-range-map-*")
	if err != nil {
		return Manifest{}, ProfileBuildStats{}, fmt.Errorf("range-backed profile builder: create temporary blob: %w", err)
	}
	temporary := file.Name()
	keep := false
	defer func() {
		if !keep {
			_ = os.Remove(temporary)
		}
	}()
	if err := file.Chmod(0o600); err != nil {
		_ = file.Close()
		return Manifest{}, ProfileBuildStats{}, fmt.Errorf("range-backed profile builder: secure temporary blob: %w", err)
	}
	manifest := Manifest{SchemaVersion: manifestVersion, SizeBytes: profile.LogicalSizeBytes, BlockBytes: profile.BlockSizeBytes}
	stats := ProfileBuildStats{LogicalBytes: profile.LogicalSizeBytes}
	buffer := make([]byte, int(options.MaxExtentBytes))
	packedOffset := uint64(0)
	maxBlocksPerExtent := options.MaxExtentBytes / profile.BlockSizeBytes
	for block := uint64(0); block < blockCount; {
		if err := ctx.Err(); err != nil {
			_ = file.Close()
			return Manifest{}, ProfileBuildStats{}, err
		}
		if !profileBlockSet(profile.ReadBlocks4K, block) {
			block++
			continue
		}
		first := block
		for block < blockCount && profileBlockSet(profile.ReadBlocks4K, block) && block-first < maxBlocksPerExtent {
			block++
		}
		length := (block - first) * profile.BlockSizeBytes
		logicalOffset := first * profile.BlockSizeBytes
		data := buffer[:int(length)]
		read, readErr := source.ReadAt(data, int64(logicalOffset))
		if read != len(data) || (readErr != nil && !errors.Is(readErr, io.EOF)) {
			_ = file.Close()
			if readErr == nil {
				readErr = io.ErrUnexpectedEOF
			}
			return Manifest{}, ProfileBuildStats{}, fmt.Errorf("range-backed profile builder: read source at byte %d (%d of %d): %w", logicalOffset, read, len(data), readErr)
		}
		stats.MappedBytes += length
		stats.ReadBlocks += block - first
		digest := sha256.Sum256(data)
		extent := Extent{LogicalOffset: logicalOffset, Length: length}
		if isAllZero(data) {
			extent.Zero = true
			stats.ZeroBytes += length
		} else {
			written, writeErr := file.Write(data)
			if writeErr != nil || written != len(data) {
				_ = file.Close()
				if writeErr == nil {
					writeErr = io.ErrShortWrite
				}
				return Manifest{}, ProfileBuildStats{}, fmt.Errorf("range-backed profile builder: write packed extent: %w", writeErr)
			}
			extent.LocalPath = options.BlobName
			extent.LocalOffset = packedOffset
			extent.SHA256 = hex.EncodeToString(digest[:])
			packedOffset += length
			stats.MaterializedBytes += length
		}
		manifest.Extents = append(manifest.Extents, extent)
	}
	if len(manifest.Extents) == 0 {
		_ = file.Close()
		return Manifest{}, ProfileBuildStats{}, errors.New("range-backed profile builder: profile contains no observed blocks")
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return Manifest{}, ProfileBuildStats{}, fmt.Errorf("range-backed profile builder: sync packed blob: %w", err)
	}
	if err := file.Close(); err != nil {
		return Manifest{}, ProfileBuildStats{}, fmt.Errorf("range-backed profile builder: close packed blob: %w", err)
	}
	if err := os.Link(temporary, target); err != nil {
		return Manifest{}, ProfileBuildStats{}, fmt.Errorf("range-backed profile builder: publish packed blob without replacement: %w", err)
	}
	if err := os.Remove(temporary); err != nil {
		_ = os.Remove(target)
		return Manifest{}, ProfileBuildStats{}, fmt.Errorf("range-backed profile builder: remove temporary name: %w", err)
	}
	directory, err := os.Open(options.LocalDir)
	if err != nil {
		_ = os.Remove(target)
		return Manifest{}, ProfileBuildStats{}, fmt.Errorf("range-backed profile builder: open output directory: %w", err)
	}
	if err := directory.Sync(); err != nil {
		_ = directory.Close()
		_ = os.Remove(target)
		return Manifest{}, ProfileBuildStats{}, fmt.Errorf("range-backed profile builder: sync output directory: %w", err)
	}
	if err := directory.Close(); err != nil {
		_ = os.Remove(target)
		return Manifest{}, ProfileBuildStats{}, fmt.Errorf("range-backed profile builder: close output directory: %w", err)
	}
	keep = true
	stats.ExtentCount = len(manifest.Extents)
	return manifest, stats, nil
}

func profileBlockSet(bitmap []byte, block uint64) bool {
	return block/8 < uint64(len(bitmap)) && bitmap[block/8]&(1<<(block%8)) != 0
}

func isAllZero(data []byte) bool {
	for _, value := range data {
		if value != 0 {
			return false
		}
	}
	return true
}
