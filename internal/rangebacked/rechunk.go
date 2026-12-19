package rangebacked

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
)

const DefaultVerifiedSourceExtentBytes = uint64(1 << 20)

// RechunkStats records the work needed to replace large source extents with
// smaller independently authenticated extents.
type RechunkStats struct {
	InputExtents         int    `json:"input_extents"`
	OutputExtents        int    `json:"output_extents"`
	SplitSourceExtents   int    `json:"split_source_extents"`
	RechunkedSourceBytes uint64 `json:"rechunked_source_bytes"`
	IO                   Stats  `json:"io"`
}

// RechunkSourceExtents preserves each source range's pinned location while
// replacing its whole-extent digest with child digests. Reading a parent
// extent verifies its existing SHA-256 before any child digest is emitted.
func (d *Device) RechunkSourceExtents(ctx context.Context, chunkBytes uint64) (Manifest, RechunkStats, error) {
	var stats RechunkStats
	if ctx == nil || d == nil {
		return Manifest{}, stats, errors.New("range-backed disk: rechunk requires a device and context")
	}
	if chunkBytes == 0 {
		chunkBytes = DefaultVerifiedSourceExtentBytes
	}
	if chunkBytes == 0 || chunkBytes > maxExtentBytes || chunkBytes%d.manifest.BlockBytes != 0 {
		return Manifest{}, stats, ErrInvalidManifest
	}
	if err := ctx.Err(); err != nil {
		return Manifest{}, stats, err
	}
	stats.InputExtents = len(d.manifest.Extents)
	manifest := d.manifest
	manifest.Extents = make([]Extent, 0, len(d.manifest.Extents))
	for extentIndex, extent := range d.manifest.Extents {
		if err := ctx.Err(); err != nil {
			return Manifest{}, stats, err
		}
		if extent.SourceID == "" || extent.Length <= chunkBytes {
			manifest.Extents = append(manifest.Extents, extent)
			continue
		}
		stats.SplitSourceExtents++
		stats.RechunkedSourceBytes += extent.Length
		for offset := uint64(0); offset < extent.Length; {
			length := min(chunkBytes, extent.Length-offset)
			if length > uint64(int(^uint(0)>>1)) || extent.LogicalOffset > uint64(^uint64(0)>>1)-offset ||
				extent.SourceOffset > ^uint64(0)-offset {
				return Manifest{}, stats, ErrInvalidManifest
			}
			data := make([]byte, int(length))
			n, err := d.ReadAtContext(ctx, data, int64(extent.LogicalOffset+offset))
			if err != nil && !(errors.Is(err, io.EOF) && n == len(data)) {
				return Manifest{}, stats, fmt.Errorf("range-backed disk: rechunk input extent %d at logical offset %d source offset %d length %d (child offset %d): %w", extentIndex, extent.LogicalOffset, extent.SourceOffset, extent.Length, offset, err)
			}
			if n != len(data) {
				return Manifest{}, stats, fmt.Errorf("range-backed disk: rechunk input extent %d at logical offset %d source offset %d length %d (child offset %d): %w", extentIndex, extent.LogicalOffset, extent.SourceOffset, extent.Length, offset, io.ErrUnexpectedEOF)
			}
			digest := sha256.Sum256(data)
			child := extent
			child.LogicalOffset += offset
			child.Length = length
			child.SourceOffset += offset
			child.SHA256 = hex.EncodeToString(digest[:])
			manifest.Extents = append(manifest.Extents, child)
			offset += length
		}
	}
	if err := validateManifest(manifest, d.options); err != nil {
		return Manifest{}, stats, fmt.Errorf("range-backed disk: rechunked manifest is invalid: %w", err)
	}
	stats.OutputExtents = len(manifest.Extents)
	stats.IO = d.SnapshotStats()
	return manifest, stats, nil
}
