package rangebacked

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// LogicalRange is a byte interval owned by a writable disk overlay.
type LogicalRange struct {
	Offset uint64
	Length uint64
}

// OverlayComposeStats describes how much source data became local when a
// writable overlay was composed with an immutable range-backed base.
type OverlayComposeStats struct {
	ChangedBytes             uint64 `json:"changed_bytes"`
	MaterializedBytes        uint64 `json:"materialized_bytes"`
	MaterializedExtentCount  int    `json:"materialized_extent_count"`
	NewRootIdentitySHA256    string `json:"new_root_identity_sha256"`
	ParentRootIdentitySHA256 string `json:"parent_root_identity_sha256"`
}

// EstimateOverlayComposition returns the exact logical bytes that composition
// may materialize before any output file is created. The bound includes whole
// authenticated source extents intersected by overlay-owned ranges.
func EstimateOverlayComposition(base Manifest, owned []LogicalRange) (OverlayComposeStats, error) {
	var stats OverlayComposeStats
	if len(owned) == 0 || base.SchemaVersion != manifestVersion || base.SizeBytes == 0 || base.SizeBytes > math.MaxInt64 ||
		base.BlockBytes < 512 || base.BlockBytes > 1<<20 || base.BlockBytes&(base.BlockBytes-1) != 0 ||
		base.SizeBytes%base.BlockBytes != 0 || len(base.Extents) == 0 {
		return stats, ErrInvalidManifest
	}
	ranges, changedBytes, err := normalizeLogicalRanges(owned, base.SizeBytes, base.BlockBytes)
	if err != nil {
		return stats, err
	}
	stats.ChangedBytes = changedBytes
	extents := append([]Extent(nil), base.Extents...)
	sort.Slice(extents, func(i, j int) bool { return extents[i].LogicalOffset < extents[j].LogicalOffset })
	var previousEnd uint64
	for index, extent := range extents {
		if extent.Length == 0 || extent.LogicalOffset%base.BlockBytes != 0 || extent.Length%base.BlockBytes != 0 ||
			extent.LogicalOffset > base.SizeBytes || extent.Length > base.SizeBytes-extent.LogicalOffset ||
			(index != 0 && extent.LogicalOffset < previousEnd) {
			return OverlayComposeStats{}, ErrInvalidManifest
		}
		previousEnd = extent.LogicalOffset + extent.Length
	}
	selected := make([]bool, len(extents))
	rangeIndex := 0
	for index, extent := range extents {
		end := extent.LogicalOffset + extent.Length
		for rangeIndex < len(ranges) && ranges[rangeIndex].Offset+ranges[rangeIndex].Length <= extent.LogicalOffset {
			rangeIndex++
		}
		if rangeIndex < len(ranges) && ranges[rangeIndex].Offset < end {
			selected[index] = true
			stats.MaterializedBytes += extent.Length
			stats.MaterializedExtentCount++
		}
	}
	for _, current := range ranges {
		cursor, end := current.Offset, current.Offset+current.Length
		for _, extent := range extents {
			extentEnd := extent.LogicalOffset + extent.Length
			if extentEnd <= cursor {
				continue
			}
			if extent.LogicalOffset >= end {
				break
			}
			if extent.LogicalOffset > cursor {
				gapEnd := min(end, extent.LogicalOffset)
				stats.MaterializedBytes += gapEnd - cursor
				stats.MaterializedExtentCount++
				cursor = gapEnd
			}
			if extentEnd > cursor {
				cursor = min(end, extentEnd)
			}
			if cursor == end {
				break
			}
		}
		if cursor < end {
			stats.MaterializedBytes += end - cursor
			stats.MaterializedExtentCount++
		}
	}
	return stats, nil
}

// ComposeLocalOverlay preserves all untouched source mappings and replaces
// only base extents intersected by overlay-owned ranges with verified local
// extents. Each affected base extent is kept intact so its source digest is
// never weakened by splitting it. Gaps in the base map are emitted only when
// the writable overlay explicitly owns those bytes.
//
// localPath must be a new private file under the caller's staging directory.
// The output map's new local extents use the default local root, so its
// LocalDir must be that staging directory until the map is published.
func ComposeLocalOverlay(ctx context.Context, base Manifest, overlay io.ReaderAt, owned []LogicalRange,
	localPath string, options Options) (Manifest, OverlayComposeStats, error) {
	var stats OverlayComposeStats
	if ctx == nil || overlay == nil || len(owned) == 0 || !filepath.IsAbs(localPath) || filepath.Clean(localPath) != localPath {
		return Manifest{}, stats, ErrInvalidManifest
	}
	if base.SourceRootSHA256 == "" {
		return Manifest{}, stats, errors.New("range-backed disk: overlay composition requires a pinned parent root identity")
	}
	if _, err := decodeDigest(base.SourceRootSHA256); err != nil {
		return Manifest{}, stats, ErrInvalidManifest
	}
	if options.LocalDir == "" {
		options.LocalDir = filepath.Dir(localPath)
	}
	localName := filepath.Base(localPath)
	if localName == "." || localName == string(filepath.Separator) || strings.ContainsAny(localName, "\\/\r\n") {
		return Manifest{}, stats, ErrInvalidManifest
	}
	validator, err := New(base, options)
	if err != nil {
		return Manifest{}, stats, fmt.Errorf("range-backed disk: validate overlay base map: %w", err)
	}
	if err := validator.Close(); err != nil {
		return Manifest{}, stats, fmt.Errorf("range-backed disk: close validated overlay base map: %w", err)
	}

	plan, err := EstimateOverlayComposition(base, owned)
	if err != nil {
		return Manifest{}, stats, err
	}
	stats = plan
	ranges, _, _ := normalizeLogicalRanges(owned, base.SizeBytes, base.BlockBytes)
	baseExtents := append([]Extent(nil), base.Extents...)
	sort.Slice(baseExtents, func(i, j int) bool { return baseExtents[i].LogicalOffset < baseExtents[j].LogicalOffset })
	selected := make([]bool, len(baseExtents))
	rangeIndex := 0
	for i, extent := range baseExtents {
		end := extent.LogicalOffset + extent.Length
		for rangeIndex < len(ranges) && ranges[rangeIndex].Offset+ranges[rangeIndex].Length <= extent.LogicalOffset {
			rangeIndex++
		}
		if rangeIndex < len(ranges) && ranges[rangeIndex].Offset < end {
			selected[i] = true
		}
	}

	info, err := os.Lstat(filepath.Dir(localPath))
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o077 != 0 {
		return Manifest{}, stats, errors.New("range-backed disk: local overlay output parent must be a private non-symlink directory")
	}
	file, err := os.OpenFile(localPath, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		return Manifest{}, stats, fmt.Errorf("range-backed disk: create local overlay extents: %w", err)
	}
	keepFile := false
	defer func() {
		_ = file.Close()
		if !keepFile {
			_ = os.Remove(localPath)
		}
	}()
	if err := file.Truncate(int64(base.SizeBytes)); err != nil {
		return Manifest{}, stats, fmt.Errorf("range-backed disk: size sparse local overlay file: %w", err)
	}

	materialized := make([]Extent, 0)
	identity := sha256.New()
	_, _ = io.WriteString(identity, "macemu-range-backed-overlay-root-v1\n")
	_, _ = io.WriteString(identity, base.SourceRootSHA256)
	_, _ = io.WriteString(identity, "\n")
	for index, extent := range baseExtents {
		if !selected[index] {
			continue
		}
		digest, writeErr := writeOverlayExtent(ctx, overlay, file, extent.LogicalOffset, extent.Length)
		if writeErr != nil {
			return Manifest{}, stats, fmt.Errorf("range-backed disk: materialize overlay-owned base extent at %d: %w", extent.LogicalOffset, writeErr)
		}
		materialized = append(materialized, localOverlayExtent(localName, extent.LogicalOffset, extent.Length, digest))
		writeIdentityExtent(identity, extent.LogicalOffset, extent.Length, digest)
	}

	// Emit local bytes for changed intervals not covered by any base extent.
	for _, current := range ranges {
		cursor, end := current.Offset, current.Offset+current.Length
		for _, extent := range baseExtents {
			extentEnd := extent.LogicalOffset + extent.Length
			if extentEnd <= cursor {
				continue
			}
			if extent.LogicalOffset >= end {
				break
			}
			if extent.LogicalOffset > cursor {
				gapEnd := min(end, extent.LogicalOffset)
				digest, writeErr := writeOverlayExtent(ctx, overlay, file, cursor, gapEnd-cursor)
				if writeErr != nil {
					return Manifest{}, stats, fmt.Errorf("range-backed disk: materialize changed unmapped gap at %d: %w", cursor, writeErr)
				}
				materialized = append(materialized, localOverlayExtent(localName, cursor, gapEnd-cursor, digest))
				writeIdentityExtent(identity, cursor, gapEnd-cursor, digest)
				cursor = gapEnd
			}
			if extentEnd > cursor {
				cursor = min(end, extentEnd)
			}
			if cursor == end {
				break
			}
		}
		if cursor < end {
			digest, writeErr := writeOverlayExtent(ctx, overlay, file, cursor, end-cursor)
			if writeErr != nil {
				return Manifest{}, stats, fmt.Errorf("range-backed disk: materialize changed unmapped gap at %d: %w", cursor, writeErr)
			}
			materialized = append(materialized, localOverlayExtent(localName, cursor, end-cursor, digest))
			writeIdentityExtent(identity, cursor, end-cursor, digest)
		}
	}
	if err := file.Sync(); err != nil {
		return Manifest{}, stats, fmt.Errorf("range-backed disk: sync local overlay extents: %w", err)
	}
	if err := file.Close(); err != nil {
		return Manifest{}, stats, fmt.Errorf("range-backed disk: close local overlay extents: %w", err)
	}

	composed := base
	composed.Sources = append([]Source(nil), base.Sources...)
	composed.LocalRoots = append([]LocalRoot(nil), base.LocalRoots...)
	parentRootID := uniqueComposedParentRootID(composed.LocalRoots)
	needsParentRoot := false
	for i := range composed.Sources {
		member := composed.Sources[i].Deflate
		if member != nil && member.IndexRootID == "" {
			memberCopy := *member
			memberCopy.IndexRootID = parentRootID
			composed.Sources[i].Deflate = &memberCopy
			needsParentRoot = true
		}
	}
	composed.Extents = make([]Extent, 0, len(baseExtents)+len(materialized))
	for index, extent := range baseExtents {
		if !selected[index] {
			if extent.LocalPath != "" && extent.LocalRootID == "" {
				extent.LocalRootID = parentRootID
				needsParentRoot = true
			}
			composed.Extents = append(composed.Extents, extent)
		}
	}
	if needsParentRoot {
		composed.LocalRoots = append(composed.LocalRoots, LocalRoot{ID: parentRootID, Path: options.LocalDir})
	}
	composed.Extents = append(composed.Extents, materialized...)
	sort.Slice(composed.Extents, func(i, j int) bool { return composed.Extents[i].LogicalOffset < composed.Extents[j].LogicalOffset })
	newIdentity := hex.EncodeToString(identity.Sum(nil))
	composed.SourceRootSHA256 = newIdentity
	stats.NewRootIdentitySHA256 = newIdentity
	stats.ParentRootIdentitySHA256 = base.SourceRootSHA256
	if err := validateComposedExtents(composed); err != nil {
		return Manifest{}, stats, err
	}
	outputOptions := options
	outputOptions.LocalDir = filepath.Dir(localPath)
	verified, err := New(composed, outputOptions)
	if err != nil {
		return Manifest{}, stats, fmt.Errorf("range-backed disk: validate composed overlay map: %w", err)
	}
	if err := verified.Close(); err != nil {
		return Manifest{}, stats, fmt.Errorf("range-backed disk: close validated composed overlay map: %w", err)
	}
	keepFile = true
	return composed, stats, nil
}

func uniqueComposedParentRootID(roots []LocalRoot) string {
	used := make(map[string]struct{}, len(roots))
	for _, root := range roots {
		used[root.ID] = struct{}{}
	}
	for suffix := 0; ; suffix++ {
		id := "snapshot-parent"
		if suffix != 0 {
			id += "-" + strconv.Itoa(suffix)
		}
		if _, exists := used[id]; !exists {
			return id
		}
	}
}

func normalizeLogicalRanges(input []LogicalRange, size, blockBytes uint64) ([]LogicalRange, uint64, error) {
	ranges := append([]LogicalRange(nil), input...)
	sort.Slice(ranges, func(i, j int) bool { return ranges[i].Offset < ranges[j].Offset })
	merged := make([]LogicalRange, 0, len(ranges))
	for _, current := range ranges {
		if current.Length == 0 || blockBytes == 0 || current.Offset%blockBytes != 0 || current.Length%blockBytes != 0 ||
			current.Offset > size || current.Length > size-current.Offset {
			return nil, 0, ErrOutOfBounds
		}
		if len(merged) != 0 {
			last := &merged[len(merged)-1]
			lastEnd := last.Offset + last.Length
			if current.Offset <= lastEnd {
				currentEnd := current.Offset + current.Length
				if currentEnd > lastEnd {
					last.Length = currentEnd - last.Offset
				}
				continue
			}
		}
		merged = append(merged, current)
	}
	var total uint64
	for _, current := range merged {
		if current.Length > math.MaxUint64-total {
			return nil, 0, ErrOutOfBounds
		}
		total += current.Length
	}
	return merged, total, nil
}

func writeOverlayExtent(ctx context.Context, overlay io.ReaderAt, output *os.File, offset, length uint64) (string, error) {
	if length == 0 || offset > math.MaxInt64 || length > math.MaxInt64-offset {
		return "", ErrOutOfBounds
	}
	digest := sha256.New()
	buffer := make([]byte, 1<<20)
	for written := uint64(0); written < length; {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		amount := min(uint64(len(buffer)), length-written)
		chunk := buffer[:int(amount)]
		n, err := overlay.ReadAt(chunk, int64(offset+written))
		if n != len(chunk) || (err != nil && !(errors.Is(err, io.EOF) && n == len(chunk))) {
			if err == nil {
				err = io.ErrUnexpectedEOF
			}
			return "", fmt.Errorf("read %d bytes at %d: %w", amount, offset+written, err)
		}
		if n, err := output.WriteAt(chunk, int64(offset+written)); err != nil || n != len(chunk) {
			if err == nil {
				err = io.ErrShortWrite
			}
			return "", err
		}
		_, _ = digest.Write(chunk)
		written += amount
	}
	return hex.EncodeToString(digest.Sum(nil)), nil
}

func localOverlayExtent(path string, offset, length uint64, digest string) Extent {
	return Extent{LogicalOffset: offset, Length: length, LocalPath: path, LocalOffset: offset, SHA256: digest}
}

func writeIdentityExtent(identity hash.Hash, offset, length uint64, digest string) {
	_, _ = io.WriteString(identity, strconv.FormatUint(offset, 10))
	_, _ = io.WriteString(identity, ":")
	_, _ = io.WriteString(identity, strconv.FormatUint(length, 10))
	_, _ = io.WriteString(identity, ":")
	_, _ = io.WriteString(identity, digest)
	_, _ = io.WriteString(identity, "\n")
}

func validateComposedExtents(manifest Manifest) error {
	var previousEnd uint64
	for i, extent := range manifest.Extents {
		if extent.Length == 0 || extent.LogicalOffset > manifest.SizeBytes || extent.Length > manifest.SizeBytes-extent.LogicalOffset {
			return ErrInvalidManifest
		}
		if i > 0 && extent.LogicalOffset < previousEnd {
			return errors.New("range-backed disk: composed local overlay extents overlap the base map")
		}
		previousEnd = extent.LogicalOffset + extent.Length
	}
	return nil
}
