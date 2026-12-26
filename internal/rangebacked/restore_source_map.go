package rangebacked

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/zxcv859500/macemu/internal/indexeddeflate"
)

const (
	restoreSourceMapVersion      = 1
	restoreSourceMapType         = "macemu.restore-source-provenance"
	restoreSourceMapMaxBytes     = int64(64 << 20)
	restoreSourceMapMaxExtents   = 125_000
	restoreManifestMaxBytes      = uint64(64 << 20)
	restoreManifestMaxExtents    = 300_000
	restoreLocalExtentBytes      = uint64(8 << 20)
	restoreZeroExtentBytes       = uint64(64 << 20)
	restoreSourceMapBlockBytes   = uint64(4096)
	restoreSourceMapMaxDiskBytes = uint64(256 << 30)
	restoreSourceMapLocalRootID  = "restore-source"
)

type restoreSourceProvenance struct {
	SchemaVersion                 int                       `json:"schema_version"`
	MapType                       string                    `json:"map_type"`
	Complete                      bool                      `json:"complete"`
	UnmappedDataRemainsLocal      bool                      `json:"unmapped_data_remains_local"`
	SourceDataMaterializedLocally bool                      `json:"source_data_materialized_locally"`
	DiskSizeBytes                 uint64                    `json:"disk_size_bytes"`
	BlockBytes                    uint64                    `json:"block_bytes"`
	Archive                       restoreArchiveProvenance  `json:"archive"`
	Sources                       []restoreImageProvenance  `json:"sources"`
	Extents                       []restoreExtentProvenance `json:"extents"`
}

type restoreArchiveProvenance struct {
	URL       string `json:"url"`
	SizeBytes uint64 `json:"size_bytes"`
	ETag      string `json:"etag"`
}

type restoreImageProvenance struct {
	ID        string                  `json:"id"`
	ZIPMethod string                  `json:"zip_method"`
	URL       string                  `json:"url"`
	SizeBytes uint64                  `json:"size_bytes"`
	ETag      string                  `json:"etag"`
	Stored    restoreStoredProvenance `json:"stored"`
	ViewSize  uint64                  `json:"view_size_bytes"`
	UDIF      *restoreUDIFProvenance  `json:"udif,omitempty"`
}

type restoreStoredProvenance struct {
	Name                string `json:"name"`
	DataOffset          uint64 `json:"data_offset"`
	CompressedSizeBytes uint64 `json:"compressed_size_bytes"`
	SizeBytes           uint64 `json:"size_bytes"`
	CRC32               uint32 `json:"crc32"`
}

type restoreUDIFProvenance struct {
	Partition string `json:"partition"`
	SizeBytes uint64 `json:"size_bytes"`
}

type restoreExtentProvenance struct {
	LogicalOffset           uint64          `json:"logical_offset"`
	LogicalLength           uint64          `json:"logical_length"`
	SourceID                *string         `json:"source_id"`
	SourceMember            *string         `json:"source_member"`
	SourceOffset            *uint64         `json:"source_offset"`
	CompressionFormat       string          `json:"compression_format"`
	DecompressionCheckpoint json.RawMessage `json:"decompression_checkpoint"`
	SHA256                  *string         `json:"sha256"`
	LocallyGenerated        bool            `json:"locally_generated"`
	ZeroExtent              bool            `json:"zero_extent"`
	Integrity               *string         `json:"integrity"`
}

func (provenance *restoreSourceProvenance) UnmarshalJSON(data []byte) error {
	type wire restoreSourceProvenance
	if err := requireJSONFields(data, "schema_version", "map_type", "complete", "unmapped_data_remains_local", "source_data_materialized_locally", "disk_size_bytes", "block_bytes", "archive", "sources", "extents"); err != nil {
		return err
	}
	var decoded wire
	if err := decodeStrictJSON(data, &decoded); err != nil {
		return err
	}
	*provenance = restoreSourceProvenance(decoded)
	return nil
}

func (archive *restoreArchiveProvenance) UnmarshalJSON(data []byte) error {
	type wire restoreArchiveProvenance
	if err := requireJSONFields(data, "url", "size_bytes", "etag"); err != nil {
		return err
	}
	var decoded wire
	if err := decodeStrictJSON(data, &decoded); err != nil {
		return err
	}
	*archive = restoreArchiveProvenance(decoded)
	return nil
}

func (source *restoreImageProvenance) UnmarshalJSON(data []byte) error {
	type wire restoreImageProvenance
	if err := requireJSONFields(data, "id", "url", "size_bytes", "etag", "zip_method", "stored", "view_size_bytes"); err != nil {
		return err
	}
	var decoded wire
	if err := decodeStrictJSON(data, &decoded); err != nil {
		return err
	}
	*source = restoreImageProvenance(decoded)
	return nil
}

func (stored *restoreStoredProvenance) UnmarshalJSON(data []byte) error {
	type wire restoreStoredProvenance
	if err := requireJSONFields(data, "name", "data_offset", "compressed_size_bytes", "size_bytes", "crc32"); err != nil {
		return err
	}
	var decoded wire
	if err := decodeStrictJSON(data, &decoded); err != nil {
		return err
	}
	*stored = restoreStoredProvenance(decoded)
	return nil
}

func (udif *restoreUDIFProvenance) UnmarshalJSON(data []byte) error {
	type wire restoreUDIFProvenance
	if err := requireJSONFields(data, "partition", "size_bytes"); err != nil {
		return err
	}
	var decoded wire
	if err := decodeStrictJSON(data, &decoded); err != nil {
		return err
	}
	*udif = restoreUDIFProvenance(decoded)
	return nil
}

func (extent *restoreExtentProvenance) UnmarshalJSON(data []byte) error {
	type wire restoreExtentProvenance
	if err := requireJSONFields(data, "logical_offset", "logical_length", "source_id", "source_member", "source_offset", "compression_format", "decompression_checkpoint", "sha256", "locally_generated", "zero_extent"); err != nil {
		return err
	}
	var decoded wire
	if err := decodeStrictJSON(data, &decoded); err != nil {
		return err
	}
	*extent = restoreExtentProvenance(decoded)
	return nil
}

func requireJSONFields(data []byte, fields ...string) error {
	var object map[string]json.RawMessage
	if err := json.Unmarshal(data, &object); err != nil {
		return err
	}
	for _, field := range fields {
		if _, exists := object[field]; !exists {
			return fmt.Errorf("required field %q is missing", field)
		}
	}
	return nil
}

func decodeStrictJSON(data []byte, destination any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		return err
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return errors.New("JSON object has trailing data")
	}
	return nil
}

// RestoreSourceMapImportStats describes the manifest built from a partial
// Rust restore provenance map and its retained raw disk image.
type RestoreSourceMapImportStats struct {
	DiskBytes          uint64 `json:"disk_bytes"`
	SourceBytes        uint64 `json:"source_bytes"`
	LocalBytes         uint64 `json:"local_bytes"`
	ZeroBytes          uint64 `json:"zero_bytes"`
	SourceExtents      int    `json:"source_extents"`
	LocalExtents       int    `json:"local_extents"`
	ZeroExtents        int    `json:"zero_extents"`
	ManifestBytes      uint64 `json:"manifest_bytes"`
	DeflateIndexBytes  uint64 `json:"deflate_index_bytes"` // newly built index bytes
	DeflateIndexFiles  int    `json:"deflate_index_files"` // newly built index files
	ReusedIndexBytes   uint64 `json:"reused_index_bytes"`  // logical bytes in reused indexes
	ReusedIndexFiles   int    `json:"reused_index_files"`
	IndexRangeRequests uint64 `json:"index_range_requests"`
	IndexRangeBytes    uint64 `json:"index_range_bytes"`
}

// ImportRestoreSourceMap converts a Rust partial-provenance sidecar and a
// still-materialized raw disk into the rangebacked runtime manifest. It
// verifies mapped bytes against the retained image, hashes every local gap,
// and never modifies or removes the raw disk.
func ImportRestoreSourceMap(ctx context.Context, sourceMapPath, rawDiskPath, manifestPath string) (RestoreSourceMapImportStats, error) {
	return importRestoreSourceMapWithIndexManifest(ctx, sourceMapPath, rawDiskPath, manifestPath, "", nil)
}

// ImportRestoreSourceMapWithIndexManifest reuses Deflate indexes from a prior
// private range-backed manifest when all pinned source
// and ZIP-member metadata match. Reused indexes are validated and hard-linked
// into the restore output when the filesystem permits; otherwise they are
// rebuilt from conditional source ranges.
func ImportRestoreSourceMapWithIndexManifest(ctx context.Context, sourceMapPath, rawDiskPath, manifestPath, indexManifestPath string) (RestoreSourceMapImportStats, error) {
	if indexManifestPath == "" || !filepath.IsAbs(indexManifestPath) || filepath.Clean(indexManifestPath) != indexManifestPath {
		return RestoreSourceMapImportStats{}, errors.New("range-backed disk: reusable Deflate index manifest must be an absolute clean path")
	}
	return importRestoreSourceMapWithIndexManifest(ctx, sourceMapPath, rawDiskPath, manifestPath, indexManifestPath, nil)
}

func importRestoreSourceMap(ctx context.Context, sourceMapPath, rawDiskPath, manifestPath string, client *http.Client) (RestoreSourceMapImportStats, error) {
	return importRestoreSourceMapWithIndexManifest(ctx, sourceMapPath, rawDiskPath, manifestPath, "", client)
}

func importRestoreSourceMapWithIndexManifest(ctx context.Context, sourceMapPath, rawDiskPath, manifestPath, indexManifestPath string, client *http.Client) (RestoreSourceMapImportStats, error) {
	var stats RestoreSourceMapImportStats
	if ctx == nil {
		return stats, errors.New("range-backed disk: nil restore source-map import context")
	}
	for name, path := range map[string]string{
		"source map": sourceMapPath,
		"raw disk":   rawDiskPath,
		"manifest":   manifestPath,
	} {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path || strings.ContainsAny(path, "\n\r") {
			return stats, fmt.Errorf("range-backed disk: %s path must be absolute and clean", name)
		}
	}
	if err := requirePrivateDirectory(filepath.Dir(sourceMapPath)); err != nil {
		return stats, fmt.Errorf("range-backed disk: source-map directory: %w", err)
	}
	if err := requirePrivateDirectory(filepath.Dir(rawDiskPath)); err != nil {
		return stats, fmt.Errorf("range-backed disk: raw-disk directory: %w", err)
	}
	if err := requirePrivateDirectory(filepath.Dir(manifestPath)); err != nil {
		return stats, fmt.Errorf("range-backed disk: manifest directory: %w", err)
	}
	provenance, err := readRestoreSourceProvenance(sourceMapPath)
	if err != nil {
		return stats, err
	}
	var reusableIndexes *Manifest
	if indexManifestPath != "" {
		candidate, err := readManifest(indexManifestPath)
		if err != nil {
			return stats, fmt.Errorf("range-backed disk: read reusable Deflate index manifest: %w", err)
		}
		reusableIndexes = &candidate
	}
	diskInfo, err := inspectPrivateRegularFile(rawDiskPath, 0)
	if err != nil {
		return stats, fmt.Errorf("range-backed disk: inspect retained raw disk: %w", err)
	}
	if provenance.DiskSizeBytes == 0 || provenance.DiskSizeBytes > uint64(^uint64(0)>>1) ||
		provenance.BlockBytes != restoreSourceMapBlockBytes || provenance.DiskSizeBytes%provenance.BlockBytes != 0 ||
		uint64(diskInfo.Size()) != provenance.DiskSizeBytes {
		return stats, ErrInvalidManifest
	}
	disk, err := os.Open(rawDiskPath)
	if err != nil {
		return stats, fmt.Errorf("range-backed disk: open retained raw disk: %w", err)
	}
	defer disk.Close()
	openedDisk, err := disk.Stat()
	if err != nil || !os.SameFile(diskInfo, openedDisk) || uint64(openedDisk.Size()) != provenance.DiskSizeBytes {
		return stats, ErrInvalidManifest
	}
	var magic [4]byte
	if _, err := disk.ReadAt(magic[:], 0); err != nil {
		return stats, fmt.Errorf("range-backed disk: read retained raw disk header: %w", err)
	}
	if bytes.Equal(magic[:], []byte{'Q', 'F', 'I', 0xfb}) {
		return stats, errors.New("range-backed disk: restore-source-map import requires a flat raw disk, not QCOW2")
	}

	var indexPaths []string
	keepIndexes := false
	defer func() {
		if !keepIndexes {
			for _, path := range indexPaths {
				_ = os.Remove(path)
			}
		}
	}()
	manifest, err := buildRestoreSourceManifest(ctx, provenance, disk, rawDiskPath, client, reusableIndexes, &stats, &indexPaths)
	if err != nil {
		return stats, err
	}
	finalDiskInfo, err := disk.Stat()
	if err != nil || !os.SameFile(openedDisk, finalDiskInfo) || finalDiskInfo.Size() != openedDisk.Size() || !finalDiskInfo.ModTime().Equal(openedDisk.ModTime()) {
		return stats, errors.New("range-backed disk: retained raw disk changed during source-map import")
	}
	stats.DiskBytes = manifest.SizeBytes
	for _, extent := range manifest.Extents {
		switch {
		case extent.Zero:
			stats.ZeroBytes += extent.Length
			stats.ZeroExtents++
		case extent.SourceID != "":
			stats.SourceBytes += extent.Length
			stats.SourceExtents++
		default:
			stats.LocalBytes += extent.Length
			stats.LocalExtents++
		}
	}
	if err := validateManifest(manifest, Options{CacheBytes: maxExtentBytes}); err != nil {
		return RestoreSourceMapImportStats{}, fmt.Errorf("range-backed disk: converted restore source map is invalid: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return RestoreSourceMapImportStats{}, err
	}
	if err := writeRestoreManifest(manifestPath, manifest, restoreManifestMaxBytes); err != nil {
		return RestoreSourceMapImportStats{}, err
	}
	info, err := os.Stat(manifestPath)
	if err != nil {
		return RestoreSourceMapImportStats{}, fmt.Errorf("range-backed disk: stat converted manifest: %w", err)
	}
	stats.ManifestBytes = uint64(info.Size())
	keepIndexes = true
	return stats, nil
}

func readRestoreSourceProvenance(path string) (restoreSourceProvenance, error) {
	var provenance restoreSourceProvenance
	info, err := inspectPrivateRegularFile(path, restoreSourceMapMaxBytes)
	if err != nil || info.Size() == 0 {
		return provenance, ErrInvalidManifest
	}
	file, err := os.Open(path)
	if err != nil {
		return provenance, fmt.Errorf("range-backed disk: open restore source map: %w", err)
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !os.SameFile(info, opened) || opened.Size() != info.Size() {
		return provenance, ErrInvalidManifest
	}
	decoder := json.NewDecoder(io.LimitReader(file, restoreSourceMapMaxBytes+1))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&provenance); err != nil {
		return provenance, fmt.Errorf("range-backed disk: decode restore source map: %w", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return provenance, errors.New("range-backed disk: restore source map has trailing JSON data")
	}
	if provenance.SchemaVersion != restoreSourceMapVersion || provenance.MapType != restoreSourceMapType ||
		provenance.Complete || !provenance.UnmappedDataRemainsLocal || len(provenance.Extents) > restoreSourceMapMaxExtents {
		return provenance, ErrInvalidManifest
	}
	if provenance.DiskSizeBytes == 0 || provenance.DiskSizeBytes > restoreSourceMapMaxDiskBytes {
		return provenance, ErrInvalidManifest
	}
	return provenance, nil
}

func buildRestoreSourceManifest(ctx context.Context, provenance restoreSourceProvenance, disk *os.File, rawDiskPath string, client *http.Client, reusableIndexes *Manifest, stats *RestoreSourceMapImportStats, indexPaths *[]string) (Manifest, error) {
	var manifest Manifest
	if provenance.DiskSizeBytes == 0 || provenance.BlockBytes != restoreSourceMapBlockBytes ||
		provenance.DiskSizeBytes > uint64(^uint64(0)>>1) || provenance.DiskSizeBytes%provenance.BlockBytes != 0 {
		return manifest, ErrInvalidManifest
	}
	archiveURL, err := url.Parse(provenance.Archive.URL)
	if err != nil || archiveURL.Scheme != "https" || archiveURL.Host == "" || archiveURL.User != nil || archiveURL.Fragment != "" ||
		provenance.Archive.SizeBytes == 0 || provenance.Archive.SizeBytes > uint64(^uint64(0)>>1) || !validStrongETag(provenance.Archive.ETag) {
		return manifest, ErrInvalidManifest
	}
	manifest = Manifest{
		SchemaVersion: manifestVersion,
		SizeBytes:     provenance.DiskSizeBytes,
		BlockBytes:    provenance.BlockBytes,
		AllowedHosts:  []string{strings.ToLower(archiveURL.Host)},
		LocalRoots:    []LocalRoot{{ID: restoreSourceMapLocalRootID, Path: filepath.Dir(rawDiskPath)}},
	}
	sourceByID := make(map[string]*restoreImageProvenance, len(provenance.Sources))
	for index := range provenance.Sources {
		source := &provenance.Sources[index]
		parsed, parseErr := url.Parse(source.URL)
		if source.ID == "" || len(source.ID) > 128 || source.URL != provenance.Archive.URL ||
			source.SizeBytes != provenance.Archive.SizeBytes || source.ETag != provenance.Archive.ETag ||
			parseErr != nil || parsed.Scheme != "https" || parsed.Host != archiveURL.Host || parsed.User != nil || parsed.Fragment != "" ||
			source.Stored.Name == "" || len(source.Stored.Name) > 512 || source.Stored.SizeBytes == 0 || source.Stored.CompressedSizeBytes == 0 ||
			source.Stored.DataOffset > source.SizeBytes || source.Stored.CompressedSizeBytes > source.SizeBytes-source.Stored.DataOffset ||
			source.ViewSize == 0 || (source.UDIF == nil && source.ViewSize != source.Stored.SizeBytes) ||
			(source.ZIPMethod == "stored" && source.Stored.CompressedSizeBytes != source.Stored.SizeBytes) ||
			(source.ZIPMethod != "stored" && source.ZIPMethod != "deflated") ||
			(source.UDIF != nil && (source.ZIPMethod != "stored" || source.UDIF.Partition != "Apple_APFS" || source.UDIF.SizeBytes != source.ViewSize)) {
			return Manifest{}, ErrInvalidManifest
		}
		if _, exists := sourceByID[source.ID]; exists {
			return Manifest{}, ErrInvalidManifest
		}
		sourceByID[source.ID] = source
		converted := Source{ID: source.ID, URL: source.URL, SizeBytes: source.SizeBytes, ETag: source.ETag}
		if source.ZIPMethod == "stored" {
			converted.Stored = &StoredMember{Name: source.Stored.Name, DataOffset: source.Stored.DataOffset, SizeBytes: source.Stored.SizeBytes, CRC32: source.Stored.CRC32}
		} else {
			result, err := buildRestoreDeflateIndex(ctx, source, rawDiskPath, client, reusableIndexes)
			if err != nil {
				return Manifest{}, err
			}
			if result.createdPath != "" {
				*indexPaths = append(*indexPaths, result.createdPath)
			}
			stats.IndexRangeRequests += result.requests
			stats.IndexRangeBytes += result.rangeBytes
			if result.reused {
				stats.ReusedIndexFiles++
				stats.ReusedIndexBytes += result.bytes
			} else {
				stats.DeflateIndexFiles++
				stats.DeflateIndexBytes += result.bytes
			}
			converted.Deflate = result.member
		}
		if source.UDIF != nil {
			converted.UDIF = &UDIFView{Partition: source.UDIF.Partition, SizeBytes: source.UDIF.SizeBytes}
		}
		manifest.Sources = append(manifest.Sources, converted)
	}
	if len(provenance.Extents) == 0 {
		return Manifest{}, ErrInvalidManifest
	}
	sort.Slice(manifest.Sources, func(i, j int) bool { return manifest.Sources[i].ID < manifest.Sources[j].ID })
	manifest.AllowedHosts = uniqueStrings(manifest.AllowedHosts)
	localName := filepath.Base(rawDiskPath)
	if !validLocalName(localName) {
		return Manifest{}, ErrInvalidManifest
	}
	var cursor uint64
	appendLocal := func(offset, length uint64) error {
		localExtents, err := appendLocalRestoreExtents(ctx, disk, localName, offset, length)
		if err != nil {
			return err
		}
		manifest.Extents = append(manifest.Extents, localExtents...)
		if len(manifest.Extents) > restoreManifestMaxExtents {
			return fmt.Errorf("range-backed disk: converted manifest exceeds %d extents", restoreManifestMaxExtents)
		}
		return nil
	}
	for _, extent := range provenance.Extents {
		if err := ctx.Err(); err != nil {
			return Manifest{}, err
		}
		end, err := validateRestoreExtent(provenance, extent, sourceByID)
		if err != nil {
			return Manifest{}, fmt.Errorf("range-backed disk: invalid restore source extent at logical offset %d: %w", extent.LogicalOffset, err)
		}
		if extent.LogicalOffset < cursor {
			return Manifest{}, fmt.Errorf("range-backed disk: restore source extent at logical offset %d overlaps an earlier extent", extent.LogicalOffset)
		}
		if extent.LogicalOffset > cursor {
			if err := appendLocal(cursor, extent.LogicalOffset-cursor); err != nil {
				return Manifest{}, err
			}
		}
		if extent.ZeroExtent {
			if err := verifyLocalZeroRange(ctx, disk, extent.LogicalOffset, extent.LogicalLength); err != nil {
				return Manifest{}, fmt.Errorf("range-backed disk: retained bytes in declared zero extent do not match: %w", err)
			}
			manifest.Extents = append(manifest.Extents, Extent{LogicalOffset: extent.LogicalOffset, Length: extent.LogicalLength, Zero: true})
		} else {
			source := sourceByID[*extent.SourceID]
			if provenance.SourceDataMaterializedLocally {
				localDigest, err := digestLocalRange(ctx, disk, extent.LogicalOffset, extent.LogicalLength, false)
				if err != nil {
					return Manifest{}, fmt.Errorf("range-backed disk: retained bytes for source extent at %d do not match its materialization state: %w", extent.LogicalOffset, err)
				}
				if !strings.EqualFold(localDigest, *extent.SHA256) {
					return Manifest{}, fmt.Errorf("range-backed disk: retained bytes for source extent at %d do not match its SHA-256", extent.LogicalOffset)
				}
			} else if err := verifyLocalZeroRange(ctx, disk, extent.LogicalOffset, extent.LogicalLength); err != nil {
				return Manifest{}, fmt.Errorf("range-backed disk: retained bytes for source extent at %d do not match its materialization state: %w", extent.LogicalOffset, err)
			}
			manifest.Extents = append(manifest.Extents, Extent{
				LogicalOffset: extent.LogicalOffset, Length: extent.LogicalLength,
				SourceID: source.ID, SourceOffset: *extent.SourceOffset, SHA256: strings.ToLower(*extent.SHA256),
			})
		}
		cursor = end
		if len(manifest.Extents) > restoreManifestMaxExtents {
			return Manifest{}, fmt.Errorf("range-backed disk: converted manifest exceeds %d extents", restoreManifestMaxExtents)
		}
	}
	if cursor < provenance.DiskSizeBytes {
		if err := appendLocal(cursor, provenance.DiskSizeBytes-cursor); err != nil {
			return Manifest{}, err
		}
	}
	return manifest, nil
}

func appendLocalRestoreExtents(ctx context.Context, disk *os.File, localName string, offset, length uint64) ([]Extent, error) {
	if ctx == nil || disk == nil || !validLocalName(localName) || length == 0 ||
		offset > uint64(^uint64(0)>>1) || length > uint64(^uint64(0)>>1)-offset {
		return nil, ErrInvalidManifest
	}
	appendHashed := func(extents []Extent, start, size uint64) ([]Extent, error) {
		for size > 0 {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			part := min(size, restoreLocalExtentBytes)
			digest, err := digestLocalRange(ctx, disk, start, part, false)
			if err != nil {
				return nil, err
			}
			extents = append(extents, Extent{
				LogicalOffset: start, Length: part, LocalPath: localName,
				LocalRootID: restoreSourceMapLocalRootID, LocalOffset: start, SHA256: digest,
			})
			if len(extents) > restoreManifestMaxExtents {
				return nil, fmt.Errorf("range-backed disk: converted manifest exceeds %d extents", restoreManifestMaxExtents)
			}
			start += part
			size -= part
		}
		return extents, nil
	}
	appendZero := func(extents []Extent, start, size uint64) ([]Extent, error) {
		for size > 0 {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			part := min(size, restoreZeroExtentBytes)
			if start%restoreSourceMapBlockBytes != 0 || part%restoreSourceMapBlockBytes != 0 {
				return nil, ErrInvalidManifest
			}
			extents = append(extents, Extent{LogicalOffset: start, Length: part, Zero: true})
			if len(extents) > restoreManifestMaxExtents {
				return nil, fmt.Errorf("range-backed disk: converted manifest exceeds %d extents", restoreManifestMaxExtents)
			}
			start += part
			size -= part
		}
		return extents, nil
	}
	if offset%restoreSourceMapBlockBytes != 0 || length%restoreSourceMapBlockBytes != 0 {
		return appendHashed(nil, offset, length)
	}

	dataRanges, supported, err := sparseDataRanges(disk, offset, length)
	if err != nil {
		return nil, fmt.Errorf("range-backed disk: inspect sparse restore output at %d: %w", offset, err)
	}
	if !supported {
		return appendHashed(nil, offset, length)
	}
	for _, dataRange := range dataRanges {
		if dataRange.Offset < offset || dataRange.Length == 0 || dataRange.Offset > offset+length ||
			dataRange.Length > offset+length-dataRange.Offset ||
			dataRange.Offset%restoreSourceMapBlockBytes != 0 || dataRange.Length%restoreSourceMapBlockBytes != 0 {
			// Some filesystems report sparse boundaries at a granularity smaller
			// than the guest block size. Keep the whole range local in that case.
			return appendHashed(nil, offset, length)
		}
	}
	capacity := 1024
	if len(dataRanges) < 512 {
		capacity = len(dataRanges)*2 + 1
	}
	extents := make([]Extent, 0, capacity)
	cursor := offset
	end := offset + length
	for _, dataRange := range dataRanges {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if dataRange.Offset < cursor {
			return nil, ErrInvalidManifest
		}
		if dataRange.Offset > cursor {
			zeroExtents, err := appendZero(extents, cursor, dataRange.Offset-cursor)
			if err != nil {
				return nil, err
			}
			extents = zeroExtents
		}
		var err error
		extents, err = appendHashed(extents, dataRange.Offset, dataRange.Length)
		if err != nil {
			return nil, err
		}
		cursor = dataRange.Offset + dataRange.Length
	}
	if cursor < end {
		var err error
		extents, err = appendZero(extents, cursor, end-cursor)
		if err != nil {
			return nil, err
		}
	}
	return extents, nil
}

func validateRestoreExtent(provenance restoreSourceProvenance, extent restoreExtentProvenance, sources map[string]*restoreImageProvenance) (uint64, error) {
	if extent.LogicalLength == 0 || extent.LogicalLength > maxExtentBytes || extent.LogicalLength%provenance.BlockBytes != 0 ||
		extent.LogicalOffset%provenance.BlockBytes != 0 || extent.LogicalOffset > provenance.DiskSizeBytes ||
		extent.LogicalLength > provenance.DiskSizeBytes-extent.LogicalOffset || extent.LocallyGenerated ||
		!bytes.Equal(bytes.TrimSpace(extent.DecompressionCheckpoint), []byte("null")) {
		return 0, ErrInvalidManifest
	}
	end := extent.LogicalOffset + extent.LogicalLength
	if extent.ZeroExtent {
		if extent.SourceID != nil || extent.SourceMember != nil || extent.SourceOffset != nil || extent.SHA256 != nil ||
			extent.CompressionFormat != "none" || extent.Integrity == nil || *extent.Integrity != "implicit-zero" {
			return 0, ErrInvalidManifest
		}
		return end, nil
	}
	if extent.SourceID == nil || extent.SourceMember == nil || extent.SourceOffset == nil || extent.SHA256 == nil || extent.Integrity != nil ||
		len(*extent.SHA256) != sha256.Size*2 {
		return 0, ErrInvalidManifest
	}
	if _, err := hex.DecodeString(*extent.SHA256); err != nil {
		return 0, ErrInvalidManifest
	}
	source := sources[*extent.SourceID]
	if source == nil || *extent.SourceMember != source.Stored.Name {
		return 0, ErrInvalidManifest
	}
	expectedFormat := "zip-stored"
	viewSize := source.ViewSize
	if source.ZIPMethod == "deflated" {
		expectedFormat = "zip-deflate"
	} else if source.UDIF != nil {
		expectedFormat = "zip-stored+udif"
		viewSize = source.UDIF.SizeBytes
	}
	if extent.CompressionFormat != expectedFormat || *extent.SourceOffset > viewSize ||
		extent.LogicalLength > viewSize-*extent.SourceOffset {
		return 0, ErrInvalidManifest
	}
	return end, nil
}

func verifyLocalZeroRange(ctx context.Context, file *os.File, offset, length uint64) error {
	if ctx == nil || file == nil || length == 0 || offset > uint64(^uint64(0)>>1) || length > uint64(^uint64(0)>>1)-offset {
		return ErrInvalidManifest
	}
	ranges, supported, err := sparseDataRanges(file, offset, length)
	if err != nil {
		return fmt.Errorf("inspect sparse zero range: %w", err)
	}
	if !supported {
		_, err := digestLocalRange(ctx, file, offset, length, true)
		return err
	}
	buffer := make([]byte, 1<<20)
	for _, dataRange := range ranges {
		for remaining, position := dataRange.Length, dataRange.Offset; remaining > 0; {
			if err := ctx.Err(); err != nil {
				return err
			}
			count := uint64(len(buffer))
			if count > remaining {
				count = remaining
			}
			read, err := file.ReadAt(buffer[:int(count)], int64(position))
			if read != int(count) || err != nil {
				return fmt.Errorf("read sparse zero range at %d: got %d of %d bytes: %w", position, read, count, errors.Join(err, io.ErrUnexpectedEOF))
			}
			for _, value := range buffer[:read] {
				if value != 0 {
					return errors.New("sparse range contains nonzero bytes")
				}
			}
			position += count
			remaining -= count
		}
	}
	return nil
}

const (
	restoreDeflateRangePageBytes  = uint64(1 << 20)
	restoreDeflateRangeCacheBytes = uint64(64 << 20)
)

type restoreDeflateIndexResult struct {
	member      *DeflateMember
	bytes       uint64
	requests    uint64
	rangeBytes  uint64
	createdPath string
	reused      bool
}

func buildRestoreDeflateIndex(ctx context.Context, source *restoreImageProvenance, rawDiskPath string, client *http.Client, reusableIndexes *Manifest) (restoreDeflateIndexResult, error) {
	if reusableIndexes != nil {
		if result, ok, err := reuseRestoreDeflateIndex(source, rawDiskPath, *reusableIndexes); err != nil {
			return restoreDeflateIndexResult{}, err
		} else if ok {
			return result, nil
		}
	}
	parsed, err := url.Parse(source.URL)
	if err != nil {
		return restoreDeflateIndexResult{}, ErrInvalidManifest
	}
	seed := Manifest{
		SchemaVersion: manifestVersion,
		SizeBytes:     4096,
		BlockBytes:    4096,
		AllowedHosts:  []string{strings.ToLower(parsed.Host)},
		Sources:       []Source{{ID: source.ID, URL: source.URL, SizeBytes: source.SizeBytes, ETag: source.ETag}},
		Extents:       []Extent{{LogicalOffset: 0, Length: 4096, Zero: true}},
	}
	device, err := New(seed, Options{CacheBytes: 4096, RequestTimeout: 45 * time.Second, Retries: 3, Client: client})
	if err != nil {
		return restoreDeflateIndexResult{}, fmt.Errorf("range-backed disk: initialize pinned source for Deflate index: %w", err)
	}
	defer device.Close()
	rangeReader, err := device.OpenHTTPSourceReaderAt(source.ID, restoreDeflateRangePageBytes, restoreDeflateRangeCacheBytes)
	if err != nil {
		return restoreDeflateIndexResult{}, err
	}
	member, err := indexeddeflate.FindZIPMember(rangeReader, source.SizeBytes, source.Stored.Name)
	if err != nil {
		return restoreDeflateIndexResult{}, fmt.Errorf("range-backed disk: find Deflate ZIP member %q: %w", source.Stored.Name, err)
	}
	if member.DataOffset != source.Stored.DataOffset || member.CompressedSize != source.Stored.CompressedSizeBytes ||
		member.UncompressedSize != source.Stored.SizeBytes || member.CRC32 != source.Stored.CRC32 {
		return restoreDeflateIndexResult{}, fmt.Errorf("range-backed disk: Deflate ZIP member %q changed from restore provenance", source.Stored.Name)
	}
	index, err := indexeddeflate.BuildIndex(&restoreDeflateMemberStream{
		ctx: ctx, source: rangeReader, start: member.DataOffset, size: member.CompressedSize,
	}, member.CompressedSize, member.UncompressedSize, indexeddeflate.DefaultStride)
	if err != nil {
		return restoreDeflateIndexResult{}, fmt.Errorf("range-backed disk: build indexed Deflate checkpoints for %q: %w", source.Stored.Name, err)
	}
	if index.CRC32 != member.CRC32 {
		return restoreDeflateIndexResult{}, fmt.Errorf("range-backed disk: indexed Deflate CRC-32 mismatch for %q", source.Stored.Name)
	}
	indexHash := sha256.New()
	indexNameDigest := sha256.Sum256([]byte(source.ID))
	indexName := fmt.Sprintf("restore-deflate-%x.idx", indexNameDigest[:16])
	indexPath := filepath.Join(filepath.Dir(rawDiskPath), indexName)
	file, err := os.OpenFile(indexPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return restoreDeflateIndexResult{}, fmt.Errorf("range-backed disk: create private Deflate index: %w", err)
	}
	written, writeErr := index.WriteTo(io.MultiWriter(file, indexHash))
	syncErr := file.Sync()
	closeErr := file.Close()
	if err := errors.Join(writeErr, syncErr, closeErr); err != nil {
		_ = os.Remove(indexPath)
		return restoreDeflateIndexResult{}, fmt.Errorf("range-backed disk: write private Deflate index: %w", err)
	}
	stats := device.SnapshotStats()
	deflate := &DeflateMember{
		Name: member.Name, DataOffset: member.DataOffset, CompressedSize: member.CompressedSize,
		UncompressedSize: member.UncompressedSize, CRC32: member.CRC32,
		IndexRootID: restoreSourceMapLocalRootID, IndexPath: indexName,
		IndexSHA256:    hex.EncodeToString(indexHash.Sum(nil)),
		RangePageBytes: restoreDeflateRangePageBytes, RangeCacheBytes: restoreDeflateRangeCacheBytes,
		DecodedCacheBytes: indexeddeflate.DefaultCacheBytes,
	}
	return restoreDeflateIndexResult{
		member: deflate, bytes: uint64(written), requests: stats.RangeRequests,
		rangeBytes: stats.RangeBytes, createdPath: indexPath,
	}, nil
}

func reuseRestoreDeflateIndex(source *restoreImageProvenance, rawDiskPath string, candidate Manifest) (restoreDeflateIndexResult, bool, error) {
	if source == nil || source.ZIPMethod != "deflated" || source.Stored.Name == "" {
		return restoreDeflateIndexResult{}, false, nil
	}
	var candidateSource *Source
	for index := range candidate.Sources {
		if candidate.Sources[index].ID != source.ID {
			continue
		}
		if candidateSource != nil {
			return restoreDeflateIndexResult{}, false, nil
		}
		candidateSource = &candidate.Sources[index]
	}
	if candidateSource == nil || candidateSource.URL != source.URL || candidateSource.SizeBytes != source.SizeBytes ||
		candidateSource.ETag != source.ETag || candidateSource.Deflate == nil {
		return restoreDeflateIndexResult{}, false, nil
	}
	cached := candidateSource.Deflate
	if cached.Name != source.Stored.Name || cached.DataOffset != source.Stored.DataOffset ||
		cached.CompressedSize != source.Stored.CompressedSizeBytes || cached.UncompressedSize != source.Stored.SizeBytes ||
		cached.CRC32 != source.Stored.CRC32 {
		return restoreDeflateIndexResult{}, false, nil
	}
	var rootPath string
	for _, root := range candidate.LocalRoots {
		if root.ID != cached.IndexRootID {
			continue
		}
		if rootPath != "" {
			return restoreDeflateIndexResult{}, false, nil
		}
		rootPath = root.Path
	}
	if rootPath == "" || !filepath.IsAbs(rootPath) || filepath.Clean(rootPath) != rootPath || !validLocalName(cached.IndexPath) {
		return restoreDeflateIndexResult{}, false, nil
	}
	if err := requirePrivateDirectory(rootPath); err != nil {
		return restoreDeflateIndexResult{}, false, nil
	}
	index, err := readPrivateDeflateIndex(rootPath, cached.IndexPath, cached.IndexSHA256)
	if err != nil || index.CRC32 != source.Stored.CRC32 || index.CompressedSize != source.Stored.CompressedSizeBytes ||
		index.UncompressedSize != source.Stored.SizeBytes {
		return restoreDeflateIndexResult{}, false, nil
	}
	sourcePath := filepath.Join(rootPath, filepath.FromSlash(cached.IndexPath))
	indexInfo, err := inspectLocalExtent(rootPath, cached.IndexPath)
	if err != nil || indexInfo.Size() <= 0 {
		return restoreDeflateIndexResult{}, false, nil
	}
	indexNameDigest := sha256.Sum256([]byte(source.ID))
	indexSuffix := ".idx"
	if strings.HasSuffix(cached.IndexPath, ".zst") {
		indexSuffix += ".zst"
	}
	indexName := fmt.Sprintf("restore-deflate-%x%s", indexNameDigest[:16], indexSuffix)
	indexPath := filepath.Join(filepath.Dir(rawDiskPath), indexName)
	if filepath.Clean(sourcePath) != filepath.Clean(indexPath) {
		if err := os.Link(sourcePath, indexPath); err != nil {
			if errors.Is(err, syscall.EXDEV) || errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EOPNOTSUPP) {
				return restoreDeflateIndexResult{}, false, nil
			}
			return restoreDeflateIndexResult{}, false, fmt.Errorf("range-backed disk: hard-link reusable Deflate index: %w", err)
		}
		linkedInfo, err := inspectLocalExtent(filepath.Dir(rawDiskPath), indexName)
		if err != nil || !os.SameFile(indexInfo, linkedInfo) {
			_ = os.Remove(indexPath)
			return restoreDeflateIndexResult{}, false, errors.New("range-backed disk: reusable Deflate index changed while linking")
		}
		if _, err := readPrivateDeflateIndex(filepath.Dir(rawDiskPath), indexName, cached.IndexSHA256); err != nil {
			_ = os.Remove(indexPath)
			return restoreDeflateIndexResult{}, false, fmt.Errorf("range-backed disk: verify linked Deflate index: %w", err)
		}
	}
	deflate := *cached
	deflate.IndexRootID = restoreSourceMapLocalRootID
	deflate.IndexPath = indexName
	deflate.RangePageBytes = restoreDeflateRangePageBytes
	deflate.RangeCacheBytes = restoreDeflateRangeCacheBytes
	deflate.DecodedCacheBytes = indexeddeflate.DefaultCacheBytes
	result := restoreDeflateIndexResult{member: &deflate, bytes: uint64(indexInfo.Size()), reused: true}
	if filepath.Clean(sourcePath) != filepath.Clean(indexPath) {
		result.createdPath = indexPath
	}
	return result, true, nil
}

type restoreDeflateMemberStream struct {
	ctx    context.Context
	source *HTTPSourceReaderAt
	start  uint64
	size   uint64
	offset uint64
}

func (stream *restoreDeflateMemberStream) Read(buffer []byte) (int, error) {
	if err := stream.ctx.Err(); err != nil {
		return 0, err
	}
	if len(buffer) == 0 {
		return 0, nil
	}
	if stream.offset >= stream.size {
		return 0, io.EOF
	}
	wanted := len(buffer)
	if uint64(wanted) > stream.size-stream.offset {
		wanted = int(stream.size - stream.offset)
	}
	read, err := stream.source.ReadAtContext(stream.ctx, buffer[:wanted], int64(stream.start+stream.offset))
	if read != wanted {
		if err == nil {
			err = io.ErrUnexpectedEOF
		}
		return read, err
	}
	stream.offset += uint64(read)
	return read, nil
}

func digestLocalRange(ctx context.Context, file *os.File, offset, length uint64, requireZero bool) (string, error) {
	if length == 0 || offset > uint64(^uint64(0)>>1) || length > uint64(^uint64(0)>>1)-offset {
		return "", ErrInvalidManifest
	}
	hash := sha256.New()
	buffer := make([]byte, 1<<20)
	remaining := length
	for remaining > 0 {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		count := uint64(len(buffer))
		if count > remaining {
			count = remaining
		}
		read, err := file.ReadAt(buffer[:int(count)], int64(offset))
		if read != int(count) || err != nil {
			return "", fmt.Errorf("read retained raw-disk range at %d: got %d of %d bytes: %w", offset, read, count, errors.Join(err, io.ErrUnexpectedEOF))
		}
		if requireZero {
			for _, value := range buffer[:read] {
				if value != 0 {
					return "", errors.New("declared APFS hole contains nonzero bytes")
				}
			}
		}
		_, _ = hash.Write(buffer[:read])
		offset += uint64(read)
		remaining -= uint64(read)
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func inspectPrivateRegularFile(path string, maxBytes int64) (os.FileInfo, error) {
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 ||
		(maxBytes > 0 && info.Size() > maxBytes) {
		return nil, ErrInvalidManifest
	}
	return info, nil
}

func requirePrivateDirectory(path string) error {
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o077 != 0 {
		return ErrInvalidManifest
	}
	return nil
}

type restoreMapLimitedWriter struct {
	writer  io.Writer
	written uint64
	limit   uint64
}

func (writer *restoreMapLimitedWriter) Write(data []byte) (int, error) {
	remaining := writer.limit - writer.written
	if remaining == 0 {
		return 0, errors.New("converted range-backed manifest exceeds the 64 MiB size limit")
	}
	oversized := uint64(len(data)) > remaining
	if oversized {
		data = data[:int(remaining)]
	}
	n, err := writer.writer.Write(data)
	writer.written += uint64(n)
	if err == nil && n != len(data) {
		return n, io.ErrShortWrite
	}
	if err == nil && oversized {
		return n, errors.New("converted range-backed manifest exceeds the 64 MiB size limit")
	}
	return n, err
}

func writeRestoreManifest(path string, manifest Manifest, byteLimit uint64) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("range-backed disk: create converted manifest: %w", err)
	}
	result := func() error {
		writer := &restoreMapLimitedWriter{writer: file, limit: byteLimit}
		if err := json.NewEncoder(writer).Encode(manifest); err != nil {
			return fmt.Errorf("range-backed disk: write converted manifest: %w", err)
		}
		if err := file.Sync(); err != nil {
			return fmt.Errorf("range-backed disk: flush converted manifest: %w", err)
		}
		if err := file.Close(); err != nil {
			return fmt.Errorf("range-backed disk: close converted manifest: %w", err)
		}
		if parent, err := os.Open(filepath.Dir(path)); err == nil {
			_ = parent.Sync()
			_ = parent.Close()
		}
		return nil
	}()
	if result != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return result
	}
	return nil
}

func uniqueStrings(values []string) []string {
	if len(values) < 2 {
		return values
	}
	sort.Strings(values)
	unique := values[:1]
	for _, value := range values[1:] {
		if value != unique[len(unique)-1] {
			unique = append(unique, value)
		}
	}
	return unique
}

func validStrongETag(value string) bool {
	return len(value) >= 2 && len(value) <= 1024 && !strings.HasPrefix(value, "W/") && value[0] == '"' && value[len(value)-1] == '"'
}
