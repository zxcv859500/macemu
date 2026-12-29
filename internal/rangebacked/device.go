// Package rangebacked provides a read-only NBD-compatible disk whose mapped
// extents are fetched from pinned HTTP byte ranges on demand.
package rangebacked

import (
	"container/list"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/klauspost/compress/zstd"
	"github.com/zxcv859500/macemu/internal/indexeddeflate"
	"github.com/zxcv859500/macemu/internal/udif"
)

const (
	// DefaultDeflateCacheBudgetBytes is the aggregate decoded-region cache limit
	// across all indexed Deflate members in a range-backed device.
	DefaultDeflateCacheBudgetBytes = 64 << 20
	// MaxDeflateCacheBudgetBytes bounds explicit aggregate cache overrides.
	MaxDeflateCacheBudgetBytes    = 1 << 30
	manifestVersion               = 1
	maxManifestFileBytes          = 64 << 20
	defaultCacheBytes             = 64 << 20
	defaultRequestTimeout         = 30 * time.Second
	defaultRangeAttemptTimeout    = 45 * time.Second
	defaultRetries                = 2
	defaultMaxFetches             = 2
	defaultMaxReads               = 8
	maxRequestRetries             = 8
	maxAllowedCacheBytes          = 1 << 30
	maxExtentBytes                = 64 << 20
	maxLocalCompressedExtentBytes = 65 << 20
	maxConcurrentFetches          = 16
	maxConcurrentReads            = 32
)

var (
	ErrInvalidManifest = errors.New("range-backed disk: invalid extent manifest")
	ErrOutOfBounds     = errors.New("range-backed disk: request exceeds virtual disk")
	ErrUnmapped        = errors.New("range-backed disk: requested bytes have no source mapping")
	ErrReadOnly        = errors.New("range-backed disk: source device is read-only")
)

type contextReaderAt interface {
	ReadAtContext(context.Context, []byte, int64) (int, error)
}

// Manifest maps guest byte ranges to verified source ranges, local immutable
// data, or explicitly declared zero ranges. Unmapped bytes are errors; they
// are never silently synthesized as zeroes.
type Manifest struct {
	SchemaVersion       int         `json:"schema_version"`
	SizeBytes           uint64      `json:"size_bytes"`
	BlockBytes          uint64      `json:"block_bytes"`
	AllowedHosts        []string    `json:"allowed_hosts"`
	Sources             []Source    `json:"sources"`
	LocalRoots          []LocalRoot `json:"local_roots,omitempty"`
	Extents             []Extent    `json:"extents"`
	SourceRootSHA256    string      `json:"source_root_sha256,omitempty"`
	AccessProfileSHA256 string      `json:"access_profile_sha256,omitempty"`
}

// LocalRoot names one private directory containing local extents. An empty
// Extent.LocalRootID continues to resolve against Options.LocalDir, which
// keeps existing manifests compatible.
type LocalRoot struct {
	ID   string `json:"id"`
	Path string `json:"path"`
}

// Source pins the identity and size of one HTTP object. ETag is optional when
// the byte ranges themselves carry trusted SHA-256 digests in the manifest.
type Source struct {
	ID        string         `json:"id"`
	URL       string         `json:"url"`
	SizeBytes uint64         `json:"size_bytes"`
	ETag      string         `json:"etag,omitempty"`
	Deflate   *DeflateMember `json:"deflate,omitempty"`
	Stored    *StoredMember  `json:"stored,omitempty"`
	UDIF      *UDIFView      `json:"udif,omitempty"`
}

// DeflateMember describes one raw-DEFLATE ZIP member within Source. Its local
// index contains bounded block-boundary checkpoints and 32 KiB dictionaries.
// IndexPath may name the binary index directly or a Zstandard-compressed copy
// with a .zst suffix; IndexSHA256 always pins the decoded binary index.
// Source extents then address the uncompressed member bytes.
type DeflateMember struct {
	Name              string `json:"name"`
	DataOffset        uint64 `json:"data_offset"`
	CompressedSize    uint64 `json:"compressed_size"`
	UncompressedSize  uint64 `json:"uncompressed_size"`
	CRC32             uint32 `json:"crc32"`
	IndexRootID       string `json:"index_root_id,omitempty"`
	IndexPath         string `json:"index_path"`
	IndexSHA256       string `json:"index_sha256"`
	RangePageBytes    uint64 `json:"range_page_bytes,omitempty"`
	RangeCacheBytes   uint64 `json:"range_cache_bytes,omitempty"`
	DecodedCacheBytes uint64 `json:"decoded_cache_bytes,omitempty"`
}

// StoredMember describes one uncompressed ZIP member inside Source. Its bytes
// remain in the pinned archive and are read directly from aligned HTTP ranges.
type StoredMember struct {
	Name            string `json:"name"`
	DataOffset      uint64 `json:"data_offset"`
	SizeBytes       uint64 `json:"size_bytes"`
	CRC32           uint32 `json:"crc32"`
	RangePageBytes  uint64 `json:"range_page_bytes,omitempty"`
	RangeCacheBytes uint64 `json:"range_cache_bytes,omitempty"`
}

// UDIFView maps a Deflate-decoded DMG member to its virtual disk or one named
// partition. SizeBytes pins the projected virtual view length found in koly/
// blkx; open-time parsing verifies it against the member's actual metadata.
type UDIFView struct {
	Partition  string `json:"partition,omitempty"`
	SizeBytes  uint64 `json:"size_bytes"`
	CacheBytes uint64 `json:"cache_bytes,omitempty"`
}

// Extent maps one guest interval. SourceID/SourceOffset selects an identity
// encoded HTTP range. LocalPath/LocalOffset selects a private immutable file
// under Options.LocalDir or the directory named by LocalRootID. Zero marks a
// logical zero range. Exactly one source kind must be selected per extent.
type Extent struct {
	LogicalOffset          uint64 `json:"logical_offset"`
	Length                 uint64 `json:"length"`
	SourceID               string `json:"source_id,omitempty"`
	SourceOffset           uint64 `json:"source_offset,omitempty"`
	LocalPath              string `json:"local_path,omitempty"`
	LocalRootID            string `json:"local_root_id,omitempty"`
	LocalOffset            uint64 `json:"local_offset,omitempty"`
	LocalCompressionFormat string `json:"local_compression_format,omitempty"`
	LocalCompressedOffset  uint64 `json:"local_compressed_offset,omitempty"`
	LocalCompressedLength  uint64 `json:"local_compressed_length,omitempty"`
	Zero                   bool   `json:"zero,omitempty"`
	SHA256                 string `json:"sha256,omitempty"`
}

// Options bounds cache memory and remote work. CacheBytes must fit the largest
// mapped non-zero extent because each range is authenticated before use. Read
// and fetch concurrency also bound temporary extent buffers.
type Options struct {
	Client               *http.Client
	LocalDir             string
	UnmappedLogPath      string
	SourcePageCacheDir   string
	SourcePageCacheBytes uint64
	// DeflateCacheBudgetBytes caps decoded-region cache residency across all
	// Deflate members. Zero selects DefaultDeflateCacheBudgetBytes.
	DeflateCacheBudgetBytes uint64
	CacheBytes              uint64
	MaxConcurrentFetches    int
	MaxConcurrentReads      int
	// RequestTimeout bounds one full disk read; RangeAttemptTimeout bounds
	// each individual remote HTTP range attempt within that request.
	RequestTimeout      time.Duration
	RangeAttemptTimeout time.Duration
	Retries             int
}

// Stats is a point-in-time view of disk reads and range-cache activity.
type Stats struct {
	ReadRequests                   uint64 `json:"read_requests"`
	ReadBytes                      uint64 `json:"read_bytes"`
	CacheHits                      uint64 `json:"cache_hits"`
	CacheMisses                    uint64 `json:"cache_misses"`
	RangeRequests                  uint64 `json:"range_requests"`
	RangeBytes                     uint64 `json:"range_bytes"`
	CacheBytes                     uint64 `json:"cache_bytes"`
	ExtentBytesLoaded              uint64 `json:"extent_bytes_loaded"`
	ExtentBytesVerified            uint64 `json:"extent_bytes_verified"`
	SourcePageCacheHits            uint64 `json:"source_page_cache_hits"`
	SourcePageCacheMisses          uint64 `json:"source_page_cache_misses"`
	SourcePageCoalescedReads       uint64 `json:"source_page_coalesced_reads"`
	SourcePageCacheBytes           uint64 `json:"source_page_cache_bytes"`
	PersistentPageCacheHits        uint64 `json:"persistent_page_cache_hits"`
	PersistentPageCacheMisses      uint64 `json:"persistent_page_cache_misses"`
	PersistentPageCacheWrites      uint64 `json:"persistent_page_cache_writes"`
	PersistentPageCacheEvictions   uint64 `json:"persistent_page_cache_evictions"`
	PersistentPageCacheCorruptions uint64 `json:"persistent_page_cache_corruptions"`
	PersistentPageCacheWriteErrors uint64 `json:"persistent_page_cache_write_errors"`
	PersistentPageCacheBytes       uint64 `json:"persistent_page_cache_bytes"`
	PersistentPageCacheMaxBytes    uint64 `json:"persistent_page_cache_max_bytes"`
	LocalCompressionFrames         uint64 `json:"local_compression_frames"`
	LocalCompressedBytesRead       uint64 `json:"local_compressed_bytes_read"`
	DeflateCacheHits               uint64 `json:"deflate_cache_hits"`
	DeflateCacheMisses             uint64 `json:"deflate_cache_misses"`
	DeflateCoalescedReads          uint64 `json:"deflate_coalesced_reads"`
	DeflateDecodedRegions          uint64 `json:"deflate_decoded_regions"`
	DeflateDecodedBytes            uint64 `json:"deflate_decoded_bytes"`
	DeflateRegionLoadNanos         uint64 `json:"deflate_region_load_nanos"`
	DeflateCacheBytes              uint64 `json:"deflate_cache_bytes"`
	DeflateCacheBudgetBytes        uint64 `json:"deflate_cache_budget_bytes"`
	UDIFCacheHits                  uint64 `json:"udif_cache_hits"`
	UDIFCacheMisses                uint64 `json:"udif_cache_misses"`
	UDIFDecodedChunks              uint64 `json:"udif_decoded_chunks"`
	UDIFCacheBytes                 uint64 `json:"udif_cache_bytes"`
	ActiveFetches                  int    `json:"active_fetches"`
	ActiveReads                    int    `json:"active_reads"`
}

type cacheItem struct {
	key  extentContentKey
	data []byte
}

type extentContentKey struct {
	sourceID       string
	sourceOffset   uint64
	localRootID    string
	localPath      string
	localOffset    uint64
	localFormat    string
	localZipOffset uint64
	localZipBytes  uint64
	length         uint64
	digest         [sha256.Size]byte
}

type flight struct {
	done chan struct{}
	data []byte
	err  error
}

// Device implements stripenbd.Device and advertises itself as read-only.
type Device struct {
	manifest                   Manifest
	options                    Options
	sourcePageCache            *persistentSourcePageCache
	sourcePageCacheStatsBase   sourcePageCacheStats
	localDirs                  map[string]string
	sources                    map[string]Source
	deflated                   map[string]*indexeddeflate.ReaderAt
	deflateCacheBytesPerSource uint64
	transformed                map[string]contextReaderAt
	udifs                      map[string]*udif.ReaderAt
	sourceReaders              []*HTTPSourceReaderAt
	allowed                    map[string]struct{}
	client                     *http.Client

	mu            sync.Mutex
	cache         map[extentContentKey]*list.Element
	lru           list.List
	inflight      map[extentContentKey]*flight
	fetchSlots    chan struct{}
	readSlots     chan struct{}
	used          uint64
	unmappedMu    sync.Mutex
	unmappedLog   *os.File
	unmappedCount int

	readRequests             atomic.Uint64
	readBytes                atomic.Uint64
	cacheHits                atomic.Uint64
	cacheMisses              atomic.Uint64
	rangeRequests            atomic.Uint64
	rangeBytes               atomic.Uint64
	extentBytesLoaded        atomic.Uint64
	extentBytesVerified      atomic.Uint64
	localCompressionFrames   atomic.Uint64
	localCompressedBytesRead atomic.Uint64
}

// New validates a source map and creates a block device with a byte-bounded
// in-memory LRU. The caller may pass it directly to stripenbd.Start.
func New(manifest Manifest, options Options) (*Device, error) {
	if options.DeflateCacheBudgetBytes == 0 {
		options.DeflateCacheBudgetBytes = DefaultDeflateCacheBudgetBytes
	}
	if options.CacheBytes == 0 {
		options.CacheBytes = defaultCacheBytes
	}
	if options.RequestTimeout == 0 {
		options.RequestTimeout = defaultRequestTimeout
	}
	if options.RangeAttemptTimeout == 0 {
		options.RangeAttemptTimeout = defaultRangeAttemptTimeout
	}
	if options.MaxConcurrentFetches == 0 {
		options.MaxConcurrentFetches = defaultMaxFetches
	}
	if options.MaxConcurrentReads == 0 {
		options.MaxConcurrentReads = defaultMaxReads
	}
	if options.Retries == 0 {
		options.Retries = defaultRetries
	}
	if options.CacheBytes == 0 || options.CacheBytes > maxAllowedCacheBytes ||
		options.DeflateCacheBudgetBytes > MaxDeflateCacheBudgetBytes || options.RequestTimeout <= 0 || options.RangeAttemptTimeout <= 0 ||
		options.MaxConcurrentFetches < 1 || options.MaxConcurrentFetches > maxConcurrentFetches ||
		options.MaxConcurrentReads < 1 || options.MaxConcurrentReads > maxConcurrentReads ||
		options.Retries < 0 || options.Retries > maxRequestRetries ||
		(options.SourcePageCacheDir == "") != (options.SourcePageCacheBytes == 0) {
		return nil, ErrInvalidManifest
	}
	if err := validateManifest(manifest, options); err != nil {
		return nil, err
	}
	deflateSourceCount := uint64(0)
	for _, source := range manifest.Sources {
		if source.Deflate != nil {
			deflateSourceCount++
		}
	}
	var deflateCacheBytesPerSource uint64
	if deflateSourceCount != 0 {
		deflateCacheBytesPerSource = options.DeflateCacheBudgetBytes / deflateSourceCount
		if deflateCacheBytesPerSource == 0 {
			return nil, ErrInvalidManifest
		}
	}
	localDirs, err := resolveLocalRoots(manifest, options)
	if err != nil {
		return nil, err
	}
	var sourcePageCache *persistentSourcePageCache
	if options.SourcePageCacheDir != "" {
		sourcePageCache, err = openPersistentSourcePageCache(options.SourcePageCacheDir, options.SourcePageCacheBytes)
		if err != nil {
			return nil, err
		}
	}
	sourcePageCacheStatsBase := sourcePageCache.snapshot()
	var unmappedLog *os.File
	if options.UnmappedLogPath != "" {
		var err error
		unmappedLog, err = os.OpenFile(options.UnmappedLogPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return nil, fmt.Errorf("range-backed disk: create unmapped-range log: %w", err)
		}
	}
	allowed := make(map[string]struct{}, len(manifest.AllowedHosts))
	for _, host := range manifest.AllowedHosts {
		allowed[strings.ToLower(host)] = struct{}{}
	}
	sources := make(map[string]Source, len(manifest.Sources))
	for _, source := range manifest.Sources {
		sources[source.ID] = source
	}
	client := options.Client
	if client == nil {
		client = http.DefaultClient
	}
	clientCopy := *client
	clientCopy.CheckRedirect = func(request *http.Request, via []*http.Request) error {
		if len(via) >= 5 || !allowedURL(request.URL, allowed) {
			return errors.New("range-backed disk: redirect violates source host policy")
		}
		return nil
	}
	manifest.Extents = append([]Extent(nil), manifest.Extents...)
	sort.Slice(manifest.Extents, func(i, j int) bool {
		return manifest.Extents[i].LogicalOffset < manifest.Extents[j].LogicalOffset
	})
	device := &Device{
		manifest:                   manifest,
		options:                    options,
		sourcePageCache:            sourcePageCache,
		sourcePageCacheStatsBase:   sourcePageCacheStatsBase,
		localDirs:                  localDirs,
		sources:                    sources,
		allowed:                    allowed,
		client:                     &clientCopy,
		cache:                      make(map[extentContentKey]*list.Element),
		inflight:                   make(map[extentContentKey]*flight),
		fetchSlots:                 make(chan struct{}, options.MaxConcurrentFetches),
		readSlots:                  make(chan struct{}, options.MaxConcurrentReads),
		deflated:                   make(map[string]*indexeddeflate.ReaderAt),
		deflateCacheBytesPerSource: deflateCacheBytesPerSource,
		transformed:                make(map[string]contextReaderAt),
		udifs:                      make(map[string]*udif.ReaderAt),
		unmappedLog:                unmappedLog,
	}
	for _, source := range sources {
		if source.Deflate == nil && source.Stored == nil && source.UDIF == nil {
			continue
		}
		if (source.Deflate == nil) == (source.Stored == nil) {
			if unmappedLog != nil {
				_ = unmappedLog.Close()
			}
			return nil, ErrInvalidManifest
		}
		var deflateReader *indexeddeflate.ReaderAt
		var transformed contextReaderAt
		var err error
		if source.Deflate != nil {
			deflateReader, err = device.openDeflatedSource(source)
			transformed = deflateReader
		} else {
			stored := source.Stored
			rangeReader, openErr := device.OpenHTTPSourceReaderAt(source.ID, stored.RangePageBytes, stored.RangeCacheBytes)
			if openErr != nil {
				err = openErr
			} else {
				transformed = &memberReaderAt{source: rangeReader, start: stored.DataOffset, size: stored.SizeBytes}
			}
		}
		if err != nil {
			if unmappedLog != nil {
				_ = unmappedLog.Close()
			}
			return nil, err
		}
		if deflateReader != nil {
			device.deflated[source.ID] = deflateReader
		}
		if source.UDIF != nil {
			view := source.UDIF
			udifSource, ok := transformed.(udif.Source)
			if !ok {
				err = errors.New("source member reader has no bounded length")
			}
			var udifReader *udif.ReaderAt
			if err == nil {
				udifReader, err = udif.OpenWithCache(udifSource, view.Partition, view.CacheBytes)
			}
			if err == nil && udifReader.Len() != view.SizeBytes {
				err = fmt.Errorf("UDIF view has %d bytes, manifest pins %d", udifReader.Len(), view.SizeBytes)
			}
			if err != nil {
				if unmappedLog != nil {
					_ = unmappedLog.Close()
				}
				return nil, fmt.Errorf("range-backed disk: open UDIF view for source %q: %w", source.ID, err)
			}
			device.udifs[source.ID] = udifReader
			transformed = udifReader
		}
		device.transformed[source.ID] = transformed
	}
	return device, nil
}

// LoadManifest opens a private, strict JSON source map and validates every
// referenced local range before returning the block device. Local extents are
// resolved relative to the manifest directory.
func LoadManifest(path string, options Options) (*Device, error) {
	manifest, err := readManifest(path)
	if err != nil {
		return nil, err
	}
	if options.LocalDir == "" {
		options.LocalDir = filepath.Dir(path)
	}
	return New(manifest, options)
}

// InspectManifest validates a private source map and its local extent paths,
// then returns its pinned identity without opening a long-lived block device.
func InspectManifest(path string, options Options) (Manifest, error) {
	manifest, err := readManifest(path)
	if err != nil {
		return Manifest{}, err
	}
	if options.LocalDir == "" {
		options.LocalDir = filepath.Dir(path)
	}
	device, err := New(manifest, options)
	if err != nil {
		return Manifest{}, err
	}
	if err := device.Close(); err != nil {
		return Manifest{}, fmt.Errorf("range-backed disk: close inspected source map: %w", err)
	}
	return manifest, nil
}

func readManifest(path string) (Manifest, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return Manifest{}, ErrInvalidManifest
	}
	before, err := os.Lstat(path)
	if err != nil || before.Mode()&os.ModeSymlink != 0 || !before.Mode().IsRegular() || before.Mode().Perm()&0o077 != 0 || before.Size() <= 0 || before.Size() > maxManifestFileBytes {
		return Manifest{}, ErrInvalidManifest
	}
	file, err := os.Open(path)
	if err != nil {
		return Manifest{}, fmt.Errorf("range-backed disk: open source map: %w", err)
	}
	opened, err := file.Stat()
	if err != nil || !os.SameFile(before, opened) || opened.Size() != before.Size() {
		_ = file.Close()
		return Manifest{}, ErrInvalidManifest
	}
	var manifestReader io.Reader = file
	var compressedReader *zstd.Decoder
	if strings.HasSuffix(path, ".zst") {
		compressedReader, err = zstd.NewReader(file, zstd.WithDecoderMaxMemory(maxManifestFileBytes))
		if err != nil {
			_ = file.Close()
			return Manifest{}, fmt.Errorf("range-backed disk: open compressed source map: %w", err)
		}
		manifestReader = compressedReader
	}
	limited := &io.LimitedReader{R: manifestReader, N: maxManifestFileBytes + 1}
	decoder := json.NewDecoder(limited)
	decoder.DisallowUnknownFields()
	var manifest Manifest
	if err := decoder.Decode(&manifest); err != nil {
		if compressedReader != nil {
			compressedReader.Close()
		}
		_ = file.Close()
		return Manifest{}, fmt.Errorf("range-backed disk: decode source map: %w", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		if compressedReader != nil {
			compressedReader.Close()
		}
		_ = file.Close()
		return Manifest{}, errors.New("range-backed disk: source map has trailing JSON data")
	}
	if limited.N == 0 {
		if compressedReader != nil {
			compressedReader.Close()
		}
		_ = file.Close()
		return Manifest{}, errors.New("range-backed disk: source map exceeds the decompressed size limit")
	}
	if compressedReader != nil {
		compressedReader.Close()
	}
	if err := file.Close(); err != nil {
		return Manifest{}, fmt.Errorf("range-backed disk: close source map: %w", err)
	}
	return manifest, nil
}

func validateManifest(manifest Manifest, options Options) error {
	if manifest.SchemaVersion != manifestVersion || manifest.SizeBytes == 0 || manifest.SizeBytes > math.MaxInt64 ||
		manifest.BlockBytes < 512 || manifest.BlockBytes > 1<<20 || manifest.BlockBytes&(manifest.BlockBytes-1) != 0 ||
		manifest.SizeBytes%manifest.BlockBytes != 0 ||
		len(manifest.Extents) == 0 {
		return ErrInvalidManifest
	}
	localDirs, err := resolveLocalRoots(manifest, options)
	if err != nil {
		return err
	}
	for _, digest := range []string{manifest.SourceRootSHA256, manifest.AccessProfileSHA256} {
		if digest != "" {
			if _, err := decodeDigest(digest); err != nil {
				return ErrInvalidManifest
			}
		}
	}
	if options.UnmappedLogPath != "" {
		if !filepath.IsAbs(options.UnmappedLogPath) || filepath.Clean(options.UnmappedLogPath) != options.UnmappedLogPath {
			return ErrInvalidManifest
		}
		parent, err := os.Lstat(filepath.Dir(options.UnmappedLogPath))
		if err != nil || !parent.IsDir() || parent.Mode()&os.ModeSymlink != 0 || parent.Mode().Perm()&0o077 != 0 {
			return ErrInvalidManifest
		}
		if _, err := os.Lstat(options.UnmappedLogPath); err == nil || !errors.Is(err, os.ErrNotExist) {
			return ErrInvalidManifest
		}
	}
	allowed := make(map[string]struct{}, len(manifest.AllowedHosts))
	for _, host := range manifest.AllowedHosts {
		if host == "" || strings.TrimSpace(host) != host || strings.ContainsAny(host, "/?#@\\") || strings.ToLower(host) != host {
			return ErrInvalidManifest
		}
		if _, exists := allowed[host]; exists {
			return ErrInvalidManifest
		}
		allowed[host] = struct{}{}
	}
	sources := make(map[string]Source, len(manifest.Sources))
	for _, source := range manifest.Sources {
		if source.ID == "" || strings.TrimSpace(source.ID) != source.ID || source.SizeBytes == 0 || source.SizeBytes > math.MaxInt64 {
			return ErrInvalidManifest
		}
		if _, exists := sources[source.ID]; exists {
			return ErrInvalidManifest
		}
		parsed, err := url.Parse(source.URL)
		if err != nil || !allowedURL(parsed, allowed) || parsed.User != nil || parsed.Fragment != "" {
			return ErrInvalidManifest
		}
		if source.ETag != "" && (strings.HasPrefix(source.ETag, "W/") || len(source.ETag) < 2 || source.ETag[0] != '"' || source.ETag[len(source.ETag)-1] != '"') {
			return ErrInvalidManifest
		}
		if source.UDIF != nil && ((source.Deflate == nil) == (source.Stored == nil) || source.UDIF.SizeBytes == 0 || source.UDIF.SizeBytes > math.MaxInt64 ||
			strings.TrimSpace(source.UDIF.Partition) != source.UDIF.Partition || source.UDIF.CacheBytes > 1<<30) {
			return ErrInvalidManifest
		}
		if source.Stored != nil {
			member := source.Stored
			if source.ETag == "" || strings.TrimSpace(member.Name) != member.Name || member.Name == "" || member.SizeBytes == 0 ||
				member.DataOffset > source.SizeBytes || member.SizeBytes > source.SizeBytes-member.DataOffset || member.SizeBytes > math.MaxInt64 {
				return ErrInvalidManifest
			}
			pageBytes := member.RangePageBytes
			if pageBytes == 0 {
				pageBytes = defaultSourcePageBytes
			}
			rangeCacheBytes := member.RangeCacheBytes
			if rangeCacheBytes == 0 {
				rangeCacheBytes = defaultSourceCacheBytes
			}
			if pageBytes > maxExtentBytes || pageBytes%manifest.BlockBytes != 0 || rangeCacheBytes < pageBytes || rangeCacheBytes > maxSourceCacheBytes {
				return ErrInvalidManifest
			}
		}
		if source.Deflate != nil {
			member := source.Deflate
			if source.ETag == "" || strings.TrimSpace(member.Name) != member.Name || member.Name == "" ||
				member.CompressedSize == 0 || member.UncompressedSize == 0 || member.DataOffset > source.SizeBytes ||
				member.CompressedSize > source.SizeBytes-member.DataOffset || member.CompressedSize > math.MaxInt64 ||
				member.UncompressedSize > math.MaxInt64 || !validLocalName(member.IndexPath) {
				return ErrInvalidManifest
			}
			if _, err := decodeDigest(member.IndexSHA256); err != nil {
				return ErrInvalidManifest
			}
			if _, exists := localDirs[member.IndexRootID]; !exists {
				return ErrInvalidManifest
			}
			indexInfo, err := inspectLocalExtent(localDirs[member.IndexRootID], member.IndexPath)
			if err != nil || indexInfo.Size() <= 0 || indexInfo.Size() > indexeddeflate.MaxIndexBytes || indexInfo.Mode().Perm()&0o077 != 0 {
				return ErrInvalidManifest
			}
			pageBytes := member.RangePageBytes
			if pageBytes == 0 {
				pageBytes = defaultSourcePageBytes
			}
			rangeCacheBytes := member.RangeCacheBytes
			if rangeCacheBytes == 0 {
				rangeCacheBytes = defaultSourceCacheBytes
			}
			decodedCacheBytes := member.DecodedCacheBytes
			if decodedCacheBytes == 0 {
				decodedCacheBytes = indexeddeflate.DefaultCacheBytes
			}
			if pageBytes > maxExtentBytes || pageBytes%manifest.BlockBytes != 0 || rangeCacheBytes < pageBytes ||
				rangeCacheBytes > maxSourceCacheBytes || decodedCacheBytes > indexeddeflate.MaxCacheBytes {
				return ErrInvalidManifest
			}
		}
		sources[source.ID] = source
	}
	localNeeded := false
	var largestExtent uint64
	extents := append([]Extent(nil), manifest.Extents...)
	sort.Slice(extents, func(i, j int) bool { return extents[i].LogicalOffset < extents[j].LogicalOffset })
	var previousEnd uint64
	for i, extent := range extents {
		if extent.Length == 0 || extent.LogicalOffset%manifest.BlockBytes != 0 || extent.Length%manifest.BlockBytes != 0 ||
			extent.LogicalOffset > manifest.SizeBytes || extent.Length > manifest.SizeBytes-extent.LogicalOffset {
			return ErrInvalidManifest
		}
		if i != 0 && extent.LogicalOffset < previousEnd {
			return ErrInvalidManifest
		}
		previousEnd = extent.LogicalOffset + extent.Length
		kinds := 0
		if extent.SourceID != "" {
			kinds++
		}
		if extent.LocalPath != "" {
			kinds++
		}
		if extent.Zero {
			kinds++
		}
		if kinds != 1 {
			return ErrInvalidManifest
		}
		if extent.Zero {
			if extent.SHA256 != "" || extent.SourceOffset != 0 || extent.LocalOffset != 0 || extent.LocalRootID != "" ||
				extent.LocalCompressionFormat != "" || extent.LocalCompressedOffset != 0 || extent.LocalCompressedLength != 0 {
				return ErrInvalidManifest
			}
			continue
		}
		if _, err := decodeDigest(extent.SHA256); err != nil {
			return ErrInvalidManifest
		}
		if extent.Length > largestExtent {
			largestExtent = extent.Length
		}
		if extent.SourceID != "" {
			source, exists := sources[extent.SourceID]
			sourceSize := source.SizeBytes
			if exists && source.UDIF != nil {
				sourceSize = source.UDIF.SizeBytes
			} else if exists && source.Deflate != nil {
				sourceSize = source.Deflate.UncompressedSize
			} else if exists && source.Stored != nil {
				sourceSize = source.Stored.SizeBytes
			}
			if !exists || extent.LocalRootID != "" || extent.LocalPath != "" || extent.LocalOffset != 0 ||
				extent.LocalCompressionFormat != "" || extent.LocalCompressedOffset != 0 || extent.LocalCompressedLength != 0 ||
				extent.SourceOffset > sourceSize || extent.Length > sourceSize-extent.SourceOffset {
				return ErrInvalidManifest
			}
		} else {
			localNeeded = true
			if extent.SourceOffset != 0 || !validLocalName(extent.LocalPath) {
				return ErrInvalidManifest
			}
			switch extent.LocalCompressionFormat {
			case "":
				if extent.LocalOffset%manifest.BlockBytes != 0 || extent.LocalCompressedOffset != 0 || extent.LocalCompressedLength != 0 {
					return ErrInvalidManifest
				}
			case "zstd":
				if extent.LocalOffset != 0 || extent.LocalCompressedLength == 0 || extent.LocalCompressedLength > maxLocalCompressedExtentBytes ||
					extent.LocalCompressedOffset > math.MaxInt64 || extent.LocalCompressedLength > math.MaxInt64-extent.LocalCompressedOffset {
					return ErrInvalidManifest
				}
			default:
				return ErrInvalidManifest
			}
			if _, exists := localDirs[extent.LocalRootID]; !exists {
				return ErrInvalidManifest
			}
		}
	}
	if largestExtent > options.CacheBytes || largestExtent > maxExtentBytes {
		return ErrInvalidManifest
	}
	if localNeeded {
		for _, extent := range extents {
			if extent.LocalPath == "" {
				continue
			}
			localDir := localDirs[extent.LocalRootID]
			info, err := inspectLocalExtent(localDir, extent.LocalPath)
			if err != nil || info.Size() < 0 ||
				(extent.LocalCompressionFormat == "" && (extent.LocalOffset > uint64(info.Size()) || extent.Length > uint64(info.Size())-extent.LocalOffset)) ||
				(extent.LocalCompressionFormat == "zstd" && (extent.LocalCompressedOffset > uint64(info.Size()) || extent.LocalCompressedLength > uint64(info.Size())-extent.LocalCompressedOffset)) {
				return ErrInvalidManifest
			}
		}
	}
	return nil
}

func resolveLocalRoots(manifest Manifest, options Options) (map[string]string, error) {
	if len(manifest.LocalRoots) > 64 {
		return nil, ErrInvalidManifest
	}
	roots := make(map[string]string, len(manifest.LocalRoots)+1)
	if options.LocalDir != "" {
		if !filepath.IsAbs(options.LocalDir) || filepath.Clean(options.LocalDir) != options.LocalDir {
			return nil, ErrInvalidManifest
		}
		info, err := os.Lstat(options.LocalDir)
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o077 != 0 {
			return nil, ErrInvalidManifest
		}
		roots[""] = options.LocalDir
	}
	for _, root := range manifest.LocalRoots {
		if !validLocalRootID(root.ID) || !filepath.IsAbs(root.Path) || filepath.Clean(root.Path) != root.Path {
			return nil, ErrInvalidManifest
		}
		if _, exists := roots[root.ID]; exists {
			return nil, ErrInvalidManifest
		}
		info, err := os.Lstat(root.Path)
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o077 != 0 {
			return nil, ErrInvalidManifest
		}
		roots[root.ID] = root.Path
	}
	return roots, nil
}

func validLocalRootID(id string) bool {
	if id == "" || len(id) > 64 {
		return false
	}
	for _, r := range id {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' && r != '_' {
			return false
		}
	}
	return true
}

func inspectLocalExtent(localDir, name string) (os.FileInfo, error) {
	current := localDir
	parts := strings.Split(name, "/")
	for index, part := range parts {
		current = filepath.Join(current, part)
		info, err := os.Lstat(current)
		if err != nil || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o077 != 0 {
			return nil, ErrInvalidManifest
		}
		if index == len(parts)-1 {
			if !info.Mode().IsRegular() {
				return nil, ErrInvalidManifest
			}
			return info, nil
		}
		if !info.IsDir() {
			return nil, ErrInvalidManifest
		}
	}
	return nil, ErrInvalidManifest
}

func validLocalName(name string) bool {
	if name == "" || strings.ContainsRune(name, '\\') || strings.HasPrefix(name, "/") || filepath.IsAbs(name) || filepath.Clean(name) != name {
		return false
	}
	for _, component := range strings.Split(name, "/") {
		if component == "" || component == "." || component == ".." {
			return false
		}
	}
	return true
}

func allowedURL(parsed *url.URL, allowed map[string]struct{}) bool {
	if parsed == nil || parsed.Host == "" || parsed.User != nil || parsed.Fragment != "" {
		return false
	}
	host := strings.ToLower(parsed.Host)
	if _, ok := allowed[host]; !ok {
		return false
	}
	if parsed.Scheme == "https" {
		return true
	}
	if parsed.Scheme != "http" {
		return false
	}
	hostname := parsed.Hostname()
	if strings.EqualFold(hostname, "localhost") {
		return true
	}
	ip := net.ParseIP(hostname)
	return ip != nil && ip.IsLoopback()
}

func decodeDigest(value string) ([sha256.Size]byte, error) {
	var result [sha256.Size]byte
	if len(value) != hex.EncodedLen(len(result)) {
		return result, errors.New("invalid sha256 digest")
	}
	_, err := hex.Decode(result[:], []byte(value))
	return result, err
}

// Size returns the complete logical guest disk size.
func (d *Device) Size() uint64 { return d.manifest.SizeBytes }

// SourceRootSHA256 returns the pinned identity of the source root represented
// by this device's manifest.
func (d *Device) SourceRootSHA256() string {
	if d == nil {
		return ""
	}
	return d.manifest.SourceRootSHA256
}

// ReadOnly lets the striped NBD server advertise this export as read-only.
func (d *Device) ReadOnly() bool { return true }

// Close syncs and closes the optional private unmapped-range diagnostic log.
func (d *Device) Close() error {
	if d == nil || d.unmappedLog == nil {
		return nil
	}
	d.unmappedMu.Lock()
	defer d.unmappedMu.Unlock()
	if d.unmappedLog == nil {
		return nil
	}
	err := errors.Join(d.unmappedLog.Sync(), d.unmappedLog.Close())
	d.unmappedLog = nil
	return err
}

func (d *Device) recordUnmapped(offset, length uint64) {
	d.unmappedMu.Lock()
	defer d.unmappedMu.Unlock()
	if d.unmappedLog == nil || d.unmappedCount >= 256 {
		return
	}
	d.unmappedCount++
	if _, err := fmt.Fprintf(d.unmappedLog, "{\"offset_bytes\":%d,\"length_bytes\":%d}\n", offset, length); err != nil {
		return
	}
	_ = d.unmappedLog.Sync()
}

// WriteAt rejects writes. Writable guest changes belong in the QCOW2 overlay
// layered above this immutable range-backed export.
func (d *Device) WriteAt([]byte, int64) (int, error) { return 0, ErrReadOnly }

// TrimAt rejects discard against an immutable source image.
func (d *Device) TrimAt(uint64, uint64) error { return ErrReadOnly }

// Sync is a no-op for the immutable source export.
func (d *Device) Sync() error { return nil }

// ReadAt implements io.ReaderAt with a bounded request timeout.
func (d *Device) ReadAt(buffer []byte, offset int64) (int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), d.options.RequestTimeout)
	defer cancel()
	return d.ReadAtContext(ctx, buffer, offset)
}

// ReadAtContext reads guest bytes from verified ranges or explicit zero
// extents. Repeated backing ranges with matching digests share one cache entry.
func (d *Device) ReadAtContext(ctx context.Context, buffer []byte, offset int64) (int, error) {
	if ctx == nil || offset < 0 {
		return 0, ErrOutOfBounds
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	d.readRequests.Add(1)
	if len(buffer) == 0 {
		if uint64(offset) > d.manifest.SizeBytes {
			return 0, ErrOutOfBounds
		}
		return 0, nil
	}
	if uint64(offset) >= d.manifest.SizeBytes {
		return 0, ErrOutOfBounds
	}
	select {
	case d.readSlots <- struct{}{}:
		defer func() { <-d.readSlots }()
	case <-ctx.Done():
		return 0, ctx.Err()
	}
	wanted := len(buffer)
	if uint64(wanted) > d.manifest.SizeBytes-uint64(offset) {
		wanted = int(d.manifest.SizeBytes - uint64(offset))
	}
	read := 0
	for read < wanted {
		logical := uint64(offset) + uint64(read)
		index := d.findExtent(logical)
		if index < 0 {
			d.recordUnmapped(logical, uint64(wanted-read))
			return read, fmt.Errorf("%w at byte %d", ErrUnmapped, logical)
		}
		extent := d.manifest.Extents[index]
		within := logical - extent.LogicalOffset
		count := wanted - read
		if uint64(count) > extent.Length-within {
			count = int(extent.Length - within)
		}
		if extent.Zero {
			clear(buffer[read : read+count])
			read += count
			continue
		}
		data, err := d.extentData(ctx, index)
		if err != nil {
			return read, err
		}
		copy(buffer[read:read+count], data[within:within+uint64(count)])
		read += count
	}
	d.readBytes.Add(uint64(read))
	if wanted < len(buffer) {
		return read, io.EOF
	}
	return read, nil
}

func (d *Device) findExtent(offset uint64) int {
	index := sort.Search(len(d.manifest.Extents), func(i int) bool {
		return d.manifest.Extents[i].LogicalOffset+d.manifest.Extents[i].Length > offset
	})
	if index == len(d.manifest.Extents) || d.manifest.Extents[index].LogicalOffset > offset {
		return -1
	}
	return index
}

func (d *Device) extentData(ctx context.Context, index int) ([]byte, error) {
	extent := d.manifest.Extents[index]
	digest, err := decodeDigest(extent.SHA256)
	if err != nil {
		return nil, ErrInvalidManifest
	}
	key := extentContentKey{
		sourceID: extent.SourceID, sourceOffset: extent.SourceOffset,
		localRootID: extent.LocalRootID, localPath: extent.LocalPath, localOffset: extent.LocalOffset,
		localFormat: extent.LocalCompressionFormat, localZipOffset: extent.LocalCompressedOffset,
		localZipBytes: extent.LocalCompressedLength,
		length:        extent.Length, digest: digest,
	}
	d.mu.Lock()
	if item := d.cache[key]; item != nil {
		d.lru.MoveToFront(item)
		data := item.Value.(*cacheItem).data
		d.cacheHits.Add(1)
		d.mu.Unlock()
		return data, nil
	}
	if pending := d.inflight[key]; pending != nil {
		d.mu.Unlock()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-pending.done:
			return pending.data, pending.err
		}
	}
	pending := &flight{done: make(chan struct{})}
	d.inflight[key] = pending
	d.cacheMisses.Add(1)
	d.mu.Unlock()

	var data []byte
	select {
	case d.fetchSlots <- struct{}{}:
		data, err = d.loadExtent(ctx, extent)
		<-d.fetchSlots
	case <-ctx.Done():
		err = ctx.Err()
	}

	d.mu.Lock()
	delete(d.inflight, key)
	if err == nil {
		pending.data = data
		d.evictFor(uint64(len(data)))
		item := d.lru.PushFront(&cacheItem{key: key, data: data})
		d.cache[key] = item
		d.used += uint64(len(data))
	}
	pending.err = err
	close(pending.done)
	d.mu.Unlock()
	return data, err
}

func (d *Device) evictFor(incoming uint64) {
	for d.used+incoming > d.options.CacheBytes {
		oldest := d.lru.Back()
		if oldest == nil {
			return
		}
		item := oldest.Value.(*cacheItem)
		delete(d.cache, item.key)
		d.used -= uint64(len(item.data))
		d.lru.Remove(oldest)
	}
}

func (d *Device) loadExtent(ctx context.Context, extent Extent) ([]byte, error) {
	if extent.Length > uint64(math.MaxInt) {
		return nil, ErrInvalidManifest
	}
	data := make([]byte, int(extent.Length))
	if extent.SourceID != "" {
		if reader := d.transformed[extent.SourceID]; reader != nil {
			read, readErr := reader.ReadAtContext(ctx, data, int64(extent.SourceOffset))
			if readErr != nil && !(errors.Is(readErr, io.EOF) && read == len(data)) {
				return nil, fmt.Errorf("range-backed disk: read indexed source: %w", readErr)
			}
			if read != len(data) {
				return nil, io.ErrUnexpectedEOF
			}
		} else {
			if d.sources[extent.SourceID].Deflate != nil || d.sources[extent.SourceID].Stored != nil || d.sources[extent.SourceID].UDIF != nil {
				return nil, ErrInvalidManifest
			}
			if err := d.fetchRange(ctx, d.sources[extent.SourceID], extent, data); err != nil {
				return nil, err
			}
		}
	} else {
		localDir, exists := d.localDirs[extent.LocalRootID]
		if !exists {
			return nil, ErrInvalidManifest
		}
		path := filepath.Join(localDir, filepath.FromSlash(extent.LocalPath))
		file, err := os.Open(path)
		if err != nil {
			return nil, fmt.Errorf("range-backed disk: open local extent: %w", err)
		}
		opened, statErr := file.Stat()
		pathInfo, pathErr := inspectLocalExtent(localDir, extent.LocalPath)
		if statErr != nil || pathErr != nil || !os.SameFile(opened, pathInfo) || !opened.Mode().IsRegular() || opened.Mode().Perm()&0o077 != 0 {
			_ = file.Close()
			return nil, errors.New("range-backed disk: local extent changed after manifest validation")
		}
		if extent.LocalCompressionFormat == "zstd" {
			compressed := make([]byte, int(extent.LocalCompressedLength))
			read, readErr := file.ReadAt(compressed, int64(extent.LocalCompressedOffset))
			closeErr := file.Close()
			if readErr != nil && !(errors.Is(readErr, io.EOF) && read == len(compressed)) {
				return nil, errors.Join(fmt.Errorf("range-backed disk: read compressed local extent: %w", readErr), closeErr)
			}
			if read != len(compressed) {
				return nil, errors.Join(io.ErrUnexpectedEOF, closeErr)
			}
			if closeErr != nil {
				return nil, fmt.Errorf("range-backed disk: close compressed local extent: %w", closeErr)
			}
			decoder, decodeErr := zstd.NewReader(nil, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxMemory(maxExtentBytes), zstd.WithDecodeAllCapLimit(true))
			if decodeErr != nil {
				return nil, fmt.Errorf("range-backed disk: create zstd decoder: %w", decodeErr)
			}
			decoded, decodeErr := decoder.DecodeAll(compressed, make([]byte, 0, len(data)))
			decoder.Close()
			if decodeErr != nil {
				return nil, fmt.Errorf("range-backed disk: decode compressed local extent: %w", decodeErr)
			}
			if len(decoded) != len(data) {
				return nil, errors.New("range-backed disk: decoded local extent length differs from its manifest")
			}
			copy(data, decoded)
			d.localCompressionFrames.Add(1)
			d.localCompressedBytesRead.Add(uint64(len(compressed)))
		} else {
			read, readErr := file.ReadAt(data, int64(extent.LocalOffset))
			closeErr := file.Close()
			if readErr != nil && !(errors.Is(readErr, io.EOF) && read == len(data)) {
				return nil, errors.Join(fmt.Errorf("range-backed disk: read local extent: %w", readErr), closeErr)
			}
			if read != len(data) {
				return nil, errors.Join(io.ErrUnexpectedEOF, closeErr)
			}
			if closeErr != nil {
				return nil, fmt.Errorf("range-backed disk: close local extent: %w", closeErr)
			}
		}
	}
	d.extentBytesLoaded.Add(extent.Length)
	want, _ := decodeDigest(extent.SHA256)
	got := sha256.Sum256(data)
	if got != want {
		return nil, errors.New("range-backed disk: extent SHA-256 mismatch")
	}
	d.extentBytesVerified.Add(extent.Length)
	return data, nil
}

func (d *Device) fetchRange(ctx context.Context, source Source, extent Extent, destination []byte) error {
	end := extent.SourceOffset + extent.Length - 1
	requestContext, cancel := context.WithTimeout(ctx, d.options.RequestTimeout)
	defer cancel()
	var lastErr error
	for attempt := 0; attempt <= d.options.Retries; attempt++ {
		if err := requestContext.Err(); err != nil {
			return err
		}
		attemptContext, cancelAttempt := context.WithTimeout(requestContext, d.options.RangeAttemptTimeout)
		request, err := http.NewRequestWithContext(attemptContext, http.MethodGet, source.URL, nil)
		if err != nil {
			cancelAttempt()
			return errors.New("range-backed disk: build source range request")
		}
		request.Header.Set("Range", fmt.Sprintf("bytes=%d-%d", extent.SourceOffset, end))
		request.Header.Set("Accept-Encoding", "identity")
		request.Header.Set("User-Agent", "macemu-range-disk/1")
		if source.ETag != "" {
			request.Header.Set("If-Match", source.ETag)
		}
		d.rangeRequests.Add(1)
		response, err := d.client.Do(request)
		if err != nil {
			cancelAttempt()
			lastErr = err
			if !retryableTransportError(err) || attempt == d.options.Retries {
				break
			}
			if err := retryWait(requestContext, attempt); err != nil {
				return err
			}
			continue
		}
		if response.StatusCode != http.StatusPartialContent {
			status := response.StatusCode
			_ = response.Body.Close()
			cancelAttempt()
			lastErr = fmt.Errorf("range-backed disk: source returned HTTP %d for a byte range", status)
			if !retryableStatus(status) || attempt == d.options.Retries {
				break
			}
			if err := retryWait(requestContext, attempt); err != nil {
				return err
			}
			continue
		}
		if response.Request == nil || !allowedURL(response.Request.URL, d.allowed) {
			_ = response.Body.Close()
			cancelAttempt()
			return errors.New("range-backed disk: final response violates source host policy")
		}
		if !validContentRange(response.Header.Get("Content-Range"), extent.SourceOffset, end, source.SizeBytes) ||
			(response.ContentLength >= 0 && uint64(response.ContentLength) != extent.Length) ||
			(source.ETag != "" && response.Header.Get("ETag") != source.ETag) ||
			!identityEncoding(response.Header.Get("Content-Encoding")) {
			_ = response.Body.Close()
			cancelAttempt()
			return errors.New("range-backed disk: source range metadata failed validation")
		}
		read, readErr := io.ReadFull(io.LimitReader(response.Body, int64(extent.Length)+1), destination)
		var extra [1]byte
		extraRead, extraErr := response.Body.Read(extra[:])
		closeErr := response.Body.Close()
		cancelAttempt()
		d.rangeBytes.Add(uint64(read + extraRead))
		if readErr != nil || read != len(destination) || extraRead != 0 || (extraErr != nil && !errors.Is(extraErr, io.EOF)) {
			lastErr = errors.Join(errors.New("range-backed disk: source returned a truncated or oversized range"), readErr, closeErr)
			if attempt == d.options.Retries {
				break
			}
			if err := retryWait(requestContext, attempt); err != nil {
				return err
			}
			continue
		}
		if closeErr != nil {
			return fmt.Errorf("range-backed disk: close source response: %w", closeErr)
		}
		return nil
	}
	if requestContext.Err() != nil {
		return requestContext.Err()
	}
	return errors.Join(errors.New("range-backed disk: source range request failed"), lastErr)
}

func validContentRange(value string, start, end, size uint64) bool {
	if value == "" {
		return false
	}
	var actualStart, actualEnd, actualSize uint64
	if _, err := fmt.Sscanf(value, "bytes %d-%d/%d", &actualStart, &actualEnd, &actualSize); err != nil {
		return false
	}
	return value == fmt.Sprintf("bytes %d-%d/%d", actualStart, actualEnd, actualSize) && actualStart == start && actualEnd == end && actualSize == size
}

func identityEncoding(value string) bool {
	return value == "" || strings.EqualFold(strings.TrimSpace(value), "identity")
}

func retryableStatus(status int) bool {
	return status == http.StatusRequestTimeout || status == http.StatusTooManyRequests || status >= 500
}

func retryableTransportError(err error) bool {
	if err == nil {
		return false
	}
	var urlError *url.Error
	if errors.As(err, &urlError) && urlError.Err != nil {
		err = urlError.Err
	}
	var netError net.Error
	return errors.As(err, &netError) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
}

func retryWait(ctx context.Context, attempt int) error {
	delay := 100 * time.Millisecond * time.Duration(1<<min(attempt, 4))
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// SnapshotStats returns cumulative I/O counters and current LRU occupancy.
func (d *Device) SnapshotStats() Stats {
	d.mu.Lock()
	cacheBytes := d.used
	sourceReaders := append([]*HTTPSourceReaderAt(nil), d.sourceReaders...)
	d.mu.Unlock()
	stats := Stats{
		ReadRequests:             d.readRequests.Load(),
		ReadBytes:                d.readBytes.Load(),
		CacheHits:                d.cacheHits.Load(),
		CacheMisses:              d.cacheMisses.Load(),
		RangeRequests:            d.rangeRequests.Load(),
		RangeBytes:               d.rangeBytes.Load(),
		CacheBytes:               cacheBytes,
		ExtentBytesLoaded:        d.extentBytesLoaded.Load(),
		ExtentBytesVerified:      d.extentBytesVerified.Load(),
		LocalCompressionFrames:   d.localCompressionFrames.Load(),
		LocalCompressedBytesRead: d.localCompressedBytesRead.Load(),
		DeflateCacheBudgetBytes:  d.options.DeflateCacheBudgetBytes,
		ActiveFetches:            len(d.fetchSlots),
		ActiveReads:              len(d.readSlots),
	}
	for _, reader := range sourceReaders {
		sourceStats := reader.SnapshotStats()
		stats.SourcePageCacheHits += sourceStats.CacheHits
		stats.SourcePageCacheMisses += sourceStats.CacheMisses
		stats.SourcePageCoalescedReads += sourceStats.CoalescedReads
		stats.SourcePageCacheBytes += sourceStats.CacheBytes
	}
	persistentStats := d.sourcePageCache.snapshot().since(d.sourcePageCacheStatsBase)
	stats.PersistentPageCacheHits = persistentStats.Hits
	stats.PersistentPageCacheMisses = persistentStats.Misses
	stats.PersistentPageCacheWrites = persistentStats.Writes
	stats.PersistentPageCacheEvictions = persistentStats.Evictions
	stats.PersistentPageCacheCorruptions = persistentStats.Corruptions
	stats.PersistentPageCacheWriteErrors = persistentStats.WriteErrors
	stats.PersistentPageCacheBytes = persistentStats.Bytes
	stats.PersistentPageCacheMaxBytes = persistentStats.MaxBytes
	for _, reader := range d.deflated {
		decodeStats := reader.SnapshotStats()
		stats.DeflateCacheHits += decodeStats.CacheHits
		stats.DeflateCacheMisses += decodeStats.CacheMisses
		stats.DeflateCoalescedReads += decodeStats.CoalescedReads
		stats.DeflateDecodedRegions += decodeStats.DecodedRegions
		stats.DeflateDecodedBytes += decodeStats.DecodedBytes
		stats.DeflateRegionLoadNanos += decodeStats.RegionLoadNanos
		stats.DeflateCacheBytes += decodeStats.CacheBytes
	}
	for _, reader := range d.udifs {
		decodeStats := reader.SnapshotStats()
		stats.UDIFCacheHits += decodeStats.CacheHits
		stats.UDIFCacheMisses += decodeStats.CacheMisses
		stats.UDIFDecodedChunks += decodeStats.Decoded
		stats.UDIFCacheBytes += decodeStats.CacheBytes
	}
	return stats
}
