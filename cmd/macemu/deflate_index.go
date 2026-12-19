package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/zxcv859500/macemu/internal/indexeddeflate"
	"github.com/zxcv859500/macemu/internal/rangebacked"
	"github.com/zxcv859500/macemu/internal/udif"
)

type deflateIndexResult struct {
	SchemaVersion            int    `json:"schema_version"`
	Operation                string `json:"operation"`
	OperationStatus          string `json:"operation_status"`
	Member                   string `json:"member"`
	DataOffset               uint64 `json:"data_offset"`
	CompressedSize           uint64 `json:"compressed_size"`
	UncompressedSize         uint64 `json:"uncompressed_size"`
	CRC32                    string `json:"crc32"`
	StrideBytes              uint64 `json:"stride_bytes"`
	CheckpointCount          int    `json:"checkpoint_count"`
	IndexBytes               int64  `json:"index_bytes"`
	IndexSHA256              string `json:"index_sha256"`
	IndexPath                string `json:"index_path"`
	RangeRequests            uint64 `json:"range_requests"`
	RangeBytes               uint64 `json:"range_bytes"`
	SourcePageCacheHits      uint64 `json:"source_page_cache_hits"`
	SourcePageCacheMisses    uint64 `json:"source_page_cache_misses"`
	SourcePageCoalescedReads uint64 `json:"source_page_coalesced_reads"`
	SourcePageCacheBytes     uint64 `json:"source_page_cache_bytes"`
	ElapsedMilliseconds      int64  `json:"elapsed_milliseconds"`
	Error                    string `json:"error,omitempty"`
}

type deflateReadResult struct {
	SchemaVersion            int    `json:"schema_version"`
	Operation                string `json:"operation"`
	OperationStatus          string `json:"operation_status"`
	Member                   string `json:"member"`
	Offset                   uint64 `json:"offset"`
	Length                   int    `json:"length"`
	ReadSHA256               string `json:"read_sha256"`
	IndexSHA256              string `json:"index_sha256"`
	IndexStrideBytes         uint64 `json:"index_stride_bytes"`
	CheckpointCount          int    `json:"checkpoint_count"`
	RangeRequests            uint64 `json:"range_requests"`
	RangeBytes               uint64 `json:"range_bytes"`
	RepeatCount              int    `json:"repeat_count"`
	SourcePageCacheHits      uint64 `json:"source_page_cache_hits"`
	SourcePageCacheMisses    uint64 `json:"source_page_cache_misses"`
	SourcePageCoalescedReads uint64 `json:"source_page_coalesced_reads"`
	SourcePageCacheBytes     uint64 `json:"source_page_cache_bytes"`
	DecodedCacheHits         uint64 `json:"decoded_cache_hits"`
	DecodedCacheMisses       uint64 `json:"decoded_cache_misses"`
	DecodedRegions           uint64 `json:"decoded_regions"`
	DecodedBytes             uint64 `json:"decoded_bytes"`
	DecodedCacheBytes        uint64 `json:"decoded_cache_bytes"`
	DecodedRegionLoadNanos   uint64 `json:"decoded_region_load_nanos"`
	UDIF                     bool   `json:"udif"`
	UDIFPartition            string `json:"udif_partition,omitempty"`
	UDIFSizeBytes            uint64 `json:"udif_size_bytes,omitempty"`
	UDIFCacheHits            uint64 `json:"udif_cache_hits,omitempty"`
	UDIFCacheMisses          uint64 `json:"udif_cache_misses,omitempty"`
	UDIFDecodedChunks        uint64 `json:"udif_decoded_chunks,omitempty"`
	UDIFCacheBytes           uint64 `json:"udif_cache_bytes,omitempty"`
	ElapsedMilliseconds      int64  `json:"elapsed_milliseconds"`
	Error                    string `json:"error,omitempty"`
}

// runDeflateIndexCLI builds a private seek index by streaming one ZIP member
// through conditional HTTP ranges. The archive and decompressed member are
// never written to disk.
func runDeflateIndexCLI(ctx context.Context, args []string, stdout io.Writer) int {
	response := deflateIndexResult{SchemaVersion: 1, Operation: "deflate-index", OperationStatus: "failed"}
	fail := func(err error) int {
		response.Error = err.Error()
		_ = json.NewEncoder(stdout).Encode(response)
		return 2
	}
	flags := flag.NewFlagSet("macemu deflate-index", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	urlFlag := flags.String("url", "", "pinned HTTPS ZIP archive URL")
	etagFlag := flags.String("etag", "", "strong ETag pinned for the archive")
	sizeFlag := flags.Uint64("source-size", 0, "pinned archive byte length")
	memberFlag := flags.String("member", "", "exact ZIP member name")
	outputFlag := flags.String("output-index", "", "new private index path")
	strideFlag := flags.Uint64("stride", indexeddeflate.DefaultStride, "maximum uncompressed checkpoint stride")
	pageFlag := flags.Uint64("range-page-bytes", 4<<20, "aligned conditional range page size")
	cacheFlag := flags.Uint64("range-cache-bytes", 16<<20, "maximum compressed range cache")
	timeoutFlag := flags.Duration("request-timeout", 45*time.Second, "timeout for each source range")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return fail(errors.New("usage: macemu deflate-index --url HTTPS_URL --etag ETAG --source-size BYTES --member ZIP_NAME --output-index PRIVATE_PATH [--stride BYTES] [--range-page-bytes BYTES] [--range-cache-bytes BYTES] [--request-timeout DURATION]"))
	}
	if *urlFlag == "" || *etagFlag == "" || *sizeFlag == 0 || *memberFlag == "" || *outputFlag == "" || *timeoutFlag <= 0 {
		return fail(errors.New("URL, strong ETag, source size, member, output path, and positive request timeout are required"))
	}
	parsedURL, err := url.Parse(*urlFlag)
	if err != nil || parsedURL.Scheme != "https" || parsedURL.Host == "" || parsedURL.User != nil || parsedURL.Fragment != "" ||
		len(*etagFlag) < 2 || strings.HasPrefix(*etagFlag, "W/") || (*etagFlag)[0] != '"' || (*etagFlag)[len(*etagFlag)-1] != '"' {
		return fail(errors.New("source URL must be HTTPS and the source ETag must be strong and quoted"))
	}
	if err := validatePrivateOutput(*outputFlag); err != nil {
		return fail(err)
	}

	started := time.Now()
	archive := rangebacked.Source{ID: "ipsw", URL: parsedURL.String(), SizeBytes: *sizeFlag, ETag: *etagFlag}
	manifest := rangebacked.Manifest{
		SchemaVersion: 1,
		SizeBytes:     4096,
		BlockBytes:    4096,
		AllowedHosts:  []string{strings.ToLower(parsedURL.Host)},
		Sources:       []rangebacked.Source{archive},
		Extents:       []rangebacked.Extent{{LogicalOffset: 0, Length: 4096, Zero: true}},
	}
	device, err := rangebacked.New(manifest, rangebacked.Options{CacheBytes: 4096, RequestTimeout: *timeoutFlag, Retries: 3})
	if err != nil {
		return fail(err)
	}
	defer device.Close()
	source, err := device.OpenHTTPSourceReaderAt("ipsw", *pageFlag, *cacheFlag)
	if err != nil {
		return fail(err)
	}
	member, err := indexeddeflate.FindZIPMember(source, *sizeFlag, *memberFlag)
	if err != nil {
		return fail(err)
	}
	if member.CompressedSize == 0 || member.UncompressedSize == 0 {
		return fail(errors.New("selected ZIP member is empty"))
	}
	index, err := indexeddeflate.BuildIndex(&zipMemberStream{ctx: ctx, source: source, member: member}, member.CompressedSize, member.UncompressedSize, *strideFlag)
	if err != nil {
		return fail(fmt.Errorf("build indexed Deflate checkpoints: %w", err))
	}
	if index.CRC32 != member.CRC32 {
		return fail(fmt.Errorf("ZIP member CRC-32 mismatch: indexed %08x, ZIP directory %08x", index.CRC32, member.CRC32))
	}
	output, err := os.OpenFile(*outputFlag, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return fail(fmt.Errorf("create new index: %w", err))
	}
	published := false
	defer func() {
		if !published {
			_ = os.Remove(*outputFlag)
		}
	}()
	hash := sha256.New()
	written, writeErr := index.WriteTo(io.MultiWriter(output, hash))
	syncErr := output.Sync()
	closeErr := output.Close()
	if err := errors.Join(writeErr, syncErr, closeErr); err != nil {
		return fail(fmt.Errorf("write private index: %w", err))
	}
	published = true
	stats := device.SnapshotStats()
	response.OperationStatus = "succeeded"
	response.Member = member.Name
	response.DataOffset = member.DataOffset
	response.CompressedSize = member.CompressedSize
	response.UncompressedSize = member.UncompressedSize
	response.CRC32 = fmt.Sprintf("%08x", member.CRC32)
	response.StrideBytes = index.Stride
	response.CheckpointCount = len(index.Checkpoints)
	response.IndexBytes = written
	response.IndexSHA256 = hex.EncodeToString(hash.Sum(nil))
	response.IndexPath = *outputFlag
	response.RangeRequests = stats.RangeRequests
	response.RangeBytes = stats.RangeBytes
	response.SourcePageCacheHits = stats.SourcePageCacheHits
	response.SourcePageCacheMisses = stats.SourcePageCacheMisses
	response.SourcePageCoalescedReads = stats.SourcePageCoalescedReads
	response.SourcePageCacheBytes = stats.SourcePageCacheBytes
	response.ElapsedMilliseconds = time.Since(started).Milliseconds()
	if err := json.NewEncoder(stdout).Encode(response); err != nil {
		return 2
	}
	return 0
}

func validatePrivateOutput(path string) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return errors.New("index output path must be an absolute, clean path")
	}
	parent := filepath.Dir(path)
	resolved, err := filepath.EvalSymlinks(parent)
	if err != nil || resolved != parent {
		return errors.New("index output directory must exist without symlink components")
	}
	info, err := os.Lstat(parent)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o077 != 0 {
		return errors.New("index output directory must be a private mode-0700 directory")
	}
	if _, err := os.Lstat(path); err == nil || !errors.Is(err, os.ErrNotExist) {
		return errors.New("index output path must not already exist")
	}
	return nil
}

type zipMemberStream struct {
	ctx    context.Context
	source *rangebacked.HTTPSourceReaderAt
	member indexeddeflate.ZIPMember
	read   uint64
}

func (stream *zipMemberStream) Read(buffer []byte) (int, error) {
	if len(buffer) == 0 {
		return 0, nil
	}
	if stream.read >= stream.member.CompressedSize {
		return 0, io.EOF
	}
	wanted := len(buffer)
	if uint64(wanted) > stream.member.CompressedSize-stream.read {
		wanted = int(stream.member.CompressedSize - stream.read)
	}
	offset := stream.member.DataOffset + stream.read
	n, err := stream.source.ReadAtContext(stream.ctx, buffer[:wanted], int64(offset))
	stream.read += uint64(n)
	if n == wanted {
		return n, nil
	}
	if err == nil {
		err = io.ErrUnexpectedEOF
	}
	return n, err
}

// runDeflateReadCLI validates a private index and reads one uncompressed ZIP
// member range from its pinned remote source without retaining the result.
func runDeflateReadCLI(ctx context.Context, args []string, stdout io.Writer) int {
	response := deflateReadResult{SchemaVersion: 1, Operation: "deflate-read", OperationStatus: "failed"}
	fail := func(err error) int {
		response.Error = err.Error()
		_ = json.NewEncoder(stdout).Encode(response)
		return 2
	}
	flags := flag.NewFlagSet("macemu deflate-read", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	urlFlag := flags.String("url", "", "pinned HTTPS ZIP archive URL")
	etagFlag := flags.String("etag", "", "strong ETag pinned for the archive")
	sizeFlag := flags.Uint64("source-size", 0, "pinned archive byte length")
	memberFlag := flags.String("member", "", "exact ZIP member name")
	indexFlag := flags.String("index", "", "private indexed Deflate checkpoint file")
	indexHashFlag := flags.String("index-sha256", "", "expected index SHA-256")
	offsetFlag := flags.Uint64("offset", 0, "uncompressed member byte offset")
	lengthFlag := flags.Int("length", 0, "uncompressed read length, at most 64 MiB")
	repeatFlag := flags.Int("repeat", 1, "repeat the same read to measure warm-cache behavior, 1–100")
	pageFlag := flags.Uint64("range-page-bytes", 4<<20, "aligned conditional range page size")
	cacheFlag := flags.Uint64("range-cache-bytes", 16<<20, "maximum compressed range cache")
	decodedCacheFlag := flags.Uint64("decoded-cache-bytes", indexeddeflate.DefaultCacheBytes, "maximum decoded region cache")
	udifFlag := flags.Bool("udif", false, "interpret the decoded member as a UDIF disk image")
	udifPartitionFlag := flags.String("udif-partition", "", "read one unique UDIF partition whose name contains this text")
	udifCacheFlag := flags.Uint64("udif-cache-bytes", 64<<20, "maximum decompressed UDIF chunk cache")
	timeoutFlag := flags.Duration("request-timeout", 45*time.Second, "timeout for each source range")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return fail(errors.New("usage: macemu deflate-read --url HTTPS_URL --etag ETAG --source-size BYTES --member ZIP_NAME --index PRIVATE_PATH --index-sha256 SHA256 --offset BYTES --length BYTES"))
	}
	if *urlFlag == "" || *etagFlag == "" || *sizeFlag == 0 || *memberFlag == "" || *indexFlag == "" ||
		*indexHashFlag == "" || *lengthFlag <= 0 || *lengthFlag > indexeddeflate.MaxRegionBytes ||
		*repeatFlag < 1 || *repeatFlag > 100 || *timeoutFlag <= 0 {
		return fail(errors.New("URL, strong ETag, source size, member, private index, SHA-256, positive read length, and positive timeout are required"))
	}
	parsedURL, err := url.Parse(*urlFlag)
	if err != nil || parsedURL.Scheme != "https" || parsedURL.Host == "" || parsedURL.User != nil || parsedURL.Fragment != "" ||
		len(*etagFlag) < 2 || strings.HasPrefix(*etagFlag, "W/") || (*etagFlag)[0] != '"' || (*etagFlag)[len(*etagFlag)-1] != '"' {
		return fail(errors.New("source URL must be HTTPS and the source ETag must be strong and quoted"))
	}
	index, indexHash, err := readPrivateIndex(*indexFlag, *indexHashFlag)
	if err != nil {
		return fail(err)
	}
	started := time.Now()
	manifest := rangebacked.Manifest{
		SchemaVersion: 1,
		SizeBytes:     4096,
		BlockBytes:    4096,
		AllowedHosts:  []string{strings.ToLower(parsedURL.Host)},
		Sources:       []rangebacked.Source{{ID: "ipsw", URL: parsedURL.String(), SizeBytes: *sizeFlag, ETag: *etagFlag}},
		Extents:       []rangebacked.Extent{{LogicalOffset: 0, Length: 4096, Zero: true}},
	}
	device, err := rangebacked.New(manifest, rangebacked.Options{CacheBytes: 4096, RequestTimeout: *timeoutFlag, Retries: 3})
	if err != nil {
		return fail(err)
	}
	defer device.Close()
	source, err := device.OpenHTTPSourceReaderAt("ipsw", *pageFlag, *cacheFlag)
	if err != nil {
		return fail(err)
	}
	member, err := indexeddeflate.FindZIPMember(source, *sizeFlag, *memberFlag)
	if err != nil {
		return fail(err)
	}
	if index.CRC32 != member.CRC32 || index.CompressedSize != member.CompressedSize || index.UncompressedSize != member.UncompressedSize {
		return fail(errors.New("private index does not match the pinned ZIP member"))
	}
	compressed := &zipMemberReaderAt{source: source, member: member}
	decoder, err := indexeddeflate.NewReaderAtWithCache(compressed, index, *decodedCacheFlag)
	if err != nil {
		return fail(err)
	}
	var reader io.ReaderAt = decoder
	viewSize := member.UncompressedSize
	var udifReader *udif.ReaderAt
	if *udifFlag || *udifPartitionFlag != "" {
		udifReader, err = udif.OpenWithCache(decoder, *udifPartitionFlag, *udifCacheFlag)
		if err != nil {
			return fail(fmt.Errorf("open decoded member as UDIF: %w", err))
		}
		reader = udifReader
		viewSize = udifReader.Len()
	}
	if *offsetFlag > viewSize || uint64(*lengthFlag) > viewSize-*offsetFlag {
		return fail(errors.New("requested range exceeds the selected decoded image view"))
	}
	data := make([]byte, *lengthFlag)
	for repeat := 0; repeat < *repeatFlag; repeat++ {
		var n int
		var readErr error
		if contextual, ok := reader.(interface {
			ReadAtContext(context.Context, []byte, int64) (int, error)
		}); ok {
			n, readErr = contextual.ReadAtContext(ctx, data, int64(*offsetFlag))
		} else {
			n, readErr = reader.ReadAt(data, int64(*offsetFlag))
		}
		if readErr != nil && !(errors.Is(readErr, io.EOF) && n == len(data)) {
			return fail(fmt.Errorf("read indexed member range: %w", readErr))
		}
		if n != len(data) {
			return fail(io.ErrUnexpectedEOF)
		}
	}
	stats := device.SnapshotStats()
	decodeStats := decoder.SnapshotStats()
	dataHash := sha256.Sum256(data)
	response.OperationStatus = "succeeded"
	response.Member = member.Name
	response.Offset = *offsetFlag
	response.Length = len(data)
	response.ReadSHA256 = hex.EncodeToString(dataHash[:])
	response.IndexSHA256 = indexHash
	response.IndexStrideBytes = index.Stride
	response.CheckpointCount = len(index.Checkpoints)
	response.RangeRequests = stats.RangeRequests
	response.RangeBytes = stats.RangeBytes
	response.RepeatCount = *repeatFlag
	response.SourcePageCacheHits = stats.SourcePageCacheHits
	response.SourcePageCacheMisses = stats.SourcePageCacheMisses
	response.SourcePageCoalescedReads = stats.SourcePageCoalescedReads
	response.SourcePageCacheBytes = stats.SourcePageCacheBytes
	response.DecodedCacheHits = decodeStats.CacheHits
	response.DecodedCacheMisses = decodeStats.CacheMisses
	response.DecodedRegions = decodeStats.DecodedRegions
	response.DecodedBytes = decodeStats.DecodedBytes
	response.DecodedCacheBytes = decodeStats.CacheBytes
	response.DecodedRegionLoadNanos = decodeStats.RegionLoadNanos
	if udifReader != nil {
		udifStats := udifReader.SnapshotStats()
		response.UDIF = true
		response.UDIFPartition = *udifPartitionFlag
		response.UDIFSizeBytes = udifReader.Len()
		response.UDIFCacheHits = udifStats.CacheHits
		response.UDIFCacheMisses = udifStats.CacheMisses
		response.UDIFDecodedChunks = udifStats.Decoded
		response.UDIFCacheBytes = udifStats.CacheBytes
	}
	response.ElapsedMilliseconds = time.Since(started).Milliseconds()
	if err := json.NewEncoder(stdout).Encode(response); err != nil {
		return 2
	}
	return 0
}

func readPrivateIndex(path, wantHash string) (indexeddeflate.Index, string, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return indexeddeflate.Index{}, "", errors.New("index path must be absolute and clean")
	}
	parent := filepath.Dir(path)
	resolved, err := filepath.EvalSymlinks(parent)
	if err != nil || resolved != parent {
		return indexeddeflate.Index{}, "", errors.New("index directory must not contain symlinks")
	}
	parentInfo, err := os.Lstat(parent)
	if err != nil || !parentInfo.IsDir() || parentInfo.Mode()&os.ModeSymlink != 0 || parentInfo.Mode().Perm()&0o077 != 0 {
		return indexeddeflate.Index{}, "", errors.New("index directory must be private")
	}
	before, err := os.Lstat(path)
	if err != nil || !before.Mode().IsRegular() || before.Mode()&os.ModeSymlink != 0 || before.Mode().Perm()&0o077 != 0 ||
		before.Size() <= 0 || before.Size() > indexeddeflate.MaxIndexBytes {
		return indexeddeflate.Index{}, "", errors.New("index must be a bounded private regular file")
	}
	file, err := os.Open(path)
	if err != nil {
		return indexeddeflate.Index{}, "", err
	}
	opened, statErr := file.Stat()
	if statErr != nil || !os.SameFile(before, opened) || opened.Size() != before.Size() {
		_ = file.Close()
		return indexeddeflate.Index{}, "", errors.New("index changed while opening")
	}
	data, readErr := io.ReadAll(io.LimitReader(file, indexeddeflate.MaxIndexBytes+1))
	after, afterErr := file.Stat()
	pathAfter, pathErr := os.Lstat(path)
	closeErr := file.Close()
	if readErr != nil || afterErr != nil || pathErr != nil || !os.SameFile(opened, after) || !os.SameFile(opened, pathAfter) ||
		after.Size() != opened.Size() || after.ModTime() != opened.ModTime() || int64(len(data)) != opened.Size() || closeErr != nil {
		return indexeddeflate.Index{}, "", errors.New("index changed or failed while reading")
	}
	hash := sha256.Sum256(data)
	gotHash := hex.EncodeToString(hash[:])
	if gotHash != wantHash {
		return indexeddeflate.Index{}, "", errors.New("index SHA-256 mismatch")
	}
	index, err := indexeddeflate.ReadIndex(bytes.NewReader(data))
	if err != nil {
		return indexeddeflate.Index{}, "", err
	}
	return index, gotHash, nil
}

type zipMemberReaderAt struct {
	source *rangebacked.HTTPSourceReaderAt
	member indexeddeflate.ZIPMember
}

func (reader *zipMemberReaderAt) Len() uint64 { return reader.member.CompressedSize }

func (reader *zipMemberReaderAt) ReadAt(buffer []byte, offset int64) (int, error) {
	return reader.ReadAtContext(context.Background(), buffer, offset)
}

func (reader *zipMemberReaderAt) ReadAtContext(ctx context.Context, buffer []byte, offset int64) (int, error) {
	if ctx == nil || offset < 0 {
		return 0, errors.New("invalid ZIP member read")
	}
	if len(buffer) == 0 {
		return 0, nil
	}
	if uint64(offset) >= reader.member.CompressedSize {
		return 0, io.EOF
	}
	wanted := len(buffer)
	if uint64(wanted) > reader.member.CompressedSize-uint64(offset) {
		wanted = int(reader.member.CompressedSize - uint64(offset))
	}
	n, err := reader.source.ReadAtContext(ctx, buffer[:wanted], int64(reader.member.DataOffset+uint64(offset)))
	if n == wanted {
		if wanted != len(buffer) {
			return n, io.EOF
		}
		return n, nil
	}
	if err == nil {
		err = io.ErrUnexpectedEOF
	}
	return n, err
}
