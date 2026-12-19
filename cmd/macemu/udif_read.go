package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"strings"
	"time"

	"github.com/zxcv859500/macemu/internal/indexeddeflate"
	"github.com/zxcv859500/macemu/internal/rangebacked"
	"github.com/zxcv859500/macemu/internal/udif"
)

type udifReadResult struct {
	SchemaVersion           int    `json:"schema_version"`
	Operation               string `json:"operation"`
	OperationStatus         string `json:"operation_status"`
	Member                  string `json:"member"`
	ZIPMethod               uint16 `json:"zip_method"`
	MemberDataOffset        uint64 `json:"member_data_offset"`
	MemberCompressedBytes   uint64 `json:"member_compressed_bytes"`
	MemberUncompressedBytes uint64 `json:"member_uncompressed_bytes"`
	Partition               string `json:"partition,omitempty"`
	UDIFViewBytes           uint64 `json:"udif_view_bytes"`
	Offset                  uint64 `json:"offset"`
	Length                  int    `json:"length"`
	ReadSHA256              string `json:"read_sha256"`
	RangeRequests           uint64 `json:"range_requests"`
	RangeBytes              uint64 `json:"range_bytes"`
	SourcePageCacheHits     uint64 `json:"source_page_cache_hits"`
	SourcePageCacheMisses   uint64 `json:"source_page_cache_misses"`
	SourcePageCacheBytes    uint64 `json:"source_page_cache_bytes"`
	IndexSHA256             string `json:"index_sha256,omitempty"`
	IndexStrideBytes        uint64 `json:"index_stride_bytes,omitempty"`
	CheckpointCount         int    `json:"checkpoint_count,omitempty"`
	DecodedCacheHits        uint64 `json:"decoded_cache_hits,omitempty"`
	DecodedCacheMisses      uint64 `json:"decoded_cache_misses,omitempty"`
	DecodedRegions          uint64 `json:"decoded_regions,omitempty"`
	DecodedBytes            uint64 `json:"decoded_bytes,omitempty"`
	UDIFCacheHits           uint64 `json:"udif_cache_hits"`
	UDIFCacheMisses         uint64 `json:"udif_cache_misses"`
	UDIFDecodedChunks       uint64 `json:"udif_decoded_chunks"`
	UDIFCacheBytes          uint64 `json:"udif_cache_bytes"`
	APFSSuperblockValid     bool   `json:"apfs_superblock_valid"`
	ElapsedMilliseconds     int64  `json:"elapsed_milliseconds"`
	Error                   string `json:"error,omitempty"`
}

// runUDIFReadCLI resolves a ZIP member through conditional HTTP ranges and
// reads a random virtual-disk range without materializing its DMG body.
func runUDIFReadCLI(ctx context.Context, args []string, stdout io.Writer) int {
	response := udifReadResult{SchemaVersion: 1, Operation: "udif-read", OperationStatus: "failed"}
	fail := func(err error) int {
		response.Error = err.Error()
		_ = json.NewEncoder(stdout).Encode(response)
		return 2
	}
	flags := flag.NewFlagSet("macemu udif-read", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	urlFlag := flags.String("url", "", "pinned HTTPS ZIP archive URL")
	etagFlag := flags.String("etag", "", "strong ETag pinned for the archive")
	sizeFlag := flags.Uint64("source-size", 0, "pinned archive byte length")
	memberFlag := flags.String("member", "", "exact stored or Deflate ZIP member name")
	indexFlag := flags.String("index", "", "private indexed Deflate file, required for method 8 members")
	indexHashFlag := flags.String("index-sha256", "", "expected index SHA-256")
	partitionFlag := flags.String("partition", "", "unique UDIF partition name substring")
	offsetFlag := flags.Uint64("offset", 0, "virtual-disk byte offset within the selected view")
	lengthFlag := flags.Int("length", 0, "virtual-disk read length, at most 64 MiB")
	pageFlag := flags.Uint64("range-page-bytes", 4<<20, "aligned conditional HTTP page size")
	cacheFlag := flags.Uint64("range-cache-bytes", 16<<20, "maximum compressed HTTP page cache")
	decodedCacheFlag := flags.Uint64("decoded-cache-bytes", indexeddeflate.DefaultCacheBytes, "maximum decoded Deflate region cache")
	udifCacheFlag := flags.Uint64("udif-cache-bytes", 64<<20, "maximum decompressed UDIF chunk cache")
	verifyAPFSFlag := flags.Bool("verify-apfs-superblock", false, "require NXSB at byte 32 of the selected virtual-disk view")
	timeoutFlag := flags.Duration("request-timeout", 45*time.Second, "timeout for each source range")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return fail(errors.New("usage: macemu udif-read --url HTTPS_URL --etag ETAG --source-size BYTES --member ZIP_NAME --offset BYTES --length BYTES [--partition NAME] [--index PRIVATE_PATH --index-sha256 SHA256]"))
	}
	if *urlFlag == "" || *etagFlag == "" || *sizeFlag == 0 || *memberFlag == "" || *lengthFlag <= 0 || *lengthFlag > 64<<20 || *timeoutFlag <= 0 {
		return fail(errors.New("URL, strong ETag, source size, member, positive read length, and positive timeout are required"))
	}
	parsedURL, err := url.Parse(*urlFlag)
	if err != nil || parsedURL.Scheme != "https" || parsedURL.Host == "" || parsedURL.User != nil || parsedURL.Fragment != "" ||
		len(*etagFlag) < 2 || strings.HasPrefix(*etagFlag, "W/") || (*etagFlag)[0] != '"' || (*etagFlag)[len(*etagFlag)-1] != '"' {
		return fail(errors.New("source URL must be HTTPS and the source ETag must be strong and quoted"))
	}
	if (*indexFlag == "") != (*indexHashFlag == "") {
		return fail(errors.New("private index path and SHA-256 must be supplied together"))
	}
	started := time.Now()
	manifest := rangebacked.Manifest{
		SchemaVersion: 1,
		SizeBytes:     4096,
		BlockBytes:    4096,
		AllowedHosts:  []string{strings.ToLower(parsedURL.Host)},
		Sources: []rangebacked.Source{{
			ID: "ipsw", URL: parsedURL.String(), SizeBytes: *sizeFlag, ETag: *etagFlag,
		}},
		Extents: []rangebacked.Extent{{LogicalOffset: 0, Length: 4096, Zero: true}},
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
	member, err := indexeddeflate.FindZIPEntry(source, *sizeFlag, *memberFlag)
	if err != nil {
		return fail(err)
	}
	var decoded *indexeddeflate.ReaderAt
	var indexData indexeddeflate.Index
	var indexHash string
	var view io.ReaderAt = &zipMemberReaderAt{source: source, member: member}
	if member.Method == 8 {
		if *indexFlag == "" {
			return fail(errors.New("Deflate-compressed ZIP member requires a private index and its SHA-256"))
		}
		index, hash, err := readPrivateIndex(*indexFlag, *indexHashFlag)
		if err != nil {
			return fail(err)
		}
		if index.CRC32 != member.CRC32 || index.CompressedSize != member.CompressedSize || index.UncompressedSize != member.UncompressedSize {
			return fail(errors.New("private index does not match the pinned ZIP member"))
		}
		indexData = index
		decoded, err = indexeddeflate.NewReaderAtWithCache(view, index, *decodedCacheFlag)
		if err != nil {
			return fail(err)
		}
		view = decoded
		indexHash = hash
	} else if member.Method != 0 {
		return fail(fmt.Errorf("ZIP member %q uses unsupported compression method %d", member.Name, member.Method))
	} else if *indexFlag != "" {
		return fail(errors.New("stored ZIP member does not use a Deflate index"))
	}
	udifSource, ok := view.(udif.Source)
	if !ok {
		return fail(errors.New("selected ZIP member reader has no bounded length"))
	}
	image, err := udif.OpenWithCache(udifSource, *partitionFlag, *udifCacheFlag)
	if err != nil {
		return fail(fmt.Errorf("open ZIP member as UDIF: %w", err))
	}
	if *offsetFlag > image.Len() || uint64(*lengthFlag) > image.Len()-*offsetFlag {
		return fail(errors.New("requested range exceeds the selected UDIF view"))
	}
	data := make([]byte, *lengthFlag)
	if err := readUDIFAt(ctx, image, data, *offsetFlag); err != nil {
		return fail(fmt.Errorf("read UDIF range: %w", err))
	}
	if *verifyAPFSFlag {
		if *offsetFlag != 0 || len(data) < 36 {
			return fail(errors.New("APFS superblock verification requires a read from offset zero of at least 36 bytes"))
		}
		if string(data[32:36]) != "NXSB" {
			return fail(errors.New("selected UDIF view does not begin with an APFS NXSB superblock"))
		}
		response.APFSSuperblockValid = true
	}
	stats := device.SnapshotStats()
	udifStats := image.SnapshotStats()
	response.OperationStatus = "succeeded"
	response.Member = member.Name
	response.ZIPMethod = member.Method
	response.MemberDataOffset = member.DataOffset
	response.MemberCompressedBytes = member.CompressedSize
	response.MemberUncompressedBytes = member.UncompressedSize
	response.Partition = *partitionFlag
	response.UDIFViewBytes = image.Len()
	response.Offset = *offsetFlag
	response.Length = len(data)
	hash := sha256.Sum256(data)
	response.ReadSHA256 = hex.EncodeToString(hash[:])
	response.RangeRequests = stats.RangeRequests
	response.RangeBytes = stats.RangeBytes
	response.SourcePageCacheHits = stats.SourcePageCacheHits
	response.SourcePageCacheMisses = stats.SourcePageCacheMisses
	response.SourcePageCacheBytes = stats.SourcePageCacheBytes
	response.UDIFCacheHits = udifStats.CacheHits
	response.UDIFCacheMisses = udifStats.CacheMisses
	response.UDIFDecodedChunks = udifStats.Decoded
	response.UDIFCacheBytes = udifStats.CacheBytes
	response.ElapsedMilliseconds = time.Since(started).Milliseconds()
	if decoded != nil {
		decodeStats := decoded.SnapshotStats()
		response.IndexSHA256 = indexHash
		response.IndexStrideBytes = indexData.Stride
		response.CheckpointCount = len(indexData.Checkpoints)
		response.DecodedCacheHits = decodeStats.CacheHits
		response.DecodedCacheMisses = decodeStats.CacheMisses
		response.DecodedRegions = decodeStats.DecodedRegions
		response.DecodedBytes = decodeStats.DecodedBytes
	}
	if err := json.NewEncoder(stdout).Encode(response); err != nil {
		return 2
	}
	return 0
}

func readUDIFAt(ctx context.Context, source *udif.ReaderAt, destination []byte, offset uint64) error {
	n, err := source.ReadAtContext(ctx, destination, int64(offset))
	if err != nil && !(errors.Is(err, io.EOF) && n == len(destination)) {
		return err
	}
	if n != len(destination) {
		return io.ErrUnexpectedEOF
	}
	return nil
}
