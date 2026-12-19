package rangebacked

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestRechunkSourceExtentsVerifiesParentAndEmitsChildDigests(t *testing.T) {
	const sourceSize = 2 << 20
	sourceBytes := patternedBytes(sourceSize, 13)
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodGet || request.Header.Get("If-Match") != `"fixture-v1"` {
			http.Error(writer, "unexpected source request", http.StatusBadRequest)
			return
		}
		start, end, ok := parseRangeHeader(request.Header.Get("Range"), uint64(len(sourceBytes)))
		if !ok {
			http.Error(writer, "invalid byte range", http.StatusRequestedRangeNotSatisfiable)
			return
		}
		writer.Header().Set("ETag", `"fixture-v1"`)
		writer.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, len(sourceBytes)))
		writer.Header().Set("Content-Length", fmt.Sprint(end-start+1))
		writer.WriteHeader(http.StatusPartialContent)
		_, _ = writer.Write(sourceBytes[start : end+1])
	}))
	defer server.Close()

	extent := Extent{LogicalOffset: 0, Length: sourceSize, SourceID: "ipsw", SHA256: digest(sourceBytes)}
	input := fixtureManifest(server.URL, uint64(len(sourceBytes)), []Extent{extent})
	input.SizeBytes = sourceSize
	input.SourceRootSHA256 = digest([]byte("pinned root identity"))
	device, err := New(input, Options{CacheBytes: maxExtentBytes, RequestTimeout: time.Second, Client: server.Client()})
	if err != nil {
		t.Fatal(err)
	}
	defer device.Close()

	output, stats, err := device.RechunkSourceExtents(context.Background(), DefaultVerifiedSourceExtentBytes)
	if err != nil {
		t.Fatal(err)
	}
	if output.SourceRootSHA256 != input.SourceRootSHA256 || len(output.Extents) != 2 ||
		stats.InputExtents != 1 || stats.OutputExtents != 2 || stats.SplitSourceExtents != 1 ||
		stats.RechunkedSourceBytes != sourceSize {
		t.Fatalf("rechunk result extents=%d stats=%+v", len(output.Extents), stats)
	}
	for i, child := range output.Extents {
		start := i * int(DefaultVerifiedSourceExtentBytes)
		end := start + int(DefaultVerifiedSourceExtentBytes)
		if child.LogicalOffset != uint64(start) || child.SourceOffset != uint64(start) || child.Length != DefaultVerifiedSourceExtentBytes || child.SHA256 != digest(sourceBytes[start:end]) {
			t.Fatalf("child %d metadata=%+v", i, child)
		}
	}
	if stats.IO.RangeRequests != 1 || stats.IO.RangeBytes != sourceSize ||
		stats.IO.ExtentBytesLoaded != sourceSize || stats.IO.ExtentBytesVerified != sourceSize {
		t.Fatalf("rechunk I/O statistics=%+v", stats.IO)
	}

	readback, err := New(output, Options{CacheBytes: maxExtentBytes, RequestTimeout: time.Second, Client: server.Client()})
	if err != nil {
		t.Fatal(err)
	}
	defer readback.Close()
	for _, start := range []int{0, sourceSize / 2} {
		buffer := make([]byte, 1024)
		if n, err := readback.ReadAt(buffer, int64(start)); err != nil || n != len(buffer) {
			t.Fatalf("rechunked read at %d=(%d,%v)", start, n, err)
		}
		if !bytes.Equal(buffer, sourceBytes[start:start+len(buffer)]) {
			t.Fatalf("rechunked read at %d returned different bytes", start)
		}
	}
}
