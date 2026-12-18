package rangebacked

import (
	"net/url"
	"os"
	"testing"
	"time"
)

func TestAppleIPSWRangeReaderAgainstOfficialCDN(t *testing.T) {
	if testing.Short() || os.Getenv("MACEMU_TEST_APPLE_CDN") != "1" {
		t.Skip("set MACEMU_TEST_APPLE_CDN=1 to verify a 4 KiB range against Apple's public IPSW CDN")
	}
	const (
		urlValue   = "https://updates.cdn-apple.com/2024SummerFCS/fullrestores/062-52859/932E0A8F-6644-4759-82DA-F8FA8DEA806A/UniversalMac_14.6.1_23G93_Restore.ipsw"
		sourceSize = uint64(14790601661)
		sourceETag = `"4a28235d44e83fb53c986b9f8d2383af-1764"`
		expected   = "b5783e996fb759d98f216bec92977522da4c9fb3a8f3fcb31d5434f40e628dbd"
	)
	parsed, err := url.Parse(urlValue)
	if err != nil {
		t.Fatal(err)
	}
	device, err := New(Manifest{
		SchemaVersion: manifestVersion,
		SizeBytes:     4096,
		BlockBytes:    4096,
		AllowedHosts:  []string{parsed.Host},
		Sources:       []Source{{ID: "apple-ipsw", URL: urlValue, SizeBytes: sourceSize, ETag: sourceETag}},
		Extents:       []Extent{{LogicalOffset: 0, Length: 4096, SourceID: "apple-ipsw", SHA256: expected}},
	}, Options{CacheBytes: 4096, RequestTimeout: 45 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	buffer := make([]byte, 4096)
	if n, err := device.ReadAt(buffer, 0); err != nil || n != len(buffer) {
		t.Fatalf("Apple IPSW range read=(%d,%v)", n, err)
	}
	if got := digest(buffer); got != expected {
		t.Fatalf("Apple IPSW range digest=%s, want %s", got, expected)
	}
	if stats := device.SnapshotStats(); stats.RangeRequests == 0 || stats.RangeBytes != 4096 || stats.CacheBytes != 4096 {
		t.Fatalf("Apple IPSW range stats=%+v", stats)
	}
}
