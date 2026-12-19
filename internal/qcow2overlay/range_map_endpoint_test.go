package qcow2overlay

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/zxcv859500/macemu/internal/rangebacked"
)

func TestRangeMapEndpointClosePersistsPrivateReadStatistics(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	device, err := rangebacked.New(rangebacked.Manifest{
		SchemaVersion: 1,
		SizeBytes:     4096,
		BlockBytes:    4096,
		Extents:       []rangebacked.Extent{{LogicalOffset: 0, Length: 4096, Zero: true}},
	}, rangebacked.Options{CacheBytes: 4096})
	if err != nil {
		t.Fatal(err)
	}
	if n, err := device.ReadAt(make([]byte, 512), 0); err != nil || n != 512 {
		t.Fatalf("read=(%d,%v), want (512,nil)", n, err)
	}
	statsPath := filepath.Join(dir, "range-backed-stats.json")
	endpoint := &rangeMapEndpoint{device: device, statsPath: statsPath}
	if err := endpoint.close(); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(statsPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("statistics permissions=%#o", info.Mode().Perm())
	}
	data, err := os.ReadFile(statsPath)
	if err != nil {
		t.Fatal(err)
	}
	var stats rangebacked.Stats
	if err := json.Unmarshal(data, &stats); err != nil {
		t.Fatal(err)
	}
	if stats.ReadRequests != 1 || stats.ReadBytes != 512 {
		t.Fatalf("persisted range-backed statistics=%+v", stats)
	}
}

func TestSelectRangeMapBackingDeviceStrictAndReadThrough(t *testing.T) {
	mapped, err := rangebacked.New(rangebacked.Manifest{
		SchemaVersion: 1,
		SizeBytes:     8 << 10,
		BlockBytes:    4096,
		AllowedHosts:  []string{"example.com"},
		Extents:       []rangebacked.Extent{{LogicalOffset: 0, Length: 4096, Zero: true}},
	}, rangebacked.Options{CacheBytes: 4096})
	if err != nil {
		t.Fatal(err)
	}
	defer mapped.Close()

	strict, err := selectRangeMapBackingDevice(mapped, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	buffer := bytes.Repeat([]byte{0xa5}, 512)
	if n, err := strict.ReadAt(buffer, 0); err != nil || n != len(buffer) || !bytes.Equal(buffer, make([]byte, len(buffer))) {
		t.Fatalf("strict mapped read=(%d,%v), bytes=%x", n, err, buffer[:8])
	}
	if n, err := strict.ReadAt(buffer, 4096); n != 0 || !errors.Is(err, rangebacked.ErrUnmapped) {
		t.Fatalf("strict unmapped read=(%d,%v), want ErrUnmapped", n, err)
	}

	fallbackData := bytes.Repeat([]byte{0x5a}, 8<<10)
	readThrough, err := selectRangeMapBackingDevice(mapped, bytes.NewReader(fallbackData), false)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := readThrough.ReadAt(buffer, 4096); err != nil || n != len(buffer) || !bytes.Equal(buffer, fallbackData[4096:4096+len(buffer)]) {
		t.Fatalf("read-through unmapped read=(%d,%v), bytes=%x", n, err, buffer[:8])
	}
	if _, err := selectRangeMapBackingDevice(mapped, nil, false); err == nil {
		t.Fatal("read-through mode accepted a missing source")
	}
}
