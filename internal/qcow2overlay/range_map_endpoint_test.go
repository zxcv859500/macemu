package qcow2overlay

import (
	"bytes"
	"errors"
	"testing"

	"github.com/zxcv859500/macemu/internal/rangebacked"
)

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
