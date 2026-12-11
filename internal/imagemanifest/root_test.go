package imagemanifest

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

func qcow2RootFixture(virtualBytes uint64) []byte {
	data := make([]byte, 4096)
	copy(data[:4], []byte{'Q', 'F', 'I', 0xfb})
	binary.BigEndian.PutUint32(data[4:8], 3)
	binary.BigEndian.PutUint32(data[20:24], 12)
	binary.BigEndian.PutUint64(data[24:32], virtualBytes)
	return data
}

func TestInspectRootImage(t *testing.T) {
	const virtualBytes = uint64(64 << 20)
	tests := []struct {
		name       string
		data       []byte
		wantFormat string
		wantSize   int64
		wantErr    bool
	}{
		{name: "raw", data: []byte("raw"), wantFormat: "raw", wantSize: 3},
		{name: "qcow2", data: qcow2RootFixture(virtualBytes), wantFormat: "qcow2", wantSize: int64(virtualBytes)},
		{name: "truncated qcow2", data: []byte{'Q', 'F', 'I', 0xfb}, wantErr: true},
		{name: "unsupported version", data: func() []byte { b := qcow2RootFixture(virtualBytes); binary.BigEndian.PutUint32(b[4:8], 4); return b }(), wantErr: true},
		{name: "unsupported cluster", data: func() []byte { b := qcow2RootFixture(virtualBytes); binary.BigEndian.PutUint32(b[20:24], 22); return b }(), wantErr: true},
		{name: "unaligned virtual size", data: qcow2RootFixture(virtualBytes + 1), wantErr: true},
		{name: "virtual size above cap", data: qcow2RootFixture(uint64(maxRestoreRootBytes) + 4096), wantErr: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "disk.img")
			if err := os.WriteFile(path, test.data, 0o600); err != nil {
				t.Fatal(err)
			}
			file, err := os.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer file.Close()
			format, size, err := inspectRootImage(file, int64(len(test.data)))
			if test.wantErr {
				if err == nil {
					t.Fatalf("inspectRootImage() = %q, %d, nil; want error", format, size)
				}
				return
			}
			if err != nil || format != test.wantFormat || size != test.wantSize {
				t.Fatalf("inspectRootImage() = %q, %d, %v; want %q, %d", format, size, err, test.wantFormat, test.wantSize)
			}
		})
	}
}

func TestInspectRootImageRejectsOversizedContainer(t *testing.T) {
	path := filepath.Join(t.TempDir(), "disk.img")
	if err := os.WriteFile(path, []byte("raw"), 0o600); err != nil {
		t.Fatal(err)
	}
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if _, _, err := inspectRootImage(file, maxRestoreRootBytes+1); err == nil {
		t.Fatal("inspectRootImage() accepted an oversized physical container")
	}
}
