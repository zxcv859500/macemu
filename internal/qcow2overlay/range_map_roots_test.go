package qcow2overlay

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/zxcv859500/macemu/internal/rangebacked"
)

func TestRangeMapStorageRootsIncludesNamedExtentDirectories(t *testing.T) {
	manifestDir := t.TempDir()
	baseDir := t.TempDir()
	for _, dir := range []string{manifestDir, baseDir} {
		if err := os.Chmod(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	data := make([]byte, 4096)
	if err := os.WriteFile(filepath.Join(baseDir, "base.data"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	manifest := rangebacked.Manifest{
		SchemaVersion: 1,
		SizeBytes:     4096,
		BlockBytes:    4096,
		AllowedHosts:  []string{"example.com"},
		LocalRoots:    []rangebacked.LocalRoot{{ID: "base-map", Path: baseDir}},
		Extents: []rangebacked.Extent{{
			LogicalOffset: 0, Length: 4096, LocalRootID: "base-map", LocalPath: "base.data", SHA256: digest(data),
		}},
	}
	encoded, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	manifestPath := filepath.Join(manifestDir, "root.map.json")
	if err := os.WriteFile(manifestPath, encoded, 0o600); err != nil {
		t.Fatal(err)
	}
	roots, err := rangeMapStorageRoots(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{manifestDir, baseDir}
	if !reflect.DeepEqual(roots, want) {
		t.Fatalf("range-map storage roots=%v, want %v", roots, want)
	}
}
