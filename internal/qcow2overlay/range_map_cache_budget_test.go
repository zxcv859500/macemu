package qcow2overlay

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zxcv859500/macemu/internal/rangebacked"
	"github.com/zxcv859500/macemu/internal/storage"
)

func TestRangeBackedSourcePageCacheAllocationSkipsEvictedPage(t *testing.T) {
	path := filepath.Join(t.TempDir(), "evicted.mcrange")
	allocated, err := allocatedRangeBackedSourcePageCacheFile(path)
	if err != nil || allocated != 0 {
		t.Fatalf("evicted page allocation = %d, error=%v; want zero and no error", allocated, err)
	}
	_, err = storage.AllocatedBytes(path)
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing page allocation error = %v, want os.ErrNotExist to be preserved", err)
	}
}

func TestRangeBackedSourcePageCacheGrowthBoundCreditsExistingCacheAllocation(t *testing.T) {
	imageStore := t.TempDir()
	imageID := "image-cache-budget-001"
	imageDir := filepath.Join(imageStore, imageID)
	if err := os.Mkdir(imageDir, 0o700); err != nil {
		t.Fatal(err)
	}
	manifestDir := t.TempDir()
	manifestPath := filepath.Join(manifestDir, "root.map.json")
	manifest := rangebacked.Manifest{
		SchemaVersion: 1, SizeBytes: 4096, BlockBytes: 4096,
		AllowedHosts: []string{"example.com"},
		Sources: []rangebacked.Source{{
			ID: "source", URL: "https://example.com/image.ipsw", SizeBytes: 2 << 20, ETag: `"v1"`,
			Stored: &rangebacked.StoredMember{Name: "root.dmg", DataOffset: 0, SizeBytes: 1 << 20, RangePageBytes: 1 << 20, RangeCacheBytes: 1 << 20},
		}},
		Extents: []rangebacked.Extent{{LogicalOffset: 0, Length: 4096, Zero: true}},
	}
	encoded, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(manifestPath, encoded, 0o600); err != nil {
		t.Fatal(err)
	}
	withoutCache, err := RangeBackedSourcePageCacheGrowthBound(imageStore, imageID, manifestPath, 2<<30)
	if err != nil {
		t.Fatal(err)
	}
	cacheDir := filepath.Join(imageStore, ".macemu-source-pages")
	if err := os.Mkdir(cacheDir, 0o700); err != nil {
		t.Fatal(err)
	}
	pagePath := filepath.Join(cacheDir, strings.Repeat("a", 64)+".mcrange")
	if err := os.WriteFile(pagePath, make([]byte, 1<<20), 0o600); err != nil {
		t.Fatal(err)
	}
	pageAllocation, err := storage.AllocatedBytes(pagePath)
	if err != nil {
		t.Fatal(err)
	}
	withCache, err := RangeBackedSourcePageCacheGrowthBound(imageStore, imageID, manifestPath, 2<<30)
	if err != nil {
		t.Fatal(err)
	}
	if pageAllocation == 0 || withCache.GrowthBoundBytes+pageAllocation != withoutCache.GrowthBoundBytes || withCache.CurrentAllocatedBytes != pageAllocation {
		t.Fatalf("growth reservation without cache=%+v with cache=%+v page allocation=%d; existing physical bytes should be credited exactly once", withoutCache, withCache, pageAllocation)
	}
}

func TestRangeBackedSourcePageCacheGrowthBoundRejectsCacheSymlinks(t *testing.T) {
	imageStore := t.TempDir()
	imageID := "image-cache-budget-002"
	imageDir := filepath.Join(imageStore, imageID)
	if err := os.Mkdir(imageDir, 0o700); err != nil {
		t.Fatal(err)
	}
	manifestDir := t.TempDir()
	manifestPath := filepath.Join(manifestDir, "root.map.json")
	manifest := rangebacked.Manifest{
		SchemaVersion: 1, SizeBytes: 4096, BlockBytes: 4096,
		AllowedHosts: []string{"example.com"},
		Sources: []rangebacked.Source{{
			ID: "source", URL: "https://example.com/image.ipsw", SizeBytes: 2 << 20, ETag: `"v1"`,
			Stored: &rangebacked.StoredMember{Name: "root.dmg", DataOffset: 0, SizeBytes: 1 << 20, RangePageBytes: 1 << 20, RangeCacheBytes: 1 << 20},
		}},
		Extents: []rangebacked.Extent{{LogicalOffset: 0, Length: 4096, Zero: true}},
	}
	encoded, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(manifestPath, encoded, 0o600); err != nil {
		t.Fatal(err)
	}
	cacheDir := filepath.Join(imageStore, ".macemu-source-pages")
	if err := os.Mkdir(cacheDir, 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(target, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(cacheDir, strings.Repeat("b", 64)+".mcrange")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := RangeBackedSourcePageCacheGrowthBound(imageStore, imageID, manifestPath, 2<<30); err == nil {
		t.Fatal("symlink in private cache was credited against cache growth")
	}
}
