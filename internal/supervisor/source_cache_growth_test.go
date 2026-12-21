package supervisor

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zxcv859500/macemu/internal/qcow2overlay"
	"github.com/zxcv859500/macemu/internal/storage"
)

func TestReportRangeBackedSourcePageCacheGrowthUsesMeasuredDelta(t *testing.T) {
	imageStore := t.TempDir()
	cacheDir := filepath.Join(imageStore, ".macemu-source-pages")
	if err := os.Mkdir(cacheDir, 0o700); err != nil {
		t.Fatal(err)
	}
	firstPath := filepath.Join(cacheDir, strings.Repeat("a", 64)+".mcrange")
	if err := os.WriteFile(firstPath, make([]byte, 1<<20), 0o600); err != nil {
		t.Fatal(err)
	}
	baseline, err := qcow2overlay.RangeBackedSourcePageCacheAllocatedBytes(imageStore)
	if err != nil || baseline == 0 {
		t.Fatalf("measure cache baseline=%d err=%v", baseline, err)
	}
	secondPath := filepath.Join(cacheDir, strings.Repeat("b", 64)+".mcrange")
	if err := os.WriteFile(secondPath, make([]byte, 1<<20), 0o600); err != nil {
		t.Fatal(err)
	}

	budget := emptyStorageBudget()
	budget.SourcePageCacheGrowthBytes = storage.Bound{Bytes: 1, Known: true}
	monitor, _, err := storage.NewMonitor(imageStore, budget)
	if err != nil {
		t.Fatal(err)
	}
	if err := reportRangeBackedSourcePageCacheGrowth(monitor, imageStore, baseline); !errors.Is(err, storage.ErrComponentLimitExceeded) {
		t.Fatalf("cache report error=%v, want measured growth above one-byte limit", err)
	}

	current, err := qcow2overlay.RangeBackedSourcePageCacheAllocatedBytes(imageStore)
	if err != nil {
		t.Fatal(err)
	}
	budget.SourcePageCacheGrowthBytes = storage.Bound{Bytes: 1, Known: true}
	monitor, _, err = storage.NewMonitor(imageStore, budget)
	if err != nil {
		t.Fatal(err)
	}
	if err := reportRangeBackedSourcePageCacheGrowth(monitor, imageStore, current); err != nil {
		t.Fatalf("report cache with no post-baseline growth: %v", err)
	}
}
