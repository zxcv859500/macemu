package rangebacked

import (
	"math"
	"testing"
)

func TestPersistentSourcePageCachePhysicalPeakBoundIncludesGrowthSlack(t *testing.T) {
	const maxBytes = uint64(2 << 30)
	bound, err := PersistentSourcePageCachePhysicalPeakBound(maxBytes, 1<<20, 1<<20, 1, 4096)
	if err != nil {
		t.Fatal(err)
	}
	if bound <= maxBytes || bound-maxBytes > 16<<20 {
		t.Fatalf("2 GiB cache physical bound=%d, want a modest positive allocation/metadata allowance", bound)
	}
}

func TestPersistentSourcePageCachePhysicalPeakBoundRejectsOverflow(t *testing.T) {
	if _, err := PersistentSourcePageCachePhysicalPeakBound(1<<30, 1<<20, 1<<20, 1, math.MaxUint64); err == nil {
		t.Fatal("overflowing filesystem allocation unit was accepted")
	}
	if _, err := PersistentSourcePageCachePhysicalPeakBound(MaxPersistentSourcePageCacheBytes+1, 1<<20, 1<<20, 1, 4096); err == nil {
		t.Fatal("cache bound above the runtime maximum was accepted")
	}
}
