package supervisor

import (
	"errors"
	"fmt"
	"path/filepath"

	"github.com/zxcv859500/macemu/internal/qcow2overlay"
	"github.com/zxcv859500/macemu/internal/rangebacked"
)

// reclaimSourcePageCacheUnderRunLock reclaims only reconstructable range
// pages before a VM starts. Requiring the matching run-root lock keeps this
// operation inside serialized admission and excludes active VM readers.
func reclaimSourcePageCacheUnderRunLock(lock *activeRunLock, runRoot string, disks *VMappleDiskConfig, bytesNeeded uint64) (rangebacked.SourcePageCacheReclamation, error) {
	if lock == nil || lock.file == nil || !filepath.IsAbs(runRoot) || filepath.Clean(runRoot) != runRoot ||
		lock.file.Name() != filepath.Join(runRoot, "active.lock") {
		return rangebacked.SourcePageCacheReclamation{}, errors.New("supervisor: source page-cache reclamation requires the matching active run-root lock")
	}
	if disks == nil {
		return rangebacked.SourcePageCacheReclamation{}, errors.New("supervisor: source page-cache reclamation requires a VMapple image tuple")
	}
	reclaimed, err := qcow2overlay.ReclaimRangeBackedSourcePageCache(disks.ImageStoreDir, disks.ImageID, bytesNeeded)
	if err != nil {
		return reclaimed, fmt.Errorf("supervisor: reclaim validated source pages: %w", err)
	}
	return reclaimed, nil
}
