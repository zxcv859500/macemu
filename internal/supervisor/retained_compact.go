package supervisor

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"time"

	"github.com/zxcv859500/macemu/internal/qcow2overlay"
	"github.com/zxcv859500/macemu/internal/rangebacked"
)

// RetainedEACSCompactionResult records an offline maintenance pass over one
// finalized retained EACS run. Source page-cache reclamation is optional and
// always limited to validated, reconstructable range pages.
type RetainedEACSCompactionResult struct {
	RunID                          string                                  `json:"run_id"`
	SourcePageCacheReclamation     *rangebacked.SourcePageCacheReclamation `json:"source_page_cache_reclamation,omitempty"`
	SourcePageCacheAllocatedBefore *uint64                                 `json:"source_page_cache_allocated_before_bytes,omitempty"`
	SourcePageCacheAllocatedAfter  *uint64                                 `json:"source_page_cache_allocated_after_bytes,omitempty"`
	RootCompaction                 *qcow2overlay.CompactionReport          `json:"root_compaction,omitempty"`
}

// CompactRetainedEACS safely reopens and compacts a finalized retained EACS
// root while excluding all managed VM runs in the same run root. It never
// changes the immutable image tuple or deletes guest-owned disk data.
func CompactRetainedEACS(ctx context.Context, runRoot, runID string, reclaimSourcePageCache bool) (result RetainedEACSCompactionResult, retErr error) {
	result.RunID = runID
	if ctx == nil || !filepath.IsAbs(runRoot) || filepath.Clean(runRoot) != runRoot || !validRunID(runID) {
		return result, errors.New("supervisor maintenance: invalid retained EACS compaction inputs")
	}
	lock, err := acquireActiveRunRootLock(runRoot)
	if err != nil {
		return result, fmt.Errorf("supervisor maintenance: lock run root: %w", err)
	}
	defer func() { retErr = errors.Join(retErr, lock.Close()) }()

	runDir := filepath.Join(runRoot, runID)
	if err := requirePrivateDirectory(runDir); err != nil {
		return result, fmt.Errorf("supervisor maintenance: retained run directory: %w", err)
	}
	config, err := ReadRetainedEACSConfig(filepath.Join(runDir, "daemon.json"))
	if err != nil {
		return result, fmt.Errorf("supervisor maintenance: read retained EACS config: %w", err)
	}
	recovered, err := ReadJournal(filepath.Join(runDir, "journal"), runID)
	if err != nil {
		return result, fmt.Errorf("supervisor maintenance: read retained EACS journal: %w", err)
	}
	if err := validateRetainedEACSCompactionEvidence(runDir, runID, config, recovered); err != nil {
		return result, err
	}
	if err := qcow2overlay.VerifyRetainedRun(runDir); err != nil {
		return result, fmt.Errorf("supervisor maintenance: verify retained EACS root/AUX pair: %w", err)
	}

	disks := config.VMappleDisks
	if reclaimSourcePageCache {
		before, err := qcow2overlay.RangeBackedSourcePageCacheAllocatedBytes(disks.ImageStoreDir)
		if err != nil {
			return result, fmt.Errorf("supervisor maintenance: measure source page cache before reclamation: %w", err)
		}
		result.SourcePageCacheAllocatedBefore = &before
		reclaimed, err := reclaimSourcePageCacheUnderRunLock(lock, runRoot, disks, math.MaxUint64)
		if err != nil {
			return result, err
		}
		result.SourcePageCacheReclamation = &reclaimed
		after, err := qcow2overlay.RangeBackedSourcePageCacheAllocatedBytes(disks.ImageStoreDir)
		if err != nil {
			return result, fmt.Errorf("supervisor maintenance: measure source page cache after reclamation: %w", err)
		}
		result.SourcePageCacheAllocatedAfter = &after
	}

	diagnosticDir, err := os.MkdirTemp(runDir, ".macemu-offline-compact-")
	if err != nil {
		return result, fmt.Errorf("supervisor maintenance: create private compaction diagnostics directory: %w", err)
	}
	if err := os.Chmod(diagnosticDir, 0o700); err != nil {
		_ = os.RemoveAll(diagnosticDir)
		return result, fmt.Errorf("supervisor maintenance: secure compaction diagnostics directory: %w", err)
	}
	defer os.RemoveAll(diagnosticDir)

	cacheBytes := disks.RangeBackedSourcePageCacheBytes
	if reclaimSourcePageCache && disks.RangeBackedBaseManifestPath != "" {
		// Keep compaction's backing comparison bounded after an explicit cache
		// reclamation. Every removed page remains reproducible from the map.
		cacheBytes = 1 << 20
	}
	overlay, err := qcow2overlay.ReopenRetained(ctx, qcow2overlay.Request{
		ImageStoreDir:                      disks.ImageStoreDir,
		ImageID:                            disks.ImageID,
		BackendID:                          disks.BackendID,
		Qualification:                      disks.Qualification,
		RunDir:                             runDir,
		QEMUImg:                            disks.QEMUImg,
		Timeout:                            10 * time.Minute,
		LibraryPath:                        qemuRuntimeLibraryPath(config.QEMU.Env),
		RangeBackedBaseManifestPath:        disks.RangeBackedBaseManifestPath,
		RangeBackedBaseStrict:              disks.RangeBackedBaseStrict,
		RangeBackedSourcePageCacheBytes:    cacheBytes,
		RangeBackedDeflateCacheBudgetBytes: disks.RangeBackedDeflateCacheBudgetBytes,
		GuestAccessRunDir:                  diagnosticDir,
	})
	if err != nil {
		return result, fmt.Errorf("supervisor maintenance: reopen retained EACS root: %w", err)
	}
	report, compactErr := overlay.CompactForRetention(ctx, disks.QEMUImg, qemuRuntimeLibraryPath(config.QEMU.Env), 20*time.Minute)
	result.RootCompaction = &report
	retainErr := overlay.RetainAfterQEMUExit()
	if retainErr != nil {
		if verifyErr := overlay.VerifyRetainedAfterQEMUExit(); verifyErr != nil {
			return result, errors.Join(
				fmt.Errorf("supervisor maintenance: close and sync retained root after compaction: %w", retainErr),
				fmt.Errorf("supervisor maintenance: retained root verification after close failure: %w", verifyErr),
				compactErr,
			)
		}
		return result, errors.Join(fmt.Errorf("supervisor maintenance: close retained backing endpoints: %w", retainErr), compactErr)
	}
	if verifyErr := overlay.VerifyRetainedAfterQEMUExit(); verifyErr != nil {
		return result, errors.Join(fmt.Errorf("supervisor maintenance: verify retained root/AUX after compaction: %w", verifyErr), compactErr)
	}
	if compactErr != nil {
		return result, fmt.Errorf("supervisor maintenance: compact retained EACS root: %w", compactErr)
	}
	return result, nil
}

func validateRetainedEACSCompactionEvidence(runDir, runID string, config DaemonConfig, recovered RecoveredRun) error {
	if !validRunID(runID) || config.RunID != runID || filepath.Dir(config.QEMU.QMPPath) != runDir ||
		config.VMappleDisks == nil || !config.VMappleDisks.Qualification || !config.VMappleDisks.RetainForEACS {
		return errors.New("supervisor maintenance: selected run is not a retained EACS qualification run")
	}
	if recovered.RunID != runID || recovered.State != StateFinished || recovered.Finalization != "complete" || recovered.Result == nil {
		return errors.New("supervisor maintenance: EACS compaction requires a completely finalized run journal")
	}
	cleanup := recovered.Result.Cleanup
	stop := cleanup.StopResult
	if !cleanup.EACSOverlayRetained || cleanup.QEMUProcessExited == nil || !*cleanup.QEMUProcessExited ||
		cleanup.QEMUExitCode == nil || *cleanup.QEMUExitCode != 0 || cleanup.GuestShutdown == nil || !*cleanup.GuestShutdown ||
		stop == nil || !stop.ProcessExited || stop.Forced || !stop.GuestShutdown || stop.ExitCode != 0 ||
		(stop.Method != "guest-powerdown" && stop.Method != "guest-shutdown") || stop.QMPLogTruncated ||
		stop.QMPLogDiscardedBytes != 0 || stop.OutputLogError != "" || stop.SerialLogError != "" {
		return errors.New("supervisor maintenance: EACS compaction requires recorded unforced guest shutdown and QEMU exit with status 0")
	}
	if len(cleanup.Errors) != 0 {
		return errors.New("supervisor maintenance: EACS compaction refuses a run with recorded cleanup errors")
	}
	return nil
}
