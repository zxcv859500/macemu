package supervisor

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/zxcv859500/macemu/internal/guestprobe"
	"github.com/zxcv859500/macemu/internal/job"
	"github.com/zxcv859500/macemu/internal/qcow2overlay"
	"github.com/zxcv859500/macemu/internal/runevidence"
	"github.com/zxcv859500/macemu/internal/runtimeconfig"
	"github.com/zxcv859500/macemu/internal/storage"
)

const daemonShutdownMargin = 10 * time.Second
const daemonStoragePollInterval = time.Second
const controlFinalizationGrace = 30 * time.Second
const provisionedNativeValidationStartTimeout = 3 * time.Hour

type runOverlayCleanup interface {
	RemoveAfterQEMUExit() error
	RetainAfterQEMUExit() error
}

func guestJobCollectionJournalReason(document *job.JobResultDocument) string {
	if document == nil {
		return "guest job completed; result document unavailable"
	}
	if len(document.ExpectedArtifacts) == 0 {
		return "guest command sequence completed; no artifact declarations were submitted"
	}
	if document.Collection == nil {
		return "guest command sequence completed; declared artifact collection result unavailable"
	}
	return "guest command sequence and declared artifact collection completed"
}

// cleanupRunOverlay retains guest-mutated EACS state after a confirmed QEMU
// exit, and preserves a transferred retained pair if QEMU never launches. A
// fresh prepared but never-launched root has no guest changes and is removed.
func cleanupRunOverlay(process *Process, startupCleanupUnverified, retainForEACS, transferredEACS bool, overlay runOverlayCleanup) (bool, error) {
	if overlay == nil {
		return false, nil
	}
	if process == nil && startupCleanupUnverified {
		return false, fmt.Errorf("%w: preserving run disks until process recovery verifies QEMU exit", ErrQEMUStartupCleanupUnverified)
	}
	if process != nil && !process.exited() {
		return false, errors.New("supervisor daemon: retained run disks because QEMU exit is unconfirmed")
	}
	if (process != nil && retainForEACS) || (process == nil && transferredEACS) {
		if err := overlay.RetainAfterQEMUExit(); err != nil {
			return false, fmt.Errorf("supervisor daemon: retain EACS disks after QEMU exit: %w", err)
		}
		return true, nil
	}
	if err := overlay.RemoveAfterQEMUExit(); err != nil {
		return false, fmt.Errorf("supervisor daemon: remove run disks after QEMU exit: %w", err)
	}
	return false, nil
}

// RunDaemon owns one QEMU process for the lifetime of a standalone supervisor.
// Context cancellation initiates bounded shutdown. Returning successfully only
// means that the owned QEMU process exited; it does not mean that a guest booted.
func RunDaemon(ctx context.Context, configPath string) (retErr error) {
	return runDaemonWithPreflightProbes(ctx, configPath, daemonStoragePollInterval, storage.AvailableBytes, runtimeconfig.ReadHostLimits)
}

type storageAvailableProbe func(string) (uint64, error)
type hostLimitsProbe func() (runtimeconfig.HostLimits, error)
type guestReadinessProbe func(context.Context, DaemonConfig, time.Duration) (OSReadyEvidence, error)
type nativeReadinessProbe func(context.Context, DaemonConfig, OSReadyEvidence, time.Duration) (guestprobe.NativeSmokeResult, error)

type daemonRunFinalization struct {
	outcome               RunOutcome
	reasonCode            string
	reason                string
	infrastructureError   *string
	transportError        *bool
	uncertaintyReason     *string
	cancellationPhase     *string
	timeoutPhase          *string
	jobResult             *job.JobResultDocument
	jobErr                error
	baseIntegrityVerified *bool
	runDisksRetained      bool
	eacsOverlayRetained   bool
}

func runDaemonWithStorageMonitor(ctx context.Context, configPath string, pollInterval time.Duration, available storageAvailableProbe) (retErr error) {
	return runDaemonWithPreflightProbes(ctx, configPath, pollInterval, available, runtimeconfig.ReadHostLimits)
}

func runDaemonWithPreflightProbes(ctx context.Context, configPath string, pollInterval time.Duration, available storageAvailableProbe, readHostLimits hostLimitsProbe) (retErr error) {
	return runDaemonWithGuestReadinessProbe(ctx, configPath, pollInterval, available, readHostLimits, waitForGuestReadiness)
}

func runDaemonWithGuestReadinessProbe(ctx context.Context, configPath string, pollInterval time.Duration, available storageAvailableProbe, readHostLimits hostLimitsProbe, readGuestReadiness guestReadinessProbe) (retErr error) {
	return runDaemonWithGuestReadinessProbeAndJobOps(ctx, configPath, pollInterval, available, readHostLimits, readGuestReadiness, nil)
}

func runDaemonWithGuestReadinessProbeAndJobOps(ctx context.Context, configPath string, pollInterval time.Duration, available storageAvailableProbe, readHostLimits hostLimitsProbe, readGuestReadiness guestReadinessProbe, jobOps *daemonGuestJobOps) (retErr error) {
	return runDaemonWithGuestAndNativeReadinessProbes(ctx, configPath, pollInterval, available, readHostLimits, readGuestReadiness, waitForNativeReadiness, jobOps)
}

func runDaemonWithGuestAndNativeReadinessProbes(ctx context.Context, configPath string, pollInterval time.Duration, available storageAvailableProbe, readHostLimits hostLimitsProbe, readGuestReadiness guestReadinessProbe, readNativeReadiness nativeReadinessProbe, jobOps *daemonGuestJobOps) (retErr error) {
	if ctx == nil {
		return errors.New("supervisor daemon: nil context")
	}
	if pollInterval <= 0 || available == nil || readHostLimits == nil || readGuestReadiness == nil || readNativeReadiness == nil {
		return errors.New("supervisor daemon: storage and host capacity probes are required")
	}
	config, err := ReadDaemonConfig(configPath)
	if err != nil {
		return err
	}
	if err := validateNetworkConfig(config.Network); err != nil {
		return fmt.Errorf("supervisor daemon: configure network policy: %w", err)
	}
	var managedNetworkArgs []string
	if config.Network.Mode != NetworkModeProvisioning {
		managedNetworkArgs, err = networkQEMUArgs(config.Network)
		if err != nil {
			return fmt.Errorf("supervisor daemon: configure network policy: %w", err)
		}
	}
	runDir := filepath.Dir(config.QEMU.QMPPath)
	journalRoot := filepath.Join(runDir, "journal")
	runRoot := filepath.Dir(runDir)
	startupLock, lockErr := acquireActiveRunRootLock(runRoot)
	if lockErr == nil {
		priorRun, recoveryErr := recoverRunRoot(context.Background(), runRoot, config.RunID)
		lockErr = startupLock.Close()
		if recoveryErr != nil {
			return errors.Join(fmt.Errorf("supervisor daemon: recover prior runs: %w", recoveryErr), lockErr)
		}
		if lockErr != nil {
			return fmt.Errorf("supervisor daemon: release startup recovery lock: %w", lockErr)
		}
		if priorRun != nil {
			if priorRun.wasFinalized {
				return fmt.Errorf("supervisor daemon: run %q is already finalized with outcome %s; run IDs cannot be reused", config.RunID, priorRun.run.Outcome)
			}
			return fmt.Errorf("supervisor daemon: run %q was recovered as %s; use a new run ID to start another VM", config.RunID, priorRun.run.Outcome)
		}
	} else if !errors.Is(lockErr, ErrVMAlreadyActive) {
		return fmt.Errorf("supervisor daemon: acquire startup recovery lock: %w", lockErr)
	}
	phaseRecorder := newDaemonPhaseRecorder(config.QEMU)
	if deadline, ok := ctx.Deadline(); ok {
		phaseRecorder.recordDeadline("supervisor_lifetime", deadline, time.Until(deadline))
	}
	journal, err := NewJournal(journalRoot, config.RunID)
	if err != nil {
		return fmt.Errorf("supervisor daemon: create lifecycle journal: %w", err)
	}
	defer func() {
		if err := journal.Close(); err != nil {
			retErr = errors.Join(retErr, fmt.Errorf("supervisor daemon: close lifecycle journal: %w", err))
		}
	}()
	activeLock, err := acquireActiveRunLock(runDir)
	if err != nil {
		reasonCode := "ACTIVE_RUN_LOCK_UNAVAILABLE"
		reason := fmt.Sprintf("active VM admission blocked (%s): %v", reasonCode, err)
		if errors.Is(err, ErrVMAlreadyActive) {
			reasonCode = "VM_ALREADY_ACTIVE"
			reason = fmt.Sprintf("active VM admission blocked (%s): %v", reasonCode, err)
		}
		preflight := runevidence.UnavailableHostPreflight(config.RunID, time.Now().UTC())
		preflight.Status, preflight.HostOS, preflight.HostArch = "blocked", runtime.GOOS, runtime.GOARCH
		preflight.Resources = runevidence.ResourcePreflight{Status: "not_checked", Requested: config.Resources}
		preflight.Storage = runevidence.StoragePreflight{Status: "not_checked"}
		preflight.ReasonCode = reasonCode
		if writeErr := runevidence.WriteHostPreflight(runDir, preflight); writeErr != nil {
			return errors.Join(fmt.Errorf("supervisor daemon: acquire active VM lock: %w", err), fmt.Errorf("supervisor daemon: write host preflight evidence: %w", writeErr))
		}
		if transitionErr := journal.Transition(StatePreflight, reason); transitionErr != nil {
			return errors.Join(fmt.Errorf("supervisor daemon: acquire active VM lock: %w", err), fmt.Errorf("journal preflight: %w", transitionErr))
		}
		evidence := phaseRecorder.evidence(RunCleanupEvidence{})
		evidence.PrimaryReasonCode = reasonCode
		evidence.Limitations = append(evidence.Limitations, "QEMU was not started because the private run root could not admit this VM.")
		journalErr := finishDaemonJournal(journal, OutcomeBlocked, reason, evidence)
		return errors.Join(fmt.Errorf("supervisor daemon: acquire active VM lock: %w", err), journalErr)
	}
	defer func() {
		if err := activeLock.Close(); err != nil {
			retErr = errors.Join(retErr, fmt.Errorf("supervisor daemon: release active VM lock: %w", err))
		}
	}()
	accessProfileCompaction, accessProfileCompactionErr := compactFinalizedGuestAccessProfilesLocked(runRoot, config.RunID)
	if accessProfileCompactionErr != nil {
		appendAccessProfileFailure(&accessProfileCompaction, accessProfileCompactionErr.Error())
		fmt.Fprintf(os.Stderr, "supervisor daemon: completed access-profile compaction was incomplete: %v\n", accessProfileCompactionErr)
	}
	if len(accessProfileCompaction.Failures) != 0 {
		fmt.Fprintf(os.Stderr, "supervisor daemon: completed access-profile compaction retained %d file(s) for safety\n", len(accessProfileCompaction.Failures)+int(accessProfileCompaction.AdditionalFailuresOmitted))
	}
	hostLimits, hostProbeErr := readHostLimits()
	var hostCapacityErr error
	if hostProbeErr != nil {
		hostCapacityErr = fmt.Errorf("measure host resources: %w", hostProbeErr)
	} else {
		hostCapacityErr = runtimeconfig.ValidateHostResources(config.Resources, hostLimits)
	}
	requiredMemory, missingMemory := preflightMemoryCapacity(config.Resources, hostLimits.AvailableMemoryBytes, hostProbeErr == nil)
	if hostCapacityErr != nil {
		reasonCode := "HOST_CAPACITY_INSUFFICIENT"
		if hostProbeErr != nil {
			reasonCode = "HOST_CAPACITY_UNAVAILABLE"
		}
		reason := fmt.Sprintf("host resource preflight failed (%s): %v", reasonCode, hostCapacityErr)
		preflight := runevidence.HostPreflight{
			SchemaVersion: runevidence.SchemaVersion, RunID: config.RunID, ObservedAtUTC: time.Now().UTC(),
			Status: "blocked", HostOS: runtime.GOOS, HostArch: runtime.GOARCH,
			Resources: runevidence.ResourcePreflight{Status: "blocked", Requested: config.Resources,
				RequiredMemoryBytes: requiredMemory, MissingMemoryBytes: missingMemory, ReasonCode: reasonCode},
			Storage: runevidence.StoragePreflight{Status: "not_checked"}, ReasonCode: reasonCode,
		}
		if hostProbeErr != nil {
			preflight.Resources.Status = "unavailable"
		} else {
			preflight.Resources.EffectiveVCPUs = intPointer(hostLimits.EffectiveVCPUs)
			preflight.Resources.AvailableMemoryBytes = uint64Pointer(hostLimits.AvailableMemoryBytes)
			preflight.Resources.MeasurementSource = preflightMeasurementSource(hostLimits.Source)
		}
		if writeErr := runevidence.WriteHostPreflight(runDir, preflight); writeErr != nil {
			return errors.Join(fmt.Errorf("supervisor daemon: %w", hostCapacityErr), fmt.Errorf("supervisor daemon: write host preflight evidence: %w", writeErr))
		}
		if transitionErr := journal.Transition(StatePreflight, reason); transitionErr != nil {
			return errors.Join(fmt.Errorf("supervisor daemon: %w", hostCapacityErr), fmt.Errorf("journal preflight: %w", transitionErr))
		}
		evidence := phaseRecorder.evidence(RunCleanupEvidence{})
		evidence.PrimaryReasonCode = reasonCode
		evidence.Limitations = append(evidence.Limitations, "QEMU was not started because requested guest CPU and memory could not be admitted against current host capacity.")
		journalErr := finishDaemonJournal(journal, OutcomeBlocked, reason, evidence)
		return errors.Join(fmt.Errorf("supervisor daemon: %w", hostCapacityErr), journalErr)
	}
	var process *Process
	var qemuStartupCleanupUnverified bool
	var overlay *qcow2overlay.Overlay
	defer func() {
		if overlay == nil {
			return
		}
		retainForEACS := config.VMappleDisks != nil && config.VMappleDisks.RetainForEACS
		_, cleanupErr := cleanupRunOverlay(process, qemuStartupCleanupUnverified, retainForEACS, overlay.TransferredEACS, *overlay)
		retErr = errors.Join(retErr, cleanupErr)
	}()
	retainTransferredEACSBeforeLaunch := func(evidence *RunResultEvidence) error {
		if overlay == nil || !overlay.TransferredEACS {
			return nil
		}
		if err := overlay.RetainAfterQEMUExit(); err != nil {
			return fmt.Errorf("preserve transferred EACS state before QEMU launch: %w", err)
		}
		evidence.Cleanup.EACSOverlayRetained = true
		overlay = nil
		return nil
	}
	storageBudget := config.Storage.Budget
	var resumedRootAllocation uint64
	var storageBudgetErr error
	if config.VMappleDisks != nil {
		if config.VMappleDisks.EACSForkRunDir != "" {
			parentAllocation, allocationErr := qcow2overlay.RetainedRootAllocatedBytes(config.VMappleDisks.EACSForkRunDir)
			storageBudgetErr = allocationErr
			if storageBudgetErr == nil {
				storageBudget, storageBudgetErr = vmappleRetainedForkBudget(storageBudget, parentAllocation)
			}
		} else if config.VMappleDisks.EACSResumeRunDir != "" {
			resumedRootAllocation, storageBudgetErr = qcow2overlay.RetainedRootAllocatedBytes(config.VMappleDisks.EACSResumeRunDir)
			if storageBudgetErr == nil {
				storageBudget, storageBudgetErr = vmappleRetainedResumeBudget(storageBudget, resumedRootAllocation)
			}
		} else {
			storageBudget = vmapplePreparationBudget(storageBudget)
		}
	}
	var storageMonitor *storage.Monitor
	var storageEstimate storage.Estimate
	var sourcePageCacheAllocatedBaseline uint64
	var storageDirectories []string
	var storageDirectoriesErr error
	if config.VMappleDisks != nil {
		storageDirectories, storageDirectoriesErr = qcow2overlay.StorageDirectoriesWithRangeMap(
			config.VMappleDisks.ImageStoreDir, config.VMappleDisks.ImageID, runDir,
			config.VMappleDisks.RangeBackedBaseManifestPath,
		)
		if storageDirectoriesErr == nil && storageBudgetErr != nil {
			storageDirectoriesErr = storageBudgetErr
		}
		if storageDirectoriesErr == nil && config.VMappleDisks.Qualification {
			storageBudget, storageDirectoriesErr = vmappleRootAllocationAccountingBudget(storageBudget, storageDirectories)
		}
	}
	probeStorage := func() (*storage.Monitor, storage.Estimate, error) {
		if config.VMappleDisks != nil {
			if storageDirectoriesErr != nil {
				return nil, storage.Estimate{}, storageDirectoriesErr
			}
			storageBudget.SourcePageCacheGrowthBytes = storage.Bound{Known: true}
			sourcePageCacheAllocatedBaseline = 0
			if config.VMappleDisks.RangeBackedBaseManifestPath != "" {
				cacheEstimate, err := qcow2overlay.RangeBackedSourcePageCacheGrowthBound(
					config.VMappleDisks.ImageStoreDir, config.VMappleDisks.ImageID,
					config.VMappleDisks.RangeBackedBaseManifestPath,
					config.VMappleDisks.RangeBackedSourcePageCacheBytes,
				)
				if err != nil {
					return nil, storage.Estimate{}, fmt.Errorf("supervisor storage: calculate persistent source-page cache growth: %w", err)
				}
				sourcePageCacheAllocatedBaseline = cacheEstimate.CurrentAllocatedBytes
				storageBudget.SourcePageCacheGrowthBytes = storage.Bound{Bytes: cacheEstimate.GrowthBoundBytes, Known: true}
			}
			return storage.NewMonitorOnFilesystems(storageDirectories, storageBudget)
		}
		return storage.NewMonitor(config.Storage.Directory, storageBudget)
	}
	storageMonitor, storageEstimate, err = probeStorage()
	var autoGarbageCollectedRuns []string
	var autoGarbageCollectedFailedEACS []runevidence.FailedEACSArchiveEvidence
	var sourcePageCacheBytesEvicted uint64
	sourcePageCacheEvictionAttempted := false
	var buildCacheGCResult BuildCacheGarbageCollectionResult
	buildCacheGCAttempted := false
	for errors.Is(err, storage.ErrInsufficientSpace) {
		// The run-root active lock is held from admission through this preflight.
		// Reclaim reconstructable source pages before deleting retained failure
		// diagnostics, and never evict cache data after a VM has started.
		if !sourcePageCacheEvictionAttempted && config.VMappleDisks != nil {
			sourcePageCacheEvictionAttempted = true
			reclaimed, reclaimErr := reclaimSourcePageCacheUnderRunLock(
				activeLock, runRoot, config.VMappleDisks, storageEstimate.MissingFreeBytes,
			)
			if reclaimErr != nil {
				err = errors.Join(err, fmt.Errorf("automatic source-page cache reclamation failed: %w", reclaimErr))
				break
			}
			sourcePageCacheBytesEvicted += reclaimed.BytesRemoved
			if reclaimed.FilesRemoved > 0 {
				storageMonitor, storageEstimate, err = probeStorage()
				if !errors.Is(err, storage.ErrInsufficientSpace) {
					break
				}
			}
		}
		if !buildCacheGCAttempted {
			buildCacheGCAttempted = true
			cacheRoot := os.Getenv("MACEMU_BUILD_CACHE_ROOT")
			cacheResult, reclaimErr := ReclaimRegenerableBuildCaches(cacheRoot, storageDirectoriesForGC(config.Storage.Directory, storageDirectories))
			buildCacheGCResult = cacheResult
			if reclaimErr != nil {
				err = errors.Join(err, fmt.Errorf("automatic build-cache reclamation failed: %w", reclaimErr))
				break
			}
			if cacheResult.BytesRemoved > 0 {
				storageMonitor, storageEstimate, err = probeStorage()
				if !errors.Is(err, storage.ErrInsufficientSpace) {
					break
				}
			}
		}
		collected, gcErr := garbageCollectOldestEligibleRunLocked(runRoot, 3)
		if gcErr != nil {
			err = errors.Join(err, fmt.Errorf("automatic storage cleanup failed: %w", gcErr))
			break
		}
		if len(collected.Deleted) == 0 {
			collected, gcErr = garbageCollectOldestFailedEACSRunLocked(runRoot, 2)
			if gcErr != nil {
				err = errors.Join(err, fmt.Errorf("automatic failed-EACS cleanup failed: %w", gcErr))
				break
			}
			if len(collected.Deleted) == 0 {
				break
			}
			if len(collected.Deleted) != 1 || collected.Archive == nil || collected.Archive.Bytes <= 0 {
				err = errors.Join(err, errors.New("automatic failed-EACS cleanup did not return one deletion and a verified archive"))
				break
			}
			relativeArchivePath, relativeErr := filepath.Rel(filepath.Dir(runRoot), collected.Archive.Path)
			if relativeErr != nil || filepath.IsAbs(relativeArchivePath) || strings.HasPrefix(relativeArchivePath, "..") {
				err = errors.Join(err, fmt.Errorf("automatic failed-EACS archive path is outside the private root: %q", collected.Archive.Path))
				break
			}
			autoGarbageCollectedFailedEACS = append(autoGarbageCollectedFailedEACS, runevidence.FailedEACSArchiveEvidence{
				RunID: collected.Deleted[0], ArchivePath: filepath.ToSlash(relativeArchivePath),
				SHA256: collected.Archive.SHA256, Bytes: uint64(collected.Archive.Bytes),
			})
		}
		autoGarbageCollectedRuns = append(autoGarbageCollectedRuns, collected.Deleted...)
		storageMonitor, storageEstimate, err = probeStorage()
	}
	if err != nil {
		code := storageReasonCode(err)
		reason := fmt.Sprintf("storage preflight failed (%s): %v", code, err)
		preflight := runevidence.HostPreflight{
			SchemaVersion: runevidence.SchemaVersion, RunID: config.RunID, ObservedAtUTC: time.Now().UTC(),
			Status: "blocked", HostOS: runtime.GOOS, HostArch: runtime.GOARCH,
			Resources: runevidence.ResourcePreflight{Status: "passed", Requested: config.Resources,
				EffectiveVCPUs: intPointer(hostLimits.EffectiveVCPUs), AvailableMemoryBytes: uint64Pointer(hostLimits.AvailableMemoryBytes),
				RequiredMemoryBytes: requiredMemory, MissingMemoryBytes: missingMemory,
				MeasurementSource: preflightMeasurementSource(hostLimits.Source)},
			Storage: runevidence.StoragePreflight{Status: "blocked", ReasonCode: code, GarbageCollectedRuns: append([]string(nil), autoGarbageCollectedRuns...), GarbageCollectedFailedEACS: append([]runevidence.FailedEACSArchiveEvidence(nil), autoGarbageCollectedFailedEACS...), SourcePageCacheLogicalBytesEvicted: sourcePageCacheBytesEvicted, BuildCacheBytesEvicted: buildCacheGCResult.BytesRemoved, BuildCachePathsEvicted: append([]string(nil), buildCacheGCResult.PathsRemoved...), BuildCacheGCFailures: append([]string(nil), buildCacheGCResult.Failures...), BuildCacheGCSkipped: buildCacheGCResult.Skipped,
				AccessProfileRunsCompacted: accessProfileCompaction.RunsCompacted, AccessProfileFilesCompacted: accessProfileCompaction.FilesCompacted,
				AccessProfileBytesReclaimed: accessProfileCompaction.AllocatedBytesReclaimed, AccessProfileCompactionFailures: append([]string(nil), accessProfileCompaction.Failures...)}, ReasonCode: code,
		}
		if storageEstimate.PlannedPeakBytes != 0 || storageEstimate.AvailableFreeBytes != 0 {
			preflight.Storage.Estimate = sanitizedStorageEstimate(storageEstimate)
		}
		if code == "RESOURCE_ESTIMATE_REQUIRED" {
			preflight.Storage.Status = "unavailable"
		}
		if writeErr := runevidence.WriteHostPreflight(runDir, preflight); writeErr != nil {
			return errors.Join(fmt.Errorf("supervisor daemon: %w", err), fmt.Errorf("supervisor daemon: write host preflight evidence: %w", writeErr))
		}
		if transitionErr := journal.Transition(StatePreflight, reason); transitionErr != nil {
			return errors.Join(fmt.Errorf("supervisor daemon: %w", err), fmt.Errorf("journal preflight: %w", transitionErr))
		}
		evidence := phaseRecorder.evidence(RunCleanupEvidence{})
		evidence.PrimaryReasonCode = code
		evidence.Limitations = append(evidence.Limitations, "QEMU was not started because storage preflight failed.")
		journalErr := finishDaemonJournal(journal, OutcomeBlocked, reason, evidence)
		return errors.Join(fmt.Errorf("supervisor daemon: %w", err), journalErr)
	}
	preflightReason := fmt.Sprintf("private daemon configuration and host resource preflight passed: requested %d vCPUs and %d MiB, effective limit %d vCPUs and %d bytes currently available (%s); storage preflight passed: planned peak %d bytes, available %d bytes, retained margin %d bytes",
		config.Resources.VCPUs, config.Resources.GuestMemoryMiB, hostLimits.EffectiveVCPUs, hostLimits.AvailableMemoryBytes, hostLimits.Source,
		storageEstimate.PlannedPeakBytes, storageEstimate.AvailableFreeBytes, storageEstimate.RetainedFreeSpaceBytes)
	preflight := runevidence.HostPreflight{
		SchemaVersion: runevidence.SchemaVersion, RunID: config.RunID, ObservedAtUTC: time.Now().UTC(),
		Status: "passed", HostOS: runtime.GOOS, HostArch: runtime.GOARCH,
		Resources: runevidence.ResourcePreflight{Status: "passed", Requested: config.Resources,
			EffectiveVCPUs: intPointer(hostLimits.EffectiveVCPUs), AvailableMemoryBytes: uint64Pointer(hostLimits.AvailableMemoryBytes),
			RequiredMemoryBytes: requiredMemory, MissingMemoryBytes: missingMemory,
			MeasurementSource: preflightMeasurementSource(hostLimits.Source)},
		Storage: runevidence.StoragePreflight{Status: "passed", Estimate: sanitizedStorageEstimate(storageEstimate), GarbageCollectedRuns: append([]string(nil), autoGarbageCollectedRuns...), GarbageCollectedFailedEACS: append([]runevidence.FailedEACSArchiveEvidence(nil), autoGarbageCollectedFailedEACS...), SourcePageCacheLogicalBytesEvicted: sourcePageCacheBytesEvicted, BuildCacheBytesEvicted: buildCacheGCResult.BytesRemoved, BuildCachePathsEvicted: append([]string(nil), buildCacheGCResult.PathsRemoved...), BuildCacheGCFailures: append([]string(nil), buildCacheGCResult.Failures...), BuildCacheGCSkipped: buildCacheGCResult.Skipped,
			AccessProfileRunsCompacted: accessProfileCompaction.RunsCompacted, AccessProfileFilesCompacted: accessProfileCompaction.FilesCompacted,
			AccessProfileBytesReclaimed: accessProfileCompaction.AllocatedBytesReclaimed, AccessProfileCompactionFailures: append([]string(nil), accessProfileCompaction.Failures...)},
	}
	if err := runevidence.WriteHostPreflight(runDir, preflight); err != nil {
		return fmt.Errorf("supervisor daemon: write host preflight evidence: %w", err)
	}
	if err := journal.Transition(StatePreflight, preflightReason); err != nil {
		return fmt.Errorf("supervisor daemon: journal storage preflight: %w", err)
	}
	if err := journal.Transition(StatePreparing, "establishing QEMU process and capture resources"); err != nil {
		return fmt.Errorf("supervisor daemon: journal preparation: %w", err)
	}
	qemuConfig := config.QEMU
	if config.VMappleDisks != nil {
		var preparedArgs []string
		overlay, preparedArgs, err = prepareVMappleDisks(ctx, config, storageMonitor)
		if err != nil {
			prepareErr := fmt.Errorf("supervisor daemon: prepare vmapple disks: %w", err)
			evidence := phaseRecorder.evidence(RunCleanupEvidence{})
			evidence.PrimaryReasonCode = "VMAPPLE_DISK_PREPARATION_FAILED"
			evidence.Limitations = append(evidence.Limitations, "QEMU was not started because per-run vmapple disks could not be prepared.")
			outcome := OutcomeInfrastructureError
			switch ctx.Err() {
			case context.Canceled:
				outcome = OutcomeCancelled
				evidence.CancellationPhase = stringPointer("vmapple_disk_preparation")
			case context.DeadlineExceeded:
				outcome = OutcomeTimedOut
				evidence.TimeoutPhase = stringPointer("vmapple_disk_preparation")
			}
			if outcome == OutcomeInfrastructureError {
				evidence.InfrastructureError = stringPointer(prepareErr.Error())
			}
			journalErr := finishDaemonJournal(journal, outcome, prepareErr.Error(), evidence)
			return errors.Join(prepareErr, journalErr)
		}
		if err := validatePromotionCopyBudget(config, *overlay); err != nil {
			reason := fmt.Sprintf("promotion retention storage budget blocked startup: %v", err)
			evidence := phaseRecorder.evidence(RunCleanupEvidence{})
			evidence.PrimaryReasonCode = storageReasonCode(err)
			evidence.Limitations = append(evidence.Limitations, "QEMU was not started because the full root/AUX promotion copy was not included in the storage reserve.")
			if retainErr := retainTransferredEACSBeforeLaunch(&evidence); retainErr != nil {
				evidence.Cleanup.Errors = appendUniqueString(evidence.Cleanup.Errors, retainErr.Error())
			}
			journalErr := finishDaemonJournal(journal, OutcomeBlocked, reason, evidence)
			return errors.Join(fmt.Errorf("supervisor daemon: %w", err), journalErr)
		}
		growthValidationBudget := storageBudget
		if config.VMappleDisks.EACSResumeRunDir != "" {
			growthValidationBudget = config.Storage.Budget
		}
		_, budgetErr := vmappleRootGrowthBudget(growthValidationBudget, overlay.VirtualBytes, config.VMappleDisks.Qualification)
		if budgetErr != nil {
			prepareErr := fmt.Errorf("supervisor daemon: derive vmapple root growth budget: %w", budgetErr)
			evidence := phaseRecorder.evidence(RunCleanupEvidence{})
			evidence.PrimaryReasonCode = "RESOURCE_ESTIMATE_REQUIRED"
			evidence.InfrastructureError = stringPointer(prepareErr.Error())
			if retainErr := retainTransferredEACSBeforeLaunch(&evidence); retainErr != nil {
				evidence.Cleanup.Errors = appendUniqueString(evidence.Cleanup.Errors, retainErr.Error())
			}
			journalErr := finishDaemonJournal(journal, OutcomeInfrastructureError, prepareErr.Error(), evidence)
			return errors.Join(prepareErr, journalErr)
		}
		// The monitor has tracked the AUX copy and initial QCOW2 metadata as they
		// were allocated. Rechecking the full bound against free bytes here would
		// count those same writes twice and can reject an exactly fitting plan.
		if err := initializeVMappleStorageProgress(storageMonitor, overlay, storageBudget, config.VMappleDisks.Qualification, resumedRootAllocation); err != nil {
			code := storageReasonCode(err)
			reason := fmt.Sprintf("vmapple disk storage accounting blocked startup (%s): %v", code, err)
			evidence := phaseRecorder.evidence(RunCleanupEvidence{})
			evidence.PrimaryReasonCode = code
			evidence.Limitations = append(evidence.Limitations, "QEMU was not started because writable disk allocation could not be admitted against its storage bound.")
			if retainErr := retainTransferredEACSBeforeLaunch(&evidence); retainErr != nil {
				evidence.Cleanup.Errors = appendUniqueString(evidence.Cleanup.Errors, retainErr.Error())
			}
			journalErr := finishDaemonJournal(journal, OutcomeBlocked, reason, evidence)
			return errors.Join(fmt.Errorf("supervisor daemon: %w", err), journalErr)
		}
		qemuConfig.Args = preparedArgs
	}
	var provisioningProxy *provisioningProxyServer
	if config.Network.Mode == NetworkModeProvisioning {
		var proxyPort int
		var proxyErr error
		provisioningProxy, proxyPort, proxyErr = startProvisioningProxy(ctx, config.Network.ProvisioningHosts)
		if proxyErr != nil {
			startErr := fmt.Errorf("supervisor daemon: start provisioning proxy: %w", proxyErr)
			evidence := phaseRecorder.evidence(RunCleanupEvidence{})
			evidence.PrimaryReasonCode = "PROVISIONING_PROXY_START_FAILED"
			evidence.InfrastructureError = stringPointer(startErr.Error())
			if retainErr := retainTransferredEACSBeforeLaunch(&evidence); retainErr != nil {
				evidence.Cleanup.Errors = appendUniqueString(evidence.Cleanup.Errors, retainErr.Error())
			}
			journalErr := finishDaemonJournal(journal, OutcomeInfrastructureError, startErr.Error(), evidence)
			return errors.Join(startErr, journalErr)
		}
		defer func() {
			if closeErr := provisioningProxy.Close(); closeErr != nil {
				retErr = errors.Join(retErr, closeErr)
			}
		}()
		managedNetworkArgs, err = networkQEMUArgsWithProxyPort(config.Network, proxyPort)
		if err != nil {
			startErr := fmt.Errorf("supervisor daemon: configure provisioning network: %w", err)
			evidence := phaseRecorder.evidence(RunCleanupEvidence{})
			evidence.PrimaryReasonCode = "PROVISIONING_PROXY_START_FAILED"
			evidence.InfrastructureError = stringPointer(startErr.Error())
			if retainErr := retainTransferredEACSBeforeLaunch(&evidence); retainErr != nil {
				evidence.Cleanup.Errors = appendUniqueString(evidence.Cleanup.Errors, retainErr.Error())
			}
			journalErr := finishDaemonJournal(journal, OutcomeInfrastructureError, startErr.Error(), evidence)
			return errors.Join(startErr, journalErr)
		}
	}
	qemuConfig.Args = append(qemuResourceArgs(config.Resources), qemuConfig.Args...)
	qemuConfig.Args = append(qemuConfig.Args, managedNetworkArgs...)
	process, readinessCtx, readinessCancel, err := startQEMUWithReadinessDeadline(ctx, config.GuestReadiness, qemuConfig, phaseRecorder.record)
	if err != nil {
		if readinessCancel != nil {
			readinessCancel()
		}
		startErr := fmt.Errorf("supervisor daemon: start QEMU: %w", err)
		if ctx.Err() != nil {
			startErr = errors.Join(startErr, ctx.Err())
		}
		if errors.Is(err, ErrQEMUStartupCleanupUnverified) {
			qemuStartupCleanupUnverified = true
			// Startup recovery treats this in-progress journal as an admission
			// barrier until the run-owned process tree can be verified gone.
			return startErr
		}
		outcome := OutcomeInfrastructureError
		evidence := phaseRecorder.evidence(RunCleanupEvidence{})
		if ctx.Err() == context.Canceled {
			outcome = OutcomeCancelled
			evidence.CancellationPhase = stringPointer(phaseRecorder.lastPhaseOr("qemu_startup"))
		} else if ctx.Err() == context.DeadlineExceeded {
			outcome = OutcomeTimedOut
			evidence.TimeoutPhase = stringPointer(phaseRecorder.lastPhaseOr("qemu_startup"))
		} else if readinessCtx.Err() == context.DeadlineExceeded {
			outcome = OutcomeTimedOut
			evidence.PrimaryReasonCode = "OS_READY_TIMEOUT"
			evidence.TimeoutPhase = stringPointer("guest_os_ready")
		} else if errors.Is(err, context.DeadlineExceeded) {
			outcome = OutcomeTimedOut
			evidence.TimeoutPhase = stringPointer(phaseRecorder.lastPhaseOr("qemu_startup"))
		}
		if !qemuStartupCleanupUnverified {
			if retainErr := retainTransferredEACSBeforeLaunch(&evidence); retainErr != nil {
				evidence.Cleanup.Errors = appendUniqueString(evidence.Cleanup.Errors, retainErr.Error())
			}
		}
		journalErr := finishDaemonJournal(journal, outcome, startErr.Error(), evidence)
		return errors.Join(startErr, journalErr)
	}
	if err := journal.Transition(StateBooting, "owned QEMU process and QMP control channel established"); err != nil {
		if readinessCancel != nil {
			readinessCancel()
		}
		result := process.Stop(context.Background())
		if !result.ProcessExited {
			<-process.done
			result = process.Stop(context.Background())
		}
		transitionErr := fmt.Errorf("supervisor daemon: journal booting: %w", err)
		reason := describeStop(transitionErr.Error(), result)
		cleanup := daemonCleanupEvidence(config, result, true, transitionErr)
		if overlay != nil && config.VMappleDisks != nil && config.VMappleDisks.RetainForEACS && result.ProcessExited {
			if err := overlay.RetainAfterQEMUExit(); err != nil {
				cleanup.Errors = appendUniqueString(cleanup.Errors, "retain EACS overlay after QEMU startup: "+err.Error())
			} else {
				cleanup.EACSOverlayRetained = true
				overlay = nil
			}
		}
		journalErr := finishDaemonJournal(journal, OutcomeInfrastructureError, reason, phaseRecorder.evidence(cleanup))
		return errors.Join(transitionErr, stopResultError(result), journalErr)
	}
	var stopMu sync.Mutex
	var readyEvidence *OSReadyEvidence
	var nativeReadiness *NativeReadinessEvidence
	var validationCancel context.CancelFunc
	var guestIdentity RunGuestIdentity
	nativeValidationStart := make(chan struct{})
	provisionedNativeReadiness := make(chan *NativeReadinessEvidence, 1)
	var nativeValidationStarted bool
	readyForJob := make(chan time.Time, 1)
	idleTimeoutTriggered := make(chan struct{}, 1)
	var idleDeadline time.Time
	signalReadyForJob := func() {
		readyAt := time.Now()
		timeout := time.Duration(config.IdleTimeoutSeconds) * time.Second
		idleDeadline = readyAt.Add(timeout)
		phaseRecorder.recordDeadline("pre_job_idle", idleDeadline, timeout)
		select {
		case readyForJob <- readyAt:
		default:
		}
	}
	recordOSReady := func(evidence OSReadyEvidence) error {
		stopMu.Lock()
		defer stopMu.Unlock()
		if process.exited() {
			return errors.New("supervisor daemon: QEMU process exited before OS_READY evidence was recorded")
		}
		if err := validateOSReadyForRun(config, evidence); err != nil {
			return err
		}
		if journal.State() == StateOSReady {
			if readyEvidence != nil && *readyEvidence == evidence {
				return nil
			}
			return errors.New("supervisor daemon: conflicting OS_READY evidence was already recorded")
		}
		if journal.State() != StateBooting {
			return fmt.Errorf("supervisor daemon: cannot record OS_READY from %s", journal.State())
		}
		if err := journal.TransitionWithOSReady("authenticated loopback SSH, image identity, and guest file I/O verified", evidence); err != nil {
			return fmt.Errorf("supervisor daemon: journal OS_READY: %w", err)
		}
		readyEvidence = cloneOSReadyEvidence(&evidence)
		guestIdentity = evidence.runGuestIdentity()
		if config.ValidationReadiness == nil {
			signalReadyForJob()
		}
		return nil
	}
	beginNativeValidation := func() (context.Context, context.CancelFunc, error) {
		stopMu.Lock()
		defer stopMu.Unlock()
		if process.exited() {
			return nil, nil, errors.New("supervisor daemon: QEMU process exited before native validation")
		}
		if journal.State() != StateOSReady {
			return nil, nil, fmt.Errorf("supervisor daemon: cannot begin native validation from %s", journal.State())
		}
		if config.ValidationReadiness == nil {
			return nil, nil, errors.New("supervisor daemon: native validation profile is not configured")
		}
		if err := journal.Transition(StateValidatingCapabilities, "run the fixed native-smoke v1 profile"); err != nil {
			return nil, nil, fmt.Errorf("supervisor daemon: journal VALIDATING_CAPABILITIES: %w", err)
		}
		timeout := time.Duration(config.ValidationReadiness.TimeoutSeconds) * time.Second
		started := time.Now()
		phaseRecorder.record("guest_validation_ready", started, timeout)
		validationCtx, cancel := context.WithTimeout(ctx, timeout)
		validationCancel = cancel
		return validationCtx, cancel, nil
	}
	retainNativeReadiness := func(evidence NativeReadinessEvidence) error {
		stopMu.Lock()
		defer stopMu.Unlock()
		if journal.State() != StateValidatingCapabilities {
			return fmt.Errorf("supervisor daemon: cannot retain native readiness evidence from %s", journal.State())
		}
		if err := evidence.Validate(); err != nil {
			return fmt.Errorf("supervisor daemon: invalid native readiness evidence: %w", err)
		}
		nativeReadiness = cloneNativeReadinessEvidence(&evidence)
		return nil
	}
	recordValidationReady := func(evidence NativeReadinessEvidence) error {
		stopMu.Lock()
		defer stopMu.Unlock()
		if process.exited() {
			return errors.New("supervisor daemon: QEMU process exited before VALIDATION_READY evidence was recorded")
		}
		if journal.State() != StateValidatingCapabilities {
			return fmt.Errorf("supervisor daemon: cannot record VALIDATION_READY from %s", journal.State())
		}
		if err := evidence.ValidatePassed(); err != nil {
			return fmt.Errorf("supervisor daemon: native readiness assertions failed: %w", err)
		}
		switch config.Network.Mode {
		case NetworkModeOfflineValidation:
			evidence.GuestEgressDisabled = true
		case NetworkModeProvisioning:
			if provisioningProxy == nil {
				return errors.New("supervisor daemon: provisioning proxy is unavailable; cannot prove guest egress is disabled")
			}
			if err := provisioningProxy.Close(); err != nil {
				return fmt.Errorf("supervisor daemon: disable guest egress before job readiness: %w", err)
			}
			evidence.GuestEgressDisabled = true
		}
		if err := journal.TransitionWithValidationReady("fixed native-smoke v1 assertions passed and its executable was collected", evidence); err != nil {
			return fmt.Errorf("supervisor daemon: journal VALIDATION_READY: %w", err)
		}
		nativeReadiness = cloneNativeReadinessEvidence(&evidence)
		signalReadyForJob()
		return nil
	}
	startProvisionedNativeValidation := func(_ context.Context, evidence *NativeReadinessEvidence) error {
		stopMu.Lock()
		defer stopMu.Unlock()
		if !nativeValidationCanBeStartedByControl(config) {
			return errors.New("supervisor daemon: run is not awaiting provisioned native validation")
		}
		if process.exited() || readyEvidence == nil {
			return errors.New("supervisor daemon: native validation requires a live OS_READY guest")
		}
		if nativeValidationStarted {
			return errors.New("supervisor daemon: provisioned native validation was already started")
		}
		if journal.State() != StateOSReady {
			return fmt.Errorf("supervisor daemon: cannot release native validation from %s", journal.State())
		}
		if evidence != nil {
			if err := evidence.ValidatePassed(); err != nil {
				return fmt.Errorf("supervisor daemon: invalid provisioned native readiness evidence: %w", err)
			}
			if err := verifyNativeReadinessArtifact(filepath.Dir(config.QEMU.QMPPath), *evidence); err != nil {
				return fmt.Errorf("supervisor daemon: verify provisioned native readiness artifact: %w", err)
			}
		}
		provisionedNativeReadiness <- cloneNativeReadinessEvidence(evidence)
		nativeValidationStarted = true
		close(nativeValidationStart)
		return nil
	}
	var jobService *daemonGuestJobService
	var pendingFinalization *daemonRunFinalization
	jobFinalized := make(chan struct{}, 1)
	var idleTimedOut bool
	var idleJournalError error
	expirePreJobIdleIfNeeded := func() bool {
		if idleTimedOut {
			select {
			case idleTimeoutTriggered <- struct{}{}:
			default:
			}
			return true
		}
		expired, err := expirePreJobIdleDeadline(journal, config, idleDeadline, time.Now())
		if !expired {
			return false
		}
		idleTimedOut = true
		if err != nil {
			idleJournalError = fmt.Errorf("journal STOPPING after idle timeout: %w", err)
		}
		select {
		case idleTimeoutTriggered <- struct{}{}:
		default:
		}
		return true
	}
	validateJobReadiness := func() error {
		if expirePreJobIdleIfNeeded() {
			return errors.New("VM pre-job idle deadline expired before job dispatch")
		}
		if journal.State() != StateValidationReady {
			return fmt.Errorf("ordinary user jobs require VALIDATION_READY; run is %s", journal.State())
		}
		return nil
	}
	finishGuestJob := func(document *job.JobResultDocument, jobErr error) error {
		stopMu.Lock()
		defer stopMu.Unlock()
		if journal.State() == StateFinished || pendingFinalization != nil {
			return nil
		}
		if journal.State() == StateJobRunning {
			if err := journal.Transition(StateCollecting, guestJobCollectionJournalReason(document)); err != nil {
				jobErr = errors.Join(jobErr, fmt.Errorf("journal COLLECTING: %w", err))
			}
		}
		if journal.State() == StateCollecting {
			if err := journal.Transition(StateStopping, "job execution finished; stopping the run-owned VM"); err != nil {
				jobErr = errors.Join(jobErr, fmt.Errorf("journal STOPPING: %w", err))
			}
		} else if journal.State() != StateStopping {
			jobErr = errors.Join(jobErr, fmt.Errorf("cannot finalize guest job from lifecycle state %s", journal.State()))
		}
		var baselineHandoff *guestprobe.BaselineAuthRotationEvidence
		if config.VMappleDisks != nil && config.VMappleDisks.RetainForPromotion && document != nil &&
			document.Outcome == job.OutcomePassed && document.GuestJobOutcome == job.GuestJobPassed &&
			document.GuestExitCode != nil && *document.GuestExitCode == 0 && jobErr == nil {
			if jobService == nil {
				jobErr = errors.Join(jobErr, errors.New("retained run baseline handoff service is unavailable"))
			} else {
				handoffCtx, handoffCancel := context.WithTimeout(context.Background(), 70*time.Second)
				var handoffErr error
				baselineHandoff, handoffErr = jobService.rotateToBaselineBeforeShutdown(handoffCtx)
				handoffCancel()
				if handoffErr != nil {
					jobErr = errors.Join(jobErr, handoffErr)
				}
			}
		}
		if readinessCancel != nil {
			readinessCancel()
		}
		if validationCancel != nil {
			validationCancel()
		}
		var jobCredentials *guestprobe.Credentials
		if jobService != nil {
			jobService.mu.Lock()
			if jobService.authReady {
				credentials := jobService.jobCredentials
				jobCredentials = &credentials
			}
			jobService.mu.Unlock()
		}
		shutdownRequest, shutdownRequestErr := guestShutdownRequestForRun(config, readyEvidence, baselineHandoff, jobCredentials)
		if shutdownRequestErr == nil {
			requestShutdown := guestprobe.RequestShutdown
			if jobOps != nil && jobOps.requestShutdown != nil {
				requestShutdown = jobOps.requestShutdown
			}
			requestCtx, requestCancel := context.WithTimeout(context.Background(), shutdownRequest.Timeout)
			shutdownRequestErr = requestShutdown(requestCtx, shutdownRequest)
			requestCancel()
		}
		if shutdownRequestErr != nil {
			fmt.Fprintf(os.Stderr, "supervisor daemon: authenticated guest shutdown request failed: %v\n", shutdownRequestErr)
		}
		shutdownCtx, cancel := context.WithTimeout(context.Background(), qemuStopBound(config.QEMU))
		defer cancel()
		shutdownErr := process.Stop(shutdownCtx)
		if !shutdownErr.ProcessExited {
			<-process.done
			shutdownErr = process.Stop(context.Background())
		}
		var baseIntegrityVerified *bool
		runDisksRetained := false
		eacsOverlayRetained := false
		if overlay != nil && shutdownErr.ProcessExited {
			baseContext, baseCancel := context.WithTimeout(context.Background(), runBaseIntegrityTimeout)
			var verified bool
			var diskCleanupErr error
			if config.VMappleDisks != nil && config.VMappleDisks.RetainForEACS {
				// EACS keeps the writable root/AUX pair, so it bypasses the usual
				// cleanup helper that verifies the immutable base tuple. Record the
				// same verification before retention clears the overlay handle.
				verifyErr := verifyRunBaseIntegrity(baseContext, config, *overlay)
				verified = verifyErr == nil
				baseIntegrityVerified = &verified
				if verifyErr != nil {
					diskCleanupErr = errors.Join(diskCleanupErr, fmt.Errorf("run base integrity: %w", verifyErr))
				}
			}
			if handled, retained, retentionErr := retainEACSOverlayAfterQEMUExit(config, shutdownErr, &overlay); handled {
				eacsOverlayRetained = retained
				diskCleanupErr = errors.Join(diskCleanupErr, retentionErr)
			} else {
				if canRetainRunDisksForPromotion(config, shutdownErr, document, jobErr, readyEvidence, nativeReadiness, baselineHandoff) {
					verifyErr := verifyRunBaseIntegrity(baseContext, config, *overlay)
					if verifyErr == nil {
						verifyErr = verifyRetainedRunDisks(config, *overlay)
					}
					if verifyErr == nil {
						verified = true
						runDisksRetained = true
						overlay = nil
					} else {
						diskCleanupErr = fmt.Errorf("run disk retention check: %w", verifyErr)
					}
				}
				if !runDisksRetained {
					removed, baseVerified, cleanupErr := cleanupVMappleRunDisks(baseContext, config, overlay, true)
					verified = baseVerified != nil && *baseVerified
					diskCleanupErr = errors.Join(diskCleanupErr, cleanupErr)
					if removed {
						overlay = nil
					}
				}
				baseIntegrityVerified = &verified
			}
			baseCancel()
			jobErr = errors.Join(jobErr, diskCleanupErr)
		}
		if jobService != nil {
			jobService.markPromotionRetained(runDisksRetained)
		}
		pending := daemonRunFinalization{
			outcome: OutcomeInfrastructureError, reasonCode: "JOB_RESULT_UNAVAILABLE",
			reason: "guest job result was not durably produced", jobResult: document,
			baseIntegrityVerified: baseIntegrityVerified, runDisksRetained: runDisksRetained,
			eacsOverlayRetained: eacsOverlayRetained,
		}
		if document != nil {
			pending.outcome = RunOutcome(document.Outcome)
			pending.reasonCode = document.PrimaryReasonCode
			pending.reason = "guest job completed with outcome " + string(document.Outcome)
			if document.TransportError {
				pending.transportError = boolPointer(true)
			}
			if document.Outcome == job.OutcomeTimedOut {
				pending.timeoutPhase = stringPointer("guest_job")
			}
			if document.Outcome == job.OutcomeCancelled {
				pending.cancellationPhase = stringPointer("guest_job")
			}
			if document.Outcome == job.OutcomeResultUnknown {
				pending.uncertaintyReason = stringPointer(document.PrimaryReasonCode)
			}
		}
		pending.jobErr = errors.Join(jobErr, stopResultError(shutdownErr))
		if pending.jobErr != nil {
			if pending.outcome != OutcomeTimedOut && pending.outcome != OutcomeCancelled && pending.outcome != OutcomeResultUnknown {
				pending.outcome = OutcomeInfrastructureError
				pending.reasonCode = "JOB_FINALIZATION_FAILED"
			}
			pending.infrastructureError = stringPointer(pending.jobErr.Error())
			pending.reason = describeStop(pending.reason+"; job or QEMU finalization failed", shutdownErr)
		}
		if pending.reasonCode == "" {
			pending.reasonCode = defaultRunReasonCode(pending.outcome)
		}
		pendingFinalization = &pending
		jobFinalized <- struct{}{}
		return pending.jobErr
	}
	stopHandler := func() (StopResult, error) {
		if jobService != nil {
			jobService.cancelAndWait(nil)
		}
		stopMu.Lock()
		defer stopMu.Unlock()
		if journal.State() == StateFinished {
			return process.Stop(context.Background()), nil
		}
		if pendingFinalization != nil {
			return process.Stop(context.Background()), nil
		}
		if journal.State() != StateStopping {
			if err := journal.Transition(StateStopping, "control stop requested"); err != nil {
				return StopResult{}, fmt.Errorf("journal STOPPING: %w", err)
			}
		}
		if readinessCancel != nil {
			readinessCancel()
		}
		if validationCancel != nil {
			validationCancel()
		}
		result := process.Stop(context.Background())
		if !result.ProcessExited {
			return result, errors.New("owned QEMU process exit was not confirmed")
		}
		retained := false
		var retentionErr error
		var retentionMessage *string
		if config.VMappleDisks != nil && config.VMappleDisks.RetainForEACS && overlay != nil {
			retentionErr = overlay.RetainAfterQEMUExit()
			if retentionErr != nil {
				retentionMessage = stringPointer(retentionErr.Error())
			} else {
				retained = true
			}
			overlay = nil
		}
		reason := describeStop("control stop requested", result)
		pendingFinalization = &daemonRunFinalization{
			outcome: OutcomeCancelled, reasonCode: "CONTROL_STOPPED", reason: reason,
			cancellationPhase: stringPointer("qemu_shutdown"), eacsOverlayRetained: retained,
			jobErr: retentionErr, infrastructureError: retentionMessage,
		}
		return result, retentionErr
	}
	startGuestJob := func() error {
		stopMu.Lock()
		defer stopMu.Unlock()
		if err := validateJobReadiness(); err != nil {
			return err
		}
		if err := journal.Transition(StateJobRunning, "durable user-job start intent recorded"); err != nil {
			return fmt.Errorf("journal JOB_RUNNING: %w", err)
		}
		return nil
	}
	if jobOps == nil {
		jobService = newDaemonGuestJobService(ctx, config, startGuestJob, finishGuestJob)
	} else {
		jobService = newDaemonGuestJobServiceWithOps(ctx, config, startGuestJob, finishGuestJob, *jobOps)
	}
	jobService.deadlineObserver = phaseRecorder.record
	jobService.admit = func() error {
		stopMu.Lock()
		defer stopMu.Unlock()
		if expirePreJobIdleIfNeeded() {
			return errors.New("VM pre-job idle deadline expired before job acceptance")
		}
		return nil
	}
	jobService.ready = func() error {
		stopMu.Lock()
		defer stopMu.Unlock()
		return validateJobReadiness()
	}
	jobService.networkIsolationReady = func() bool {
		stopMu.Lock()
		defer stopMu.Unlock()
		return JobNetworkIsIsolated(config.Network, nativeReadiness)
	}
	jobService.storageMonitor = storageMonitor
	defer func() {
		if err := jobService.close(); err != nil {
			fmt.Fprintf(os.Stderr, "supervisor daemon: close guest-job store: %v\n", err)
		}
	}()
	handlers := jobService.handlers()
	if nativeValidationCanBeStartedByControl(config) {
		handlers.NativeValidationStart = startProvisionedNativeValidation
	}
	server, err := NewControlServerWithHandlers(ctx, config.RunID, config.ControlSocketPath, process, stopHandler, handlers)
	if err != nil {
		if readinessCancel != nil {
			readinessCancel()
		}
		if validationCancel != nil {
			validationCancel()
		}
		result := process.Stop(context.Background())
		if !result.ProcessExited {
			fmt.Fprintf(os.Stderr, "supervisor daemon: control server creation failed and QEMU exit is unconfirmed; retaining process ownership: %s\n", result.Reason)
			<-process.done
			result = process.Stop(context.Background())
		}
		startErr := fmt.Errorf("supervisor daemon: create control server: %w", err)
		cleanup := daemonCleanupEvidence(config, result, true, errors.Join(err, stopResultError(result)))
		journalErr := finishDaemonJournal(journal, OutcomeInfrastructureError, describeStop(startErr.Error(), result), phaseRecorder.evidence(cleanup))
		return errors.Join(startErr, stopResultError(result), journalErr)
	}
	var readinessResult chan error
	var readinessPending <-chan error
	if config.GuestReadiness != nil {
		readinessResult = make(chan error, 1)
		readinessPending = readinessResult
		go func() {
			evidence, probeErr := readGuestReadiness(readinessCtx, config, guestReadinessRetryInterval)
			if probeErr == nil {
				probeErr = recordOSReady(evidence)
			}
			if probeErr == nil && nativeValidationCanBeStartedByControl(config) {
				validationStartCtx, cancelValidationStart := nativeValidationStartContext(ctx, readinessCtx, config)
				probeErr = waitForNativeValidationStart(validationStartCtx, nativeValidationStart)
				cancelValidationStart()
			}
			if probeErr == nil && config.ValidationReadiness != nil {
				validationCtx, validationDone, err := beginNativeValidation()
				if err != nil {
					probeErr = err
				} else {
					var supplied *NativeReadinessEvidence
					var result guestprobe.NativeSmokeResult
					var nativeErr error
					if nativeValidationCanBeStartedByControl(config) {
						select {
						case supplied = <-provisionedNativeReadiness:
						case <-validationCtx.Done():
							nativeErr = nativeReadinessContextError(validationCtx.Err())
						}
					}
					if nativeErr == nil && supplied == nil {
						result, nativeErr = readNativeReadiness(validationCtx, config, evidence, nativeSmokeRetryInterval)
					}
					validationDone()
					if nativeErr != nil {
						probeErr = nativeErr
					} else if supplied != nil {
						if err := retainNativeReadiness(*supplied); err != nil {
							probeErr = err
						} else if err := recordValidationReady(*supplied); err != nil {
							probeErr = err
						}
					} else {
						nativeEvidence, evidenceErr := NativeReadinessEvidenceFromProbe(filepath.Dir(config.QEMU.QMPPath), result)
						if evidenceErr != nil {
							probeErr = &guestprobe.ProbeError{Code: "NATIVE_SMOKE_FAILED", Err: evidenceErr}
						} else if err := retainNativeReadiness(nativeEvidence); err != nil {
							probeErr = err
						} else if !nativeEvidence.Evaluation.Passed {
							probeErr = &guestprobe.ProbeError{Code: "NATIVE_SMOKE_ASSERTION_FAILED", Err: errors.New("one or more fixed native-smoke assertions failed")}
						} else {
							probeErr = recordValidationReady(nativeEvidence)
						}
					}
				}
			}
			readinessResult <- probeErr
		}()
	}

	monitorTicker := time.NewTicker(pollInterval)
	defer monitorTicker.Stop()
	var storageCapacityError error
	var readinessErr error
	var guestShutdownAfterValidation bool
	var idleTimer *time.Timer
	var idleTimerC <-chan time.Time
	var finalizationTimer *time.Timer
	var finalizationGraceC <-chan time.Time
	var readyForJobC <-chan time.Time = readyForJob
	defer func() {
		if idleTimer != nil {
			idleTimer.Stop()
		}
		if finalizationTimer != nil {
			finalizationTimer.Stop()
		}
	}()
	processDone := (<-chan struct{})(process.done)
	active := true
	for active {
		select {
		case readyAt := <-readyForJobC:
			readyForJobC = nil
			if idleTimer == nil {
				timeout := time.Duration(config.IdleTimeoutSeconds) * time.Second
				_, remaining, err := preJobIdleDeadline(readyAt, timeout)
				if err != nil {
					readinessErr = err
					active = false
					break
				}
				idleTimer = time.NewTimer(remaining)
				idleTimerC = idleTimer.C
			}
		case <-idleTimerC:
			idleTimerC = nil
			stopMu.Lock()
			if expirePreJobIdleIfNeeded() {
				active = false
			}
			stopMu.Unlock()
		case <-idleTimeoutTriggered:
			active = false
		case <-finalizationGraceC:
			finalizationGraceC = nil
			active = false
		case err := <-readinessPending:
			readinessPending = nil
			if err != nil && !(errors.Is(err, context.Canceled) && (ctx.Err() != nil || journal.State() != StateBooting)) {
				readinessErr = err
				active = false
			}
		case <-ctx.Done():
			active = false
		case <-jobFinalized:
			active = false
		case <-processDone:
			processDone = nil
			state := journal.State()
			if state == StateStopping {
				// Preserve the control socket briefly after QEMU exits. A stop
				// client can then request durable finalization and observe its
				// result instead of racing the supervisor's socket teardown.
				if finalizationTimer == nil {
					finalizationTimer = time.NewTimer(controlFinalizationGrace)
					finalizationGraceC = finalizationTimer.C
				}
				readyForJobC = nil
				readinessPending = nil
				if readinessCancel != nil {
					readinessCancel()
				}
				if validationCancel != nil {
					validationCancel()
				}
				continue
			}
			if state == StateValidationReady {
				stopResult := process.Stop(context.Background())
				if isCleanGuestShutdownAfterValidation(state, stopResult) {
					guestShutdownAfterValidation = true
					if err := journal.Transition(StateStopping, "guest requested orderly shutdown after VALIDATION_READY"); err != nil {
						readinessErr = fmt.Errorf("journal STOPPING after guest shutdown: %w", err)
					}
				} else {
					readinessErr = &guestprobe.ProbeError{Code: "QEMU_EXITED_UNEXPECTEDLY", Err: errors.New("QEMU process exited before supervisor shutdown")}
				}
			} else if state != StateStopping && state != StateFinished {
				code := "QEMU_EXITED_BEFORE_OS_READY"
				if state == StateOSReady || state == StateValidatingCapabilities || state == StateValidationReady {
					code = "QEMU_EXITED_UNEXPECTEDLY"
				}
				readinessErr = &guestprobe.ProbeError{Code: code, Err: errors.New("QEMU process exited before supervisor shutdown")}
			}
			active = false
		case <-server.Done():
			active = false
		case <-monitorTicker.C:
			if finalizationGraceC != nil {
				break
			}
			if config.VMappleDisks != nil && config.VMappleDisks.RangeBackedBaseManifestPath != "" && !process.exited() {
				if err := reportRangeBackedSourcePageCacheGrowth(storageMonitor, config.VMappleDisks.ImageStoreDir, sourcePageCacheAllocatedBaseline); err != nil {
					storageCapacityError = err
					active = false
					break
				}
			}
			stopMu.Lock()
			var overlayGrowthErr error
			if overlay != nil && !process.exited() {
				overlayGrowthErr = reportVMappleWritableGrowth(storageMonitor, overlay, resumedRootAllocation)
			}
			stopMu.Unlock()
			if overlayGrowthErr != nil && (errors.Is(overlayGrowthErr, storage.ErrComponentLimitExceeded) || !process.exited()) {
				storageCapacityError = overlayGrowthErr
				active = false
				break
			}
			availableBytes, probeErr := uint64(0), error(nil)
			if config.VMappleDisks != nil {
				availableBytes, probeErr = storageMonitor.AvailableBytes()
			} else {
				availableBytes, probeErr = available(config.Storage.Directory)
			}
			if probeErr != nil {
				storageCapacityError = fmt.Errorf("%w: monitor filesystem at %q: %v", storage.ErrResourceEstimateRequired, config.Storage.Directory, probeErr)
				active = false
				break
			}
			if _, err := storage.CheckRetainedMargin(availableBytes, config.Storage.Budget); err != nil {
				storageCapacityError = err
				active = false
			}
		}
	}
	if readinessCancel != nil {
		readinessCancel()
	}
	if validationCancel != nil {
		validationCancel()
	}
	if jobService != nil {
		jobService.cancelAndWait(storageCapacityError)
	}
	if readinessPending != nil {
		<-readinessPending
	}

	outcome := OutcomeInfrastructureError
	terminationReason := "control server ended unexpectedly"
	var evidence RunResultEvidence
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		outcome = OutcomeTimedOut
		terminationReason = "supervisor context deadline exceeded"
		evidence.TimeoutPhase = stringPointer("supervisor_lifetime")
	} else if errors.Is(ctx.Err(), context.Canceled) {
		outcome = OutcomeCancelled
		terminationReason = "supervisor cancellation requested"
		evidence.CancellationPhase = stringPointer("supervisor_lifetime")
	}
	if ctx.Err() == nil {
		outcome = OutcomeInfrastructureError
	}
	if storageCapacityError != nil {
		outcome = OutcomeInfrastructureError
		terminationReason = fmt.Sprintf("storage monitor stopped QEMU: %v", storageCapacityError)
	}
	if readinessErr != nil {
		if config.ValidationReadiness != nil && readyEvidence != nil {
			code := nativeReadinessReasonCode(readinessErr)
			terminationReason = "guest native readiness failed (" + code + ")"
			switch code {
			case "NATIVE_SMOKE_TIMEOUT":
				outcome = OutcomeTimedOut
			case "NATIVE_SMOKE_CANCELLED":
				if ctx.Err() != nil {
					outcome = OutcomeCancelled
				}
			case "NATIVE_SMOKE_ASSERTION_FAILED", "NATIVE_SMOKE_FAILED", "NATIVE_SMOKE_PROTOCOL_INVALID", "NATIVE_SMOKE_OUTPUT_TOO_LARGE":
				outcome = OutcomeBlocked
			default:
				outcome = OutcomeInfrastructureError
			}
		} else {
			code := guestReadinessReasonCode(readinessErr)
			terminationReason = "guest OS_READY probe failed (" + code + ")"
			if code == "OS_READY_TIMEOUT" {
				outcome = OutcomeTimedOut
			} else {
				outcome = OutcomeInfrastructureError
			}
		}
	}
	if guestShutdownAfterValidation && readinessErr == nil && storageCapacityError == nil {
		outcome = OutcomeBlocked
		terminationReason = "guest completed an orderly shutdown after VALIDATION_READY; no guest job was submitted"
	}
	stopMu.Lock()
	if ctx.Err() == nil {
		expirePreJobIdleIfNeeded()
	}
	idleTimedOutAtShutdown := idleTimedOut
	idleJournalErrorAtShutdown := idleJournalError
	if idleTimedOutAtShutdown {
		outcome = OutcomeTimedOut
		terminationReason = "VM exceeded the pre-job idle deadline before a user job was dispatched"
		if idleJournalErrorAtShutdown != nil {
			terminationReason = joinReason(terminationReason, idleJournalErrorAtShutdown.Error())
		}
	}
	if journal.State() != StateStopping && journal.State() != StateFinished {
		if err := journal.Transition(StateStopping, terminationReason); err != nil {
			fmt.Fprintf(os.Stderr, "supervisor daemon: could not journal STOPPING; continuing bounded cleanup: %v\n", err)
			terminationReason = joinReason(terminationReason, "could not journal STOPPING: "+err.Error())
		}
	}
	stopMu.Unlock()

	shutdownCtx, cancel := context.WithTimeout(context.Background(), qemuStopBound(config.QEMU))
	defer cancel()
	shutdownErr := server.Close(shutdownCtx)
	if shutdownErr != nil {
		fmt.Fprintf(os.Stderr, "supervisor daemon: shutdown cleanup is unconfirmed; retaining process ownership: %v\n", shutdownErr)
		<-server.Done()
		if !process.exited() {
			<-process.done
		}
	}
	result := process.Stop(context.Background())
	if !result.ProcessExited {
		<-process.done
		result = process.Stop(context.Background())
	}
	if jobService != nil {
		finalizeCtx, finalizeCancel := context.WithTimeout(context.Background(), 30*time.Second)
		if err := jobService.finalize(finalizeCtx); err != nil {
			shutdownErr = errors.Join(shutdownErr, fmt.Errorf("finalize guest authentication evidence: %w", err))
		}
		finalizeCancel()
	}
	if result.ProcessExited {
		if err := waitForQEMUProcessGroupAndDescendantsExit(runDir, config.QEMU.QMPPath, process.ProcessGroupID(), defaults(config.QEMU).QMPQuitTimeout); err != nil {
			return fmt.Errorf("supervisor daemon: run-owned QEMU descendants remain; leaving the journal unfinished for recovery: %w", err)
		}
	}
	var eacsOverlayRetained bool
	var eacsRetentionErr error
	if result.ProcessExited {
		_, eacsOverlayRetained, eacsRetentionErr = retainEACSOverlayAfterQEMUExit(config, result, &overlay)
	}
	stopMu.Lock()
	if pendingFinalization != nil && journal.State() != StateFinished {
		pending := pendingFinalization
		cleanupErr := errors.Join(pending.jobErr, shutdownErr, stopResultError(result))
		cleanup := daemonCleanupEvidence(config, result, true, cleanupErr)
		cleanup.BaseIntegrityVerified = pending.baseIntegrityVerified
		cleanup.RunDisksRetained = pending.runDisksRetained
		cleanup.EACSOverlayRetained = pending.eacsOverlayRetained
		if pending.jobResult != nil && (pending.outcome == OutcomePassed || pending.outcome == OutcomeFailed) &&
			(cleanup.ProcessCleanupVerified == nil || !*cleanup.ProcessCleanupVerified ||
				cleanup.PortCleanupVerified == nil || !*cleanup.PortCleanupVerified ||
				cleanup.BaseIntegrityVerified == nil || !*cleanup.BaseIntegrityVerified) {
			cleanup.Errors = appendUniqueString(cleanup.Errors, "run cleanup evidence is incomplete")
		}
		evidence = phaseRecorder.evidence(cleanup)
		applyOSReadyRunEvidence(&evidence, readyEvidence, guestIdentity)
		applyNativeReadinessRunEvidence(&evidence, nativeReadiness)
		recordGuestShutdownAfterValidation(&evidence, guestShutdownAfterValidation, readinessErr, storageCapacityError)
		evidence.JobResult = pending.jobResult
		evidence.TransportError = cloneBool(pending.transportError)
		evidence.UncertaintyReason = cloneStringPointer(pending.uncertaintyReason)
		evidence.CancellationPhase = cloneStringPointer(pending.cancellationPhase)
		evidence.TimeoutPhase = cloneStringPointer(pending.timeoutPhase)
		evidence.InfrastructureError = cloneStringPointer(pending.infrastructureError)
		outcome := pending.outcome
		reasonCode := pending.reasonCode
		reason := pending.reason
		if evidence.JobResult != nil {
			if digestErr := applyRunInputDigestEvidence(config, &evidence); digestErr != nil {
				evidence.Limitations = appendUniqueString(evidence.Limitations, "Run input digest verification failed: "+digestErr.Error())
				if outcome == OutcomePassed {
					outcome = OutcomeInfrastructureError
					reasonCode = "RUN_ACCEPTANCE_EVIDENCE_INCOMPLETE"
					reason = "guest job passed; resolved run input digest evidence is incomplete"
					evidence.InfrastructureError = stringPointer("run input digest verification: " + digestErr.Error())
				}
			}
		}
		if len(cleanup.Errors) != 0 && (outcome == OutcomePassed || outcome == OutcomeFailed) {
			outcome = OutcomeInfrastructureError
			reasonCode = "RUN_ACCEPTANCE_EVIDENCE_INCOMPLETE"
			reason = "guest job completed; run-owned cleanup evidence is incomplete"
			evidence.InfrastructureError = stringPointer("run-owned cleanup evidence is incomplete")
		}
		if cleanupErr != nil {
			if outcome != OutcomeTimedOut && outcome != OutcomeCancelled && outcome != OutcomeResultUnknown {
				outcome = OutcomeInfrastructureError
				if reasonCode == "" || reasonCode == defaultRunReasonCode(pending.outcome) {
					reasonCode = "RUN_FINALIZATION_FAILED"
				}
			}
			var previousInfrastructure error
			if evidence.InfrastructureError != nil {
				previousInfrastructure = errors.New(*evidence.InfrastructureError)
			}
			evidence.InfrastructureError = stringPointer(errors.Join(previousInfrastructure, cleanupErr).Error())
			reason = describeStop(reason+"; run finalization failed", result)
		}
		if storageCapacityError != nil {
			outcome = OutcomeInfrastructureError
			reasonCode = storageReasonCode(storageCapacityError)
			reason = fmt.Sprintf("run storage monitor stopped QEMU: %v", storageCapacityError)
			var previousInfrastructure error
			if evidence.InfrastructureError != nil {
				previousInfrastructure = errors.New(*evidence.InfrastructureError)
			}
			evidence.InfrastructureError = stringPointer(errors.Join(previousInfrastructure, storageCapacityError).Error())
		}
		if outcome == OutcomePassed {
			if err := validatePassedRunEvidence(evidence); err != nil {
				outcome = OutcomeInfrastructureError
				reasonCode = "RUN_ACCEPTANCE_EVIDENCE_INCOMPLETE"
				reason = "guest job passed; required run acceptance evidence is incomplete"
				evidence.InfrastructureError = stringPointer(err.Error())
			}
		}
		if reasonCode == "" {
			reasonCode = defaultRunReasonCode(outcome)
		}
		evidence.PrimaryReasonCode = reasonCode
		if err := journal.FinishWithEvidence(outcome, reason, evidence); err != nil {
			stopMu.Unlock()
			return errors.Join(fmt.Errorf("supervisor daemon: finalize completed run journal: %w", err), shutdownErr, stopResultError(result))
		}
		stopMu.Unlock()
		if shutdownErr != nil {
			return fmt.Errorf("supervisor daemon: shutdown: %w", shutdownErr)
		}
		if !result.ProcessExited {
			return fmt.Errorf("supervisor daemon: owned process exit is unconfirmed: %s", result.Reason)
		}
		if storageCapacityError != nil {
			return errors.Join(fmt.Errorf("supervisor daemon: storage capacity monitor: %w", storageCapacityError), stopResultError(result))
		}
		return nil
	}
	finishedByControlStop := journal.State() == StateFinished
	if !finishedByControlStop {
		if (shutdownErr != nil || !result.ProcessExited) && outcome != OutcomeCancelled && outcome != OutcomeTimedOut {
			outcome = OutcomeInfrastructureError
		}
		if shutdownErr != nil {
			terminationReason = describeStop(terminationReason+"; shutdown cleanup failed: "+shutdownErr.Error(), result)
		} else {
			terminationReason = describeStop(terminationReason, result)
		}
		cleanup := daemonCleanupEvidence(config, result, true, errors.Join(shutdownErr, stopResultError(result), eacsRetentionErr))
		cleanup.EACSOverlayRetained = eacsOverlayRetained
		evidence = phaseRecorder.evidence(cleanup)
		applyOSReadyRunEvidence(&evidence, readyEvidence, guestIdentity)
		applyNativeReadinessRunEvidence(&evidence, nativeReadiness)
		recordGuestShutdownAfterValidation(&evidence, guestShutdownAfterValidation, readinessErr, storageCapacityError)
		if readinessErr != nil {
			code := guestReadinessReasonCode(readinessErr)
			if config.ValidationReadiness != nil && readyEvidence != nil {
				code = nativeReadinessReasonCode(readinessErr)
			}
			evidence.PrimaryReasonCode = code
			if code == "OS_READY_TIMEOUT" {
				evidence.TimeoutPhase = stringPointer("guest_os_ready")
			} else if code == "NATIVE_SMOKE_TIMEOUT" {
				evidence.TimeoutPhase = stringPointer("guest_validation_ready")
			} else if strings.HasPrefix(code, "NATIVE_SMOKE_") {
				if evidence.Capabilities == nil {
					evidence.Capabilities = make(map[string]string)
				}
				evidence.Capabilities["native_toolchain"] = "failed"
			}
			if code != "OS_READY_TIMEOUT" && code != "NATIVE_SMOKE_TIMEOUT" && !strings.HasPrefix(code, "NATIVE_SMOKE_") {
				evidence.InfrastructureError = stringPointer(code)
			} else {
				evidence.InfrastructureError = nil
			}
		}
		if eacsRetentionErr != nil {
			outcome = OutcomeInfrastructureError
			evidence.PrimaryReasonCode = "EACS_RETENTION_FAILED"
			evidence.InfrastructureError = stringPointer(eacsRetentionErr.Error())
			terminationReason = describeStop(terminationReason+"; EACS disk retention failed: "+eacsRetentionErr.Error(), result)
		}
		if storageCapacityError != nil {
			evidence.PrimaryReasonCode = storageReasonCode(storageCapacityError)
			evidence.InfrastructureError = stringPointer(storageCapacityError.Error())
			evidence.Limitations = append(evidence.Limitations, "QEMU was stopped after a managed disk bound was exceeded, the filesystem reserve was lost, or capacity could no longer be measured.")
		}
		if readinessErr != nil && config.ValidationReadiness == nil && guestReadinessReasonCode(readinessErr) == "OS_READY_TIMEOUT" {
			evidence.TimeoutPhase = stringPointer("guest_os_ready")
		} else if readinessErr != nil && config.ValidationReadiness != nil && readyEvidence != nil && nativeReadinessReasonCode(readinessErr) == "NATIVE_SMOKE_TIMEOUT" {
			evidence.TimeoutPhase = stringPointer("guest_validation_ready")
		} else if outcome == OutcomeTimedOut && !idleTimedOutAtShutdown {
			evidence.TimeoutPhase = stringPointer("supervisor_lifetime")
		} else if outcome == OutcomeCancelled {
			evidence.CancellationPhase = stringPointer("supervisor_lifetime")
		}
		if idleTimedOutAtShutdown {
			evidence.PrimaryReasonCode = "VM_IDLE_TIMEOUT"
			evidence.TimeoutPhase = stringPointer("pre_job_idle")
			if idleJournalErrorAtShutdown != nil {
				evidence.InfrastructureError = stringPointer(idleJournalErrorAtShutdown.Error())
			}
		}
		if err := journal.FinishWithEvidence(outcome, terminationReason, evidence); err != nil {
			stopMu.Unlock()
			return errors.Join(fmt.Errorf("supervisor daemon: finalize lifecycle journal: %w", err), shutdownErr, stopResultError(result))
		}
	}
	stopMu.Unlock()
	if finishedByControlStop {
		if shutdownErr != nil {
			return fmt.Errorf("supervisor daemon: shutdown: %w", shutdownErr)
		}
		if !result.ProcessExited {
			return fmt.Errorf("supervisor daemon: owned process exit is unconfirmed: %s", result.Reason)
		}
		return nil
	}
	if shutdownErr != nil {
		return fmt.Errorf("supervisor daemon: shutdown: %w", shutdownErr)
	}
	if !result.ProcessExited {
		return fmt.Errorf("supervisor daemon: owned process exit is unconfirmed: %s", result.Reason)
	}
	if storageCapacityError != nil {
		return errors.Join(fmt.Errorf("supervisor daemon: storage capacity monitor: %w", storageCapacityError), shutdownErr, stopResultError(result))
	}
	return nil
}

func waitForNativeValidationStart(ctx context.Context, start <-chan struct{}) error {
	select {
	case <-start:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func nativeValidationStartContext(ctx, osReadyContext context.Context, config DaemonConfig) (context.Context, context.CancelFunc) {
	if nativeValidationCanBeStartedByControl(config) {
		// Cloud toolchain streaming and a cold Swift prewarm happen after OS_READY.
		// Keep that provisioning window independent from the boot-to-OS_READY deadline.
		return context.WithTimeout(ctx, provisionedNativeValidationStartTimeout)
	}
	return osReadyContext, func() {}
}

func nativeValidationCanBeStartedByControl(config DaemonConfig) bool {
	if config.ValidationReadiness == nil {
		return false
	}
	if config.Network.Mode == NetworkModeProvisioning {
		return true
	}
	return config.Network.Mode == NetworkModeOfflineValidation && config.VMappleDisks != nil &&
		config.VMappleDisks.Qualification && config.VMappleDisks.QualificationGuestReadiness
}

func startQEMUWithReadinessDeadline(
	ctx context.Context,
	readiness *GuestReadinessConfig,
	qemuConfig Config,
	observe func(string, time.Time, time.Duration),
) (*Process, context.Context, context.CancelFunc, error) {
	bootCtx := ctx
	var cancel context.CancelFunc
	if readiness != nil {
		if readiness.TimeoutSeconds <= 0 {
			return nil, nil, nil, errors.New("supervisor daemon: guest OS_READY timeout must be positive")
		}
		timeout := time.Duration(readiness.TimeoutSeconds) * time.Second
		started := time.Now()
		if observe != nil {
			observe("guest_os_ready", started, timeout)
		}
		bootCtx, cancel = context.WithDeadline(ctx, started.Add(timeout))
	}
	process, err := startWithPhaseObserver(bootCtx, qemuConfig, observe)
	return process, bootCtx, cancel, err
}

func preJobIdleDeadline(readyAt time.Time, timeout time.Duration) (time.Time, time.Duration, error) {
	if readyAt.IsZero() || timeout <= 0 {
		return time.Time{}, 0, errors.New("supervisor daemon: readiness time and positive idle timeout are required")
	}
	deadline := readyAt.Add(timeout)
	remaining := time.Until(deadline)
	if remaining < 0 {
		remaining = 0
	}
	return deadline, remaining, nil
}

func preJobIdleReadyState(config DaemonConfig) LifecycleState {
	if config.ValidationReadiness != nil {
		return StateValidationReady
	}
	return StateOSReady
}

func preJobIdleExpired(config DaemonConfig, state LifecycleState) bool {
	return state == preJobIdleReadyState(config)
}

func preJobIdleDeadlineExpired(config DaemonConfig, state LifecycleState, deadline, now time.Time) bool {
	return preJobIdleExpired(config, state) && !deadline.IsZero() && !now.Before(deadline)
}

func expirePreJobIdleDeadline(journal *Journal, config DaemonConfig, deadline, now time.Time) (bool, error) {
	if !preJobIdleDeadlineExpired(config, journal.State(), deadline, now) {
		return false, nil
	}
	if err := journal.Transition(StateStopping, "VM exceeded the pre-job idle deadline"); err != nil {
		return true, err
	}
	return true, nil
}

func storageReasonCode(err error) string {
	var limitExceeded *storage.ComponentLimitExceededError
	if errors.As(err, &limitExceeded) && limitExceeded.Component == storage.ComponentRunWritableGrowth {
		return "RUN_WRITABLE_GROWTH_LIMIT_EXCEEDED"
	}
	if errors.Is(err, storage.ErrInsufficientSpace) {
		return "INSUFFICIENT_SPACE"
	}
	return "RESOURCE_ESTIMATE_REQUIRED"
}

func finishDaemonJournal(journal *Journal, outcome RunOutcome, reason string, evidence RunResultEvidence) error {
	if err := journal.Transition(StateStopping, reason); err != nil {
		return fmt.Errorf("journal STOPPING: %w", err)
	}
	if err := journal.FinishWithEvidence(outcome, reason, evidence); err != nil {
		return fmt.Errorf("journal final result: %w", err)
	}
	return nil
}

type daemonPhaseRecorder struct {
	mu            sync.Mutex
	deadlinesUTC  map[string]string
	timeoutsMS    map[string]int64
	lastPhaseName string
}

func newDaemonPhaseRecorder(config Config) *daemonPhaseRecorder {
	config = defaults(config)
	configured := map[string]time.Duration{
		"qmp_connect":             config.ConnectTimeout,
		"guest_powerdown_request": config.CommandTimeout,
		"graceful_shutdown":       config.GracefulStopTimeout,
		"qmp_quit_request":        config.CommandTimeout,
		"qmp_quit_wait":           config.QMPQuitTimeout,
		"process_term_wait":       config.TERMTimeout,
		"process_kill_wait":       config.KILLTimeout,
		"qmp_event_drain":         config.CommandTimeout,
		"qemu_shutdown":           qemuStopBound(config),
	}
	timeouts := make(map[string]int64, len(configured))
	for name, timeout := range configured {
		timeouts[name] = durationMillisCeil(timeout)
	}
	return &daemonPhaseRecorder{deadlinesUTC: map[string]string{}, timeoutsMS: timeouts}
}

func (r *daemonPhaseRecorder) record(name string, started time.Time, timeout time.Duration) {
	if name == "" || timeout <= 0 {
		return
	}
	r.mu.Lock()
	r.deadlinesUTC[name] = started.Add(timeout).UTC().Format(time.RFC3339Nano)
	if _, ok := r.timeoutsMS[name]; !ok {
		r.timeoutsMS[name] = durationMillisCeil(timeout)
	}
	r.lastPhaseName = name
	r.mu.Unlock()
}

func (r *daemonPhaseRecorder) recordDeadline(name string, deadline time.Time, timeout time.Duration) {
	if name == "" || deadline.IsZero() || timeout <= 0 {
		return
	}
	r.mu.Lock()
	r.deadlinesUTC[name] = deadline.UTC().Format(time.RFC3339Nano)
	r.timeoutsMS[name] = durationMillisCeil(timeout)
	r.lastPhaseName = name
	r.mu.Unlock()
}

func (r *daemonPhaseRecorder) lastPhaseOr(fallback string) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.lastPhaseName != "" {
		return r.lastPhaseName
	}
	return fallback
}

func (r *daemonPhaseRecorder) evidence(cleanup RunCleanupEvidence) RunResultEvidence {
	r.mu.Lock()
	defer r.mu.Unlock()
	deadlines := make(map[string]string, len(r.deadlinesUTC))
	for name, deadline := range r.deadlinesUTC {
		deadlines[name] = deadline
	}
	timeouts := make(map[string]int64, len(r.timeoutsMS))
	for name, timeout := range r.timeoutsMS {
		timeouts[name] = timeout
	}
	return RunResultEvidence{
		PhaseDeadlinesUTC: deadlines,
		PhaseTimeoutsMS:   timeouts,
		Cleanup:           cloneRunCleanup(cleanup),
	}
}

func durationMillisCeil(value time.Duration) int64 {
	ms := value.Milliseconds()
	if value%time.Millisecond != 0 {
		ms++
	}
	return ms
}

func daemonCleanupEvidence(config DaemonConfig, result StopResult, portCleanupKnown bool, cleanupErr error) RunCleanupEvidence {
	stopResult := result
	processExited := result.ProcessExited
	processClean := result.ProcessExited && processGroupExited(result.ProcessGroup)
	cleanup := RunCleanupEvidence{
		ShutdownMode:           stringPointer(result.Method),
		StopResult:             &stopResult,
		QEMUProcessExited:      boolPointer(processExited),
		GuestShutdown:          boolPointer(result.GuestShutdown),
		ProcessCleanupVerified: boolPointer(processClean),
		Errors:                 []string{},
	}
	if result.ProcessExited && result.ExitCode >= 0 {
		exitCode := result.ExitCode
		cleanup.QEMUExitCode = &exitCode
	}
	if portCleanupKnown {
		portsClean := daemonPortsExited(config)
		cleanup.PortCleanupVerified = boolPointer(portsClean)
		if !portsClean {
			cleanup.Errors = appendUniqueString(cleanup.Errors, "one or more run-owned Unix sockets remain after shutdown")
		}
	}
	if result.Reason != "" {
		cleanup.Errors = appendUniqueString(cleanup.Errors, result.Reason)
	}
	for _, message := range []string{result.ControlLogError, result.OutputLogError, result.SerialLogError} {
		if message != "" {
			cleanup.Errors = appendUniqueString(cleanup.Errors, message)
		}
	}
	if !processExited {
		cleanup.Errors = appendUniqueString(cleanup.Errors, "QEMU process exit was not confirmed")
	}
	if !processClean {
		cleanup.Errors = appendUniqueString(cleanup.Errors, "owned QEMU process group was not confirmed empty")
	}
	if cleanupErr != nil {
		cleanup.Errors = appendUniqueString(cleanup.Errors, cleanupErr.Error())
	}
	return cleanup
}

func daemonPortsExited(config DaemonConfig) bool {
	paths := []string{config.ControlSocketPath, config.QEMU.QMPPath}
	if config.QEMU.SerialPath != "" {
		paths = append(paths, serialSocketPath(config.QEMU.QMPPath))
	}
	for _, path := range paths {
		if _, err := os.Lstat(path); err == nil || !errors.Is(err, os.ErrNotExist) {
			return false
		}
	}
	return true
}

func describeStop(reason string, result StopResult) string {
	return fmt.Sprintf("%s; stop method=%s forced=%t process_exited=%t guest_shutdown=%t",
		reason, result.Method, result.Forced, result.ProcessExited, result.GuestShutdown)
}

func stopResultError(result StopResult) error {
	if result.Forced {
		return errors.New("supervisor daemon: QEMU shutdown required forced termination")
	}
	if !result.GuestShutdown {
		return errors.New("supervisor daemon: guest-initiated QEMU shutdown was not observed")
	}
	if result.ProcessExited {
		if result.ExitCode != 0 {
			return fmt.Errorf("supervisor daemon: QEMU process exited with status %d", result.ExitCode)
		}
		return nil
	}
	return fmt.Errorf("supervisor daemon: QEMU exit is unconfirmed: %s", result.Reason)
}

func intPointer(value int) *int { return &value }

func uint64Pointer(value uint64) *uint64 { return &value }

func preflightMemoryCapacity(resources runtimeconfig.Resources, available uint64, measured bool) (*uint64, *uint64) {
	required, err := runtimeconfig.RequiredHostMemoryBytes(resources)
	if err != nil {
		return nil, nil
	}
	requiredPointer := uint64Pointer(required)
	if !measured {
		return requiredPointer, nil
	}
	missing := uint64(0)
	if required > available {
		missing = required - available
	}
	return requiredPointer, uint64Pointer(missing)
}

func preflightMeasurementSource(value string) string {
	if value == "" || len(value) > 64 {
		return "other"
	}
	for _, char := range value {
		if !(char >= 'a' && char <= 'z' || char >= '0' && char <= '9' || char == '.' || char == '-') {
			return "other"
		}
	}
	return value
}

func sanitizedStorageEstimate(value storage.Estimate) *storage.Estimate {
	copyEstimate := value
	copyEstimate.SparseFiles = append([]storage.SparseFileObservation(nil), value.SparseFiles...)
	for index := range copyEstimate.SparseFiles {
		copyEstimate.SparseFiles[index].Path = ""
	}
	return &copyEstimate
}

func qemuStopBound(config Config) time.Duration {
	config = defaults(config)
	return 3*config.CommandTimeout + config.GracefulStopTimeout + config.QMPQuitTimeout +
		config.TERMTimeout + config.KILLTimeout + daemonShutdownMargin
}
