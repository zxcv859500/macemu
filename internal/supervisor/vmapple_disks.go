package supervisor

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/zxcv859500/macemu/internal/imagemanifest"
	"github.com/zxcv859500/macemu/internal/qcow2overlay"
	"github.com/zxcv859500/macemu/internal/storage"
	"github.com/zxcv859500/macemu/internal/vmapple"
)

const (
	vmappleAuxDiskBytes        = 32 << 20
	vmappleAuxAllocationSlack  = 1 << 20
	vmappleAuxReservationBytes = vmappleAuxDiskBytes + vmappleAuxAllocationSlack
)

func vmapplePreparationBudget(input storage.Inputs) storage.Inputs {
	if input.RunRootAuxCopyBytes.Bytes < vmappleAuxReservationBytes {
		input.RunRootAuxCopyBytes = storage.Bound{Bytes: vmappleAuxReservationBytes, Known: true}
	}
	return input
}

// vmappleRetainedResumeBudget reserves only the additional root allocation
// required by a run that reuses a retained EACS overlay. The transferred AUX
// file is already allocated in place and requires no second-copy reservation.
func vmappleRetainedResumeBudget(input storage.Inputs, retainedRootAllocation uint64) (storage.Inputs, error) {
	if !input.RunWritableGrowthBytes.Known {
		return storage.Inputs{}, fmt.Errorf("%w: resumed writable-root bound is unknown", storage.ErrResourceEstimateRequired)
	}
	if retainedRootAllocation >= input.RunWritableGrowthBytes.Bytes {
		input.RunWritableGrowthBytes.Bytes = 0
	} else {
		input.RunWritableGrowthBytes.Bytes -= retainedRootAllocation
	}
	input.RunRootAuxCopyBytes = storage.Bound{Known: true}
	return input, storage.Validate(input)
}

// vmappleRetainedForkBudget treats the retained parent allocation as already
// paid against the qualification chain limit while reserving a separate AUX
// copy and only the child layer's remaining writable growth.
func vmappleRetainedForkBudget(input storage.Inputs, retainedRootAllocation uint64) (storage.Inputs, error) {
	if !input.RunWritableGrowthBytes.Known {
		return storage.Inputs{}, fmt.Errorf("%w: forked writable-root bound is unknown", storage.ErrResourceEstimateRequired)
	}
	if retainedRootAllocation >= input.RunWritableGrowthBytes.Bytes {
		return storage.Inputs{}, fmt.Errorf("%w: retained parent allocation %d leaves no writable capacity in the %d-byte qualification chain limit", storage.ErrResourceEstimateRequired, retainedRootAllocation, input.RunWritableGrowthBytes.Bytes)
	}
	input.RunWritableGrowthBytes.Bytes -= retainedRootAllocation
	return input, storage.Validate(input)
}

// vmappleRootGrowthBudget checks remaining run growth after the aux copy and
// overlay metadata are staged. Normal jobs reserve the full virtual disk;
// qualification runs keep their explicit cap and stop when it is reached.
func vmappleRootGrowthBudget(input storage.Inputs, rootVirtualBytes int64, qualification bool) (storage.Inputs, error) {
	if rootVirtualBytes <= 0 {
		return storage.Inputs{}, errors.New("supervisor storage: vmapple root virtual size must be positive")
	}
	zero := storage.Bound{Known: true}
	result := storage.Inputs{
		BaseImageDataBytes: zero, DownloadExtractionPeakBytes: zero, BuildToolchainBytes: zero,
		RunRootAuxCopyBytes: zero, RunWritableGrowthBytes: storage.Bound{Known: true},
		SourcePageCacheGrowthBytes: input.SourcePageCacheGrowthBytes,
		JobSourceArchiveBytes:      zero, JobSourceExtractedBytes: zero, JobArtifactBytes: zero,
		RetainedFreeSpaceBytes: input.RetainedFreeSpaceBytes,
	}
	rootBound := uint64(rootVirtualBytes)
	if qualification {
		rootBound = input.RunWritableGrowthBytes.Bytes
		if rootBound == 0 || rootBound > uint64(rootVirtualBytes) {
			return storage.Inputs{}, errors.New("supervisor storage: candidate qualification writable-growth bound must be positive and no larger than the root")
		}
	} else if input.RunWritableGrowthBytes.Bytes > rootBound {
		rootBound = input.RunWritableGrowthBytes.Bytes
	}
	result.RunWritableGrowthBytes.Bytes = rootBound
	return result, storage.Validate(result)
}

// vmappleRootAllocationAccountingBudget keeps the guest-visible NBD capacity
// unchanged while reserving the pre-EACS QCOW2 snapshot metadata and one host
// filesystem allocation unit per backing filesystem. Some filesystems report
// st_blocks one allocation unit above a sparse shard's logical capacity, so
// the monitor and preflight need room for that measured host-side overhead.
func vmappleRootAllocationAccountingBudget(input storage.Inputs, filesystems []string) (storage.Inputs, error) {
	if !input.RunWritableGrowthBytes.Known || len(filesystems) == 0 {
		return storage.Inputs{}, fmt.Errorf("%w: writable-root bound and backing filesystems are required", storage.ErrResourceEstimateRequired)
	}
	var slack uint64
	for _, filesystem := range filesystems {
		unit, err := storage.AllocationUnitBytes(filesystem)
		if err != nil {
			return storage.Inputs{}, fmt.Errorf("measure vmapple root allocation unit: %w", err)
		}
		if unit > ^uint64(0)-slack {
			return storage.Inputs{}, fmt.Errorf("%w: writable-root allocation slack overflowed", storage.ErrResourceEstimateRequired)
		}
		slack += unit
	}
	if qcow2overlay.EACSSnapshotReserveBytes > ^uint64(0)-slack {
		return storage.Inputs{}, fmt.Errorf("%w: EACS snapshot allocation budget overflowed", storage.ErrResourceEstimateRequired)
	}
	slack += qcow2overlay.EACSSnapshotReserveBytes
	if slack > ^uint64(0)-input.RunWritableGrowthBytes.Bytes {
		return storage.Inputs{}, fmt.Errorf("%w: writable-root allocation budget overflowed", storage.ErrResourceEstimateRequired)
	}
	input.RunWritableGrowthBytes.Bytes += slack
	return input, nil
}

func initializeVMappleStorageProgress(monitor *storage.Monitor, overlay *qcow2overlay.Overlay, budget storage.Inputs, qualification bool, resumedRootAllocation ...uint64) error {
	if monitor == nil || overlay == nil || overlay.VirtualBytes <= 0 {
		return errors.New("supervisor storage: monitor and verified vmapple overlay are required")
	}
	growthLimit := budget.RunWritableGrowthBytes.Bytes
	if virtualBytes := uint64(overlay.VirtualBytes); !qualification && virtualBytes > growthLimit {
		growthLimit = virtualBytes
	}
	auxAllocated, err := storage.AllocatedBytes(overlay.AuxPath)
	if err != nil {
		return fmt.Errorf("supervisor storage: measure writable AUX allocation: %w", err)
	}
	overlayAllocated, err := overlay.WritableAllocatedBytes()
	if err != nil {
		return fmt.Errorf("supervisor storage: measure initial run-overlay allocation: %w", err)
	}
	baseline := uint64(0)
	if len(resumedRootAllocation) > 0 {
		baseline = resumedRootAllocation[0]
	}
	if baseline > overlayAllocated {
		return errors.New("supervisor storage: resumed root allocation exceeds the transferred writable overlay")
	}
	if overlay.TransferredEACS {
		// The retained AUX file moves into this run; it is already charged to
		// the source filesystem and is not a new copy in this run's budget.
		auxAllocated = 0
	}
	if _, err := monitor.InitializeProgress(
		storage.PhaseProgressUpdate{Component: storage.ComponentRunWritableGrowth, Limit: &growthLimit, AllocatedBytes: overlayAllocated - baseline},
	); err != nil {
		return fmt.Errorf("supervisor storage: initialize staged vmapple disk accounting: %w", err)
	}
	if _, err := monitor.CompletePhase(storage.ComponentRunRootAuxCopy, auxAllocated); err != nil {
		return fmt.Errorf("supervisor storage: complete staged AUX accounting: %w", err)
	}
	return nil
}

func reportVMappleWritableGrowth(monitor *storage.Monitor, overlay *qcow2overlay.Overlay, resumedRootAllocation ...uint64) error {
	if monitor == nil || overlay == nil {
		return errors.New("supervisor storage: monitor and run overlay are required")
	}
	allocated, err := overlay.WritableAllocatedBytes()
	if err != nil {
		return fmt.Errorf("supervisor storage: measure run-overlay allocation: %w", err)
	}
	if len(resumedRootAllocation) > 0 {
		baseline := resumedRootAllocation[0]
		if baseline > allocated {
			return errors.New("supervisor storage: resumed root allocation exceeds the writable overlay")
		}
		allocated -= baseline
	}
	if _, err := monitor.ReportCurrentAllocated(storage.ComponentRunWritableGrowth, allocated); err != nil {
		return fmt.Errorf("supervisor storage: report run-overlay allocation: %w", err)
	}
	return nil
}

func reportRangeBackedSourcePageCacheGrowth(monitor *storage.Monitor, imageStoreDir string, baselineAllocatedBytes uint64) error {
	if monitor == nil || !filepath.IsAbs(imageStoreDir) || filepath.Clean(imageStoreDir) != imageStoreDir {
		return errors.New("supervisor storage: cache-growth measurement requires a monitor and clean image-store path")
	}
	currentAllocatedBytes, err := qcow2overlay.RangeBackedSourcePageCacheAllocatedBytes(imageStoreDir)
	if err != nil {
		return fmt.Errorf("supervisor storage: measure persistent source-page cache allocation: %w", err)
	}
	allocatedGrowthBytes := uint64(0)
	if currentAllocatedBytes > baselineAllocatedBytes {
		allocatedGrowthBytes = currentAllocatedBytes - baselineAllocatedBytes
	}
	if _, err := monitor.ReportCurrentAllocated(storage.ComponentSourcePageCacheGrowth, allocatedGrowthBytes); err != nil {
		return fmt.Errorf("supervisor storage: report persistent source-page cache allocation: %w", err)
	}
	return nil
}

func validateVMappleDiskArgs(args []string) error {
	machine := ""
	machineCount := 0
	storageOptions := map[string]bool{
		"-drive": true, "-blockdev": true, "-pflash": true,
		"-hda": true, "-hdb": true, "-hdc": true, "-hdd": true,
		"-cdrom": true, "-mtdblock": true, "-uuid": true,
	}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		isStorageOption := false
		for option := range storageOptions {
			if arg == option || strings.HasPrefix(arg, option+"=") {
				isStorageOption = true
				break
			}
		}
		if isStorageOption {
			return fmt.Errorf("supervisor config: QEMU argument %q conflicts with managed vmapple disks", arg)
		}
		if strings.Contains(arg, "vmapple-virtio-blk-pci") {
			return errors.New("supervisor config: QEMU arguments must not define managed vmapple disk devices")
		}
		if arg == "-machine" || arg == "-M" {
			if i+1 >= len(args) {
				return fmt.Errorf("supervisor config: QEMU %s requires a value", arg)
			}
			machineCount++
			machine = args[i+1]
			i++
			continue
		}
		if value, ok := strings.CutPrefix(arg, "-machine="); ok {
			machineCount++
			machine = value
			continue
		}
		if value, ok := strings.CutPrefix(arg, "-M="); ok {
			machineCount++
			machine = value
		}
	}
	if machineCount != 1 {
		return errors.New("supervisor config: vmapple disks require exactly one -machine vmapple argument")
	}
	if name, _, _ := strings.Cut(machine, ","); name != "vmapple" {
		return fmt.Errorf("supervisor config: managed disks require the vmapple machine, got %q", name)
	}
	return nil
}

func prepareVMappleDisks(ctx context.Context, config DaemonConfig, monitor *storage.Monitor) (*qcow2overlay.Overlay, []string, error) {
	if config.VMappleDisks == nil {
		return nil, nil, nil
	}
	diskConfig := config.VMappleDisks
	progressAttempted := false
	var reportAuxProgress func(uint64) error
	if monitor != nil {
		reportAuxProgress = func(allocatedBytes uint64) error {
			progressAttempted = true
			_, err := monitor.ReportAllocated(storage.ComponentRunRootAuxCopy, allocatedBytes)
			return err
		}
	}
	rootGrowthLimit := uint64(0)
	if diskConfig.Qualification {
		rootGrowthLimit = config.Storage.Budget.RunWritableGrowthBytes.Bytes
		if diskConfig.EACSForkRunDir != "" {
			parentAllocation, err := qcow2overlay.RetainedRootAllocatedBytes(diskConfig.EACSForkRunDir)
			if err != nil {
				return nil, nil, fmt.Errorf("supervisor storage: measure retained EACS fork parent: %w", err)
			}
			if parentAllocation >= rootGrowthLimit {
				return nil, nil, fmt.Errorf("supervisor storage: retained EACS parent allocation %d leaves no child growth in the %d-byte qualification chain limit", parentAllocation, rootGrowthLimit)
			}
			rootGrowthLimit -= parentAllocation
		}
	}
	request := qcow2overlay.Request{
		ImageStoreDir:                      diskConfig.ImageStoreDir,
		ImageID:                            diskConfig.ImageID,
		BackendID:                          diskConfig.BackendID,
		Qualification:                      diskConfig.Qualification,
		ProfileGuestDiskAccess:             diskConfig.Qualification,
		RangeBackedBaseManifestPath:        diskConfig.RangeBackedBaseManifestPath,
		RangeBackedBaseStrict:              diskConfig.RangeBackedBaseStrict,
		RangeBackedSourcePageCacheBytes:    diskConfig.RangeBackedSourcePageCacheBytes,
		RangeBackedDeflateCacheBudgetBytes: diskConfig.RangeBackedDeflateCacheBudgetBytes,
		RunDir:                             filepath.Dir(config.QEMU.QMPPath),
		QEMUImg:                            diskConfig.QEMUImg,
		LibraryPath:                        qemuRuntimeLibraryPath(config.QEMU.Env),
		RootGrowthLimitBytes:               rootGrowthLimit,
		RetainedFreeBytes:                  config.Storage.Budget.RetainedFreeSpaceBytes.Bytes,
		Progress:                           reportAuxProgress,
	}
	if diskConfig.EACSAuxSeedRunDir != "" {
		if err := validateEACSAuxSeedSource(config, diskConfig.EACSAuxSeedRunDir); err != nil {
			return nil, nil, err
		}
		seedAUXPath := filepath.Join(diskConfig.EACSAuxSeedRunDir, "aux.img.trimmed")
		if diskConfig.EACSForkRunDir != "" {
			request.ForkAUXPath = seedAUXPath
		} else {
			request.RetainedAUXPath = seedAUXPath
		}
	}
	if diskConfig.EACSForkRunDir != "" {
		if err := validateEACSResumeSource(config, diskConfig.EACSForkRunDir); err != nil {
			return nil, nil, fmt.Errorf("supervisor config: validate EACS fork source: %w", err)
		}
		request.ForkRetainedRunDir = diskConfig.EACSForkRunDir
		request.RetainedAUXPath = filepath.Join(diskConfig.EACSForkRunDir, "aux.img.trimmed")
	}
	var overlay qcow2overlay.Overlay
	var err error
	if diskConfig.EACSForkRunDir != "" {
		overlay, err = qcow2overlay.ForkRetained(ctx, request)
	} else if diskConfig.EACSResumeRunDir != "" {
		if err := validateEACSResumeSource(config, diskConfig.EACSResumeRunDir); err != nil {
			return nil, nil, err
		}
		sourceRequest := request
		sourceRequest.RunDir = diskConfig.EACSResumeRunDir
		overlay, err = qcow2overlay.ExpandRetained(ctx, sourceRequest, request.RunDir)
	} else {
		overlay, err = qcow2overlay.Prepare(ctx, request)
	}
	if err != nil {
		if progressAttempted {
			err = errors.Join(err, resetVMappleAuxProgressAfterCleanup(monitor, filepath.Dir(config.QEMU.QMPPath)))
		}
		return nil, nil, err
	}
	machineArgs, err := vmapple.BindMachineECID(config.QEMU.Args, overlay.ECIDDecimal)
	if err != nil {
		cleanupErr := cleanupPreparedVMappleDisks(overlay, diskConfig.EACSResumeRunDir != "")
		return nil, nil, errors.Join(err, cleanupErr)
	}
	diskArgs := vmapple.DiskConfig{
		AuxPath: overlay.AuxPath, RootBasePath: overlay.BasePath,
		RootBaseFormat: overlay.BaseFormat, RootOverlayPath: overlay.Path,
	}
	if overlay.BaseNBDURI != "" {
		diskArgs.RootBasePath = ""
		diskArgs.RootBaseNBDURI = overlay.BaseNBDURI
	}
	if overlay.NBDURI != "" {
		diskArgs.RootOverlayPath = ""
		diskArgs.RootOverlayNBDURI = overlay.NBDURI
	}
	args, err := vmapple.DiskArgs(diskArgs)
	if err != nil {
		cleanupErr := cleanupPreparedVMappleDisks(overlay, diskConfig.EACSResumeRunDir != "")
		return nil, nil, errors.Join(err, cleanupErr)
	}
	configArgs, configErr := vmappleRestoreConfigArgs(&overlay, diskConfig)
	if configErr != nil {
		cleanupErr := cleanupPreparedVMappleDisks(overlay, diskConfig.EACSResumeRunDir != "")
		return nil, nil, errors.Join(configErr, cleanupErr)
	}
	args = append(args, configArgs...)
	return &overlay, append(machineArgs, args...), nil
}

func vmappleRestoreConfigArgs(overlay *qcow2overlay.Overlay, diskConfig *VMappleDiskConfig) ([]string, error) {
	if overlay == nil || diskConfig == nil {
		return nil, errors.New("supervisor config: restore-config arguments require an overlay and disk configuration")
	}
	restoreConfigPath := overlay.RestoreConfigPath
	if diskConfig.QualificationRestoreConfigPath != "" {
		restoreConfigPath = diskConfig.QualificationRestoreConfigPath
	}
	if restoreConfigPath == "" {
		return nil, nil
	}
	return vmapple.RestoreConfigArgs(restoreConfigPath)
}

func validateEACSResumeSource(config DaemonConfig, resumeDir string) error {
	runDir := filepath.Dir(config.QEMU.QMPPath)
	if !filepath.IsAbs(resumeDir) || filepath.Clean(resumeDir) != resumeDir || filepath.Dir(resumeDir) != filepath.Dir(runDir) {
		return errors.New("supervisor config: EACS resume directory must be a sibling of the current run")
	}
	info, err := os.Lstat(resumeDir)
	if err != nil {
		return fmt.Errorf("supervisor config: inspect EACS resume directory: %w", err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o077 != 0 {
		return errors.New("supervisor config: EACS resume directory must be private and not a symlink")
	}
	previous, err := ReadRetainedEACSConfig(filepath.Join(resumeDir, "daemon.json"))
	if err != nil {
		return fmt.Errorf("supervisor config: read EACS source run: %w", err)
	}
	currentDisks, previousDisks := config.VMappleDisks, previous.VMappleDisks
	if currentDisks == nil || previousDisks == nil || filepath.Base(resumeDir) != previous.RunID ||
		!previousDisks.Qualification || !previousDisks.RetainForEACS ||
		previousDisks.ImageStoreDir != currentDisks.ImageStoreDir ||
		(previousDisks.BackendID != currentDisks.BackendID &&
			!((currentDisks.AllowCrossBackendEACSFork && currentDisks.EACSForkRunDir == resumeDir && !currentDisks.RetainForEACS) ||
				(currentDisks.AllowCrossBackendEACSResume && currentDisks.EACSResumeRunDir == resumeDir && currentDisks.RetainForEACS))) {
		return errors.New("supervisor config: EACS source run does not use the same retained image tuple")
	}
	if previousDisks.ImageID != currentDisks.ImageID || previousDisks.BackendID != currentDisks.BackendID {
		previousManifest, previousErr := imagemanifest.LoadPrivate(currentDisks.ImageStoreDir, previousDisks.ImageID)
		currentManifest, currentErr := imagemanifest.LoadPrivate(currentDisks.ImageStoreDir, currentDisks.ImageID)
		if previousErr != nil || currentErr != nil || !imagemanifest.SameRestoredDiskIdentity(previousManifest, currentManifest) {
			return errors.New("supervisor config: EACS source run does not identify the same imported root, AUX, ECID, and guest build")
		}
	}
	recovered, err := ReadJournal(filepath.Join(resumeDir, "journal"), previous.RunID)
	if err != nil {
		return fmt.Errorf("supervisor config: verify EACS source result: %w", err)
	}
	if recovered.State != StateFinished || recovered.Finalization != "complete" || recovered.Result == nil {
		return errors.New("supervisor config: EACS source run has no finalized retained overlay evidence")
	}
	if !recovered.Result.Cleanup.EACSOverlayRetained {
		if recovered.Result.Cleanup.QEMUProcessExited == nil || !*recovered.Result.Cleanup.QEMUProcessExited {
			return errors.New("supervisor config: EACS source run has no verified QEMU exit")
		}
		if err := qcow2overlay.VerifyRetainedRun(resumeDir); err != nil {
			return fmt.Errorf("supervisor config: recover unmarked retained EACS root/AUX pair: %w", err)
		}
	}
	return nil
}

func validateEACSAuxSeedSource(config DaemonConfig, seedDir string) error {
	runDir := filepath.Dir(config.QEMU.QMPPath)
	if !filepath.IsAbs(seedDir) || filepath.Clean(seedDir) != seedDir || filepath.Dir(seedDir) != filepath.Dir(runDir) || seedDir == runDir {
		return errors.New("supervisor config: EACS AUX seed directory must be a sibling of the current run")
	}
	info, err := os.Lstat(seedDir)
	if err != nil {
		return fmt.Errorf("supervisor config: inspect EACS AUX seed directory: %w", err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o077 != 0 {
		return errors.New("supervisor config: EACS AUX seed directory must be private and not a symlink")
	}
	previous, err := ReadRetainedEACSConfig(filepath.Join(seedDir, "daemon.json"))
	if err != nil {
		return fmt.Errorf("supervisor config: read EACS AUX seed run: %w", err)
	}
	currentDisks, previousDisks := config.VMappleDisks, previous.VMappleDisks
	if currentDisks == nil || previousDisks == nil || filepath.Base(seedDir) != previous.RunID ||
		!previousDisks.Qualification || !previousDisks.RetainForEACS ||
		previousDisks.ImageStoreDir != currentDisks.ImageStoreDir || previousDisks.BackendID != currentDisks.BackendID {
		return errors.New("supervisor config: EACS AUX seed run does not use the same retained image tuple")
	}
	if previousDisks.ImageID != currentDisks.ImageID {
		previousManifest, previousErr := imagemanifest.LoadPrivate(currentDisks.ImageStoreDir, previousDisks.ImageID)
		currentManifest, currentErr := imagemanifest.LoadPrivate(currentDisks.ImageStoreDir, currentDisks.ImageID)
		if previousErr != nil || currentErr != nil || !imagemanifest.SameRestoredDiskIdentity(previousManifest, currentManifest) {
			return errors.New("supervisor config: EACS AUX seed run does not identify the same imported root, AUX, ECID, and guest build")
		}
	}
	recovered, err := ReadJournal(filepath.Join(seedDir, "journal"), previous.RunID)
	if err != nil {
		return fmt.Errorf("supervisor config: verify EACS AUX seed result: %w", err)
	}
	if recovered.State != StateFinished || recovered.Finalization != "complete" || recovered.Result == nil ||
		!recovered.Result.Cleanup.EACSOverlayRetained {
		return errors.New("supervisor config: EACS AUX seed run has no finalized retained overlay evidence")
	}
	if err := qcow2overlay.VerifyRetainedRun(seedDir); err != nil {
		return fmt.Errorf("supervisor config: verify retained EACS AUX seed pair: %w", err)
	}
	return nil
}

func cleanupPreparedVMappleDisks(overlay qcow2overlay.Overlay, retained bool) error {
	if retained {
		return overlay.RetainAfterQEMUExit()
	}
	return overlay.RemoveAfterQEMUExit()
}

// retainEACSOverlayAfterQEMUExit preserves the first-boot root/AUX pair on
// every exit path when the run explicitly requested EACS retention. It clears
// the caller's handle even if syncing fails so deferred cleanup cannot delete
// the only copy of guest state after a retention error.
func retainEACSOverlayAfterQEMUExit(config DaemonConfig, stop StopResult, overlay **qcow2overlay.Overlay) (handled, retained bool, retErr error) {
	if overlay == nil || *overlay == nil || config.VMappleDisks == nil || !config.VMappleDisks.RetainForEACS {
		return false, false, nil
	}
	current := *overlay
	*overlay = nil
	if stop.ProcessExited && !stop.Forced && stop.GuestShutdown && stop.ExitCode == 0 && !stop.QMPLogTruncated &&
		stop.QMPLogDiscardedBytes == 0 && stop.OutputLogError == "" && stop.SerialLogError == "" {
		report, err := current.CompactForRetention(context.Background(), config.VMappleDisks.QEMUImg,
			qemuRuntimeLibraryPath(config.QEMU.Env), 20*time.Minute)
		if err != nil {
			fmt.Fprintf(os.Stderr, "supervisor daemon: retained EACS root compaction failed status=%s category=%s error=%v\n",
				report.Status, report.FailureCategory, err)
		} else if report.Status == "compacted" {
			fmt.Fprintf(os.Stderr, "supervisor daemon: compacted retained EACS root allocated_bytes=%d->%d compressed_logical_bytes=%d compressed_clusters=%d\n",
				report.OriginalAllocatedBytes, report.CompactedAllocatedBytes, report.CompressedLogicalBytes, report.CompressedClusters)
		} else {
			fmt.Fprintf(os.Stderr, "supervisor daemon: retained EACS root compaction status=%s minimum_free_bytes=%d reserved_bytes=%d available_bytes=%d\n",
				report.Status, report.RequiredScratchBytes, report.ScratchReservedBytes, report.AvailableBytesAtStart)
		}
	}
	if err := current.RetainAfterQEMUExit(); err != nil {
		if verifyErr := current.VerifyRetainedAfterQEMUExit(); verifyErr == nil {
			return true, true, err
		} else {
			return true, false, errors.Join(err, fmt.Errorf("verify retained EACS root/AUX pair: %w", verifyErr))
		}
	}
	return true, true, nil
}

func qemuRuntimeLibraryPath(explicit []string) string {
	name := "LD_LIBRARY_PATH"
	if runtime.GOOS == "darwin" {
		name = "DYLD_LIBRARY_PATH"
	}
	prefix := name + "="
	for _, entry := range explicit {
		if value, ok := strings.CutPrefix(entry, prefix); ok {
			return value
		}
	}
	return ""
}

func resetVMappleAuxProgressAfterCleanup(monitor *storage.Monitor, runDir string) error {
	if monitor == nil || runDir == "" {
		return errors.New("supervisor storage: monitor and run directory are required to reset AUX progress")
	}
	path := filepath.Join(runDir, "aux.img.trimmed")
	if _, err := os.Lstat(path); err == nil {
		return errors.New("supervisor storage: partial AUX disk remains after failed preparation")
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("supervisor storage: inspect AUX disk after failed preparation: %w", err)
	}
	if _, err := monitor.ResetPhaseAfterCleanup(storage.ComponentRunRootAuxCopy, 0); err != nil {
		return fmt.Errorf("supervisor storage: reset AUX accounting after cleanup: %w", err)
	}
	return nil
}
