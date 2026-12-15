package supervisor

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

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
		JobSourceArchiveBytes: zero, JobSourceExtractedBytes: zero, JobArtifactBytes: zero,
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

func initializeVMappleStorageProgress(monitor *storage.Monitor, overlay *qcow2overlay.Overlay, budget storage.Inputs, qualification bool) error {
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
	if _, err := monitor.CompletePhase(storage.ComponentRunRootAuxCopy, auxAllocated); err != nil {
		return fmt.Errorf("supervisor storage: complete staged AUX accounting: %w", err)
	}
	if _, err := monitor.InitializeProgress(
		storage.PhaseProgressUpdate{Component: storage.ComponentRunWritableGrowth, Limit: &growthLimit, AllocatedBytes: overlayAllocated},
	); err != nil {
		return fmt.Errorf("supervisor storage: initialize staged vmapple disk accounting: %w", err)
	}
	return nil
}

func reportVMappleWritableGrowth(monitor *storage.Monitor, overlay *qcow2overlay.Overlay) error {
	if monitor == nil || overlay == nil {
		return errors.New("supervisor storage: monitor and run overlay are required")
	}
	allocated, err := overlay.WritableAllocatedBytes()
	if err != nil {
		return fmt.Errorf("supervisor storage: measure run-overlay allocation: %w", err)
	}
	if _, err := monitor.ReportAllocated(storage.ComponentRunWritableGrowth, allocated); err != nil {
		return fmt.Errorf("supervisor storage: report run-overlay allocation: %w", err)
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
	overlay, err := qcow2overlay.Prepare(ctx, qcow2overlay.Request{
		ImageStoreDir: diskConfig.ImageStoreDir,
		ImageID:       diskConfig.ImageID,
		BackendID:     diskConfig.BackendID,
		Qualification: diskConfig.Qualification,
		RunDir:        filepath.Dir(config.QEMU.QMPPath),
		QEMUImg:       diskConfig.QEMUImg,
		LibraryPath:   qemuRuntimeLibraryPath(config.QEMU.Env),
		RootGrowthLimitBytes: func() uint64 {
			if diskConfig.Qualification {
				return config.Storage.Budget.RunWritableGrowthBytes.Bytes
			}
			return 0
		}(),
		RetainedFreeBytes: config.Storage.Budget.RetainedFreeSpaceBytes.Bytes,
		Progress:          reportAuxProgress,
	})
	if err != nil {
		if progressAttempted {
			err = errors.Join(err, resetVMappleAuxProgressAfterCleanup(monitor, filepath.Dir(config.QEMU.QMPPath)))
		}
		return nil, nil, err
	}
	machineArgs, err := vmapple.BindMachineECID(config.QEMU.Args, overlay.ECIDDecimal)
	if err != nil {
		cleanupErr := overlay.RemoveAfterQEMUExit()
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
		cleanupErr := overlay.RemoveAfterQEMUExit()
		return nil, nil, errors.Join(err, cleanupErr)
	}
	return &overlay, append(machineArgs, args...), nil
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
