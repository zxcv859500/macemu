package supervisor

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/zxcv859500/macemu/internal/qcow2overlay"
	"github.com/zxcv859500/macemu/internal/storage"
)

func TestValidateVMappleDiskArgs(t *testing.T) {
	cases := []struct {
		name    string
		args    []string
		wantErr string
	}{
		{name: "machine short form", args: []string{"-M", "vmapple,uuid=1", "-device", "virtio-net-pci"}},
		{name: "machine equals form", args: []string{"-machine=vmapple,uuid=1"}},
		{name: "missing machine", args: []string{"-S"}, wantErr: "exactly one"},
		{name: "wrong machine", args: []string{"-machine", "virt,accel=tcg"}, wantErr: "require the vmapple machine"},
		{name: "duplicate machine", args: []string{"-machine", "vmapple", "-M", "vmapple"}, wantErr: "exactly one"},
		{name: "existing drive", args: []string{"-machine", "vmapple", "-drive", "file=disk.img"}, wantErr: "conflicts"},
		{name: "existing blockdev", args: []string{"-machine", "vmapple", "-blockdev=node-name=disk"}, wantErr: "conflicts"},
		{name: "external UUID", args: []string{"-machine", "vmapple", "-uuid", "00000000-0000-0000-0000-000000000001"}, wantErr: "conflicts"},
		{name: "existing managed device", args: []string{"-machine", "vmapple", "-device", "vmapple-virtio-blk-pci,variant=root"}, wantErr: "managed vmapple disk devices"},
		{name: "missing machine value", args: []string{"-machine"}, wantErr: "requires a value"},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			err := validateVMappleDiskArgs(test.args)
			if test.wantErr == "" {
				if err != nil {
					t.Fatalf("validateVMappleDiskArgs(%q): %v", test.args, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), test.wantErr) {
				t.Fatalf("validateVMappleDiskArgs(%q)=%v, want error containing %q", test.args, err, test.wantErr)
			}
		})
	}
}

func TestPrepareVMappleDisksWithoutOptInIsNoop(t *testing.T) {
	overlay, args, err := prepareVMappleDisks(context.Background(), DaemonConfig{}, nil)
	if err != nil || overlay != nil || args != nil {
		t.Fatalf("prepareVMappleDisks without disk config = (%v, %v, %v), want nil result", overlay, args, err)
	}
}

func TestRetainEACSOverlayAfterQEMUExitDoesNotFallBackToRemoval(t *testing.T) {
	overlay := &qcow2overlay.Overlay{}
	config := DaemonConfig{VMappleDisks: &VMappleDiskConfig{Qualification: true, RetainForEACS: true}}
	handled, retained, err := retainEACSOverlayAfterQEMUExit(config, &overlay)
	if !handled || retained || err == nil || overlay != nil {
		t.Fatalf("EACS retention failure: handled=%t retained=%t overlay=%v error=%v; want handled error with no destructive-cleanup handle", handled, retained, overlay, err)
	}

	overlay = &qcow2overlay.Overlay{}
	handled, retained, err = retainEACSOverlayAfterQEMUExit(DaemonConfig{}, &overlay)
	if handled || retained || err != nil || overlay == nil {
		t.Fatalf("non-EACS run retention: handled=%t retained=%t overlay=%v error=%v; want untouched handle", handled, retained, overlay, err)
	}
}

func TestValidateEACSResumeSourceRequiresFinalizedSameTupleRetention(t *testing.T) {
	sourceConfig, sourceConfigPath := testDaemonConfig(t)
	rootDir := filepath.Dir(filepath.Dir(sourceConfigPath))
	oldRunDir := filepath.Dir(sourceConfigPath)
	const sourceRunID = "run-eacs-source-001"
	sourceRunDir := filepath.Join(rootDir, sourceRunID)
	if err := os.Rename(oldRunDir, sourceRunDir); err != nil {
		t.Fatal(err)
	}
	imageStore := filepath.Join(rootDir, "images")
	if err := os.Mkdir(imageStore, 0o700); err != nil {
		t.Fatal(err)
	}
	setRunDirectory := func(config *DaemonConfig, runID, dir string) {
		config.RunID = runID
		config.ControlSocketPath = filepath.Join(dir, "control.sock")
		config.QEMU.QMPPath = filepath.Join(dir, "qmp.sock")
		config.QEMU.Stdout = filepath.Join(dir, "stdout.log")
		config.QEMU.Stderr = filepath.Join(dir, "stderr.log")
		config.QEMU.QMPLogPath = filepath.Join(dir, "qmp.jsonl")
		config.Storage.Directory = dir
	}
	setRunDirectory(&sourceConfig, sourceRunID, sourceRunDir)
	sourceConfig.QEMU.Args = []string{"-machine", "vmapple,graphics=off", "-S"}
	sourceConfig.Network = NetworkConfig{Mode: NetworkModeDisabled}
	sourceConfig.Storage.Budget = emptyStorageBudget()
	sourceConfig.Storage.Budget.RunWritableGrowthBytes = storage.Bound{Known: true, Bytes: 1 << 20}
	sourceConfig.VMappleDisks = &VMappleDiskConfig{
		ImageStoreDir: imageStore, ImageID: "macos-14.6.1-eacs", BackendID: "ambrosia-vmapple-tcg",
		QEMUImg: "/usr/bin/qemu-img", Qualification: true, RetainForEACS: true,
	}
	if err := WriteDaemonConfig(filepath.Join(sourceRunDir, "daemon.json"), sourceConfig); err != nil {
		t.Fatalf("write source EACS config: %v", err)
	}
	journal, err := NewJournal(filepath.Join(sourceRunDir, "journal"), sourceRunID)
	if err != nil {
		t.Fatal(err)
	}
	for _, state := range []LifecycleState{StatePreflight, StatePreparing, StateBooting, StateStopping} {
		if err := journal.Transition(state, "test source transition"); err != nil {
			t.Fatal(err)
		}
	}
	trueValue, falseValue := true, false
	stop := StopResult{ExitCode: 0, ProcessExited: true, Forced: true, GuestShutdown: false, Method: "qmp-quit"}
	evidence := RunResultEvidence{Cleanup: RunCleanupEvidence{
		StopResult: &stop, QEMUProcessExited: &trueValue, GuestShutdown: &falseValue,
		ProcessCleanupVerified: &trueValue, PortCleanupVerified: &trueValue,
		EACSOverlayRetained: true, Errors: []string{},
	}}
	if err := journal.FinishWithEvidence(OutcomeCancelled, "test EACS stop", evidence); err != nil {
		t.Fatal(err)
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}

	currentDir := filepath.Join(rootDir, "run-eacs-resume-002")
	if err := os.Mkdir(currentDir, 0o700); err != nil {
		t.Fatal(err)
	}
	currentConfig := sourceConfig
	setRunDirectory(&currentConfig, "run-eacs-resume-002", currentDir)
	currentConfig.VMappleDisks.EACSResumeRunDir = sourceRunDir
	if err := validateEACSResumeSource(currentConfig, sourceRunDir); err != nil {
		t.Fatalf("validate finalized same-tuple EACS source: %v", err)
	}
	currentConfig.VMappleDisks.ImageID = "different-image"
	if err := validateEACSResumeSource(currentConfig, sourceRunDir); err == nil || !strings.Contains(err.Error(), "same imported root, AUX") {
		t.Fatalf("EACS resume accepted a different image tuple: %v", err)
	}
}

func TestQEMURuntimeLibraryPathUsesOnlyThePlatformLibraryVariable(t *testing.T) {
	if runtime.GOOS == "darwin" {
		if got := qemuRuntimeLibraryPath([]string{"LD_LIBRARY_PATH=/linux/lib", "DYLD_LIBRARY_PATH=/mac/lib"}); got != "/mac/lib" {
			t.Fatalf("Darwin runtime library path=%q, want /mac/lib", got)
		}
		return
	}
	if got := qemuRuntimeLibraryPath([]string{"DYLD_LIBRARY_PATH=/mac/lib", "LD_LIBRARY_PATH=/linux/lib"}); got != "/linux/lib" {
		t.Fatalf("Linux runtime library path=%q, want /linux/lib", got)
	}
}

func TestVMappleStorageBudgetsCoverStagingAndFullRootGrowth(t *testing.T) {
	input := storage.Inputs{
		RunRootAuxCopyBytes:    storage.Bound{Known: true},
		RunWritableGrowthBytes: storage.Bound{Bytes: 96 << 20, Known: true},
		RetainedFreeSpaceBytes: storage.Bound{Bytes: 8 << 20, Known: true},
	}
	prepared := vmapplePreparationBudget(input)
	if prepared.RunRootAuxCopyBytes.Bytes != vmappleAuxReservationBytes || !prepared.RunRootAuxCopyBytes.Known {
		t.Fatalf("vmapple preparation AUX budget=%+v, want the 32 MiB disk plus allocation slack", prepared.RunRootAuxCopyBytes)
	}
	rootBudget, err := vmappleRootGrowthBudget(prepared, 64<<20, false)
	if err != nil {
		t.Fatal(err)
	}
	if rootBudget.RunWritableGrowthBytes.Bytes != 96<<20 || rootBudget.RetainedFreeSpaceBytes.Bytes != 8<<20 {
		t.Fatalf("runtime root budget=%+v, want preserved larger growth bound and reserve", rootBudget)
	}
	rootBudget, err = vmappleRootGrowthBudget(prepared, 128<<20, false)
	if err != nil {
		t.Fatal(err)
	}
	if rootBudget.RunWritableGrowthBytes.Bytes != 128<<20 || rootBudget.RunRootAuxCopyBytes.Bytes != 0 {
		t.Fatalf("runtime root budget=%+v, want full root virtual size without re-counting staged AUX", rootBudget)
	}
}

func TestVMappleQualificationKeepsExplicitWritableGrowthCap(t *testing.T) {
	input := storage.Inputs{
		RunWritableGrowthBytes: storage.Bound{Bytes: 512 << 20, Known: true},
		RetainedFreeSpaceBytes: storage.Bound{Bytes: 1 << 30, Known: true},
	}
	budget, err := vmappleRootGrowthBudget(input, 32<<30, true)
	if err != nil {
		t.Fatal(err)
	}
	if got := budget.RunWritableGrowthBytes.Bytes; got != 512<<20 {
		t.Fatalf("qualification growth budget=%d, want capped at 512 MiB", got)
	}
	input.RunWritableGrowthBytes.Bytes = 0
	if _, err := vmappleRootGrowthBudget(input, 32<<30, true); err == nil {
		t.Fatal("zero qualification growth budget was accepted")
	}
}

func TestVMappleStorageMonitorTracksAndBoundsWritableOverlay(t *testing.T) {
	runDir := t.TempDir()
	if err := os.Chmod(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	auxPath := filepath.Join(runDir, "aux.img.trimmed")
	aux, err := os.OpenFile(auxPath, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := aux.Truncate(32 << 20); err != nil {
		_ = aux.Close()
		t.Fatal(err)
	}
	if err := aux.Close(); err != nil {
		t.Fatal(err)
	}
	overlayPath := filepath.Join(runDir, "root-overlay.qcow2")
	overlayFile, err := os.OpenFile(overlayPath, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := overlayFile.Write(make([]byte, 4<<10)); err != nil {
		_ = overlayFile.Close()
		t.Fatal(err)
	}
	if err := overlayFile.Sync(); err != nil {
		_ = overlayFile.Close()
		t.Fatal(err)
	}
	if err := overlayFile.Close(); err != nil {
		t.Fatal(err)
	}

	budget := emptyStorageBudget()
	budget.RunRootAuxCopyBytes = storage.Bound{Bytes: 32 << 20, Known: true}
	budget.RunWritableGrowthBytes = storage.Bound{Bytes: 4 << 10, Known: true}
	monitor, _, err := storage.NewMonitor(runDir, budget)
	if err != nil {
		t.Fatal(err)
	}
	overlay := &qcow2overlay.Overlay{Path: overlayPath, AuxPath: auxPath, VirtualBytes: 32 << 10}
	if err := initializeVMappleStorageProgress(monitor, overlay, budget, true); err != nil {
		t.Fatalf("initialize storage progress: %v", err)
	}
	if _, err := monitor.ReportAllocated(storage.ComponentRunRootAuxCopy, 0); !errors.Is(err, storage.ErrInvalidProgress) {
		t.Fatalf("AUX component remains open after verified copy: %v", err)
	}
	overlayFile, err = os.OpenFile(overlayPath, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := overlayFile.WriteAt(make([]byte, 64<<10), 0); err != nil {
		t.Fatal(err)
	}
	if err := overlayFile.Sync(); err != nil {
		t.Fatal(err)
	}
	if err := overlayFile.Close(); err != nil {
		t.Fatal(err)
	}
	err = reportVMappleWritableGrowth(monitor, overlay)
	if !errors.Is(err, storage.ErrComponentLimitExceeded) || storageReasonCode(err) != "RUN_WRITABLE_GROWTH_LIMIT_EXCEEDED" {
		t.Fatalf("over-bound run-overlay report=%v, reason=%q", err, storageReasonCode(err))
	}
}

func TestStorageReasonCodeDoesNotMislabelAuxCopyLimitAsOverlayGrowth(t *testing.T) {
	err := &storage.ComponentLimitExceededError{
		Component: storage.ComponentRunRootAuxCopy, LimitBytes: 32 << 20, AllocatedBytes: 33 << 20,
	}
	if !errors.Is(err, storage.ErrComponentLimitExceeded) || !errors.Is(err, storage.ErrResourceEstimateRequired) {
		t.Fatalf("component limit error does not preserve sentinel matching: %v", err)
	}
	if got := storageReasonCode(err); got != "RESOURCE_ESTIMATE_REQUIRED" {
		t.Fatalf("AUX component-limit reason code=%q, want RESOURCE_ESTIMATE_REQUIRED", got)
	}
}
