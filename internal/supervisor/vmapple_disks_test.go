package supervisor

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/zxcv859500/macemu/internal/imagemanifest"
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

func TestQualificationRestoreConfigOverridesImageConfig(t *testing.T) {
	imageConfig := "/images/config.cpio"
	reimsConfig := "/backend/qemu-data/reims-config.cpio"
	args, err := vmappleRestoreConfigArgs(
		&qcow2overlay.Overlay{RestoreConfigPath: imageConfig},
		&VMappleDiskConfig{QualificationRestoreConfigPath: reimsConfig},
	)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"-device", "loader,file=" + reimsConfig + ",addr=0x120000000,force-raw=on"}
	if !bytes.Equal([]byte(strings.Join(args, " ")), []byte(strings.Join(want, " "))) {
		t.Fatalf("restore config args=%q, want %q", args, want)
	}

	args, err = vmappleRestoreConfigArgs(
		&qcow2overlay.Overlay{RestoreConfigPath: imageConfig},
		&VMappleDiskConfig{},
	)
	want = []string{"-device", "loader,file=" + imageConfig + ",addr=0x120000000,force-raw=on"}
	if err != nil || !bytes.Equal([]byte(strings.Join(args, " ")), []byte(strings.Join(want, " "))) {
		t.Fatalf("ordinary image restore config args=%q error=%v", args, err)
	}
}

func TestRetainEACSOverlayAfterQEMUExitDoesNotFallBackToRemoval(t *testing.T) {
	overlay := &qcow2overlay.Overlay{}
	config := DaemonConfig{VMappleDisks: &VMappleDiskConfig{Qualification: true, RetainForEACS: true}}
	stop := StopResult{ProcessExited: true, GuestShutdown: true, ExitCode: 0, Method: "guest-shutdown"}
	handled, retained, err := retainEACSOverlayAfterQEMUExit(config, stop, &overlay)
	if !handled || retained || err == nil || overlay != nil {
		t.Fatalf("EACS retention failure: handled=%t retained=%t overlay=%v error=%v; want handled error with no destructive-cleanup handle", handled, retained, overlay, err)
	}

	overlay = &qcow2overlay.Overlay{}
	handled, retained, err = retainEACSOverlayAfterQEMUExit(DaemonConfig{}, stop, &overlay)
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
	manifest := validOSReadyManifest()
	manifest.ImageID = sourceConfig.VMappleDisks.ImageID
	if _, err := imagemanifest.SavePrivate(imageStore, manifest); err != nil {
		t.Fatalf("save retained EACS image manifest: %v", err)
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

	currentConfig = sourceConfig
	setRunDirectory(&currentConfig, "run-eacs-resume-002", currentDir)
	currentConfig.VMappleDisks = &VMappleDiskConfig{
		ImageStoreDir: imageStore, ImageID: sourceConfig.VMappleDisks.ImageID, BackendID: "ambrosia-vmapple-tcg-reims-vnc",
		QEMUImg: "/usr/bin/qemu-img", Qualification: true, EACSForkRunDir: sourceRunDir,
	}
	if err := validateEACSResumeSource(currentConfig, sourceRunDir); err == nil || !strings.Contains(err.Error(), "same retained image tuple") {
		t.Fatalf("cross-backend EACS fork without explicit opt-in error=%v, want refusal", err)
	}
	currentConfig.VMappleDisks.AllowCrossBackendEACSFork = true
	if err := validateEACSResumeSource(currentConfig, sourceRunDir); err != nil {
		t.Fatalf("validate explicitly opted-in cross-backend fork with identical image: %v", err)
	}
	currentConfig = sourceConfig
	setRunDirectory(&currentConfig, "run-eacs-resume-002", currentDir)
	currentConfig.VMappleDisks = &VMappleDiskConfig{
		ImageStoreDir: imageStore, ImageID: sourceConfig.VMappleDisks.ImageID, BackendID: "ambrosia-vmapple-tcg-reims-vnc",
		QEMUImg: "/usr/bin/qemu-img", Qualification: true, RetainForEACS: true,
		EACSResumeRunDir: sourceRunDir, AllowCrossBackendEACSResume: true,
	}
	if err := validateEACSResumeSource(currentConfig, sourceRunDir); err != nil {
		t.Fatalf("validate retained cross-backend resume with identical image: %v", err)
	}
	currentConfig.VMappleDisks.ImageID = "different-image"
	if err := validateEACSResumeSource(currentConfig, sourceRunDir); err == nil || !strings.Contains(err.Error(), "same imported root, AUX") {
		t.Fatalf("cross-backend EACS fork accepted a different restored disk: %v", err)
	}

	currentConfig = sourceConfig
	setRunDirectory(&currentConfig, "run-eacs-resume-002", currentDir)
	currentConfig.VMappleDisks.ImageID = "different-image"
	if err := validateEACSResumeSource(currentConfig, sourceRunDir); err == nil || !strings.Contains(err.Error(), "same imported root, AUX") {
		t.Fatalf("EACS resume accepted a different image tuple: %v", err)
	}

	const unmarkedSourceRunID = "run-eacs-unmarked-source-003"
	unmarkedSourceRunDir := filepath.Join(rootDir, unmarkedSourceRunID)
	if err := os.Mkdir(unmarkedSourceRunDir, 0o700); err != nil {
		t.Fatal(err)
	}
	unmarkedConfig := sourceConfig
	setRunDirectory(&unmarkedConfig, unmarkedSourceRunID, unmarkedSourceRunDir)
	if err := WriteDaemonConfig(filepath.Join(unmarkedSourceRunDir, "daemon.json"), unmarkedConfig); err != nil {
		t.Fatalf("write unmarked EACS source config: %v", err)
	}
	rootOverlay, err := os.OpenFile(filepath.Join(unmarkedSourceRunDir, "root-overlay.qcow2"), os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := rootOverlay.Truncate(4096); err != nil {
		_ = rootOverlay.Close()
		t.Fatal(err)
	}
	if err := rootOverlay.Close(); err != nil {
		t.Fatal(err)
	}
	aux, err := os.OpenFile(filepath.Join(unmarkedSourceRunDir, "aux.img.trimmed"), os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := aux.Truncate(vmappleAuxDiskBytes); err != nil {
		_ = aux.Close()
		t.Fatal(err)
	}
	if err := aux.Close(); err != nil {
		t.Fatal(err)
	}
	unmarkedJournal, err := NewJournal(filepath.Join(unmarkedSourceRunDir, "journal"), unmarkedSourceRunID)
	if err != nil {
		t.Fatal(err)
	}
	for _, state := range []LifecycleState{StatePreflight, StatePreparing, StateBooting, StateStopping} {
		if err := unmarkedJournal.Transition(state, "test unmarked source transition"); err != nil {
			t.Fatal(err)
		}
	}
	evidence.Cleanup.EACSOverlayRetained = false
	if err := unmarkedJournal.FinishWithEvidence(OutcomeCancelled, "endpoint close failed after files were synced", evidence); err != nil {
		t.Fatal(err)
	}
	if err := unmarkedJournal.Close(); err != nil {
		t.Fatal(err)
	}
	currentConfig = sourceConfig
	setRunDirectory(&currentConfig, "run-eacs-resume-002", currentDir)
	currentConfig.VMappleDisks.EACSResumeRunDir = unmarkedSourceRunDir
	if err := validateEACSResumeSource(currentConfig, unmarkedSourceRunDir); err != nil {
		t.Fatalf("recover finalized EACS source whose retained marker was missed: %v", err)
	}
	if err := os.Remove(filepath.Join(unmarkedSourceRunDir, "aux.img.trimmed")); err != nil {
		t.Fatal(err)
	}
	if err := validateEACSResumeSource(currentConfig, unmarkedSourceRunDir); err == nil || !strings.Contains(err.Error(), "recover unmarked retained") {
		t.Fatalf("resume accepted an unmarked EACS source with a missing AUX disk: %v", err)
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
		RunRootAuxCopyBytes:        storage.Bound{Known: true},
		RunWritableGrowthBytes:     storage.Bound{Bytes: 96 << 20, Known: true},
		SourcePageCacheGrowthBytes: storage.Bound{Known: true},
		RetainedFreeSpaceBytes:     storage.Bound{Bytes: 8 << 20, Known: true},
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

func TestVMappleRetainedResumeBudgetReservesOnlyNewGrowth(t *testing.T) {
	input := emptyStorageBudget()
	input.RunRootAuxCopyBytes = storage.Bound{Bytes: vmappleAuxReservationBytes, Known: true}
	input.RunWritableGrowthBytes = storage.Bound{Bytes: 384 << 20, Known: true}
	input.RetainedFreeSpaceBytes = storage.Bound{Bytes: 128 << 20, Known: true}
	retainedRoot := uint64(269484032)
	budget, err := vmappleRetainedResumeBudget(input, retainedRoot)
	if err != nil {
		t.Fatal(err)
	}
	if want := input.RunWritableGrowthBytes.Bytes - retainedRoot; budget.RunWritableGrowthBytes.Bytes != want {
		t.Fatalf("resumed root growth reservation=%d, want only new capacity %d", budget.RunWritableGrowthBytes.Bytes, want)
	}
	if budget.RunRootAuxCopyBytes.Bytes != 0 || !budget.RunRootAuxCopyBytes.Known {
		t.Fatalf("retained AUX copy reservation=%+v, want known zero for ownership transfer", budget.RunRootAuxCopyBytes)
	}
	if input.RunWritableGrowthBytes.Bytes != 384<<20 || input.RunRootAuxCopyBytes.Bytes != vmappleAuxReservationBytes {
		t.Fatalf("resume budget helper mutated its input: %+v", input)
	}
	budget, err = vmappleRetainedResumeBudget(input, 512<<20)
	if err != nil || budget.RunWritableGrowthBytes.Bytes != 0 {
		t.Fatalf("already-covered retained root budget=%d err=%v, want zero additional growth", budget.RunWritableGrowthBytes.Bytes, err)
	}
	input.RunWritableGrowthBytes.Known = false
	if _, err := vmappleRetainedResumeBudget(input, retainedRoot); !errors.Is(err, storage.ErrResourceEstimateRequired) {
		t.Fatalf("unknown resume growth budget error=%v, want RESOURCE_ESTIMATE_REQUIRED", err)
	}
}

func TestVMappleRetainedForkBudgetPreservesAuxCopyAndSubtractsParentLayer(t *testing.T) {
	input := emptyStorageBudget()
	input.RunRootAuxCopyBytes = storage.Bound{Bytes: vmappleAuxReservationBytes, Known: true}
	input.RunWritableGrowthBytes = storage.Bound{Bytes: 2624577536, Known: true}
	input.RetainedFreeSpaceBytes = storage.Bound{Bytes: 128 << 20, Known: true}
	parentAllocation := uint64(1820491776)
	budget, err := vmappleRetainedForkBudget(input, parentAllocation)
	if err != nil {
		t.Fatal(err)
	}
	if want := input.RunWritableGrowthBytes.Bytes - parentAllocation; budget.RunWritableGrowthBytes.Bytes != want {
		t.Fatalf("fork child growth reservation=%d, want remaining chain capacity %d", budget.RunWritableGrowthBytes.Bytes, want)
	}
	if budget.RunRootAuxCopyBytes.Bytes != vmappleAuxReservationBytes || !budget.RunRootAuxCopyBytes.Known {
		t.Fatalf("fork AUX copy reservation=%+v, want separately reserved %d-byte copy", budget.RunRootAuxCopyBytes, vmappleAuxReservationBytes)
	}
	if input.RunWritableGrowthBytes.Bytes != 2624577536 || input.RunRootAuxCopyBytes.Bytes != vmappleAuxReservationBytes {
		t.Fatalf("fork budget helper mutated input: %+v", input)
	}
	if _, err := vmappleRetainedForkBudget(input, input.RunWritableGrowthBytes.Bytes); !errors.Is(err, storage.ErrResourceEstimateRequired) {
		t.Fatalf("fork with no remaining child capacity error=%v, want RESOURCE_ESTIMATE_REQUIRED", err)
	}
	input.RunWritableGrowthBytes.Known = false
	if _, err := vmappleRetainedForkBudget(input, parentAllocation); !errors.Is(err, storage.ErrResourceEstimateRequired) {
		t.Fatalf("unknown fork growth budget error=%v, want RESOURCE_ESTIMATE_REQUIRED", err)
	}
}

func TestVMappleQualificationKeepsExplicitWritableGrowthCap(t *testing.T) {
	input := storage.Inputs{
		RunWritableGrowthBytes:     storage.Bound{Bytes: 512 << 20, Known: true},
		SourcePageCacheGrowthBytes: storage.Bound{Known: true},
		RetainedFreeSpaceBytes:     storage.Bound{Bytes: 1 << 30, Known: true},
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

func TestVMappleQualificationAccountingBudgetAllowsPerFilesystemBlockSlack(t *testing.T) {
	filesystem := t.TempDir()
	unit, err := storage.AllocationUnitBytes(filesystem)
	if err != nil {
		t.Fatal(err)
	}
	input := storage.Inputs{
		RunWritableGrowthBytes:     storage.Bound{Bytes: 512 << 20, Known: true},
		SourcePageCacheGrowthBytes: storage.Bound{Known: true},
	}
	budget, err := vmappleRootAllocationAccountingBudget(input, []string{filesystem})
	if err != nil {
		t.Fatal(err)
	}
	want := input.RunWritableGrowthBytes.Bytes + qcow2overlay.EACSSnapshotReserveBytes + unit
	if budget.RunWritableGrowthBytes.Bytes != want {
		t.Fatalf("qualification accounting bound=%d, want guest cap %d plus EACS snapshot reserve %d and filesystem allocation unit %d", budget.RunWritableGrowthBytes.Bytes, input.RunWritableGrowthBytes.Bytes, qcow2overlay.EACSSnapshotReserveBytes, unit)
	}
	if input.RunWritableGrowthBytes.Bytes != 512<<20 {
		t.Fatalf("helper mutated caller's guest-visible write cap: %d", input.RunWritableGrowthBytes.Bytes)
	}
}

func TestVMappleQualificationAccountingBudgetRejectsUnboundedOrOverflowingInputs(t *testing.T) {
	filesystem := t.TempDir()
	if _, err := vmappleRootAllocationAccountingBudget(storage.Inputs{}, []string{filesystem}); !errors.Is(err, storage.ErrResourceEstimateRequired) {
		t.Fatalf("unknown root bound error=%v, want RESOURCE_ESTIMATE_REQUIRED", err)
	}
	input := storage.Inputs{RunWritableGrowthBytes: storage.Bound{Bytes: ^uint64(0), Known: true}, SourcePageCacheGrowthBytes: storage.Bound{Known: true}}
	if _, err := vmappleRootAllocationAccountingBudget(input, []string{filesystem}); !errors.Is(err, storage.ErrResourceEstimateRequired) {
		t.Fatalf("overflow error=%v, want RESOURCE_ESTIMATE_REQUIRED", err)
	}
	if _, err := vmappleRootAllocationAccountingBudget(input, nil); !errors.Is(err, storage.ErrResourceEstimateRequired) {
		t.Fatalf("missing filesystems error=%v, want RESOURCE_ESTIMATE_REQUIRED", err)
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
	if err := os.Truncate(overlayPath, 0); err != nil {
		t.Fatal(err)
	}
	if err := reportVMappleWritableGrowth(monitor, overlay); err != nil {
		t.Fatalf("report writable overlay after guest TRIM released allocation: %v", err)
	}
}

func TestVMappleStorageAccountingIncludesExpandedRootBeforeReleasingAUXBudget(t *testing.T) {
	runDir := t.TempDir()
	if err := os.Chmod(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	available, err := storage.AvailableBytes(runDir)
	if err != nil {
		t.Fatal(err)
	}
	const (
		growthLimit    = uint64(128 << 20)
		initialRoot    = uint64(64 << 20)
		preflightSlack = uint64(16 << 20)
	)
	budget := emptyStorageBudget()
	budget.RunRootAuxCopyBytes = storage.Bound{Bytes: vmappleAuxReservationBytes, Known: true}
	budget.RunWritableGrowthBytes = storage.Bound{Bytes: growthLimit, Known: true}
	if available <= vmappleAuxReservationBytes+growthLimit+preflightSlack {
		t.Skip("filesystem lacks space for the bounded allocation-order regression")
	}
	budget.RetainedFreeSpaceBytes = storage.Bound{
		Bytes: available - vmappleAuxReservationBytes - growthLimit - preflightSlack,
		Known: true,
	}
	monitor, _, err := storage.NewMonitor(runDir, budget)
	if err != nil {
		t.Fatalf("prepare exact-fit storage monitor: %v", err)
	}
	auxPath := filepath.Join(runDir, "aux.img.trimmed")
	writeTestAllocatedFile(t, auxPath, vmappleAuxDiskBytes)
	auxAllocated, err := storage.AllocatedBytes(auxPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := monitor.ReportAllocated(storage.ComponentRunRootAuxCopy, auxAllocated); err != nil {
		t.Fatalf("report staged AUX allocation: %v", err)
	}
	overlayPath := filepath.Join(runDir, "root-overlay.qcow2")
	writeTestAllocatedFile(t, overlayPath, initialRoot)
	overlayAllocated, err := storage.AllocatedBytes(overlayPath)
	if err != nil {
		t.Fatal(err)
	}
	if overlayAllocated < initialRoot {
		t.Skipf("filesystem reports only %d allocated bytes for the %d-byte staged root", overlayAllocated, initialRoot)
	}
	overlay := &qcow2overlay.Overlay{Path: overlayPath, AuxPath: auxPath, VirtualBytes: int64(512 << 20)}
	if err := initializeVMappleStorageProgress(monitor, overlay, budget, true); err != nil {
		t.Fatalf("initialize storage accounting with preallocated expanded root: %v", err)
	}
}

func TestVMappleRetainedResumeProgressTracksOnlyAdditionalRootAllocation(t *testing.T) {
	runDir := t.TempDir()
	if err := os.Chmod(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	rootPath := filepath.Join(runDir, "root-overlay.qcow2")
	writeTestAllocatedFile(t, rootPath, 16<<10)
	auxPath := filepath.Join(runDir, "aux.img.trimmed")
	aux, err := os.OpenFile(auxPath, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := aux.Truncate(vmappleAuxDiskBytes); err != nil {
		_ = aux.Close()
		t.Fatal(err)
	}
	if err := aux.Close(); err != nil {
		t.Fatal(err)
	}
	baseline, err := storage.AllocatedBytes(rootPath)
	if err != nil {
		t.Fatal(err)
	}
	budget := emptyStorageBudget()
	budget.RunRootAuxCopyBytes = storage.Bound{Known: true}
	budget.RunWritableGrowthBytes = storage.Bound{Bytes: 16 << 10, Known: true}
	monitor, _, err := storage.NewMonitor(runDir, budget)
	if err != nil {
		t.Fatal(err)
	}
	overlay := &qcow2overlay.Overlay{Path: rootPath, AuxPath: auxPath, VirtualBytes: 64 << 10, TransferredEACS: true}
	if err := initializeVMappleStorageProgress(monitor, overlay, budget, true, baseline); err != nil {
		t.Fatalf("initialize transferred root at its existing allocation baseline: %v", err)
	}
	appendBytes := func(size uint64) {
		t.Helper()
		file, err := os.OpenFile(rootPath, os.O_RDWR, 0)
		if err != nil {
			t.Fatal(err)
		}
		info, err := file.Stat()
		if err == nil {
			_, err = file.WriteAt(bytes.Repeat([]byte{0xa5}, int(size)), info.Size())
		}
		if err == nil {
			err = file.Sync()
		}
		if closeErr := file.Close(); err == nil {
			err = closeErr
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	appendBytes(8 << 10)
	if err := reportVMappleWritableGrowth(monitor, overlay, baseline); err != nil {
		t.Fatalf("report new allocation while retaining the existing root: %v", err)
	}
	appendBytes(16 << 10)
	if err := reportVMappleWritableGrowth(monitor, overlay, baseline); !errors.Is(err, storage.ErrComponentLimitExceeded) {
		t.Fatalf("over-budget resumed root report=%v, want RUN_WRITABLE_GROWTH_LIMIT_EXCEEDED", err)
	}
}

func writeTestAllocatedFile(t *testing.T, path string, size uint64) {
	t.Helper()
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	buffer := bytes.Repeat([]byte{0xa5}, 1<<20)
	for written := uint64(0); written < size; {
		chunk := buffer
		if remaining := size - written; remaining < uint64(len(chunk)) {
			chunk = chunk[:remaining]
		}
		count, err := file.Write(chunk)
		if err != nil {
			t.Fatal(err)
		}
		written += uint64(count)
	}
	if err := file.Sync(); err != nil {
		t.Fatal(err)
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
