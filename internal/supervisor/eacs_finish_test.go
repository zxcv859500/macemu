package supervisor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/zxcv859500/macemu/internal/storage"
)

func TestReadGPTFirstPartition(t *testing.T) {
	disk := make([]byte, 4096)
	header := disk[512:1024]
	copy(header[:8], "EFI PART")
	binary.LittleEndian.PutUint32(header[12:16], 92)
	binary.LittleEndian.PutUint64(header[72:80], 2)
	binary.LittleEndian.PutUint32(header[80:84], 128)
	binary.LittleEndian.PutUint32(header[84:88], 128)
	entry := disk[1024:1152]
	entry[0] = 1
	binary.LittleEndian.PutUint64(entry[32:40], 2048)
	binary.LittleEndian.PutUint64(entry[40:48], 4095)

	partition, err := readGPTFirstPartition(bytes.NewReader(disk))
	if err != nil {
		t.Fatal(err)
	}
	if partition.start != 1<<20 || partition.length != 1<<20 {
		t.Fatalf("partition=%+v, want 1 MiB at 1 MiB", partition)
	}
}

func TestMaterializeSparsePartitionPreservesBytes(t *testing.T) {
	logical := make([]byte, 2<<20)
	copy(logical[1<<20:1<<20+9], []byte("iBootData"))
	reader := bytes.NewReader(logical)
	stage := t.TempDir()
	if err := os.Chmod(stage, 0o700); err != nil {
		t.Fatal(err)
	}
	digest, allocated, err := materializeSparsePartition(context.Background(), reader, stage, eacsPartition{start: 0, length: uint64(len(logical))})
	if err != nil {
		t.Fatal(err)
	}
	wantDigest := sha256.Sum256(logical)
	if digest != hex.EncodeToString(wantDigest[:]) {
		t.Fatalf("digest=%s, want %x", digest, wantDigest)
	}
	wantAllocated, err := storage.AllocatedBytes(filepath.Join(stage, "isc.pre-eacs"))
	if err != nil || allocated != wantAllocated || allocated >= uint64(len(logical)) {
		t.Fatalf("sparse allocation=%d want=%d error=%v", allocated, wantAllocated, err)
	}
	actual, err := os.ReadFile(filepath.Join(stage, "isc.pre-eacs"))
	if err != nil || !bytes.Equal(actual, logical) {
		t.Fatalf("sparse bytes differ from source: %v", err)
	}
}

func TestStageWorkingQCOW2ContainerKeepsOnlyContainerBytesAllocated(t *testing.T) {
	root := t.TempDir()
	stage := filepath.Join(root, "stage")
	if err := os.Mkdir(stage, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(stage, 0o700); err != nil {
		t.Fatal(err)
	}
	sourcePath := filepath.Join(root, "root-overlay.qcow2")
	source := make([]byte, 8<<20)
	copy(source[:4], []byte("QFI\xfb"))
	copy(source[4<<20:4<<20+8], []byte("QCOWDATA"))
	if err := os.WriteFile(sourcePath, source, 0o600); err != nil {
		t.Fatal(err)
	}

	workingPath, capacity, err := stageWorkingQCOW2Container(context.Background(), sourcePath, stage)
	if err != nil {
		t.Fatal(err)
	}
	if capacity < 1<<30 {
		t.Fatalf("working capacity=%d, want at least 1 GiB raw container budget", capacity)
	}
	workingInfo, err := os.Stat(workingPath)
	if err != nil || workingInfo.Size() != int64(capacity) {
		t.Fatalf("working container size=%v error=%v, want %d", workingInfo, err, capacity)
	}
	working, err := os.Open(workingPath)
	if err != nil {
		t.Fatal(err)
	}
	actual := make([]byte, len(source))
	err = readAtExact(working, actual, 0)
	_ = working.Close()
	if err != nil || !bytes.Equal(actual, source) {
		t.Fatalf("working container contents differ from source: %v", err)
	}
	allocated, err := storage.AllocatedBytes(workingPath)
	if err != nil || allocated >= uint64(len(source)) {
		t.Fatalf("working container allocated=%d error=%v, want sparse allocation below %d", allocated, err, len(source))
	}
}

func TestValidateRetainedEACSFinishEvidence(t *testing.T) {
	runID := "run-eacs-finish-001"
	runDir := "/private/runs/" + runID
	exited, processClean, portsClean, guestShutdown := true, true, true, false
	config := DaemonConfig{
		RunID:        runID,
		QEMU:         Config{QMPPath: runDir + "/qmp.sock"},
		VMappleDisks: &VMappleDiskConfig{Qualification: true, RetainForEACS: true},
	}
	recovered := RecoveredRun{
		RunID: runID, State: StateFinished, Finalization: "complete",
		Result: &FinalRunResult{Cleanup: RunCleanupEvidence{
			EACSOverlayRetained: true, QEMUProcessExited: &exited, QEMUExitCode: intPointer(0),
			GuestShutdown: &guestShutdown, ProcessCleanupVerified: &processClean, PortCleanupVerified: &portsClean,
		}},
	}
	if err := validateRetainedEACSFinishEvidence(runDir, runID, config, recovered); err != nil {
		t.Fatalf("valid stopped retained EACS run rejected: %v", err)
	}

	cases := []struct {
		name   string
		mutate func(*DaemonConfig, *RecoveredRun)
	}{
		{name: "unfinished", mutate: func(_ *DaemonConfig, run *RecoveredRun) { run.Finalization = "in_progress" }},
		{name: "not retained", mutate: func(_ *DaemonConfig, run *RecoveredRun) { run.Result.Cleanup.EACSOverlayRetained = false }},
		{name: "qemu still active", mutate: func(_ *DaemonConfig, run *RecoveredRun) { run.Result.Cleanup.QEMUProcessExited = boolPointer(false) }},
		{name: "cleanup unverified", mutate: func(_ *DaemonConfig, run *RecoveredRun) {
			run.Result.Cleanup.ProcessCleanupVerified = boolPointer(false)
		}},
		{name: "wrong tuple mode", mutate: func(cfg *DaemonConfig, _ *RecoveredRun) { cfg.VMappleDisks.Qualification = false }},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			candidateConfig := config
			candidateDisks := *config.VMappleDisks
			candidateConfig.VMappleDisks = &candidateDisks
			candidateRun := recovered
			candidateResult := *recovered.Result
			candidateCleanup := recovered.Result.Cleanup
			candidateRun.Result = &candidateResult
			candidateResult.Cleanup = candidateCleanup
			test.mutate(&candidateConfig, &candidateRun)
			if err := validateRetainedEACSFinishEvidence(runDir, runID, candidateConfig, candidateRun); err == nil {
				t.Fatal("invalid retained EACS finish evidence was accepted")
			}
		})
	}
}

func TestHasEACSQEMUImgSnapshot(t *testing.T) {
	list := "Snapshot list:\nID        TAG              VM SIZE                DATE     VM CLOCK\n1         macemu-pre-eacs  0 B 2026-12-22 03:00:00 00:00:01.000\n"
	if !hasEACSQEMUImgSnapshot(list, eacsFinishSnapshotTag) {
		t.Fatal("expected exact EACS snapshot tag to be found")
	}
	for _, output := range []string{
		"Snapshot list:\nID TAG VM SIZE\n",
		"1 macemu-pre-eacs-old 0 B\n",
		"1 another-snapshot 0 B\n",
	} {
		if hasEACSQEMUImgSnapshot(output, eacsFinishSnapshotTag) {
			t.Fatalf("unexpected EACS snapshot in %q", output)
		}
	}
}

func TestIsEACSRequestLeftRecognizesFirstDataVolumeRetry(t *testing.T) {
	actualHelperError := "Error: macOS's first boot made its Data volume but left the request for it on Preboot; " +
		"the VM is ready for that boot, so boot it once more, until macOS has made its Data volume and reset, then finish again"
	if !isEACSRequestLeft(actualHelperError) {
		t.Fatal("first-Data-volume retry request was not recognized")
	}
	if isEACSRequestLeft("ready_for_setup_assistant") {
		t.Fatal("successful EACS completion was classified as requiring another boot")
	}
}

func TestReleaseEACSFinishRootRollbackCopy(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	runDir := filepath.Join(root, "run-eacs-finish-001")
	stageDir := filepath.Join(runDir, ".eacs-finish-stage-1")
	for _, dir := range []string{runDir, stageDir} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	backupPath := filepath.Join(stageDir, "root-overlay.before-finish.qcow2")
	backupData := bytes.Repeat([]byte{0x5a}, 2<<20)
	if err := os.WriteFile(backupPath, backupData, 0o600); err != nil {
		t.Fatal(err)
	}
	activePath := filepath.Join(runDir, "root-overlay.qcow2")
	if err := os.WriteFile(activePath, []byte("verified replacement root"), 0o600); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(stageDir, "finish-eacs.stdout.log")
	if err := os.WriteFile(logPath, []byte("ready for Setup Assistant\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	wantReclaimed, err := storage.AllocatedBytes(backupPath)
	if err != nil {
		t.Fatal(err)
	}
	reclaimed, warning := releaseEACSFinishRootRollbackCopy(stageDir, runDir)
	if warning != "" || reclaimed != wantReclaimed {
		t.Fatalf("cleanup reclaimed=%d warning=%q, want %d and no warning", reclaimed, warning, wantReclaimed)
	}
	if _, err := os.Lstat(backupPath); !os.IsNotExist(err) {
		t.Fatalf("rollback copy remains or could not be inspected: %v", err)
	}
	if data, err := os.ReadFile(activePath); err != nil || string(data) != "verified replacement root" {
		t.Fatalf("promoted root changed during rollback cleanup: %q, %v", data, err)
	}
	if data, err := os.ReadFile(logPath); err != nil || string(data) != "ready for Setup Assistant\n" {
		t.Fatalf("finish evidence was not preserved: %q, %v", data, err)
	}
}

func TestReleaseEACSFinishRootRollbackCopyPreservesSharedInode(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	runDir := filepath.Join(root, "run-eacs-finish-001")
	stageDir := filepath.Join(runDir, ".eacs-finish-stage-1")
	if err := os.Mkdir(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(stageDir, 0o700); err != nil {
		t.Fatal(err)
	}
	backupPath := filepath.Join(stageDir, "root-overlay.before-finish.qcow2")
	if err := os.WriteFile(backupPath, []byte("rollback root"), 0o600); err != nil {
		t.Fatal(err)
	}
	otherLink := filepath.Join(root, "preserved-root-link")
	if err := os.Link(backupPath, otherLink); err != nil {
		t.Fatal(err)
	}
	activePath := filepath.Join(runDir, "root-overlay.qcow2")
	if err := os.WriteFile(activePath, []byte("replacement root"), 0o600); err != nil {
		t.Fatal(err)
	}
	if reclaimed, warning := releaseEACSFinishRootRollbackCopy(stageDir, runDir); reclaimed != 0 || warning == "" {
		t.Fatalf("shared rollback cleanup reclaimed=%d warning=%q, want refusal", reclaimed, warning)
	}
	if data, err := os.ReadFile(backupPath); err != nil || string(data) != "rollback root" {
		t.Fatalf("shared rollback copy was removed: %q, %v", data, err)
	}
}

func TestSparsifyEACSOutputPreservesBytesAndAllocation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "aux.img.trimmed")
	const size = int64(8 << 20)
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	zeros := make([]byte, 1<<20)
	for offset := int64(0); offset < size; offset += int64(len(zeros)) {
		if _, err := file.WriteAt(zeros, offset); err != nil {
			t.Fatal(err)
		}
	}
	payload := []byte("boot-policy and EAN bytes")
	if _, err := file.WriteAt(payload, 3<<20); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	wantDigest := sha256.Sum256(want)
	before, after, digest, err := sparsifyEACSOutput(path, size)
	if err != nil {
		t.Fatal(err)
	}
	if digest != hex.EncodeToString(wantDigest[:]) {
		t.Fatalf("sparse output digest=%s, want %x", digest, wantDigest)
	}
	actual, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(actual, want) {
		t.Fatalf("sparse AUX bytes differ from helper output: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Size() != size || info.Mode().Perm() != 0o600 {
		t.Fatalf("sparse AUX metadata=%v error=%v, want size %d mode 0600", info, err, size)
	}
	if after >= before {
		t.Fatalf("sparsifying zero-filled AUX did not reduce allocation: before=%d after=%d", before, after)
	}
}
