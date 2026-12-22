package supervisor

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/zxcv859500/macemu/internal/imagemanifest"
	"github.com/zxcv859500/macemu/internal/qcow2overlay"
	"github.com/zxcv859500/macemu/internal/storage"
	"github.com/zxcv859500/macemu/internal/stripenbd"
)

const (
	eacsFinishTimeout      = 30 * time.Minute
	eacsFinishCopyChunk    = 1 << 20
	eacsFinishSparseBlock  = 4096
	eacsFinishMarkerPrefix = "MACEMU-STRIPED-QCOW2\n"
	eacsFinishSnapshotTag  = "macemu-pre-eacs"
)

// RetainedEACSFinishResult records the bounded inputs and storage effects of
// running reims-restore finish-eacs against one finalized retained run.
type RetainedEACSFinishResult struct {
	RunID                          string `json:"run_id"`
	Status                         string `json:"status"`
	HelperExitCode                 int    `json:"helper_exit_code"`
	RootVirtualBytes               int64  `json:"root_virtual_bytes"`
	RootAllocatedBeforeBytes       uint64 `json:"root_allocated_before_bytes"`
	RootAllocatedAfterBytes        uint64 `json:"root_allocated_after_bytes"`
	QCOW2ContainerAllocatedBytes   uint64 `json:"qcow2_container_working_bytes"`
	AUXOutputAllocatedBeforeBytes  uint64 `json:"aux_output_allocated_before_bytes"`
	AUXOutputAllocatedAfterBytes   uint64 `json:"aux_output_allocated_after_bytes"`
	AUXWrappedAllocatedBeforeBytes uint64 `json:"aux_wrapped_allocated_before_bytes"`
	AUXWrappedAllocatedAfterBytes  uint64 `json:"aux_wrapped_allocated_after_bytes"`
	AUXOutputSHA256                string `json:"aux_output_sha256"`
	AUXWrappedSHA256               string `json:"aux_wrapped_sha256"`
	SourcePartitionLogicalBytes    uint64 `json:"source_partition_logical_bytes"`
	SourcePartitionAllocatedBytes  uint64 `json:"source_partition_allocated_bytes"`
	SourcePartitionSHA256          string `json:"source_partition_sha256"`
	AUXBytes                       uint64 `json:"aux_bytes"`
	RootRollbackCopyReclaimedBytes uint64 `json:"root_rollback_copy_reclaimed_bytes,omitempty"`
	RootRollbackCleanupWarning     string `json:"root_rollback_cleanup_warning,omitempty"`
	EvidenceDirectory              string `json:"evidence_directory"`
}

// FinishRetainedEACS reconnects a finalized EACS root to its immutable
// range-backed source, runs the pinned restore helper through a writable NBD
// export, and atomically promotes the resulting AUX state. It never flattens
// or copies the guest's logical root disk.
func FinishRetainedEACS(ctx context.Context, runRoot, runID, restoreProgram string) (result RetainedEACSFinishResult, retErr error) {
	result.RunID = runID
	if ctx == nil || !filepath.IsAbs(runRoot) || filepath.Clean(runRoot) != runRoot || !validRunID(runID) ||
		!filepath.IsAbs(restoreProgram) || filepath.Clean(restoreProgram) != restoreProgram {
		return result, errors.New("supervisor maintenance: invalid retained EACS finish inputs")
	}
	if err := requireEACSExecutable(restoreProgram); err != nil {
		return result, fmt.Errorf("supervisor maintenance: restore helper: %w", err)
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
	if err := validateRetainedEACSFinishEvidence(runDir, runID, config, recovered); err != nil {
		return result, err
	}
	if err := qcow2overlay.VerifyRetainedRun(runDir); err != nil {
		return result, fmt.Errorf("supervisor maintenance: verify retained EACS root/AUX pair: %w", err)
	}

	disks := config.VMappleDisks
	imageDir := filepath.Join(disks.ImageStoreDir, disks.ImageID)
	manifest, err := imagemanifest.LoadPrivate(disks.ImageStoreDir, disks.ImageID)
	if err != nil {
		return result, fmt.Errorf("supervisor maintenance: load EACS source tuple: %w", err)
	}
	if _, err := imagemanifest.VerifyAuxAndRestoreConfig(ctx, imageDir, manifest); err != nil {
		return result, fmt.Errorf("supervisor maintenance: verify EACS source tuple: %w", err)
	}
	if manifest.Root.RangeBackedManifestPath == nil || manifest.Root.SHA256 == nil || manifest.Root.Format != "raw" {
		return result, errors.New("supervisor maintenance: retained EACS finish requires the tuple-pinned raw range-backed root")
	}

	stageDir, err := os.MkdirTemp(runDir, ".eacs-finish-stage-")
	if err != nil {
		return result, fmt.Errorf("supervisor maintenance: create EACS finish evidence directory: %w", err)
	}
	if err := os.Chmod(stageDir, 0o700); err != nil {
		return result, errors.Join(fmt.Errorf("supervisor maintenance: secure EACS finish evidence directory: %w", err), os.RemoveAll(stageDir))
	}
	result.EvidenceDirectory = stageDir

	rootPath := filepath.Join(runDir, "root-overlay.qcow2")
	result.RootAllocatedBeforeBytes, err = storage.AllocatedBytes(rootPath)
	if err != nil {
		return result, fmt.Errorf("supervisor maintenance: measure retained root before EACS finish: %w", err)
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
		RangeBackedSourcePageCacheBytes:    disks.RangeBackedSourcePageCacheBytes,
		RangeBackedDeflateCacheBudgetBytes: disks.RangeBackedDeflateCacheBudgetBytes,
		GuestAccessRunDir:                  stageDir,
	})
	if err != nil {
		return result, fmt.Errorf("supervisor maintenance: reopen retained EACS root: %w", err)
	}
	retained := false
	defer func() {
		if !retained {
			retainErr := overlay.RetainAfterQEMUExit()
			retErr = errors.Join(retErr, retainErr)
		}
	}()
	result.RootVirtualBytes = overlay.VirtualBytes
	if overlay.Path != rootPath || overlay.BaseNBDURI == "" || overlay.VirtualBytes <= 0 {
		return result, errors.New("supervisor maintenance: reconnected EACS root does not have the expected range-backed graph")
	}

	baseSocket, err := nbdSocketFromURI(overlay.BaseNBDURI)
	if err != nil {
		return result, fmt.Errorf("supervisor maintenance: inspect range-backed source endpoint: %w", err)
	}
	base, err := stripenbd.ConnectNBDProxy(baseSocket)
	if err != nil {
		return result, fmt.Errorf("supervisor maintenance: connect range-backed source endpoint: %w", err)
	}
	if base.Size() != uint64(overlay.VirtualBytes) {
		_ = base.Close()
		return result, errors.New("supervisor maintenance: range-backed source size differs from the retained guest disk")
	}
	partition, err := readGPTFirstPartition(base)
	if err == nil {
		result.SourcePartitionLogicalBytes = partition.length
		result.SourcePartitionSHA256, result.SourcePartitionAllocatedBytes, err = materializeSparsePartition(ctx, base, stageDir, partition)
	}
	closeBaseErr := base.Close()
	if err != nil || closeBaseErr != nil {
		return result, errors.Join(fmt.Errorf("supervisor maintenance: stage original iBoot system partition: %w", err), closeBaseErr)
	}

	if err := stageEACSInputs(stageDir, runDir, imageDir, manifest, uint64(overlay.VirtualBytes)); err != nil {
		return result, fmt.Errorf("supervisor maintenance: stage bounded EACS inputs: %w", err)
	}
	qemuNBD := filepath.Join(filepath.Dir(disks.QEMUImg), "qemu-nbd")
	if err := requireEACSExecutable(qemuNBD); err != nil {
		return result, fmt.Errorf("supervisor maintenance: pinned qemu-nbd: %w", err)
	}
	containerPath, containerSize, err := stageWorkingQCOW2Container(ctx, rootPath, stageDir)
	if err != nil {
		return result, fmt.Errorf("supervisor maintenance: prepare bounded QCOW2 container working copy: %w", err)
	}
	result.QCOW2ContainerAllocatedBytes, err = storage.AllocatedBytes(containerPath)
	if err != nil {
		return result, fmt.Errorf("supervisor maintenance: measure QCOW2 working copy: %w", err)
	}
	store, err := stripenbd.OpenShards([]stripenbd.Shard{{
		Path: containerPath, SizeBytes: containerSize, MinFreeBytes: 128 << 20,
	}}, 1<<20)
	if err != nil {
		return result, fmt.Errorf("supervisor maintenance: open QCOW2 container NBD storage: %w", err)
	}
	rootSocketDir, err := stripenbd.CreatePrivateSocketDir()
	if err != nil {
		_ = store.Close()
		return result, fmt.Errorf("supervisor maintenance: create writable root NBD endpoint: %w", err)
	}
	rootSocket := filepath.Join(rootSocketDir, "root.sock")
	server, err := stripenbd.Start(rootSocket, store)
	if err != nil {
		_ = store.Close()
		_ = os.Remove(rootSocketDir)
		return result, fmt.Errorf("supervisor maintenance: start writable root container NBD endpoint: %w", err)
	}
	snapshotEvidence, err := ensureEACSQEMUImgSnapshot(ctx, disks.QEMUImg, qemuRuntimeLibraryPath(config.QEMU.Env), rootSocketDir, containerPath)
	if err != nil {
		_ = server.Close()
		_ = store.Close()
		_ = os.Remove(rootSocketDir)
		return result, fmt.Errorf("supervisor maintenance: prepare QCOW2 EACS recovery snapshot: %w", err)
	}
	if err := writePrivateEvidence(filepath.Join(stageDir, "qemu-img-eacs-snapshot.log"), []byte(snapshotEvidence)); err != nil {
		_ = server.Close()
		_ = store.Close()
		_ = os.Remove(rootSocketDir)
		return result, fmt.Errorf("supervisor maintenance: record QCOW2 EACS recovery snapshot: %w", err)
	}
	helperStdoutPath := filepath.Join(stageDir, "finish-eacs.stdout.log")
	helperStderrPath := filepath.Join(stageDir, "finish-eacs.stderr.log")
	stdoutFile, err := os.OpenFile(helperStdoutPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		_ = server.Close()
		_ = store.Close()
		_ = os.Remove(rootSocketDir)
		return result, fmt.Errorf("supervisor maintenance: create helper stdout log: %w", err)
	}
	stderrFile, err := os.OpenFile(helperStderrPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		_ = stdoutFile.Close()
		_ = server.Close()
		_ = store.Close()
		_ = os.Remove(rootSocketDir)
		return result, fmt.Errorf("supervisor maintenance: create helper stderr log: %w", err)
	}
	helperContext, cancelHelper := context.WithTimeout(ctx, eacsFinishTimeout)
	helper := exec.CommandContext(helperContext, restoreProgram, "finish-eacs", "--disk-nbd-socket", rootSocket, stageDir)
	helper.Dir = stageDir
	helper.Env = append(eacsToolEnvironmentWithTemp(stageDir, rootSocketDir, qemuRuntimeLibraryPath(config.QEMU.Env)),
		"MACEMU_QEMU_IMG="+disks.QEMUImg,
		"MACEMU_QEMU_IO="+filepath.Join(filepath.Dir(disks.QEMUImg), "qemu-io"),
		"MACEMU_QEMU_NBD="+qemuNBD,
	)
	helper.Stdout = stdoutFile
	helper.Stderr = stderrFile
	helperErr := helper.Run()
	cancelHelper()
	stdoutCloseErr, stderrCloseErr := stdoutFile.Close(), stderrFile.Close()
	result.HelperExitCode = 0
	if helperErr != nil {
		result.HelperExitCode = 1
		var exitErr *exec.ExitError
		if errors.As(helperErr, &exitErr) {
			result.HelperExitCode = exitErr.ExitCode()
		}
	}
	serverErr := server.Close()
	storeErr := store.Close()
	removeSocketErr := os.Remove(rootSocketDir)
	if errors.Is(removeSocketErr, os.ErrNotExist) {
		removeSocketErr = nil
	}
	if stdoutCloseErr != nil || stderrCloseErr != nil || serverErr != nil || storeErr != nil || removeSocketErr != nil {
		return result, errors.Join(helperErr, stdoutCloseErr, stderrCloseErr, serverErr, storeErr, removeSocketErr)
	}
	needsAdditionalBoot := false
	if helperErr != nil {
		stdoutBytes, stdoutReadErr := os.ReadFile(helperStdoutPath)
		stderrBytes, stderrReadErr := os.ReadFile(helperStderrPath)
		needsAdditionalBoot = isEACSRequestLeft(string(stdoutBytes) + "\n" + string(stderrBytes))
		if stdoutReadErr != nil || stderrReadErr != nil {
			return result, errors.Join(helperErr, stdoutReadErr, stderrReadErr)
		}
		if !needsAdditionalBoot {
			return result, fmt.Errorf("supervisor maintenance: reims-restore finish-eacs exited unsuccessfully; evidence preserved in %s: %w", stageDir, helperErr)
		}
	}
	result.AUXOutputAllocatedBeforeBytes, result.AUXOutputAllocatedAfterBytes, result.AUXOutputSHA256, err = sparsifyEACSOutput(
		filepath.Join(stageDir, "aux.img.trimmed"), int64(32<<20),
	)
	if err != nil {
		return result, fmt.Errorf("supervisor maintenance: sparsify finished AUX payload: %w", err)
	}
	result.AUXWrappedAllocatedBeforeBytes, result.AUXWrappedAllocatedAfterBytes, result.AUXWrappedSHA256, err = sparsifyEACSOutput(
		filepath.Join(stageDir, "aux.img"), int64((32<<20)+(16<<10)),
	)
	if err != nil {
		return result, fmt.Errorf("supervisor maintenance: sparsify wrapped AUX output: %w", err)
	}
	result.QCOW2ContainerAllocatedBytes, err = storage.AllocatedBytes(containerPath)
	if err != nil {
		return result, fmt.Errorf("supervisor maintenance: measure finished QCOW2 container: %w", err)
	}
	if err := verifyFinishedQCOW2Container(ctx, disks.QEMUImg, qemuRuntimeLibraryPath(config.QEMU.Env), stageDir, containerPath, uint64(overlay.VirtualBytes)); err != nil {
		return result, fmt.Errorf("supervisor maintenance: verify EACS-finished QCOW2 container: %w", err)
	}
	if err := installFinishedEACSPair(stageDir, runDir, containerPath); err != nil {
		return result, fmt.Errorf("supervisor maintenance: atomically promote EACS root/AUX pair: %w", err)
	}
	result.AUXBytes = uint64(32 << 20)
	result.RootAllocatedAfterBytes, err = storage.AllocatedBytes(rootPath)
	if err != nil {
		return result, fmt.Errorf("supervisor maintenance: measure retained root after EACS finish: %w", err)
	}
	retainErr := overlay.RetainAfterQEMUExit()
	retained = true
	if retainErr != nil {
		return result, fmt.Errorf("supervisor maintenance: sync retained root/AUX after EACS finish: %w", retainErr)
	}
	if err := overlay.VerifyRetainedAfterQEMUExit(); err != nil {
		return result, fmt.Errorf("supervisor maintenance: verify retained root/AUX after EACS finish: %w", err)
	}
	result.Status = "ready_for_setup_assistant"
	if needsAdditionalBoot {
		result.Status = "needs_additional_first_boot"
	}
	result.RootRollbackCopyReclaimedBytes, result.RootRollbackCleanupWarning = releaseEACSFinishRootRollbackCopy(stageDir, runDir)
	if err := writeEACSFinishResult(stageDir, result); err != nil {
		return result, fmt.Errorf("supervisor maintenance: persist EACS finish evidence: %w", err)
	}
	return result, nil
}

// releaseEACSFinishRootRollbackCopy removes the old root hard link left in
// the finish evidence directory after the replacement root/AUX pair has been
// promoted and verified. It only unlinks a private, regular, single-link file
// directly inside this run's finish stage. The logs and small finish evidence
// remain available for diagnosis.
func releaseEACSFinishRootRollbackCopy(stageDir, runDir string) (uint64, string) {
	if !filepath.IsAbs(stageDir) || filepath.Clean(stageDir) != stageDir || filepath.Dir(stageDir) != runDir ||
		!strings.HasPrefix(filepath.Base(stageDir), ".eacs-finish-stage-") {
		return 0, "finish stage is not a direct child of the retained run directory"
	}
	for _, directory := range []string{runDir, stageDir} {
		info, err := os.Lstat(directory)
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o077 != 0 {
			return 0, fmt.Sprintf("finish directory is not private and real: %s", directory)
		}
	}
	backupPath := filepath.Join(stageDir, "root-overlay.before-finish.qcow2")
	activePath := filepath.Join(runDir, "root-overlay.qcow2")
	backupInfo, err := os.Lstat(backupPath)
	if err != nil {
		return 0, fmt.Sprintf("inspect root rollback copy: %v", err)
	}
	activeInfo, err := os.Lstat(activePath)
	if err != nil {
		return 0, fmt.Sprintf("inspect promoted root: %v", err)
	}
	if backupInfo.Mode()&os.ModeSymlink != 0 || !backupInfo.Mode().IsRegular() || backupInfo.Mode().Perm()&0o077 != 0 ||
		activeInfo.Mode()&os.ModeSymlink != 0 || !activeInfo.Mode().IsRegular() || activeInfo.Mode().Perm()&0o077 != 0 ||
		os.SameFile(backupInfo, activeInfo) {
		return 0, "root rollback copy or promoted root is unsafe"
	}
	stat, ok := backupInfo.Sys().(*syscall.Stat_t)
	if !ok || stat.Nlink != 1 {
		return 0, "root rollback copy is not a private single-link file"
	}
	allocated, err := storage.AllocatedBytes(backupPath)
	if err != nil {
		return 0, fmt.Sprintf("measure root rollback copy: %v", err)
	}
	currentInfo, err := os.Lstat(backupPath)
	if err != nil || !os.SameFile(backupInfo, currentInfo) {
		return 0, "root rollback copy changed during cleanup"
	}
	currentStat, ok := currentInfo.Sys().(*syscall.Stat_t)
	if !ok || currentStat.Nlink != 1 {
		return 0, "root rollback copy is no longer a private single-link file"
	}
	if err := os.Remove(backupPath); err != nil {
		return 0, fmt.Sprintf("remove verified root rollback copy: %v", err)
	}
	if err := syncEACSDirectory(stageDir); err != nil {
		return allocated, fmt.Sprintf("sync finish evidence directory after root rollback cleanup: %v", err)
	}
	return allocated, ""
}

func validateRetainedEACSFinishEvidence(runDir, runID string, config DaemonConfig, recovered RecoveredRun) error {
	if !validRunID(runID) || config.RunID != runID || filepath.Dir(config.QEMU.QMPPath) != runDir ||
		config.VMappleDisks == nil || !config.VMappleDisks.Qualification || !config.VMappleDisks.RetainForEACS {
		return errors.New("supervisor maintenance: selected run is not a retained EACS qualification run")
	}
	if recovered.RunID != runID || recovered.State != StateFinished || recovered.Finalization != "complete" || recovered.Result == nil {
		return errors.New("supervisor maintenance: EACS finish requires a completely finalized run journal")
	}
	cleanup := recovered.Result.Cleanup
	if !cleanup.EACSOverlayRetained || cleanup.QEMUProcessExited == nil || !*cleanup.QEMUProcessExited ||
		cleanup.QEMUExitCode == nil || *cleanup.QEMUExitCode != 0 ||
		cleanup.ProcessCleanupVerified == nil || !*cleanup.ProcessCleanupVerified ||
		cleanup.PortCleanupVerified == nil || !*cleanup.PortCleanupVerified {
		return errors.New("supervisor maintenance: EACS finish requires an exited QEMU process and verified cleanup with the retained overlay")
	}
	return nil
}

type eacsPartition struct {
	start  uint64
	length uint64
}

func readGPTFirstPartition(disk io.ReaderAt) (eacsPartition, error) {
	const sector = uint64(512)
	header := make([]byte, sector)
	if err := readAtExact(disk, header, int64(sector)); err != nil {
		return eacsPartition{}, fmt.Errorf("read GPT header: %w", err)
	}
	if string(header[:8]) != "EFI PART" {
		return eacsPartition{}, errors.New("source root has no primary GPT header")
	}
	headerBytes := binary.LittleEndian.Uint32(header[12:16])
	entriesLBA := binary.LittleEndian.Uint64(header[72:80])
	entryCount := binary.LittleEndian.Uint32(header[80:84])
	entryBytes := binary.LittleEndian.Uint32(header[84:88])
	if headerBytes < 92 || headerBytes > uint32(sector) || entriesLBA < 2 || entryCount == 0 || entryCount > 4096 || entryBytes < 128 || entryBytes > 4096 {
		return eacsPartition{}, errors.New("source root has invalid primary GPT bounds")
	}
	entries := make([]byte, entryBytes)
	entryOffset := entriesLBA * sector
	if entryOffset > uint64(^uint64(0)>>1) {
		return eacsPartition{}, errors.New("source root GPT entry offset overflows")
	}
	if err := readAtExact(disk, entries, int64(entryOffset)); err != nil {
		return eacsPartition{}, fmt.Errorf("read GPT partition 1: %w", err)
	}
	if allZero(entries[:16]) {
		return eacsPartition{}, errors.New("source root GPT partition 1 is empty")
	}
	firstLBA := binary.LittleEndian.Uint64(entries[32:40])
	lastLBA := binary.LittleEndian.Uint64(entries[40:48])
	if firstLBA == 0 || lastLBA < firstLBA || lastLBA >= uint64(^uint64(0)>>1)/sector {
		return eacsPartition{}, errors.New("source root GPT partition 1 has invalid LBA bounds")
	}
	return eacsPartition{start: firstLBA * sector, length: (lastLBA - firstLBA + 1) * sector}, nil
}

func materializeSparsePartition(ctx context.Context, source io.ReaderAt, stageDir string, partition eacsPartition) (string, uint64, error) {
	if partition.length == 0 || partition.start > uint64(^uint64(0)>>1) || partition.length > uint64(^uint64(0)>>1)-partition.start {
		return "", 0, errors.New("invalid EACS source partition range")
	}
	path := filepath.Join(stageDir, "isc.pre-eacs")
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		return "", 0, fmt.Errorf("create sparse original partition: %w", err)
	}
	keep := false
	defer func() {
		_ = file.Close()
		if !keep {
			_ = os.Remove(path)
		}
	}()
	if err := file.Truncate(int64(partition.length)); err != nil {
		return "", 0, fmt.Errorf("size sparse original partition: %w", err)
	}
	hash := sha256.New()
	buffer := make([]byte, eacsFinishCopyChunk)
	for offset := uint64(0); offset < partition.length; {
		if err := ctx.Err(); err != nil {
			return "", 0, err
		}
		length := min(uint64(len(buffer)), partition.length-offset)
		chunk := buffer[:int(length)]
		if err := readAtExact(source, chunk, int64(partition.start+offset)); err != nil {
			return "", 0, fmt.Errorf("read original partition at byte %d: %w", offset, err)
		}
		_, _ = hash.Write(chunk)
		for blockOffset := 0; blockOffset < len(chunk); blockOffset += eacsFinishSparseBlock {
			end := min(blockOffset+eacsFinishSparseBlock, len(chunk))
			block := chunk[blockOffset:end]
			if allZero(block) {
				continue
			}
			n, writeErr := file.WriteAt(block, int64(offset)+int64(blockOffset))
			if writeErr != nil || n != len(block) {
				if writeErr == nil {
					writeErr = io.ErrShortWrite
				}
				return "", 0, fmt.Errorf("write sparse original partition: %w", writeErr)
			}
		}
		offset += length
	}
	if err := file.Sync(); err != nil {
		return "", 0, fmt.Errorf("sync sparse original partition: %w", err)
	}
	if err := file.Close(); err != nil {
		return "", 0, fmt.Errorf("close sparse original partition: %w", err)
	}
	allocated, err := storage.AllocatedBytes(path)
	if err != nil {
		return "", 0, fmt.Errorf("measure sparse original partition: %w", err)
	}
	keep = true
	return hex.EncodeToString(hash.Sum(nil)), allocated, nil
}

func stageWorkingQCOW2Container(ctx context.Context, rootPath, stageDir string) (string, uint64, error) {
	before, err := os.Lstat(rootPath)
	if err != nil {
		return "", 0, err
	}
	if before.Mode()&os.ModeSymlink != 0 || !before.Mode().IsRegular() || before.Size() <= 0 {
		return "", 0, errors.New("retained QCOW2 container is not a non-empty private regular file")
	}
	source, err := os.Open(rootPath)
	if err != nil {
		return "", 0, err
	}
	defer source.Close()
	opened, err := source.Stat()
	if err != nil || !os.SameFile(before, opened) {
		return "", 0, errors.New("retained QCOW2 container changed while opening")
	}
	const extra = uint64(512 << 20)
	capacity := uint64(before.Size()) + extra
	if capacity < 1<<30 {
		capacity = 1 << 30
	}
	const alignment = uint64(1 << 20)
	if remainder := capacity % alignment; remainder != 0 {
		capacity += alignment - remainder
	}
	if capacity > uint64(^uint64(0)>>1) {
		return "", 0, errors.New("QCOW2 working container capacity overflows int64")
	}
	path := filepath.Join(stageDir, "root-overlay-working.qcow2")
	target, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		return "", 0, err
	}
	keep := false
	defer func() {
		_ = target.Close()
		if !keep {
			_ = os.Remove(path)
		}
	}()
	if err := target.Truncate(int64(capacity)); err != nil {
		return "", 0, fmt.Errorf("reserve sparse QCOW2 container capacity: %w", err)
	}
	buffer := make([]byte, eacsFinishCopyChunk)
	for offset := int64(0); offset < before.Size(); {
		if err := ctx.Err(); err != nil {
			return "", 0, err
		}
		length := min(int64(len(buffer)), before.Size()-offset)
		chunk := buffer[:int(length)]
		if err := readAtExact(source, chunk, offset); err != nil {
			return "", 0, fmt.Errorf("read retained QCOW2 container at byte %d: %w", offset, err)
		}
		for blockOffset := 0; blockOffset < len(chunk); blockOffset += eacsFinishSparseBlock {
			end := min(blockOffset+eacsFinishSparseBlock, len(chunk))
			block := chunk[blockOffset:end]
			if allZero(block) {
				continue
			}
			n, writeErr := target.WriteAt(block, offset+int64(blockOffset))
			if writeErr != nil || n != len(block) {
				if writeErr == nil {
					writeErr = io.ErrShortWrite
				}
				return "", 0, fmt.Errorf("copy retained QCOW2 container: %w", writeErr)
			}
		}
		offset += length
	}
	if err := target.Sync(); err != nil {
		return "", 0, fmt.Errorf("sync QCOW2 container working copy: %w", err)
	}
	if err := target.Close(); err != nil {
		return "", 0, fmt.Errorf("close QCOW2 container working copy: %w", err)
	}
	keep = true
	return path, capacity, nil
}

func verifyFinishedQCOW2Container(ctx context.Context, qemuImg, libraryPath, stageDir, imagePath string, virtualBytes uint64) error {
	check, err := runEACSQEMUImg(ctx, qemuImg, libraryPath, stageDir, "check", "-r", "leaks", "-f", "qcow2", imagePath)
	if err != nil {
		return fmt.Errorf("qemu-img check finished QCOW2: %w", err)
	}
	if err := writePrivateEvidence(filepath.Join(stageDir, "qemu-img-check.stdout.log"), check); err != nil {
		return err
	}
	infoBytes, err := runEACSQEMUImg(ctx, qemuImg, libraryPath, stageDir, "info", "--output=json", "-f", "qcow2", imagePath)
	if err != nil {
		return fmt.Errorf("qemu-img info finished QCOW2: %w", err)
	}
	if err := writePrivateEvidence(filepath.Join(stageDir, "qemu-img-info.json"), infoBytes); err != nil {
		return err
	}
	var info struct {
		Format      string `json:"format"`
		VirtualSize uint64 `json:"virtual-size"`
	}
	if err := json.Unmarshal(infoBytes, &info); err != nil {
		return fmt.Errorf("decode finished QCOW2 info: %w", err)
	}
	if info.Format != "qcow2" || info.VirtualSize != virtualBytes {
		return fmt.Errorf("finished QCOW2 identity is format %q size %d, want qcow2 size %d", info.Format, info.VirtualSize, virtualBytes)
	}
	return nil
}

func runEACSQEMUImg(ctx context.Context, qemuImg, libraryPath, directory string, args ...string) ([]byte, error) {
	return runEACSQEMUImgWithTemp(ctx, qemuImg, libraryPath, directory, directory, args...)
}

func runEACSQEMUImgWithTemp(ctx context.Context, qemuImg, libraryPath, directory, temporaryDirectory string, args ...string) ([]byte, error) {
	if err := requireEACSExecutable(qemuImg); err != nil {
		return nil, err
	}
	command := exec.CommandContext(ctx, qemuImg, args...)
	command.Dir = directory
	command.Env = eacsToolEnvironmentWithTemp(directory, temporaryDirectory, libraryPath)
	output, err := command.CombinedOutput()
	if err != nil {
		return output, fmt.Errorf("%s %s: %w: %s", filepath.Base(qemuImg), strings.Join(args, " "), err, strings.TrimSpace(string(output)))
	}
	return output, nil
}

func ensureEACSQEMUImgSnapshot(ctx context.Context, qemuImg, libraryPath, directory, imagePath string) (string, error) {
	before, err := runEACSQEMUImgWithTemp(ctx, qemuImg, libraryPath, directory, directory, "snapshot", "-l", imagePath)
	if err != nil {
		return "", fmt.Errorf("list QCOW2 snapshots: %w", err)
	}
	if !hasEACSQEMUImgSnapshot(string(before), eacsFinishSnapshotTag) {
		if _, err := runEACSQEMUImgWithTemp(ctx, qemuImg, libraryPath, directory, directory, "snapshot", "-c", eacsFinishSnapshotTag, imagePath); err != nil {
			return string(before), fmt.Errorf("create %q: %w", eacsFinishSnapshotTag, err)
		}
	}
	after, err := runEACSQEMUImgWithTemp(ctx, qemuImg, libraryPath, directory, directory, "snapshot", "-l", imagePath)
	if err != nil {
		return string(before), fmt.Errorf("verify QCOW2 snapshot: %w", err)
	}
	if !hasEACSQEMUImgSnapshot(string(after), eacsFinishSnapshotTag) {
		return string(before) + "\n" + string(after), fmt.Errorf("QCOW2 snapshot %q was not recorded", eacsFinishSnapshotTag)
	}
	return "before:\n" + string(before) + "after:\n" + string(after), nil
}

func hasEACSQEMUImgSnapshot(output, tag string) bool {
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[1] == tag {
			return true
		}
	}
	return false
}

func installFinishedEACSPair(stageDir, runDir, finishedRoot string) error {
	rootPath := filepath.Join(runDir, "root-overlay.qcow2")
	activeAux := filepath.Join(runDir, "aux.img.trimmed")
	stageAux := filepath.Join(stageDir, "aux.img.trimmed")
	rootBackup := filepath.Join(stageDir, "root-overlay.before-finish.qcow2")
	auxBackup := filepath.Join(stageDir, "aux.before-finish.img.trimmed")
	persistentAuxBackup := filepath.Join(runDir, "aux.pre-finish-eacs.img.trimmed")
	auxInfo, err := os.Lstat(stageAux)
	if err != nil {
		return err
	}
	if auxInfo.Mode()&os.ModeSymlink != 0 || !auxInfo.Mode().IsRegular() || auxInfo.Size() != 32<<20 || auxInfo.Mode().Perm()&0o077 != 0 {
		return errors.New("finish-eacs AUX output is not a private 32 MiB regular file")
	}
	if err := os.Link(rootPath, rootBackup); err != nil {
		return fmt.Errorf("preserve root before EACS finish promotion: %w", err)
	}
	if err := os.Link(activeAux, auxBackup); err != nil {
		return fmt.Errorf("preserve AUX before EACS finish promotion: %w", err)
	}
	if info, statErr := os.Lstat(persistentAuxBackup); errors.Is(statErr, os.ErrNotExist) {
		if err := os.Link(activeAux, persistentAuxBackup); err != nil {
			return fmt.Errorf("preserve persistent pre-finish AUX: %w", err)
		}
	} else if statErr != nil {
		return fmt.Errorf("inspect persistent pre-finish AUX: %w", statErr)
	} else if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Size() != 32<<20 || info.Mode().Perm()&0o077 != 0 {
		return errors.New("persistent pre-finish AUX backup is unsafe")
	}
	if err := os.Rename(finishedRoot, rootPath); err != nil {
		return fmt.Errorf("install finished QCOW2 container: %w", err)
	}
	if err := os.Rename(stageAux, activeAux); err != nil {
		rollbackErr := os.Rename(rootBackup, rootPath)
		return errors.Join(fmt.Errorf("install finished AUX: %w", err), rollbackErr)
	}
	if err := syncEACSDirectory(runDir); err != nil {
		rollbackRootErr := os.Rename(rootBackup, rootPath)
		rollbackAuxErr := os.Rename(auxBackup, activeAux)
		return errors.Join(fmt.Errorf("sync EACS-finished root/AUX pair: %w", err), rollbackRootErr, rollbackAuxErr, syncEACSDirectory(runDir))
	}
	return nil
}

func writePrivateEvidence(path string, data []byte) error {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, writeErr := file.Write(data)
	if writeErr == nil {
		writeErr = file.Sync()
	}
	return errors.Join(writeErr, file.Close())
}

func syncEACSDirectory(path string) error {
	directory, err := os.Open(path)
	if err != nil {
		return err
	}
	return errors.Join(directory.Sync(), directory.Close())
}

func stageEACSInputs(stageDir, runDir, imageDir string, manifest imagemanifest.Manifest, virtualBytes uint64) error {
	markerPath := filepath.Join(stageDir, "disk.img")
	marker, err := os.OpenFile(markerPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, writeErr := fmt.Fprintf(marker, "%s%d\n", eacsFinishMarkerPrefix, virtualBytes)
	if writeErr == nil {
		writeErr = marker.Sync()
	}
	closeErr := marker.Close()
	if writeErr != nil || closeErr != nil {
		return errors.Join(writeErr, closeErr)
	}
	copyPath := func(source, name string) error {
		return copyPrivateFile(source, filepath.Join(stageDir, name))
	}
	if manifest.RestoreConfig != nil {
		if err := copyPath(filepath.Join(imageDir, filepath.FromSlash(manifest.RestoreConfig.Path)), "config.cpio"); err != nil {
			return err
		}
	}
	if err := copyPath(filepath.Join(imageDir, "machine-identifier.bin"), "machine-identifier.bin"); err != nil {
		return err
	}
	if err := copyPath(filepath.Join(imageDir, filepath.FromSlash(manifest.Aux.Path)), "aux.pre-eacs"); err != nil {
		return err
	}
	if err := copyPath(filepath.Join(runDir, "aux.img.trimmed"), "aux.img.trimmed"); err != nil {
		return err
	}
	return validateEACSFinishStage(stageDir)
}

func copyPrivateFile(source, target string) error {
	before, err := os.Lstat(source)
	if err != nil {
		return fmt.Errorf("inspect private input %s: %w", filepath.Base(source), err)
	}
	if before.Mode()&os.ModeSymlink != 0 || !before.Mode().IsRegular() {
		return fmt.Errorf("private input %s is not a regular file", filepath.Base(source))
	}
	input, err := os.Open(source)
	if err != nil {
		return fmt.Errorf("open %s: %w", filepath.Base(source), err)
	}
	defer input.Close()
	info, err := input.Stat()
	if err != nil || !info.Mode().IsRegular() || !os.SameFile(before, info) {
		return errors.New("EACS input is not a regular file")
	}
	output, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("create %s: %w", filepath.Base(target), err)
	}
	_, copyErr := io.Copy(output, input)
	if copyErr == nil {
		copyErr = output.Sync()
	}
	closeErr := output.Close()
	return errors.Join(copyErr, closeErr)
}

func nbdSocketFromURI(raw string) (string, error) {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "nbd+unix" {
		return "", errors.New("invalid range-backed NBD URI")
	}
	socket := parsed.Query().Get("socket")
	if !filepath.IsAbs(socket) || filepath.Clean(socket) != socket {
		return "", errors.New("range-backed NBD URI has no absolute socket path")
	}
	return socket, nil
}

func eacsToolEnvironment(directory, libraryPath string) []string {
	return eacsToolEnvironmentWithTemp(directory, directory, libraryPath)
}

func eacsToolEnvironmentWithTemp(directory, temporaryDirectory, libraryPath string) []string {
	env := []string{"PATH=/usr/bin:/bin", "HOME=" + directory, "TMPDIR=" + temporaryDirectory, "LC_ALL=C"}
	if libraryPath != "" {
		key := "LD_LIBRARY_PATH="
		if runtime.GOOS == "darwin" {
			key = "DYLD_LIBRARY_PATH="
		}
		env = append(env, key+libraryPath)
	}
	return env
}

func requireEACSExecutable(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
		return errors.New("expected a non-symlink executable regular file")
	}
	return nil
}

func readAtExact(reader io.ReaderAt, target []byte, offset int64) error {
	n, err := reader.ReadAt(target, offset)
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	if n != len(target) {
		return io.ErrUnexpectedEOF
	}
	return nil
}

func allZero(data []byte) bool {
	for _, value := range data {
		if value != 0 {
			return false
		}
	}
	return true
}

func writeEACSFinishResult(stageDir string, result RetainedEACSFinishResult) error {
	data, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	temporary := filepath.Join(stageDir, ".finish-eacs-result.json.tmp")
	final := filepath.Join(stageDir, "finish-eacs.result.json")
	if _, err := os.Lstat(final); err == nil {
		return errors.New("EACS finish result already exists")
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	file, err := os.OpenFile(temporary, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, writeErr := file.Write(data)
	if writeErr == nil {
		writeErr = file.Sync()
	}
	closeErr := file.Close()
	if writeErr != nil || closeErr != nil {
		_ = os.Remove(temporary)
		return errors.Join(writeErr, closeErr)
	}
	if err := os.Rename(temporary, final); err != nil {
		_ = os.Remove(temporary)
		return err
	}
	directory, err := os.Open(stageDir)
	if err != nil {
		return err
	}
	return errors.Join(directory.Sync(), directory.Close())
}

func sparsifyEACSOutput(path string, expectedLength int64) (uint64, uint64, string, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return 0, 0, "", err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Size() != expectedLength || info.Mode().Perm()&0o077 != 0 {
		return 0, 0, "", errors.New("EACS output is not a private regular file of the expected length")
	}
	beforeAllocated, err := storage.AllocatedBytes(path)
	if err != nil {
		return 0, 0, "", err
	}
	source, err := os.Open(path)
	if err != nil {
		return 0, 0, "", err
	}
	defer source.Close()
	sourceInfo, err := source.Stat()
	if err != nil || !os.SameFile(info, sourceInfo) || sourceInfo.Size() != expectedLength {
		return 0, 0, "", errors.New("EACS output changed while opening it for sparse preservation")
	}
	temporaryPath := path + ".sparse.tmp"
	target, err := os.OpenFile(temporaryPath, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		return 0, 0, "", err
	}
	keepTemporary := false
	defer func() {
		_ = target.Close()
		if !keepTemporary {
			_ = os.Remove(temporaryPath)
		}
	}()
	if err := target.Truncate(expectedLength); err != nil {
		return 0, 0, "", fmt.Errorf("reserve sparse AUX length: %w", err)
	}
	if err := target.Chmod(0o600); err != nil {
		return 0, 0, "", err
	}
	buffer := make([]byte, eacsFinishCopyChunk)
	sourceHash := sha256.New()
	for offset := int64(0); offset < expectedLength; {
		length := min(int64(len(buffer)), expectedLength-offset)
		chunk := buffer[:int(length)]
		if err := readAtExact(source, chunk, offset); err != nil {
			return 0, 0, "", fmt.Errorf("read AUX output at byte %d: %w", offset, err)
		}
		if _, err := sourceHash.Write(chunk); err != nil {
			return 0, 0, "", err
		}
		for blockOffset := 0; blockOffset < len(chunk); blockOffset += eacsFinishSparseBlock {
			end := min(blockOffset+eacsFinishSparseBlock, len(chunk))
			block := chunk[blockOffset:end]
			if allZero(block) {
				continue
			}
			n, writeErr := target.WriteAt(block, offset+int64(blockOffset))
			if writeErr != nil || n != len(block) {
				if writeErr == nil {
					writeErr = io.ErrShortWrite
				}
				return 0, 0, "", fmt.Errorf("write sparse AUX output: %w", writeErr)
			}
		}
		offset += length
	}
	if err := target.Sync(); err != nil {
		return 0, 0, "", err
	}
	if err := target.Close(); err != nil {
		return 0, 0, "", err
	}
	if afterInfo, err := source.Stat(); err != nil || !os.SameFile(info, afterInfo) || afterInfo.Size() != expectedLength || !afterInfo.ModTime().Equal(sourceInfo.ModTime()) {
		return 0, 0, "", errors.New("EACS output changed while sparse copy was in progress")
	}
	digest := hex.EncodeToString(sourceHash.Sum(nil))
	copyHash, err := sha256File(temporaryPath)
	if err != nil {
		return 0, 0, "", err
	}
	if copyHash != digest {
		return 0, 0, "", errors.New("sparse AUX copy digest differs from helper output")
	}
	if err := os.Rename(temporaryPath, path); err != nil {
		return 0, 0, "", err
	}
	keepTemporary = true
	if err := syncEACSDirectory(filepath.Dir(path)); err != nil {
		return 0, 0, "", err
	}
	afterAllocated, err := storage.AllocatedBytes(path)
	if err != nil {
		return 0, 0, "", err
	}
	return beforeAllocated, afterAllocated, digest, nil
}

func sha256File(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	hash := sha256.New()
	_, copyErr := io.Copy(hash, file)
	closeErr := file.Close()
	if copyErr != nil || closeErr != nil {
		return "", errors.Join(copyErr, closeErr)
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func validateEACSFinishStage(root string) error {
	for _, name := range []string{"disk.img", "isc.pre-eacs", "aux.pre-eacs", "aux.img.trimmed"} {
		path := filepath.Join(root, name)
		info, err := os.Lstat(path)
		if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
			return fmt.Errorf("unsafe or missing EACS stage file %q", name)
		}
	}
	return nil
}

func isEACSRequestLeft(output string) bool {
	return strings.Contains(output, "so the VM is ready for that boot")
}
