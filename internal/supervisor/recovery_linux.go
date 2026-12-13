//go:build linux

package supervisor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/zxcv859500/macemu/internal/job"
	"github.com/zxcv859500/macemu/internal/qmp"
)

func recoverExistingRun(ctx context.Context, config DaemonConfig) (RecoveredRun, error) {
	if ctx == nil {
		return RecoveredRun{}, errors.New("supervisor recovery: nil context")
	}
	runDir := filepath.Dir(config.QEMU.QMPPath)
	journalRoot := filepath.Join(runDir, "journal")
	snapshot, err := ReadJournal(journalRoot, config.RunID)
	if err != nil {
		return RecoveredRun{}, err
	}
	if snapshot.Finalization == "complete" {
		return snapshot, nil
	}
	if snapshot.Finalization != "in_progress" && snapshot.Finalization != "uncommitted_result" {
		return RecoveredRun{}, fmt.Errorf("supervisor recovery: journal finalization is %q; refusing to rewrite it", snapshot.Finalization)
	}

	var stopped *StopResult
	var qemuDescendants []linuxProcessInstance
	qemuDescendantsObserved := false
	processGroupID := 0
	identityPath := filepath.Join(runDir, qemuProcessIdentityFilename)
	if _, err := os.Lstat(identityPath); errors.Is(err, os.ErrNotExist) {
		if snapshot.State != StateCreated && snapshot.State != StatePreflight {
			return RecoveredRun{}, errors.New("supervisor recovery: unfinished run has no QEMU identity record; refusing to infer that no orphan exists")
		}
	} else if err != nil {
		return RecoveredRun{}, fmt.Errorf("supervisor recovery: inspect process identity path: %w", err)
	} else {
		identity, status, inspectErr := inspectQEMUProcessIdentity(runDir, config.QEMU.QMPPath)
		if inspectErr != nil {
			return RecoveredRun{}, fmt.Errorf("supervisor recovery: verify QEMU process identity: %w", inspectErr)
		}
		recordedDescendants, recordErr := loadLinuxRecordedDescendants(runDir, identity)
		if recordErr != nil {
			return RecoveredRun{}, fmt.Errorf("supervisor recovery: verify recorded QEMU descendants: %w", recordErr)
		}
		qemuDescendants = mergeLinuxProcessInstances(qemuDescendants, recordedDescendants)
		processGroupID = identity.ProcessGroup
		if status == qemuProcessGone {
			bootID, bootErr := os.ReadFile("/proc/sys/kernel/random/boot_id")
			if bootErr != nil {
				return RecoveredRun{}, fmt.Errorf("supervisor recovery: read Linux boot ID: %w", bootErr)
			}
			if strings.TrimSpace(string(bootID)) != identity.BootID {
				processGroupID = 0
			}
		}
		switch status {
		case qemuProcessGone:
		case qemuProcessActive:
			result, stopErr := stopVerifiedOrphan(ctx, config.QEMU, runDir, config.QEMU.QMPPath, identity, &qemuDescendants, &qemuDescendantsObserved)
			if stopErr != nil {
				return RecoveredRun{}, stopErr
			}
			stopped = &result
		case qemuProcessMismatch:
			return RecoveredRun{}, errors.New("supervisor recovery: process identity mismatch; unrelated or reused process was left untouched")
		default:
			return RecoveredRun{}, fmt.Errorf("supervisor recovery: process identity status %q cannot be recovered", status)
		}
	}
	if processGroupID > 0 {
		if err := waitForLinuxProcessGroupAndDescendantsExit(processGroupID, qemuDescendants, defaults(config.QEMU).QMPQuitTimeout); err != nil {
			return RecoveredRun{}, err
		}
	}

	jobResult, jobUnknown, jobStateKnown, err := recoverGuestJobState(runDir, config.RunID)
	if err != nil {
		return RecoveredRun{}, fmt.Errorf("supervisor recovery: inspect durable guest job: %w", err)
	}
	if (snapshot.State == StateJobRunning || snapshot.State == StateCollecting) && !jobStateKnown {
		jobUnknown = true
	}

	processExited := true
	guestShutdown := false
	processCleanupVerified := true
	portCleanupVerified, socketErrors := cleanupRecoverySockets(config)
	cleanup := RunCleanupEvidence{
		QEMUProcessExited:      &processExited,
		GuestShutdown:          &guestShutdown,
		ProcessCleanupVerified: &processCleanupVerified,
		PortCleanupVerified:    &portCleanupVerified,
		Errors:                 socketErrors,
	}
	if stopped != nil {
		cleanup.StopResult = stopped
		cleanup.ShutdownMode = stringPointer("recovery-qmp-quit")
	} else {
		cleanup.ShutdownMode = stringPointer("recovery-process-already-gone")
	}
	outcome := OutcomeHostInterrupted
	reason := "host interruption was recovered; QEMU process exit was verified and guest success was not inferred"
	if stopped != nil {
		reason = "host interruption was recovered; the verified run-owned QEMU orphan was stopped with QMP quit; guest shutdown is unconfirmed"
	}
	if jobUnknown {
		outcome = OutcomeResultUnknown
		reason = "host interruption was recovered while guest job completion was unknown; the job was not redispatched"
		if stopped != nil {
			reason += "; the verified run-owned QEMU orphan was stopped with QMP quit"
		}
	}

	evidence := RunResultEvidence{
		JobResult:         jobResult,
		Cleanup:           cleanup,
		EvidenceLevel:     "reproduced",
		PrimaryReasonCode: defaultRunReasonCode(outcome),
		UncertaintyReason: stringPointer(reason),
		Limitations: []string{
			"Recovery does not establish a clean macOS guest shutdown or base-image integrity.",
			"An interrupted run must not be counted as successful validation or promoted as an image baseline.",
		},
	}
	evidence.PhaseTimeoutsMS = cloneTimeouts(newDaemonPhaseRecorder(config.QEMU).timeoutsMS)
	if snapshot.Finalization == "uncommitted_result" {
		digest, err := preserveUncommittedResult(filepath.Join(journalRoot, config.RunID), config.RunID)
		if err != nil {
			return RecoveredRun{}, fmt.Errorf("supervisor recovery: preserve uncommitted result: %w", err)
		}
		if digest != "" {
			evidence.Limitations = append(evidence.Limitations, "An uncommitted prior result was preserved separately and its outcome was not used to infer success (sha256:"+digest+").")
		}
	}

	journal, err := openJournalForRecovery(journalRoot, config.RunID, snapshot)
	if err != nil {
		return RecoveredRun{}, err
	}
	if snapshot.State != StateStopping {
		if err := journal.Transition(StateStopping, reason); err != nil {
			_ = journal.Close()
			return RecoveredRun{}, fmt.Errorf("supervisor recovery: append STOPPING: %w", err)
		}
	}
	if err := journal.FinishWithEvidence(outcome, reason, evidence); err != nil {
		_ = journal.Close()
		return RecoveredRun{}, fmt.Errorf("supervisor recovery: finalize interrupted run: %w", err)
	}
	if err := journal.Close(); err != nil {
		return RecoveredRun{}, fmt.Errorf("supervisor recovery: close recovered journal: %w", err)
	}
	recovered, err := ReadJournal(journalRoot, config.RunID)
	if err != nil {
		return RecoveredRun{}, fmt.Errorf("supervisor recovery: verify recovered journal: %w", err)
	}
	return recovered, nil
}

func cleanupRecoverySockets(config DaemonConfig) (bool, []string) {
	runDir := filepath.Clean(filepath.Dir(config.QEMU.QMPPath))
	if err := requirePrivateDirectory(runDir); err != nil {
		return false, []string{fmt.Sprintf("recovery socket directory could not be verified private: %v", err)}
	}
	paths := []struct {
		name string
		path string
	}{
		{name: "QMP", path: config.QEMU.QMPPath},
		{name: "control", path: config.ControlSocketPath},
	}
	var problems []string
	removed := false
	for _, item := range paths {
		if item.path == "" {
			continue
		}
		if filepath.Clean(filepath.Dir(item.path)) != runDir {
			problems = append(problems, fmt.Sprintf("%s socket path is outside the private run directory; left untouched", item.name))
			continue
		}
		info, err := os.Lstat(item.path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s socket path could not be inspected: %v", item.name, err))
			continue
		}
		if info.Mode()&os.ModeSocket == 0 || info.Mode()&os.ModeSymlink != 0 {
			problems = append(problems, fmt.Sprintf("%s path is not a Unix socket; left untouched", item.name))
			continue
		}
		owner, ok := info.Sys().(*syscall.Stat_t)
		if !ok || owner.Uid != uint32(os.Getuid()) {
			problems = append(problems, fmt.Sprintf("%s socket is not owned by this user; left untouched", item.name))
			continue
		}
		probeCtx, cancelProbe := context.WithTimeout(context.Background(), 100*time.Millisecond)
		connection, dialErr := (&net.Dialer{}).DialContext(probeCtx, "unix", item.path)
		cancelProbe()
		if dialErr == nil {
			_ = connection.Close()
			problems = append(problems, fmt.Sprintf("%s socket accepts connections; left untouched", item.name))
			continue
		}
		if !errors.Is(dialErr, syscall.ECONNREFUSED) && !errors.Is(dialErr, os.ErrNotExist) {
			problems = append(problems, fmt.Sprintf("%s socket inactivity could not be verified: %v; left untouched", item.name, dialErr))
			continue
		}
		current, err := os.Lstat(item.path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || !os.SameFile(info, current) || current.Mode()&os.ModeSocket == 0 {
			if err != nil {
				problems = append(problems, fmt.Sprintf("%s socket path changed during cleanup: %v", item.name, err))
			} else {
				problems = append(problems, fmt.Sprintf("%s socket path changed during cleanup; left untouched", item.name))
			}
			continue
		}
		if err := os.Remove(item.path); err != nil && !errors.Is(err, os.ErrNotExist) {
			problems = append(problems, fmt.Sprintf("%s stale socket could not be removed: %v", item.name, err))
		} else {
			removed = true
		}
	}
	if removed {
		if err := syncDirectory(runDir); err != nil {
			problems = append(problems, fmt.Sprintf("run directory could not be synced after stale socket cleanup: %v", err))
		}
	}
	return len(problems) == 0, problems
}

func waitForLinuxProcessGroupExit(processGroupID int, timeout time.Duration) error {
	return waitForLinuxProcessGroupAndDescendantsExit(processGroupID, nil, timeout)
}

type linuxProcessInstance struct {
	pid            int
	startTimeTicks uint64
}

func snapshotLinuxProcessDescendants(rootPID int) ([]linuxProcessInstance, error) {
	return snapshotLinuxProcessDescendantsWithStartTime(rootPID, 0)
}

func snapshotLinuxProcessDescendantsForIdentity(identity qemuProcessIdentity) ([]linuxProcessInstance, error) {
	if identity.PID <= 0 || identity.StartTimeTicks == 0 {
		return nil, errors.New("supervisor recovery: invalid QEMU descendant root identity")
	}
	return snapshotLinuxProcessDescendantsWithStartTime(identity.PID, identity.StartTimeTicks)
}

func snapshotLinuxProcessDescendantsWithStartTime(rootPID int, expectedStartTime uint64) ([]linuxProcessInstance, error) {
	if rootPID <= 0 {
		return nil, errors.New("supervisor recovery: invalid descendant root PID")
	}
	root, err := readLinuxProcessStat(rootPID)
	if err != nil {
		return nil, fmt.Errorf("inspect descendant root %d: %w", rootPID, err)
	}
	if expectedStartTime > 0 && root.startTimeTicks != expectedStartTime {
		return nil, errors.New("QEMU descendant root PID was reused")
	}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, fmt.Errorf("scan Linux processes for descendants: %w", err)
	}
	processes := make(map[int]linuxProcessStat, len(entries))
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid <= 0 {
			continue
		}
		stat, err := readLinuxProcessStat(pid)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("inspect process %d while scanning QEMU descendants: %w", pid, err)
		}
		processes[pid] = stat
	}
	currentRoot, ok := processes[rootPID]
	if !ok || currentRoot.startTimeTicks != root.startTimeTicks {
		return nil, errors.New("QEMU process changed or disappeared while descendants were being scanned")
	}
	children := make(map[int][]int, len(processes))
	for pid, stat := range processes {
		if stat.parentPID > 0 {
			children[stat.parentPID] = append(children[stat.parentPID], pid)
		}
	}
	for parentPID := range children {
		sort.Ints(children[parentPID])
	}
	queue := []int{rootPID}
	seen := map[int]struct{}{rootPID: {}}
	var descendants []linuxProcessInstance
	for len(queue) > 0 {
		parentPID := queue[0]
		queue = queue[1:]
		for _, childPID := range children[parentPID] {
			if _, ok := seen[childPID]; ok {
				continue
			}
			seen[childPID] = struct{}{}
			stat := processes[childPID]
			queue = append(queue, childPID)
			if stat.state != "Z" && stat.state != "X" {
				descendants = append(descendants, linuxProcessInstance{pid: childPID, startTimeTicks: stat.startTimeTicks})
			}
		}
	}
	return descendants, nil
}

func mergeLinuxProcessInstances(current, additional []linuxProcessInstance) []linuxProcessInstance {
	seen := make(map[linuxProcessInstance]struct{}, len(current)+len(additional))
	merged := make([]linuxProcessInstance, 0, len(current)+len(additional))
	for _, instance := range append(append([]linuxProcessInstance(nil), current...), additional...) {
		if _, ok := seen[instance]; ok {
			continue
		}
		seen[instance] = struct{}{}
		merged = append(merged, instance)
	}
	sort.Slice(merged, func(i, j int) bool {
		if merged[i].pid == merged[j].pid {
			return merged[i].startTimeTicks < merged[j].startTimeTicks
		}
		return merged[i].pid < merged[j].pid
	})
	return merged
}

func refreshLinuxProcessDescendants(runDir, qmpPath string, identity qemuProcessIdentity, descendants *[]linuxProcessInstance, observed *bool) (bool, error) {
	if descendants == nil || observed == nil {
		return false, errors.New("supervisor recovery: descendant tracker is required")
	}
	captured, err := snapshotLinuxProcessDescendants(identity.PID)
	if err == nil {
		*descendants = mergeLinuxProcessInstances(*descendants, captured)
		*observed = true
		return true, nil
	}
	_, status, inspectErr := inspectQEMUProcessIdentity(runDir, qmpPath)
	if inspectErr != nil {
		return false, fmt.Errorf("snapshot QEMU descendants: %v; recheck QEMU identity: %w", err, inspectErr)
	}
	if status == qemuProcessGone && *observed {
		return false, nil
	}
	if status == qemuProcessMismatch {
		return false, errors.New("QEMU identity changed while refreshing descendant snapshot")
	}
	if status != qemuProcessActive {
		return false, fmt.Errorf("unexpected QEMU identity status %q while refreshing descendants (snapshot error: %v)", status, err)
	}
	return false, fmt.Errorf("QEMU process remained active but descendant snapshot failed: %w", err)
}

func waitForLinuxProcessGroupAndDescendantsExit(processGroupID int, descendants []linuxProcessInstance, timeout time.Duration) error {
	if processGroupID <= 0 || timeout <= 0 {
		return errors.New("supervisor recovery: invalid process-group wait inputs")
	}
	deadline := time.Now().Add(timeout)
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	for {
		liveMembers, liveDescendants, err := linuxProcessGroupAndDescendantsStatus(processGroupID, descendants)
		if err != nil {
			return err
		}
		if len(liveMembers) == 0 && len(liveDescendants) == 0 {
			return nil
		}
		if !time.Now().Before(deadline) {
			return linuxProcessGroupAndDescendantsError(processGroupID, liveMembers, liveDescendants)
		}
		<-ticker.C
	}
}

func linuxProcessGroupAndDescendantsStatus(processGroupID int, descendants []linuxProcessInstance) ([]int, []int, error) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, nil, fmt.Errorf("supervisor recovery: scan Linux processes: %w", err)
	}
	var liveMembers []int
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid <= 0 {
			continue
		}
		stat, err := readLinuxProcessStat(pid)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, nil, fmt.Errorf("supervisor recovery: inspect process %d while checking process group %d: %w", pid, processGroupID, err)
		}
		if stat.processGroup == processGroupID && stat.state != "Z" && stat.state != "X" {
			liveMembers = append(liveMembers, pid)
		}
	}
	liveDescendants := make([]int, 0, len(descendants))
	for _, descendant := range descendants {
		stat, err := readLinuxProcessStat(descendant.pid)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, nil, fmt.Errorf("supervisor recovery: inspect captured descendant %d: %w", descendant.pid, err)
		}
		if stat.startTimeTicks == descendant.startTimeTicks && stat.state != "Z" && stat.state != "X" {
			liveDescendants = append(liveDescendants, descendant.pid)
		}
	}
	return liveMembers, liveDescendants, nil
}

func linuxProcessGroupAndDescendantsError(processGroupID int, liveMembers, liveDescendants []int) error {
	var live []string
	if len(liveMembers) > 0 {
		live = append(live, fmt.Sprintf("live members %v in process group %d", liveMembers, processGroupID))
	}
	if len(liveDescendants) > 0 {
		live = append(live, fmt.Sprintf("live detached descendants %v", liveDescendants))
	}
	return fmt.Errorf("supervisor recovery: %s; leaving them untouched and blocking new runs", strings.Join(live, "; "))
}

func preserveUncommittedResult(runDir, runID string) (string, error) {
	if !validRunID(runID) {
		return "", errors.New("invalid run ID")
	}
	if err := requirePrivateDirectory(runDir); err != nil {
		return "", fmt.Errorf("run directory: %w", err)
	}
	resultPath := filepath.Join(runDir, "result.json")
	data, err := readPrivateRecoveryResult(resultPath)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	var result FinalRunResult
	if err := json.Unmarshal(data, &result); err != nil {
		return "", fmt.Errorf("decode prior result: %w", err)
	}
	if result.RunID != runID || result.Version != journalVersion || result.SchemaVersion != finalRunSchemaVersion {
		return "", errors.New("prior result identity or schema does not match this run")
	}
	if err := validateFinalRunResult(result); err != nil {
		return "", fmt.Errorf("validate prior result: %w", err)
	}
	digest := sha256.Sum256(data)
	digestText := hex.EncodeToString(digest[:])
	backupPath := filepath.Join(runDir, "result.uncommitted-"+digestText+".json")
	if existing, err := readPrivateRecoveryResult(backupPath); err == nil {
		if string(existing) != string(data) {
			return "", errors.New("existing uncommitted-result backup has different content")
		}
		return digestText, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("inspect existing backup: %w", err)
	}
	if err := createPrivateRecoveryBackup(runDir, backupPath, data); err != nil {
		if errors.Is(err, os.ErrExist) {
			existing, readErr := readPrivateRecoveryResult(backupPath)
			if readErr == nil && string(existing) == string(data) {
				return digestText, nil
			}
		}
		return "", err
	}
	return digestText, nil
}

func readPrivateRecoveryResult(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o077 != 0 || info.Size() > maxFinalRunResultBytes {
		return nil, errors.New("result evidence must be a bounded private regular file")
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != uint32(os.Getuid()) {
		return nil, errors.New("result evidence is not owned by this user")
	}
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !opened.Mode().IsRegular() || opened.Mode().Perm()&0o077 != 0 || !os.SameFile(info, opened) || opened.Size() > maxFinalRunResultBytes {
		return nil, errors.New("result evidence changed while opening")
	}
	data, err := io.ReadAll(io.LimitReader(file, maxFinalRunResultBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxFinalRunResultBytes || int64(len(data)) != opened.Size() {
		return nil, errors.New("result evidence size changed while reading")
	}
	return data, nil
}

func createPrivateRecoveryBackup(runDir, path string, data []byte) error {
	temp, err := os.CreateTemp(runDir, ".uncommitted-result-*.tmp")
	if err != nil {
		return err
	}
	tempPath := temp.Name()
	defer os.Remove(tempPath)
	if err := temp.Chmod(0o600); err != nil {
		_ = temp.Close()
		return err
	}
	n, err := temp.Write(data)
	if err == nil && n != len(data) {
		err = io.ErrShortWrite
	}
	if err == nil {
		err = temp.Sync()
	}
	if closeErr := temp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err := os.Link(tempPath, path); err != nil {
		return err
	}
	if err := syncDirectory(runDir); err != nil {
		return err
	}
	return nil
}

func recoverGuestJobState(runDir, runID string) (*job.JobResultDocument, bool, bool, error) {
	jobRecordPath := filepath.Join(runDir, "job.json")
	if _, err := os.Lstat(jobRecordPath); errors.Is(err, os.ErrNotExist) {
		return nil, false, false, nil
	} else if err != nil {
		return nil, false, false, err
	}
	store, err := job.OpenStore(runDir, runID)
	if err != nil {
		return nil, false, false, err
	}
	defer store.Close()
	record, exists, err := store.Get()
	if err != nil || !exists {
		return nil, false, exists, err
	}
	switch record.State {
	case job.StateAccepted:
		return nil, false, true, nil
	case job.StateDispatching, job.StateRunning:
		if _, err := store.MarkUnknown(record.JobID, record.Nonce, "HOST_INTERRUPTED"); err != nil {
			return nil, false, true, err
		}
		return nil, true, true, nil
	case job.StateResultUnknown:
		if len(record.Result) == 0 {
			return nil, true, true, nil
		}
		var result job.JobResultDocument
		if err := json.Unmarshal(record.Result, &result); err != nil {
			return nil, true, true, fmt.Errorf("decode durable unknown job result: %w", err)
		}
		return &result, true, true, nil
	case job.StateCompleted:
		var result job.JobResultDocument
		if err := json.Unmarshal(record.Result, &result); err != nil {
			return nil, false, true, fmt.Errorf("decode durable completed job result: %w", err)
		}
		return &result, false, true, nil
	default:
		return nil, false, true, fmt.Errorf("unsupported durable job state %q", record.State)
	}
}

func stopVerifiedOrphan(ctx context.Context, config Config, runDir, qmpPath string, identity qemuProcessIdentity, descendants *[]linuxProcessInstance, descendantsObserved *bool) (StopResult, error) {
	if ctx == nil {
		return StopResult{}, errors.New("supervisor recovery: nil orphan-stop context")
	}
	if descendants == nil || descendantsObserved == nil {
		return StopResult{}, errors.New("supervisor recovery: descendant tracker is required")
	}
	if identity.PID <= 0 || identity.ProcessGroup != identity.PID || identity.QMPPath != qmpPath || !qmpPathWithinRunDir(runDir, qmpPath) {
		return StopResult{}, errors.New("supervisor recovery: orphan identity is not bound to this run")
	}
	config = defaults(config)
	connectDeadline := time.Now().Add(config.ConnectTimeout)
	var client *qmp.Client
	var dialErr error
	for client == nil {
		currentIdentity, status, inspectErr := inspectQEMUProcessIdentity(runDir, qmpPath)
		if inspectErr != nil {
			return StopResult{}, fmt.Errorf("supervisor recovery: recheck orphan before QMP connect: %w", inspectErr)
		}
		if status == qemuProcessGone {
			return StopResult{PID: identity.PID, ProcessGroup: identity.ProcessGroup, ExitCode: -1, ProcessExited: true, Method: "already-exited"}, nil
		}
		if status != qemuProcessActive || currentIdentity.PID != identity.PID {
			return StopResult{}, errors.New("supervisor recovery: orphan identity changed before QMP connect")
		}
		captured, captureErr := refreshLinuxProcessDescendants(runDir, qmpPath, identity, descendants, descendantsObserved)
		if captureErr != nil {
			return StopResult{}, fmt.Errorf("supervisor recovery: snapshot QEMU descendants before QMP stop: %w", captureErr)
		}
		if !captured {
			return StopResult{PID: identity.PID, ProcessGroup: identity.ProcessGroup, ExitCode: -1, ProcessExited: true, Method: "already-exited"}, nil
		}
		if socketInfo, socketErr := os.Lstat(qmpPath); socketErr == nil {
			if socketInfo.Mode()&os.ModeSocket == 0 || socketInfo.Mode()&os.ModeSymlink != 0 {
				return StopResult{}, errors.New("supervisor recovery: run-owned QMP path is not a Unix socket")
			}
			connectCtx, cancelConnect := context.WithDeadline(ctx, connectDeadline)
			client, dialErr = qmp.Dial(connectCtx, qmpPath)
			cancelConnect()
			if dialErr == nil {
				break
			}
		} else if !errors.Is(socketErr, os.ErrNotExist) {
			return StopResult{}, fmt.Errorf("supervisor recovery: inspect run-owned QMP socket: %w", socketErr)
		}
		if !time.Now().Before(connectDeadline) {
			if dialErr != nil {
				return StopResult{}, fmt.Errorf("supervisor recovery: QMP did not become ready for the verified orphan: %w", dialErr)
			}
			return StopResult{}, errors.New("supervisor recovery: QMP socket did not appear for the verified orphan before the connect deadline")
		}
		select {
		case <-ctx.Done():
			return StopResult{}, fmt.Errorf("supervisor recovery: wait for orphan QMP readiness: %w", ctx.Err())
		case <-time.After(20 * time.Millisecond):
		}
	}
	quitCtx, cancelQuit := context.WithTimeout(ctx, config.CommandTimeout)
	_, quitErr := client.Execute(quitCtx, "quit", nil)
	cancelQuit()
	_ = client.Close()

	deadline := time.Now().Add(config.QMPQuitTimeout)
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	for {
		identity, status, inspectErr := inspectQEMUProcessIdentity(runDir, qmpPath)
		if inspectErr != nil {
			return StopResult{}, fmt.Errorf("supervisor recovery: recheck QEMU after QMP quit: %w", inspectErr)
		}
		switch status {
		case qemuProcessGone:
			return StopResult{
				PID: identity.PID, ProcessGroup: identity.ProcessGroup, ExitCode: -1,
				ProcessExited: true, GuestShutdown: false, Forced: true, Method: "qmp-quit",
				Reason: "QMP quit terminated an orphan; guest shutdown is unconfirmed",
			}, nil
		case qemuProcessMismatch:
			return StopResult{}, errors.New("supervisor recovery: orphan identity changed while waiting; no further process action was taken")
		case qemuProcessActive:
			captured, captureErr := refreshLinuxProcessDescendants(runDir, qmpPath, identity, descendants, descendantsObserved)
			if captureErr != nil {
				return StopResult{}, fmt.Errorf("supervisor recovery: refresh QEMU descendants while stopping: %w", captureErr)
			}
			if !captured {
				return StopResult{
					PID: identity.PID, ProcessGroup: identity.ProcessGroup, ExitCode: -1,
					ProcessExited: true, GuestShutdown: false, Forced: true, Method: "qmp-quit",
					Reason: "QMP quit terminated an orphan; guest shutdown is unconfirmed",
				}, nil
			}
		default:
			return StopResult{}, fmt.Errorf("supervisor recovery: unexpected process identity status %q", status)
		}
		if time.Now().After(deadline) {
			if quitErr != nil {
				return StopResult{}, fmt.Errorf("supervisor recovery: QEMU orphan remained active after QMP quit: %w", quitErr)
			}
			return StopResult{}, errors.New("supervisor recovery: QEMU orphan remained active after QMP quit deadline")
		}
		select {
		case <-ctx.Done():
			return StopResult{}, fmt.Errorf("supervisor recovery: wait for QEMU exit: %w", ctx.Err())
		case <-ticker.C:
		}
	}
}

func openJournalForRecovery(root, runID string, snapshot RecoveredRun) (*Journal, error) {
	if !validRunID(runID) || root == "" || snapshot.RunID != runID || snapshot.Sequence == 0 || snapshot.ElapsedNanos < 0 {
		return nil, errors.New("supervisor recovery: invalid journal reopen inputs")
	}
	if err := requirePrivateDirectory(root); err != nil {
		return nil, fmt.Errorf("supervisor recovery: journal root: %w", err)
	}
	dir := filepath.Join(root, runID)
	if err := requirePrivateDirectory(dir); err != nil {
		return nil, fmt.Errorf("supervisor recovery: run journal directory: %w", err)
	}
	path := filepath.Join(dir, "events.jsonl")
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("supervisor recovery: inspect event log: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("supervisor recovery: event log must be a private regular file")
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, fmt.Errorf("supervisor recovery: reopen event log: %w", err)
	}
	opened, err := file.Stat()
	if err != nil || !opened.Mode().IsRegular() || opened.Mode().Perm()&0o077 != 0 || !os.SameFile(info, opened) {
		_ = file.Close()
		if err != nil {
			return nil, fmt.Errorf("supervisor recovery: stat reopened event log: %w", err)
		}
		return nil, errors.New("supervisor recovery: event log changed while reopening")
	}
	return &Journal{
		dir: dir, runID: runID, file: file, startedAt: time.Now().Add(-time.Duration(snapshot.ElapsedNanos)),
		sequence: snapshot.Sequence, state: snapshot.State,
	}, nil
}
