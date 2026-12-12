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
	"strconv"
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
		processGroupID = identity.ProcessGroup
		switch status {
		case qemuProcessGone:
		case qemuProcessActive:
			result, stopErr := stopVerifiedOrphan(ctx, config.QEMU, runDir, config.QEMU.QMPPath, identity)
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
		if err := waitForLinuxProcessGroupExit(processGroupID, defaults(config.QEMU).QMPQuitTimeout); err != nil {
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
	if processGroupID <= 0 || timeout <= 0 {
		return errors.New("supervisor recovery: invalid process-group wait inputs")
	}
	deadline := time.Now().Add(timeout)
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	for {
		entries, err := os.ReadDir("/proc")
		if err != nil {
			return fmt.Errorf("supervisor recovery: scan Linux processes: %w", err)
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
				return fmt.Errorf("supervisor recovery: inspect process %d while checking process group %d: %w", pid, processGroupID, err)
			}
			if stat.processGroup == processGroupID && stat.state != "Z" && stat.state != "X" {
				liveMembers = append(liveMembers, pid)
			}
		}
		if len(liveMembers) == 0 {
			return nil
		}
		if !time.Now().Before(deadline) {
			return fmt.Errorf("supervisor recovery: verified QEMU process group %d still has live members %v; leaving them untouched and blocking new runs", processGroupID, liveMembers)
		}
		<-ticker.C
	}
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

func stopVerifiedOrphan(ctx context.Context, config Config, runDir, qmpPath string, identity qemuProcessIdentity) (StopResult, error) {
	if ctx == nil {
		return StopResult{}, errors.New("supervisor recovery: nil orphan-stop context")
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
