// Common interrupted-run finalization and filesystem recovery helpers.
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
	"syscall"
	"time"

	"github.com/zxcv859500/macemu/internal/job"
	"github.com/zxcv859500/macemu/internal/qcow2overlay"
)

func finalizeInterruptedRun(config DaemonConfig, snapshot RecoveredRun, stopped *StopResult) (RecoveredRun, error) {
	journalRoot := filepath.Join(filepath.Dir(config.QEMU.QMPPath), "journal")
	jobResult, jobUnknown, jobStateKnown, err := recoverGuestJobState(filepath.Dir(config.QEMU.QMPPath), config.RunID)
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
	if config.VMappleDisks != nil && config.VMappleDisks.RetainForEACS {
		retainedDir := filepath.Dir(config.QEMU.QMPPath)
		if err := qcow2overlay.VerifyRetainedRun(retainedDir); err == nil {
			cleanup.EACSOverlayRetained = true
		} else if config.VMappleDisks.EACSResumeRunDir != "" && qcow2overlay.VerifyRetainedRun(config.VMappleDisks.EACSResumeRunDir) == nil {
			cleanup.EACSOverlayRetained = true
		} else {
			cleanup.Errors = appendUniqueString(cleanup.Errors, "requested EACS overlay retention could not be verified: "+err.Error())
		}
	}
	qmpStopped := stopped != nil && stopped.Method == "qmp-quit"
	if stopped != nil {
		cleanup.StopResult = stopped
	}
	if qmpStopped {
		cleanup.ShutdownMode = stringPointer("recovery-qmp-quit")
	} else {
		cleanup.ShutdownMode = stringPointer("recovery-process-already-gone")
	}
	outcome := OutcomeHostInterrupted
	reason := "host interruption was recovered; QEMU process exit was verified and guest success was not inferred"
	if qmpStopped {
		reason = "host interruption was recovered; the verified run-owned QEMU orphan was stopped with QMP quit; guest shutdown is unconfirmed"
	}
	if jobUnknown {
		outcome = OutcomeResultUnknown
		reason = "host interruption was recovered while guest job completion was unknown; the job was not redispatched"
		if qmpStopped {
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
	if snapshot.OSReady != nil {
		applyOSReadyRunEvidence(&evidence, snapshot.OSReady, snapshot.OSReady.runGuestIdentity())
	}
	applyNativeReadinessRunEvidence(&evidence, snapshot.ValidationReady)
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
			problems = append(problems, fmt.Sprintf("%s socket path was not recorded; left untouched", item.name))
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
