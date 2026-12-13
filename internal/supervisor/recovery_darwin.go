//go:build darwin

package supervisor

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/zxcv859500/macemu/internal/qmp"
)

const maxDarwinProcessGroupOutput = 1 << 20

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
	var identity qemuProcessIdentity
	var descendants []darwinProcessInstance
	processGroupID := 0
	identityPath := filepath.Join(runDir, qemuProcessIdentityFilename)
	if _, err := os.Lstat(identityPath); errors.Is(err, os.ErrNotExist) {
		if snapshot.State != StateCreated && snapshot.State != StatePreflight {
			return RecoveredRun{}, errors.New("supervisor recovery: unfinished run has no QEMU identity record; refusing to infer that no orphan exists")
		}
	} else if err != nil {
		return RecoveredRun{}, fmt.Errorf("supervisor recovery: inspect process identity path: %w", err)
	} else {
		var status qemuProcessIdentityStatus
		var inspectErr error
		identity, status, inspectErr = inspectQEMUProcessIdentity(runDir, config.QEMU.QMPPath)
		if inspectErr != nil {
			return RecoveredRun{}, fmt.Errorf("supervisor recovery: verify QEMU process identity: %w", inspectErr)
		}
		processGroupID = identity.ProcessGroup
		currentBootID, bootErr := darwinBootID()
		if bootErr != nil {
			return RecoveredRun{}, fmt.Errorf("supervisor recovery: read Darwin boot identity: %w", bootErr)
		}
		if currentBootID != identity.BootID {
			// The process group number may have been reused after a reboot.
			processGroupID = 0
		} else {
			descendants, err = loadDarwinRecordedDescendants(runDir, identity)
			if err != nil {
				return RecoveredRun{}, fmt.Errorf("supervisor recovery: verify recorded Darwin QEMU descendants: %w", err)
			}
		}
		switch status {
		case qemuProcessGone:
		case qemuProcessActive:
			result, stopErr := stopVerifiedDarwinOrphan(ctx, config.QEMU, runDir, config.QEMU.QMPPath, identity, &descendants)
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
		identity.ProcessGroup = processGroupID
		if err := waitForDarwinProcessGroupAndDescendantsExit(ctx, identity, descendants, defaults(config.QEMU).QMPQuitTimeout); err != nil {
			return RecoveredRun{}, err
		}
	}
	return finalizeInterruptedRun(config, snapshot, stopped)
}

func stopVerifiedDarwinOrphan(ctx context.Context, config Config, runDir, qmpPath string, identity qemuProcessIdentity, descendants *[]darwinProcessInstance) (StopResult, error) {
	if ctx == nil || descendants == nil || identity.PID <= 0 || identity.ProcessGroup != identity.PID || identity.QMPPath != qmpPath || !darwinQMPPathWithinRunDir(runDir, qmpPath) {
		return StopResult{}, errors.New("supervisor recovery: invalid or unbound Darwin orphan identity")
	}
	config = defaults(config)
	connectDeadline := time.Now().Add(config.ConnectTimeout)
	var client *qmp.Client
	var dialErr error
	for client == nil {
		current, status, inspectErr := inspectQEMUProcessIdentity(runDir, qmpPath)
		if inspectErr != nil {
			return StopResult{}, fmt.Errorf("supervisor recovery: recheck Darwin orphan before QMP connect: %w", inspectErr)
		}
		if status == qemuProcessGone {
			return StopResult{PID: identity.PID, ProcessGroup: identity.ProcessGroup, ExitCode: -1, ProcessExited: true, Method: "already-exited"}, nil
		}
		if status != qemuProcessActive || current.PID != identity.PID || current.StartTimeTicks != identity.StartTimeTicks {
			return StopResult{}, errors.New("supervisor recovery: Darwin orphan identity changed before QMP connect")
		}
		captured, captureErr := refreshDarwinProcessDescendants(runDir, qmpPath, identity, descendants)
		if captureErr != nil {
			_ = recordDarwinDescendantCaptureFailure(runDir, identity, captureErr)
			if verifyErr := verifyDarwinOrphanStillActive(runDir, qmpPath, identity); verifyErr != nil {
				return StopResult{}, errors.Join(fmt.Errorf("supervisor recovery: snapshot Darwin descendants before QMP stop: %w", captureErr), verifyErr)
			}
		}
		if !captured && captureErr == nil {
			return StopResult{PID: identity.PID, ProcessGroup: identity.ProcessGroup, ExitCode: -1, ProcessExited: true, Method: "already-exited"}, nil
		}
		if socketInfo, socketErr := os.Lstat(qmpPath); socketErr == nil {
			if socketInfo.Mode()&os.ModeSocket == 0 || socketInfo.Mode()&os.ModeSymlink != 0 {
				return StopResult{}, errors.New("supervisor recovery: run-owned QMP path is not a Unix socket")
			}
			owner, ok := socketInfo.Sys().(*syscall.Stat_t)
			if !ok || owner.Uid != uint32(os.Getuid()) {
				return StopResult{}, errors.New("supervisor recovery: run-owned QMP socket is not owned by this user")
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
				return StopResult{}, fmt.Errorf("supervisor recovery: QMP did not become ready for the verified Darwin orphan: %w", dialErr)
			}
			return StopResult{}, errors.New("supervisor recovery: QMP socket did not appear for the verified Darwin orphan before the connect deadline")
		}
		select {
		case <-ctx.Done():
			return StopResult{}, fmt.Errorf("supervisor recovery: wait for Darwin orphan QMP readiness: %w", ctx.Err())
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
		current, status, inspectErr := inspectQEMUProcessIdentity(runDir, qmpPath)
		if inspectErr != nil {
			return StopResult{}, fmt.Errorf("supervisor recovery: recheck Darwin QEMU after QMP quit: %w", inspectErr)
		}
		switch status {
		case qemuProcessGone:
			return StopResult{
				PID: identity.PID, ProcessGroup: identity.ProcessGroup, ExitCode: -1,
				ProcessExited: true, GuestShutdown: false, Forced: true, Method: "qmp-quit",
				Reason: "QMP quit terminated a Darwin orphan; guest shutdown is unconfirmed",
			}, nil
		case qemuProcessMismatch:
			return StopResult{}, errors.New("supervisor recovery: Darwin orphan identity changed while waiting; no further process action was taken")
		case qemuProcessActive:
			if current.PID != identity.PID || current.StartTimeTicks != identity.StartTimeTicks {
				return StopResult{}, errors.New("supervisor recovery: Darwin orphan identity changed while waiting; no further process action was taken")
			}
			if _, captureErr := refreshDarwinProcessDescendants(runDir, qmpPath, identity, descendants); captureErr != nil {
				_ = recordDarwinDescendantCaptureFailure(runDir, identity, captureErr)
				if verifyErr := verifyDarwinOrphanStillActive(runDir, qmpPath, identity); verifyErr != nil {
					return StopResult{}, errors.Join(fmt.Errorf("supervisor recovery: refresh Darwin descendants while stopping: %w", captureErr), verifyErr)
				}
			}
		default:
			return StopResult{}, fmt.Errorf("supervisor recovery: unexpected Darwin process identity status %q", status)
		}
		if !time.Now().Before(deadline) {
			if quitErr != nil {
				return StopResult{}, fmt.Errorf("supervisor recovery: Darwin QEMU orphan remained active after QMP quit: %w", quitErr)
			}
			return StopResult{}, errors.New("supervisor recovery: Darwin QEMU orphan remained active after QMP quit deadline")
		}
		select {
		case <-ctx.Done():
			return StopResult{}, fmt.Errorf("supervisor recovery: wait for Darwin QEMU exit: %w", ctx.Err())
		case <-ticker.C:
		}
	}
}

func verifyDarwinOrphanStillActive(runDir, qmpPath string, identity qemuProcessIdentity) error {
	current, status, err := inspectQEMUProcessIdentity(runDir, qmpPath)
	if err != nil {
		return fmt.Errorf("supervisor recovery: recheck Darwin orphan after descendant capture failure: %w", err)
	}
	if status != qemuProcessActive || current.PID != identity.PID || current.StartTimeTicks != identity.StartTimeTicks || current.ProcessGroup != identity.ProcessGroup {
		return fmt.Errorf("supervisor recovery: Darwin orphan identity is %q after descendant capture failure; no further process action was taken", status)
	}
	return nil
}

func waitForDarwinProcessGroupExit(ctx context.Context, processGroupID int, timeout time.Duration) error {
	if ctx == nil || processGroupID <= 0 || timeout <= 0 {
		return errors.New("supervisor recovery: invalid Darwin process-group wait inputs")
	}
	deadline := time.Now().Add(timeout)
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	for {
		members, err := readDarwinProcessGroupMembers(processGroupID)
		if err != nil {
			return err
		}
		if len(members) == 0 {
			return nil
		}
		if !time.Now().Before(deadline) {
			return fmt.Errorf("supervisor recovery: live members %v remain in Darwin process group %d; leaving them untouched and blocking new runs", members, processGroupID)
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("supervisor recovery: wait for Darwin process group %d: %w", processGroupID, ctx.Err())
		case <-ticker.C:
		}
	}
}

type darwinProcessOutputBuffer struct {
	bytes.Buffer
	limit int
}

func (b *darwinProcessOutputBuffer) Write(data []byte) (int, error) {
	if len(data) > b.limit-b.Len() {
		return 0, errors.New("Darwin process listing exceeds its size limit")
	}
	return b.Buffer.Write(data)
}

func readDarwinProcessGroupMembers(processGroupID int) ([]int, error) {
	if processGroupID <= 0 {
		return nil, errors.New("supervisor recovery: invalid Darwin process-group ID")
	}
	command := exec.Command("/bin/ps", "-A", "-o", "pid=,pgid=,stat=")
	command.Env = darwinCommandEnvironment()
	var output darwinProcessOutputBuffer
	output.limit = maxDarwinProcessGroupOutput
	command.Stdout = &output
	command.Stderr = io.Discard
	if err := command.Run(); err != nil {
		return nil, fmt.Errorf("supervisor recovery: inspect Darwin process group %d: %w", processGroupID, err)
	}
	return parseDarwinProcessGroupMembers(output.Bytes(), processGroupID)
}

func parseDarwinProcessGroupMembers(output []byte, processGroupID int) ([]int, error) {
	if processGroupID <= 0 {
		return nil, errors.New("supervisor recovery: invalid Darwin process-group ID")
	}
	var members []int
	scanner := bufio.NewScanner(bytes.NewReader(output))
	scanner.Buffer(make([]byte, 256), 4096)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) == 0 {
			continue
		}
		if len(fields) != 3 {
			return nil, errors.New("supervisor recovery: malformed Darwin process-group record")
		}
		pid, pidErr := strconv.Atoi(fields[0])
		group, groupErr := strconv.Atoi(fields[1])
		if pidErr != nil || pid <= 0 || groupErr != nil || group < 0 || fields[2] == "" {
			return nil, errors.New("supervisor recovery: invalid Darwin process-group record")
		}
		if group == processGroupID && !strings.HasPrefix(fields[2], "Z") && !strings.HasPrefix(fields[2], "X") {
			members = append(members, pid)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("supervisor recovery: read Darwin process-group listing: %w", err)
	}
	sort.Ints(members)
	return members, nil
}

func waitForQEMUProcessGroupAndDescendantsExit(runDir, qmpPath string, processGroupID int, timeout time.Duration) error {
	if processGroupID <= 0 || timeout <= 0 {
		return errors.New("supervisor recovery: invalid Darwin QEMU process-group wait timeout")
	}
	identityPath := filepath.Join(runDir, qemuProcessIdentityFilename)
	if _, err := os.Lstat(identityPath); errors.Is(err, os.ErrNotExist) {
		// Script-based test shims do not have a stable identity record.
		return waitForDarwinProcessGroupExit(context.Background(), processGroupID, timeout)
	} else if err != nil {
		return fmt.Errorf("supervisor recovery: inspect Darwin process identity after QEMU exit: %w", err)
	}
	identity, status, err := inspectQEMUProcessIdentity(runDir, qmpPath)
	if err != nil {
		return fmt.Errorf("supervisor recovery: verify Darwin process identity after QEMU exit: %w", err)
	}
	switch status {
	case qemuProcessGone:
	case qemuProcessMismatch:
		return errors.New("supervisor recovery: Darwin process identity changed after QEMU exit")
	case qemuProcessActive:
		return errors.New("supervisor recovery: Darwin QEMU process remains active after wait")
	default:
		return fmt.Errorf("supervisor recovery: unexpected Darwin process identity status %q after QEMU exit", status)
	}
	if identity.ProcessGroup != processGroupID {
		return errors.New("supervisor recovery: Darwin QEMU process group changed before cleanup")
	}
	bootID, err := darwinBootID()
	if err != nil {
		return fmt.Errorf("supervisor recovery: read Darwin boot identity after QEMU exit: %w", err)
	}
	if bootID != identity.BootID {
		return nil
	}
	return waitForDarwinQEMUProcessGroupAndDescendantsExit(runDir, qmpPath, identity, timeout)
}
