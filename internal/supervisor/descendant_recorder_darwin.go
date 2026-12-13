//go:build darwin

package supervisor

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	darwinDescendantRecordVersion           = 1
	darwinDescendantRecordFilename          = "qemu-descendants.json"
	maxRecordedDarwinDescendants            = 16384
	maxDarwinDescendantRecordSize           = 1 << 20
	maxDarwinDescendantCaptureError         = 4096
	darwinPostExitDescendantCaptureInterval = 100 * time.Millisecond
)

type darwinDescendantRecord struct {
	Version            int                             `json:"version"`
	QEMUPID            int                             `json:"qemu_pid"`
	QEMUStartTimeTicks uint64                          `json:"qemu_start_time_ticks"`
	BootID             string                          `json:"boot_id"`
	QMPPath            string                          `json:"qmp_path"`
	Descendants        []recordedDarwinProcessInstance `json:"descendants"`
	CaptureError       string                          `json:"capture_error,omitempty"`
}

type recordedDarwinProcessInstance struct {
	PID            int    `json:"pid"`
	StartTimeTicks uint64 `json:"start_time_ticks"`
}

type darwinProcessInstance struct {
	pid            int
	startTimeTicks uint64
}

type darwinProcessTableEntry struct {
	pid          int
	parentPID    int
	processGroup int
	state        string
}

var darwinDescendantRecordMu sync.Mutex

func startQEMUDescendantRecorder(runDir, qmpPath string, done <-chan struct{}, recorderDone ...chan<- struct{}) <-chan struct{} {
	ready := make(chan struct{})
	if done == nil {
		close(ready)
		closeQEMUDescendantRecorder(recorderDone)
		return ready
	}
	identity, status, err := inspectQEMUProcessIdentity(runDir, qmpPath)
	if err != nil {
		_ = recordDarwinDescendantCaptureFailure(runDir, identity, err)
		close(ready)
		closeQEMUDescendantRecorder(recorderDone)
		return ready
	}
	if status == qemuProcessGone {
		_ = recordDarwinDescendantCaptureFailure(runDir, identity, errors.New("QEMU exited before its initial Darwin descendant snapshot"))
		close(ready)
		closeQEMUDescendantRecorder(recorderDone)
		return ready
	}
	if status != qemuProcessActive {
		_ = recordDarwinDescendantCaptureFailure(runDir, identity, fmt.Errorf("unexpected QEMU process identity status %q", status))
		close(ready)
		closeQEMUDescendantRecorder(recorderDone)
		return ready
	}
	_, rootActive, captureErr := captureAndRecordDarwinDescendants(runDir, qmpPath, identity)
	if captureErr == nil && !rootActive {
		_ = recordDarwinDescendantCaptureFailure(runDir, identity, errors.New("QEMU exited before its initial Darwin descendant snapshot"))
	}
	go func() {
		defer closeQEMUDescendantRecorder(recorderDone)
		capture := func() {
			_, rootActive, captureErr := captureAndRecordDarwinDescendants(runDir, qmpPath, identity)
			if captureErr != nil || rootActive {
				return
			}
			recorded, err := loadDarwinRecordedDescendants(runDir, identity)
			if err != nil {
				_ = recordDarwinDescendantCaptureFailure(runDir, identity, err)
				return
			}
			_, _ = captureDarwinDescendantsOfRecordedProcesses(runDir, identity, recorded)
		}
		close(ready)
		ticker := time.NewTicker(250 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				capture()
				return
			case <-ticker.C:
				capture()
			}
		}
	}()
	return ready
}

func recordLinuxDescendantSnapshot(runDir, qmpPath string) {
	identity, status, err := inspectQEMUProcessIdentity(runDir, qmpPath)
	if err != nil {
		_ = recordDarwinDescendantCaptureFailure(runDir, identity, err)
		return
	}
	if status == qemuProcessMismatch {
		_ = recordDarwinDescendantCaptureFailure(runDir, identity, errors.New("Darwin QEMU identity changed before descendant snapshot"))
		return
	}
	if status != qemuProcessActive {
		return
	}
	_, _, _ = captureAndRecordDarwinDescendants(runDir, qmpPath, identity)
}

func captureAndRecordDarwinDescendants(runDir, qmpPath string, identity qemuProcessIdentity) ([]darwinProcessInstance, bool, error) {
	captured, rootActive, err := snapshotDarwinProcessDescendants(identity)
	if err != nil {
		return nil, false, darwinDescendantCaptureError(runDir, identity, err)
	}
	if !rootActive {
		_, status, inspectErr := inspectQEMUProcessIdentity(runDir, qmpPath)
		if inspectErr != nil {
			return nil, false, darwinDescendantCaptureError(runDir, identity, inspectErr)
		}
		if status == qemuProcessGone {
			return nil, false, nil
		}
		if status != qemuProcessActive {
			return nil, false, darwinDescendantCaptureError(runDir, identity, fmt.Errorf("QEMU identity status is %q while its process is absent from the Darwin process table", status))
		}
		return nil, false, darwinDescendantCaptureError(runDir, identity, errors.New("QEMU process remained active but was absent from the Darwin process table"))
	}
	if err := recordDarwinDescendantIdentities(runDir, identity, captured); err != nil {
		return nil, false, errors.Join(err, recordDarwinDescendantCaptureFailure(runDir, identity, err))
	}
	_, status, err := inspectQEMUProcessIdentity(runDir, qmpPath)
	if err != nil {
		return nil, false, darwinDescendantCaptureError(runDir, identity, err)
	}
	if status == qemuProcessMismatch {
		return nil, false, darwinDescendantCaptureError(runDir, identity, errors.New("Darwin QEMU identity changed while recording descendants"))
	}
	if status == qemuProcessGone {
		return captured, false, nil
	}
	if status != qemuProcessActive {
		return nil, false, darwinDescendantCaptureError(runDir, identity, fmt.Errorf("unexpected Darwin QEMU identity status %q while recording descendants", status))
	}
	return captured, true, nil
}

func refreshDarwinProcessDescendants(runDir, qmpPath string, identity qemuProcessIdentity, descendants *[]darwinProcessInstance) (bool, error) {
	if descendants == nil {
		return false, errors.New("supervisor recovery: Darwin descendant tracker is required")
	}
	captured, rootActive, snapshotErr := snapshotDarwinProcessDescendants(identity)
	if snapshotErr != nil || !rootActive {
		_, status, inspectErr := inspectQEMUProcessIdentity(runDir, qmpPath)
		if inspectErr != nil {
			if snapshotErr != nil {
				cause := fmt.Errorf("snapshot Darwin QEMU descendants: %v; recheck QEMU identity: %w", snapshotErr, inspectErr)
				return false, darwinDescendantCaptureError(runDir, identity, cause)
			}
			return false, darwinDescendantCaptureError(runDir, identity, fmt.Errorf("recheck QEMU identity after empty Darwin descendant snapshot: %w", inspectErr))
		}
		if status == qemuProcessGone {
			if snapshotErr != nil {
				return false, darwinDescendantCaptureError(runDir, identity, fmt.Errorf("QEMU exited after Darwin descendant snapshot failed: %w", snapshotErr))
			}
			return false, nil
		}
		if status == qemuProcessMismatch {
			return false, darwinDescendantCaptureError(runDir, identity, errors.New("Darwin QEMU identity changed while refreshing descendant snapshot"))
		}
		if status != qemuProcessActive {
			return false, darwinDescendantCaptureError(runDir, identity, fmt.Errorf("unexpected Darwin QEMU identity status %q while refreshing descendants", status))
		}
		if snapshotErr != nil {
			return false, darwinDescendantCaptureError(runDir, identity, fmt.Errorf("QEMU process remained active but Darwin descendant snapshot failed: %w", snapshotErr))
		}
		return false, darwinDescendantCaptureError(runDir, identity, errors.New("QEMU process remained active but was absent from the Darwin process table"))
	}
	*descendants = mergeDarwinProcessInstances(*descendants, captured)
	if err := recordDarwinDescendantIdentities(runDir, identity, *descendants); err != nil {
		cause := fmt.Errorf("persist Darwin QEMU descendant identities: %w", err)
		return false, errors.Join(cause, recordDarwinDescendantCaptureFailure(runDir, identity, cause))
	}
	_, status, err := inspectQEMUProcessIdentity(runDir, qmpPath)
	if err != nil {
		return false, darwinDescendantCaptureError(runDir, identity, fmt.Errorf("recheck QEMU identity after Darwin descendant snapshot: %w", err))
	}
	switch status {
	case qemuProcessActive:
		return true, nil
	case qemuProcessGone:
		return false, nil
	case qemuProcessMismatch:
		return false, darwinDescendantCaptureError(runDir, identity, errors.New("Darwin QEMU identity changed while refreshing descendant snapshot"))
	default:
		return false, darwinDescendantCaptureError(runDir, identity, fmt.Errorf("unexpected Darwin QEMU identity status %q after descendant snapshot", status))
	}
}

func snapshotDarwinProcessDescendants(identity qemuProcessIdentity) ([]darwinProcessInstance, bool, error) {
	if identity.PID <= 0 || identity.ProcessGroup != identity.PID || identity.StartTimeTicks == 0 || identity.BootID == "" {
		return nil, false, errors.New("supervisor recovery: invalid Darwin descendant root identity")
	}
	entries, err := readDarwinProcessTable()
	if err != nil {
		return nil, false, err
	}
	processes := make(map[int]darwinProcessTableEntry, len(entries))
	children := make(map[int][]int, len(entries))
	for _, entry := range entries {
		processes[entry.pid] = entry
		if entry.parentPID > 0 && !strings.HasPrefix(entry.state, "Z") && !strings.HasPrefix(entry.state, "X") {
			children[entry.parentPID] = append(children[entry.parentPID], entry.pid)
		}
	}
	root, ok := processes[identity.PID]
	if !ok || strings.HasPrefix(root.state, "Z") || strings.HasPrefix(root.state, "X") {
		return nil, false, nil
	}
	if root.processGroup != identity.ProcessGroup {
		return nil, false, errors.New("supervisor recovery: Darwin descendant root process group changed")
	}
	rootStart, err := readDarwinProcessStartTime(identity.PID)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("supervisor recovery: inspect Darwin descendant root: %w", err)
	}
	if rootStart != identity.StartTimeTicks {
		return nil, false, errors.New("supervisor recovery: Darwin descendant root PID was reused")
	}
	for parentPID := range children {
		sort.Ints(children[parentPID])
	}
	queue := []int{identity.PID}
	seen := map[int]struct{}{identity.PID: {}}
	var descendants []darwinProcessInstance
	for len(queue) > 0 {
		parentPID := queue[0]
		queue = queue[1:]
		for _, childPID := range children[parentPID] {
			if _, ok := seen[childPID]; ok {
				continue
			}
			seen[childPID] = struct{}{}
			entry := processes[childPID]
			queue = append(queue, childPID)
			if strings.HasPrefix(entry.state, "Z") || strings.HasPrefix(entry.state, "X") {
				continue
			}
			startTime, err := readDarwinProcessStartTime(childPID)
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil {
				return nil, false, fmt.Errorf("supervisor recovery: inspect Darwin descendant %d: %w", childPID, err)
			}
			descendants = append(descendants, darwinProcessInstance{pid: childPID, startTimeTicks: startTime})
			if len(descendants) > maxRecordedDarwinDescendants {
				return nil, false, errors.New("supervisor recovery: too many Darwin QEMU descendants to record")
			}
		}
	}
	sort.Slice(descendants, func(i, j int) bool {
		if descendants[i].pid == descendants[j].pid {
			return descendants[i].startTimeTicks < descendants[j].startTimeTicks
		}
		return descendants[i].pid < descendants[j].pid
	})
	return descendants, true, nil
}

// snapshotDarwinProcessDescendantsFromRoots follows recorded process instances
// after QEMU exits, when new children are no longer descendants of QEMU itself.
func snapshotDarwinProcessDescendantsFromRoots(roots []darwinProcessInstance) ([]darwinProcessInstance, error) {
	if len(roots) == 0 {
		return nil, nil
	}
	entries, err := readDarwinProcessTable()
	if err != nil {
		return nil, err
	}
	processes := make(map[int]darwinProcessTableEntry, len(entries))
	children := make(map[int][]int, len(entries))
	for _, entry := range entries {
		processes[entry.pid] = entry
		if entry.parentPID > 0 && !strings.HasPrefix(entry.state, "Z") && !strings.HasPrefix(entry.state, "X") {
			children[entry.parentPID] = append(children[entry.parentPID], entry.pid)
		}
	}
	for parentPID := range children {
		sort.Ints(children[parentPID])
	}
	queue := make([]int, 0, len(roots))
	seen := make(map[int]struct{}, len(roots))
	for _, root := range roots {
		if root.pid <= 0 || root.startTimeTicks == 0 {
			return nil, errors.New("supervisor recovery: invalid recorded Darwin descendant root")
		}
		entry, ok := processes[root.pid]
		if !ok || strings.HasPrefix(entry.state, "Z") || strings.HasPrefix(entry.state, "X") {
			continue
		}
		startTime, err := readDarwinProcessStartTime(root.pid)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("supervisor recovery: inspect recorded Darwin descendant root %d: %w", root.pid, err)
		}
		if startTime != root.startTimeTicks {
			continue
		}
		if _, ok := seen[root.pid]; ok {
			continue
		}
		seen[root.pid] = struct{}{}
		queue = append(queue, root.pid)
	}
	var descendants []darwinProcessInstance
	for len(queue) > 0 {
		parentPID := queue[0]
		queue = queue[1:]
		for _, childPID := range children[parentPID] {
			if _, ok := seen[childPID]; ok {
				continue
			}
			seen[childPID] = struct{}{}
			entry := processes[childPID]
			queue = append(queue, childPID)
			if strings.HasPrefix(entry.state, "Z") || strings.HasPrefix(entry.state, "X") {
				continue
			}
			startTime, err := readDarwinProcessStartTime(childPID)
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil {
				return nil, fmt.Errorf("supervisor recovery: inspect Darwin descendant %d: %w", childPID, err)
			}
			descendants = append(descendants, darwinProcessInstance{pid: childPID, startTimeTicks: startTime})
			if len(descendants) > maxRecordedDarwinDescendants {
				return nil, errors.New("supervisor recovery: too many Darwin QEMU descendants to record")
			}
		}
	}
	sort.Slice(descendants, func(i, j int) bool {
		if descendants[i].pid == descendants[j].pid {
			return descendants[i].startTimeTicks < descendants[j].startTimeTicks
		}
		return descendants[i].pid < descendants[j].pid
	})
	return descendants, nil
}

// captureDarwinDescendantsOfRecordedProcesses durably extends the run record
// with children created by descendants after the QEMU root has exited.
func captureDarwinDescendantsOfRecordedProcesses(runDir string, identity qemuProcessIdentity, descendants []darwinProcessInstance) ([]darwinProcessInstance, error) {
	captured, err := snapshotDarwinProcessDescendantsFromRoots(descendants)
	if err != nil {
		return nil, darwinDescendantCaptureError(runDir, identity, err)
	}
	merged := mergeDarwinProcessInstances(descendants, captured)
	if len(merged) > maxRecordedDarwinDescendants {
		return nil, darwinDescendantCaptureError(runDir, identity, errors.New("too many Darwin QEMU descendants to record"))
	}
	if err := recordDarwinDescendantIdentities(runDir, identity, merged); err != nil {
		cause := fmt.Errorf("persist post-exit Darwin QEMU descendants: %w", err)
		return nil, errors.Join(cause, recordDarwinDescendantCaptureFailure(runDir, identity, cause))
	}
	if err := requireDarwinDescendantCaptureHealthy(runDir, identity); err != nil {
		return nil, err
	}
	return merged, nil
}

func readDarwinProcessTable() ([]darwinProcessTableEntry, error) {
	command := exec.Command("/bin/ps", "-A", "-o", "pid=,ppid=,pgid=,stat=")
	command.Env = darwinCommandEnvironment()
	var output darwinProcessOutputBuffer
	output.limit = maxDarwinProcessGroupOutput
	command.Stdout = &output
	command.Stderr = io.Discard
	if err := command.Run(); err != nil {
		return nil, fmt.Errorf("supervisor recovery: scan Darwin process table: %w", err)
	}
	return parseDarwinProcessTable(output.Bytes())
}

func parseDarwinProcessTable(output []byte) ([]darwinProcessTableEntry, error) {
	var entries []darwinProcessTableEntry
	scanner := bufio.NewScanner(bytes.NewReader(output))
	scanner.Buffer(make([]byte, 256), 4096)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) == 0 {
			continue
		}
		if len(fields) != 4 {
			return nil, errors.New("supervisor recovery: malformed Darwin process-table record")
		}
		pid, pidErr := strconv.Atoi(fields[0])
		parentPID, parentErr := strconv.Atoi(fields[1])
		processGroup, groupErr := strconv.Atoi(fields[2])
		if pidErr != nil || pid <= 0 || parentErr != nil || parentPID < 0 || groupErr != nil || processGroup < 0 || fields[3] == "" {
			return nil, errors.New("supervisor recovery: invalid Darwin process-table record")
		}
		entries = append(entries, darwinProcessTableEntry{
			pid: pid, parentPID: parentPID, processGroup: processGroup, state: fields[3],
		})
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("supervisor recovery: read Darwin process table: %w", err)
	}
	return entries, nil
}

func loadDarwinRecordedDescendants(runDir string, identity qemuProcessIdentity) ([]darwinProcessInstance, error) {
	record, err := readDarwinDescendantRecord(filepath.Join(runDir, darwinDescendantRecordFilename), identity)
	if err != nil {
		return nil, err
	}
	return darwinInstancesFromRecord(record), nil
}

func recordDarwinDescendantIdentities(runDir string, identity qemuProcessIdentity, captured []darwinProcessInstance) error {
	darwinDescendantRecordMu.Lock()
	defer darwinDescendantRecordMu.Unlock()
	path := filepath.Join(runDir, darwinDescendantRecordFilename)
	priorRecord, err := readDarwinDescendantRecord(path, identity)
	hasPriorRecord := true
	if errors.Is(err, os.ErrNotExist) {
		priorRecord = darwinDescendantRecord{}
		hasPriorRecord = false
	} else if err != nil {
		return err
	}
	prior := darwinInstancesFromRecord(priorRecord)
	merged := mergeDarwinProcessInstances(prior, captured)
	if len(merged) > maxRecordedDarwinDescendants {
		return errors.New("supervisor: too many Darwin QEMU descendants to record")
	}
	if hasPriorRecord && reflect.DeepEqual(prior, merged) {
		return nil
	}
	record := darwinDescendantRecord{
		Version: darwinDescendantRecordVersion, QEMUPID: identity.PID,
		QEMUStartTimeTicks: identity.StartTimeTicks, BootID: identity.BootID,
		QMPPath: identity.QMPPath, Descendants: make([]recordedDarwinProcessInstance, len(merged)),
		CaptureError: priorRecord.CaptureError,
	}
	for index, descendant := range merged {
		record.Descendants[index] = recordedDarwinProcessInstance{PID: descendant.pid, StartTimeTicks: descendant.startTimeTicks}
	}
	return writeDarwinDescendantRecordOrInvalidate(runDir, path, record)
}

func recordDarwinDescendantCaptureFailure(runDir string, identity qemuProcessIdentity, captureErr error) error {
	if captureErr == nil {
		return nil
	}
	darwinDescendantRecordMu.Lock()
	defer darwinDescendantRecordMu.Unlock()
	path := filepath.Join(runDir, darwinDescendantRecordFilename)
	record, err := readDarwinDescendantRecord(path, identity)
	if err != nil {
		return fmt.Errorf("supervisor: load Darwin descendant record to persist capture failure: %w", err)
	}
	if record.CaptureError != "" {
		return nil
	}
	message := captureErr.Error()
	if len(message) > maxDarwinDescendantCaptureError {
		message = message[:maxDarwinDescendantCaptureError]
	}
	record.CaptureError = message
	return writeDarwinDescendantRecordOrInvalidate(runDir, path, record)
}

func darwinDescendantCaptureError(runDir string, identity qemuProcessIdentity, captureErr error) error {
	return errors.Join(captureErr, recordDarwinDescendantCaptureFailure(runDir, identity, captureErr))
}

func writeDarwinDescendantRecordOrInvalidate(runDir, path string, record darwinDescendantRecord) error {
	if err := writeDarwinDescendantRecordValue(runDir, path, record); err != nil {
		removeErr := os.Remove(path)
		if errors.Is(removeErr, os.ErrNotExist) {
			removeErr = nil
		}
		if removeErr == nil {
			removeErr = syncDirectory(runDir)
		}
		return errors.Join(err, removeErr)
	}
	return nil
}

func requireDarwinDescendantCaptureHealthy(runDir string, identity qemuProcessIdentity) error {
	record, err := readDarwinDescendantRecord(filepath.Join(runDir, darwinDescendantRecordFilename), identity)
	if err != nil {
		return err
	}
	if record.CaptureError != "" {
		return fmt.Errorf("supervisor recovery: Darwin descendant capture previously failed: %s", record.CaptureError)
	}
	return nil
}

func darwinInstancesFromRecord(record darwinDescendantRecord) []darwinProcessInstance {
	instances := make([]darwinProcessInstance, len(record.Descendants))
	for index, descendant := range record.Descendants {
		instances[index] = darwinProcessInstance{pid: descendant.PID, startTimeTicks: descendant.StartTimeTicks}
	}
	return instances
}

func mergeDarwinProcessInstances(current, additional []darwinProcessInstance) []darwinProcessInstance {
	seen := make(map[darwinProcessInstance]struct{}, len(current)+len(additional))
	merged := make([]darwinProcessInstance, 0, len(current)+len(additional))
	for _, instance := range append(append([]darwinProcessInstance(nil), current...), additional...) {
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

func readDarwinDescendantRecord(path string, identity qemuProcessIdentity) (darwinDescendantRecord, error) {
	if err := requirePrivateDirectory(filepath.Dir(path)); err != nil {
		return darwinDescendantRecord{}, err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return darwinDescendantRecord{}, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o077 != 0 || info.Size() < 0 || info.Size() > maxDarwinDescendantRecordSize {
		return darwinDescendantRecord{}, errors.New("supervisor: Darwin descendant record must be a bounded private regular file")
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != uint32(os.Getuid()) {
		return darwinDescendantRecord{}, errors.New("supervisor: Darwin descendant record is not owned by this user")
	}
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return darwinDescendantRecord{}, err
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil {
		return darwinDescendantRecord{}, err
	}
	if !opened.Mode().IsRegular() || opened.Mode().Perm()&0o077 != 0 || !os.SameFile(info, opened) || opened.Size() > maxDarwinDescendantRecordSize {
		return darwinDescendantRecord{}, errors.New("supervisor: Darwin descendant record changed while opening")
	}
	data, err := io.ReadAll(io.LimitReader(file, maxDarwinDescendantRecordSize+1))
	if err != nil {
		return darwinDescendantRecord{}, err
	}
	if len(data) > maxDarwinDescendantRecordSize || int64(len(data)) != opened.Size() {
		return darwinDescendantRecord{}, errors.New("supervisor: Darwin descendant record size changed while reading")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var record darwinDescendantRecord
	if err := decoder.Decode(&record); err != nil {
		return darwinDescendantRecord{}, fmt.Errorf("decode Darwin descendant record: %w", err)
	}
	if decoder.Decode(&struct{}{}) != io.EOF {
		return darwinDescendantRecord{}, errors.New("supervisor: Darwin descendant record contains trailing data")
	}
	if record.Version != darwinDescendantRecordVersion || record.QEMUPID != identity.PID ||
		record.QEMUStartTimeTicks != identity.StartTimeTicks || record.BootID != identity.BootID ||
		record.QMPPath != identity.QMPPath || len(record.Descendants) > maxRecordedDarwinDescendants ||
		len(record.CaptureError) > maxDarwinDescendantCaptureError {
		return darwinDescendantRecord{}, errors.New("supervisor: Darwin descendant record belongs to a different QEMU run")
	}
	seen := make(map[recordedDarwinProcessInstance]struct{}, len(record.Descendants))
	for _, descendant := range record.Descendants {
		if descendant.PID <= 0 || descendant.PID == identity.PID || descendant.StartTimeTicks == 0 {
			return darwinDescendantRecord{}, errors.New("supervisor: Darwin descendant record contains an invalid process identity")
		}
		if _, duplicate := seen[descendant]; duplicate {
			return darwinDescendantRecord{}, errors.New("supervisor: Darwin descendant record contains duplicates")
		}
		seen[descendant] = struct{}{}
	}
	return record, nil
}

func writeDarwinDescendantRecord(runDir, path string, data []byte) error {
	if err := requirePrivateDirectory(runDir); err != nil {
		return err
	}
	temp, err := os.CreateTemp(runDir, ".qemu-descendants-*.tmp")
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
	if err := os.Rename(tempPath, path); err != nil {
		return err
	}
	return syncDirectory(runDir)
}

func writeDarwinDescendantRecordValue(runDir, path string, record darwinDescendantRecord) error {
	encoded, err := json.Marshal(record)
	if err != nil {
		return fmt.Errorf("encode Darwin descendant record: %w", err)
	}
	if len(encoded) > maxDarwinDescendantRecordSize {
		return errors.New("supervisor: Darwin descendant record exceeds its size limit")
	}
	return writeDarwinDescendantRecord(runDir, path, encoded)
}

func darwinDescendantStatus(descendants []darwinProcessInstance) ([]int, error) {
	live := make([]int, 0, len(descendants))
	entries, err := readDarwinProcessTable()
	if err != nil {
		return nil, err
	}
	processes := make(map[int]darwinProcessTableEntry, len(entries))
	for _, entry := range entries {
		processes[entry.pid] = entry
	}
	for _, descendant := range descendants {
		process, ok := processes[descendant.pid]
		if !ok || strings.HasPrefix(process.state, "Z") || strings.HasPrefix(process.state, "X") {
			continue
		}
		startTime, err := readDarwinProcessStartTime(descendant.pid)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("supervisor recovery: inspect recorded Darwin descendant %d: %w", descendant.pid, err)
		}
		if startTime == descendant.startTimeTicks {
			live = append(live, descendant.pid)
		}
	}
	sort.Ints(live)
	return live, nil
}

func waitForDarwinProcessGroupAndDescendantsExit(ctx context.Context, identity qemuProcessIdentity, descendants []darwinProcessInstance, timeout time.Duration) error {
	if ctx == nil || identity.ProcessGroup <= 0 || timeout <= 0 {
		return errors.New("supervisor recovery: invalid Darwin process-group/descendant wait inputs")
	}
	if err := requireDarwinDescendantCaptureHealthy(filepath.Dir(identity.QMPPath), identity); err != nil {
		return err
	}
	deadline := time.Now().Add(timeout)
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	nextDescendantCapture := time.Time{}
	for {
		if !time.Now().Before(nextDescendantCapture) {
			var err error
			descendants, err = captureDarwinDescendantsOfRecordedProcesses(filepath.Dir(identity.QMPPath), identity, descendants)
			if err != nil {
				return err
			}
			nextDescendantCapture = time.Now().Add(darwinPostExitDescendantCaptureInterval)
		}
		members, err := readDarwinProcessGroupMembers(identity.ProcessGroup)
		if err != nil {
			return err
		}
		liveDescendants, err := darwinDescendantStatus(descendants)
		if err != nil {
			return err
		}
		if len(members) == 0 && len(liveDescendants) == 0 {
			return nil
		}
		if !time.Now().Before(deadline) {
			var remaining []string
			if len(members) > 0 {
				remaining = append(remaining, fmt.Sprintf("live members %v in process group %d", members, identity.ProcessGroup))
			}
			if len(liveDescendants) > 0 {
				remaining = append(remaining, fmt.Sprintf("live detached descendants %v", liveDescendants))
			}
			return fmt.Errorf("supervisor recovery: %s; leaving them untouched and blocking new runs", strings.Join(remaining, "; "))
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("supervisor recovery: wait for Darwin QEMU descendants: %w", ctx.Err())
		case <-ticker.C:
		}
	}
}

func waitForDarwinQEMUProcessGroupAndDescendantsExit(runDir, qmpPath string, identity qemuProcessIdentity, timeout time.Duration) error {
	if timeout <= 0 || identity.PID <= 0 || identity.ProcessGroup <= 0 {
		return errors.New("supervisor: invalid Darwin QEMU descendant cleanup inputs")
	}
	bootID, err := darwinBootID()
	if err != nil {
		return fmt.Errorf("supervisor: read Darwin boot identity before descendant cleanup: %w", err)
	}
	if bootID != identity.BootID {
		return nil
	}
	current, status, err := inspectQEMUProcessIdentity(runDir, qmpPath)
	if err != nil {
		return fmt.Errorf("supervisor: inspect Darwin QEMU identity before descendant cleanup: %w", err)
	}
	if status != qemuProcessGone {
		return fmt.Errorf("supervisor: Darwin QEMU identity status is %q during descendant cleanup; leaving the run unfinished", status)
	}
	if current.PID != identity.PID || current.StartTimeTicks != identity.StartTimeTicks || current.ProcessGroup != identity.ProcessGroup {
		return errors.New("supervisor: Darwin QEMU identity changed before descendant cleanup")
	}
	descendants, err := loadDarwinRecordedDescendants(runDir, identity)
	if err != nil {
		return fmt.Errorf("supervisor: load Darwin QEMU descendant record: %w", err)
	}
	return waitForDarwinProcessGroupAndDescendantsExit(context.Background(), identity, descendants, timeout)
}
