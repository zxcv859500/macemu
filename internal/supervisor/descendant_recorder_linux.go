//go:build linux

package supervisor

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	linuxDescendantRecordVersion  = 1
	linuxDescendantRecordFilename = "qemu-descendants.json"
	maxRecordedLinuxDescendants   = 16384
	maxLinuxDescendantRecordSize  = 1 << 20
)

type linuxDescendantRecord struct {
	Version            int                            `json:"version"`
	QEMUPID            int                            `json:"qemu_pid"`
	QEMUStartTimeTicks uint64                         `json:"qemu_start_time_ticks"`
	BootID             string                         `json:"boot_id"`
	QMPPath            string                         `json:"qmp_path"`
	Descendants        []recordedLinuxProcessInstance `json:"descendants"`
}

type recordedLinuxProcessInstance struct {
	PID            int    `json:"pid"`
	StartTimeTicks uint64 `json:"start_time_ticks"`
}

var linuxDescendantRecordMu sync.Mutex

func startLinuxDescendantRecorder(runDir, qmpPath string, done <-chan struct{}, recorderDone ...chan<- struct{}) <-chan struct{} {
	ready := make(chan struct{})
	if done == nil {
		close(ready)
		closeQEMUDescendantRecorder(recorderDone)
		return ready
	}
	identity, status, err := inspectQEMUProcessIdentity(runDir, qmpPath)
	if err != nil || status != qemuProcessActive {
		close(ready)
		closeQEMUDescendantRecorder(recorderDone)
		return ready
	}
	go func() {
		defer closeQEMUDescendantRecorder(recorderDone)
		capture := func() {
			captured, treeErr := snapshotLinuxProcessDescendantsForIdentity(identity)
			adopted, adoptedErr := snapshotLinuxAdoptedQEMUDescendants(identity)
			if treeErr != nil && adoptedErr != nil {
				return
			}
			captured = mergeLinuxProcessInstances(captured, adopted)
			_ = recordLinuxDescendantIdentities(runDir, identity, captured)
		}

		capture()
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

func startQEMUDescendantRecorder(runDir, qmpPath string, done <-chan struct{}, recorderDone ...chan<- struct{}) <-chan struct{} {
	return startLinuxDescendantRecorder(runDir, qmpPath, done, recorderDone...)
}

// snapshotLinuxAdoptedQEMUDescendants finds live detached children adopted by
// this supervisor while QEMU is active. QEMU has its own process group, so
// ordinary direct subprocesses of the supervisor remain distinguishable from
// escaped QEMU children.
func snapshotLinuxAdoptedQEMUDescendants(identity qemuProcessIdentity) ([]linuxProcessInstance, error) {
	if identity.PID <= 0 || identity.StartTimeTicks == 0 {
		return nil, errors.New("supervisor: invalid QEMU identity for adopted descendant scan")
	}
	supervisorPID := os.Getpid()
	supervisorProcessGroup := syscall.Getpgrp()
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, fmt.Errorf("scan Linux processes for adopted QEMU descendants: %w", err)
	}
	seen := make(map[linuxProcessInstance]struct{})
	var descendants []linuxProcessInstance
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid <= 0 || pid == identity.PID {
			continue
		}
		stat, err := readLinuxProcessStat(pid)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("inspect process %d while scanning adopted QEMU descendants: %w", pid, err)
		}
		if stat.parentPID != supervisorPID || stat.processGroup == supervisorProcessGroup || stat.state == "Z" || stat.state == "X" {
			continue
		}
		instance := linuxProcessInstance{pid: pid, startTimeTicks: stat.startTimeTicks}
		if _, ok := seen[instance]; ok {
			continue
		}
		seen[instance] = struct{}{}
		descendants = append(descendants, instance)
	}
	return descendants, nil
}

func waitForQEMUProcessGroupAndDescendantsExit(runDir, qmpPath string, processGroupID int, timeout time.Duration) error {
	if timeout <= 0 {
		return errors.New("supervisor: invalid QEMU descendant cleanup timeout")
	}
	if _, err := os.Lstat(filepath.Join(runDir, qemuProcessIdentityFilename)); errors.Is(err, os.ErrNotExist) {
		// Shell test shims are intentionally unsupported for durable process
		// identity, so verify the process group passed by the live owner instead.
		return waitForLinuxProcessGroupExit(processGroupID, timeout)
	} else if err != nil {
		return fmt.Errorf("supervisor: inspect QEMU identity path before descendant cleanup: %w", err)
	}
	identity, status, err := inspectQEMUProcessIdentity(runDir, qmpPath)
	if err != nil {
		return fmt.Errorf("supervisor: inspect QEMU identity before descendant cleanup: %w", err)
	}
	if status != qemuProcessGone {
		return fmt.Errorf("supervisor: QEMU identity status is %q during descendant cleanup; leaving the run unfinished", status)
	}
	if identity.ProcessGroup != processGroupID {
		return errors.New("supervisor: QEMU process group changed before descendant cleanup")
	}
	deadline := time.Now().Add(timeout)
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	for {
		adopted, err := snapshotLinuxAdoptedQEMUDescendants(identity)
		if err != nil {
			return fmt.Errorf("supervisor: snapshot adopted QEMU descendants: %w", err)
		}
		if err := recordLinuxDescendantIdentities(runDir, identity, adopted); err != nil {
			return fmt.Errorf("supervisor: persist adopted QEMU descendants: %w", err)
		}
		descendants, err := loadLinuxRecordedDescendants(runDir, identity)
		if err != nil {
			return fmt.Errorf("supervisor: load QEMU descendant record: %w", err)
		}
		liveMembers, liveDescendants, err := linuxProcessGroupAndDescendantsStatus(identity.ProcessGroup, descendants)
		if err != nil {
			return err
		}
		if len(liveMembers) == 0 && len(liveDescendants) == 0 {
			return nil
		}
		if !time.Now().Before(deadline) {
			return linuxProcessGroupAndDescendantsError(identity.ProcessGroup, liveMembers, liveDescendants)
		}
		<-ticker.C
	}
}

func recordLinuxDescendantSnapshot(runDir, qmpPath string) {
	identity, status, err := inspectQEMUProcessIdentity(runDir, qmpPath)
	if err != nil || status != qemuProcessActive {
		return
	}
	captured, err := snapshotLinuxProcessDescendantsForIdentity(identity)
	if err != nil {
		return
	}
	_ = recordLinuxDescendantIdentities(runDir, identity, captured)
}

func recordLinuxDescendantIdentities(runDir string, identity qemuProcessIdentity, captured []linuxProcessInstance) error {
	linuxDescendantRecordMu.Lock()
	defer linuxDescendantRecordMu.Unlock()
	prior, err := readLinuxDescendantRecord(runDir, identity)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	merged := mergeLinuxProcessInstances(prior, captured)
	if len(merged) > maxRecordedLinuxDescendants {
		return errors.New("supervisor: too many QEMU descendants to record")
	}
	if prior != nil && reflect.DeepEqual(prior, merged) {
		return nil
	}
	return writeLinuxDescendantRecord(runDir, identity, merged)
}

func writeLinuxDescendantRecord(runDir string, identity qemuProcessIdentity, descendants []linuxProcessInstance) error {
	if err := requirePrivateDirectory(runDir); err != nil {
		return err
	}
	if len(descendants) > maxRecordedLinuxDescendants {
		return errors.New("supervisor: too many QEMU descendants to record")
	}
	record := linuxDescendantRecord{
		Version: linuxDescendantRecordVersion, QEMUPID: identity.PID,
		QEMUStartTimeTicks: identity.StartTimeTicks, BootID: identity.BootID,
		QMPPath:     identity.QMPPath,
		Descendants: make([]recordedLinuxProcessInstance, 0, len(descendants)),
	}
	for _, descendant := range descendants {
		if descendant.pid <= 0 || descendant.startTimeTicks == 0 || descendant.pid == identity.PID {
			return errors.New("supervisor: invalid QEMU descendant identity")
		}
		record.Descendants = append(record.Descendants, recordedLinuxProcessInstance{
			PID: descendant.pid, StartTimeTicks: descendant.startTimeTicks,
		})
	}
	encoded, err := json.Marshal(record)
	if err != nil {
		return fmt.Errorf("encode QEMU descendant record: %w", err)
	}
	if len(encoded) > maxLinuxDescendantRecordSize {
		return errors.New("supervisor: QEMU descendant record exceeds its size limit")
	}
	return atomicWrite(filepath.Join(runDir, linuxDescendantRecordFilename), encoded)
}

func loadLinuxRecordedDescendants(runDir string, identity qemuProcessIdentity) ([]linuxProcessInstance, error) {
	instances, err := readLinuxDescendantRecord(runDir, identity)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	currentBootID, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return nil, fmt.Errorf("read Linux boot ID for descendant record: %w", err)
	}
	if strings.TrimSpace(string(currentBootID)) != identity.BootID {
		return nil, nil
	}
	return instances, nil
}

func readLinuxDescendantRecord(runDir string, identity qemuProcessIdentity) ([]linuxProcessInstance, error) {
	if err := requirePrivateDirectory(runDir); err != nil {
		return nil, err
	}
	path := filepath.Join(runDir, linuxDescendantRecordFilename)
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("supervisor: QEMU descendant record must be a private regular file")
	}
	if info.Size() < 0 || info.Size() > maxLinuxDescendantRecordSize {
		return nil, errors.New("supervisor: QEMU descendant record has an invalid size")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var record linuxDescendantRecord
	if err := decoder.Decode(&record); err != nil {
		return nil, fmt.Errorf("decode QEMU descendant record: %w", err)
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		if err == nil {
			return nil, errors.New("supervisor: QEMU descendant record contains trailing JSON")
		}
		return nil, fmt.Errorf("decode trailing QEMU descendant record data: %w", err)
	}
	if record.Version != linuxDescendantRecordVersion || record.QEMUPID != identity.PID ||
		record.QEMUStartTimeTicks != identity.StartTimeTicks || record.BootID != identity.BootID ||
		record.QMPPath != identity.QMPPath || record.Descendants == nil || len(record.Descendants) > maxRecordedLinuxDescendants {
		return nil, errors.New("supervisor: QEMU descendant record identity or schema is invalid")
	}
	instances := make([]linuxProcessInstance, 0, len(record.Descendants))
	seen := make(map[linuxProcessInstance]struct{}, len(record.Descendants))
	for _, descendant := range record.Descendants {
		instance := linuxProcessInstance{pid: descendant.PID, startTimeTicks: descendant.StartTimeTicks}
		if instance.pid <= 0 || instance.pid == identity.PID || instance.startTimeTicks == 0 {
			return nil, errors.New("supervisor: QEMU descendant record contains an invalid process identity")
		}
		if _, ok := seen[instance]; ok {
			return nil, errors.New("supervisor: QEMU descendant record contains a duplicate process identity")
		}
		seen[instance] = struct{}{}
		instances = append(instances, instance)
	}
	return mergeLinuxProcessInstances(nil, instances), nil
}
