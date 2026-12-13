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
	"strings"
	"sync"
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

func startLinuxDescendantRecorder(runDir, qmpPath string, done <-chan struct{}) {
	if done == nil {
		return
	}
	identity, status, err := inspectQEMUProcessIdentity(runDir, qmpPath)
	if err != nil || status != qemuProcessActive {
		return
	}
	go func() {
		capture := func() {
			captured, err := snapshotLinuxProcessDescendantsForIdentity(identity)
			if err != nil {
				return
			}
			_ = recordLinuxDescendantIdentities(runDir, identity, captured)
		}

		capture()
		ticker := time.NewTicker(250 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-ticker.C:
				capture()
			}
		}
	}()
}

func startQEMUDescendantRecorder(runDir, qmpPath string, done <-chan struct{}) {
	startLinuxDescendantRecorder(runDir, qmpPath, done)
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
