package supervisor

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const journalVersion = 1
const maxJournalRecordBytes = 1 << 20
const maxReasonBytes = 64 << 10

// LifecycleState follows the run lifecycle in the MacEmu specification.
type LifecycleState string

const (
	StateCreated                LifecycleState = "CREATED"
	StatePreflight              LifecycleState = "PREFLIGHT"
	StatePreparing              LifecycleState = "PREPARING"
	StateBooting                LifecycleState = "BOOTING"
	StateOSReady                LifecycleState = "OS_READY"
	StateValidatingCapabilities LifecycleState = "VALIDATING_CAPABILITIES"
	StateValidationReady        LifecycleState = "VALIDATION_READY"
	StateJobRunning             LifecycleState = "JOB_RUNNING"
	StateCollecting             LifecycleState = "COLLECTING"
	StateStopping               LifecycleState = "STOPPING"
	StateFinished               LifecycleState = "FINISHED"
)

// RunOutcome is the final user-visible outcome. FINISHED is a lifecycle state,
// not a success result.
type RunOutcome string

const (
	OutcomePassed              RunOutcome = "PASSED"
	OutcomeFailed              RunOutcome = "FAILED"
	OutcomeBlocked             RunOutcome = "BLOCKED"
	OutcomeCancelled           RunOutcome = "CANCELLED"
	OutcomeTimedOut            RunOutcome = "TIMED_OUT"
	OutcomeResultUnknown       RunOutcome = "RESULT_UNKNOWN"
	OutcomeInfrastructureError RunOutcome = "INFRASTRUCTURE_ERROR"
	OutcomeHostInterrupted     RunOutcome = "HOST_INTERRUPTED"
)

// JournalRecord is one fsynced lifecycle event in events.jsonl.
type JournalRecord struct {
	Version         int                      `json:"version"`
	Sequence        uint64                   `json:"sequence"`
	RunID           string                   `json:"run_id"`
	State           LifecycleState           `json:"state"`
	OSReady         *OSReadyEvidence         `json:"os_ready,omitempty"`
	ValidationReady *NativeReadinessEvidence `json:"validation_ready,omitempty"`
	Outcome         RunOutcome               `json:"outcome,omitempty"`
	Reason          string                   `json:"reason,omitempty"`
	ObservedAt      time.Time                `json:"observed_at"`
	ElapsedNanos    int64                    `json:"elapsed_nanos"`
	ResultSHA256    string                   `json:"result_sha256,omitempty"`
}

// Journal serializes lifecycle transitions and durable finalization for one run.
type Journal struct {
	mu        sync.Mutex
	dir       string
	runID     string
	file      *os.File
	startedAt time.Time
	sequence  uint64
	state     LifecycleState
	closed    bool
	writeErr  error
}

// RecoveredRun reports the last valid lifecycle record and whether a terminal
// result file was atomically committed and matches the journal's hash.
type RecoveredRun struct {
	RunID           string
	State           LifecycleState
	OSReady         *OSReadyEvidence
	ValidationReady *NativeReadinessEvidence
	Outcome         RunOutcome
	Reason          string
	Sequence        uint64
	ElapsedNanos    int64
	Finalization    string
	Result          *FinalRunResult
}

// NewJournal creates an exclusive, private per-run directory and immediately
// fsyncs its CREATED record. Existing run IDs are never overwritten.
func NewJournal(root, runID string) (*Journal, error) {
	if !validRunID(runID) {
		return nil, fmt.Errorf("journal: invalid run ID %q", runID)
	}
	if root == "" {
		return nil, errors.New("journal: empty root directory")
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		return nil, fmt.Errorf("journal: create root: %w", err)
	}
	if err := requirePrivateDirectory(root); err != nil {
		return nil, fmt.Errorf("journal: %w", err)
	}
	dir := filepath.Join(root, runID)
	if err := os.Mkdir(dir, 0o700); err != nil {
		return nil, fmt.Errorf("journal: create run directory: %w", err)
	}
	if err := requirePrivateDirectory(dir); err != nil {
		return nil, fmt.Errorf("journal: %w", err)
	}
	if err := syncDirectory(root); err != nil {
		return nil, fmt.Errorf("journal: sync run-directory parent: %w", err)
	}
	path := filepath.Join(dir, "events.jsonl")
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("journal: create event log: %w", err)
	}
	now := time.Now()
	j := &Journal{dir: dir, runID: runID, file: file, startedAt: now}
	if err := j.appendLocked(JournalRecord{State: StateCreated, ObservedAt: now.UTC()}); err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("journal: write CREATED record: %w", err)
	}
	if err := syncDirectory(dir); err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("journal: sync initial event log: %w", err)
	}
	return j, nil
}

// State returns the most recently committed state.
func (j *Journal) State() LifecycleState {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.state
}

// RunDir returns the private directory created for this run.
func (j *Journal) RunDir() string { return j.dir }

// Transition appends and fsyncs one valid state transition before publishing it.
func (j *Journal) Transition(next LifecycleState, reason string) error {
	return j.transition(next, reason, nil, nil)
}

// TransitionWithOSReady durably appends the verified guest identity and I/O
// evidence with the BOOTING -> OS_READY transition. Generic Transition cannot
// create OS_READY because that would omit the required evidence.
func (j *Journal) TransitionWithOSReady(reason string, evidence OSReadyEvidence) error {
	return j.transition(StateOSReady, reason, &evidence, nil)
}

// TransitionWithValidationReady appends the fixed native profile evidence
// with the VALIDATING_CAPABILITIES -> VALIDATION_READY transition.
func (j *Journal) TransitionWithValidationReady(reason string, evidence NativeReadinessEvidence) error {
	return j.transition(StateValidationReady, reason, nil, &evidence)
}

func (j *Journal) transition(next LifecycleState, reason string, osEvidence *OSReadyEvidence, validationEvidence *NativeReadinessEvidence) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.closed {
		return errors.New("journal: closed")
	}
	if j.writeErr != nil {
		return j.writeErr
	}
	if len(reason) > maxReasonBytes {
		return fmt.Errorf("journal: reason exceeds %d bytes", maxReasonBytes)
	}
	if next == StateFinished {
		return errors.New("journal: use Finish to commit a terminal state")
	}
	if next == StateOSReady {
		if osEvidence == nil {
			return errors.New("journal: OS_READY requires verified guest evidence")
		}
		if err := osEvidence.Validate(); err != nil {
			return fmt.Errorf("journal: invalid OS_READY evidence: %w", err)
		}
	} else if osEvidence != nil {
		return errors.New("journal: OS_READY evidence is valid only for the OS_READY transition")
	}
	if next == StateValidationReady {
		if validationEvidence == nil {
			return errors.New("journal: VALIDATION_READY requires passing native readiness evidence")
		}
		if err := validationEvidence.ValidatePassed(); err != nil {
			return fmt.Errorf("journal: invalid VALIDATION_READY evidence: %w", err)
		}
	} else if validationEvidence != nil {
		return errors.New("journal: native readiness evidence is valid only for the VALIDATION_READY transition")
	}
	if !validTransition(j.state, next) {
		return fmt.Errorf("journal: invalid transition %s -> %s", j.state, next)
	}
	if err := j.appendLocked(JournalRecord{State: next, OSReady: osEvidence, ValidationReady: validationEvidence, Reason: reason, ObservedAt: time.Now().UTC()}); err != nil {
		return err
	}
	return nil
}

// Finish writes result.json by fsync-and-rename, then commits the terminal
// FINISHED record with the result digest. A crash between these steps is
// detectable as an uncommitted result.
func (j *Journal) Finish(outcome RunOutcome, reason string) error {
	return j.FinishWithEvidence(outcome, reason, RunResultEvidence{})
}

// FinishWithEvidence atomically persists the mandatory run-result schema and
// any job, guest, input, capability, timeout, or cleanup evidence supplied by
// run orchestration before committing the terminal journal record.
func (j *Journal) FinishWithEvidence(outcome RunOutcome, reason string, evidence RunResultEvidence) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.closed {
		return errors.New("journal: closed")
	}
	if j.writeErr != nil {
		return j.writeErr
	}
	if !validOutcome(outcome) {
		return fmt.Errorf("journal: invalid final outcome %q", outcome)
	}
	if len(reason) > maxReasonBytes {
		return fmt.Errorf("journal: reason exceeds %d bytes", maxReasonBytes)
	}
	if j.state == StatePreflight {
		if outcome != OutcomeBlocked {
			return errors.New("journal: PREFLIGHT can finish directly only with BLOCKED outcome")
		}
	} else if j.state != StateStopping {
		return fmt.Errorf("journal: cannot finish from %s", j.state)
	}

	now := time.Now().UTC()
	result, err := buildFinalRunResult(j.runID, j.startedAt, now, time.Since(j.startedAt), outcome, reason, j.state, evidence)
	if err != nil {
		return fmt.Errorf("journal: build final result: %w", err)
	}
	encoded, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		return fmt.Errorf("journal: encode final result: %w", err)
	}
	encoded = append(encoded, '\n')
	if len(encoded) > maxFinalRunResultBytes {
		return fmt.Errorf("journal: final result exceeds %d bytes", maxFinalRunResultBytes)
	}
	if err := atomicWrite(filepath.Join(j.dir, "result.json"), encoded); err != nil {
		return fmt.Errorf("journal: atomically write final result: %w", err)
	}
	digest := sha256.Sum256(encoded)
	if err := j.appendLocked(JournalRecord{
		State:        StateFinished,
		Outcome:      outcome,
		Reason:       reason,
		ObservedAt:   now.UTC(),
		ResultSHA256: hex.EncodeToString(digest[:]),
	}); err != nil {
		return fmt.Errorf("journal: commit FINISHED record: %w", err)
	}
	return nil
}

// Close flushes the event log and releases the run journal.
func (j *Journal) Close() error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.closed {
		return nil
	}
	j.closed = true
	var closeErr error
	if j.writeErr != nil {
		closeErr = j.writeErr
	}
	if err := j.file.Sync(); err != nil {
		closeErr = errors.Join(closeErr, err)
	}
	if err := j.file.Close(); err != nil {
		closeErr = errors.Join(closeErr, err)
	}
	return closeErr
}

func (j *Journal) appendLocked(record JournalRecord) error {
	if j.writeErr != nil {
		return j.writeErr
	}
	record.Version = journalVersion
	record.Sequence = j.sequence + 1
	record.RunID = j.runID
	if record.ObservedAt.IsZero() {
		record.ObservedAt = time.Now().UTC()
	}
	record.ElapsedNanos = time.Since(j.startedAt).Nanoseconds()
	encoded, err := json.Marshal(record)
	if err != nil {
		j.writeErr = err
		return err
	}
	if len(encoded)+1 > maxJournalRecordBytes {
		j.writeErr = fmt.Errorf("journal: record exceeds %d bytes", maxJournalRecordBytes)
		return j.writeErr
	}
	encoded = append(encoded, '\n')
	n, err := j.file.Write(encoded)
	if err == nil && n != len(encoded) {
		err = io.ErrShortWrite
	}
	if err == nil {
		err = j.file.Sync()
	}
	if err != nil {
		j.writeErr = fmt.Errorf("journal: durable append failed at sequence %d: %w", record.Sequence, err)
		return j.writeErr
	}
	j.sequence, j.state = record.Sequence, record.State
	return nil
}

// ReadJournal validates a complete event log and checks terminal-result
// integrity. It does not adopt or restart a QEMU process.
func ReadJournal(root, runID string) (RecoveredRun, error) {
	if !validRunID(runID) {
		return RecoveredRun{}, fmt.Errorf("journal: invalid run ID %q", runID)
	}
	if root == "" {
		return RecoveredRun{}, errors.New("journal: empty root directory")
	}
	if err := requirePrivateDirectory(root); err != nil {
		return RecoveredRun{}, fmt.Errorf("journal: %w", err)
	}
	dir := filepath.Join(root, runID)
	if err := requirePrivateDirectory(dir); err != nil {
		return RecoveredRun{}, fmt.Errorf("journal: %w", err)
	}
	path := filepath.Join(dir, "events.jsonl")
	fileInfo, err := os.Lstat(path)
	if err != nil {
		return RecoveredRun{}, fmt.Errorf("journal: inspect event log: %w", err)
	}
	if !fileInfo.Mode().IsRegular() || fileInfo.Mode()&os.ModeSymlink != 0 {
		return RecoveredRun{}, errors.New("journal: event log must be a regular non-symlink file")
	}
	file, err := os.Open(path)
	if err != nil {
		return RecoveredRun{}, fmt.Errorf("journal: open event log: %w", err)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return RecoveredRun{}, err
	}
	if info.Mode().Perm()&0o077 != 0 {
		return RecoveredRun{}, fmt.Errorf("journal: event log must be private (mode 0600 or stricter), got %s", info.Mode())
	}
	if info.Size() == 0 {
		return RecoveredRun{}, errors.New("journal: empty event log")
	}
	var lastByte [1]byte
	if _, err := file.ReadAt(lastByte[:], info.Size()-1); err != nil {
		return RecoveredRun{}, fmt.Errorf("journal: inspect event-log tail: %w", err)
	}
	if lastByte[0] != '\n' {
		return RecoveredRun{}, errors.New("journal: incomplete final record (missing newline)")
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return RecoveredRun{}, err
	}
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 4096), maxJournalRecordBytes)
	var previous JournalRecord
	var snapshot RecoveredRun
	var lastOSReady *OSReadyEvidence
	var lastValidationReady *NativeReadinessEvidence
	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) == 0 {
			return RecoveredRun{}, errors.New("journal: empty record")
		}
		var record JournalRecord
		if err := json.Unmarshal(line, &record); err != nil {
			return RecoveredRun{}, fmt.Errorf("journal: decode record: %w", err)
		}
		if err := validateRecord(record, previous, runID); err != nil {
			return RecoveredRun{}, err
		}
		if record.ValidationReady != nil {
			if err := verifyNativeReadinessArtifact(filepath.Dir(filepath.Dir(dir)), *record.ValidationReady); err != nil {
				return RecoveredRun{}, fmt.Errorf("journal: verify VALIDATION_READY executable: %w", err)
			}
		}
		previous = record
		if record.OSReady != nil {
			lastOSReady = cloneOSReadyEvidence(record.OSReady)
		}
		if record.ValidationReady != nil {
			lastValidationReady = cloneNativeReadinessEvidence(record.ValidationReady)
		}
		snapshot = RecoveredRun{
			RunID:           record.RunID,
			State:           record.State,
			OSReady:         cloneOSReadyEvidence(lastOSReady),
			ValidationReady: cloneNativeReadinessEvidence(lastValidationReady),
			Outcome:         record.Outcome,
			Reason:          record.Reason,
			Sequence:        record.Sequence,
			ElapsedNanos:    record.ElapsedNanos,
			Finalization:    "in_progress",
		}
	}
	if err := scanner.Err(); err != nil {
		return RecoveredRun{}, fmt.Errorf("journal: read event log: %w", err)
	}
	return validateResultFile(dir, previous, snapshot)
}

func validateRecord(record, previous JournalRecord, runID string) error {
	if record.Version != journalVersion || record.RunID != runID || record.Sequence == 0 {
		return errors.New("journal: invalid version, run ID, or sequence")
	}
	if record.ObservedAt.IsZero() || record.ElapsedNanos < 0 || len(record.Reason) > maxReasonBytes {
		return errors.New("journal: invalid elapsed duration or oversized reason")
	}
	if record.State == StateOSReady {
		if record.OSReady == nil {
			return errors.New("journal: OS_READY record is missing its authenticated guest evidence")
		}
		if err := record.OSReady.Validate(); err != nil {
			return fmt.Errorf("journal: invalid recorded OS_READY evidence: %w", err)
		}
	} else if record.OSReady != nil {
		return errors.New("journal: guest readiness evidence is attached to a non-OS_READY record")
	}
	if record.State == StateValidationReady {
		if record.ValidationReady == nil {
			return errors.New("journal: VALIDATION_READY record is missing passing native readiness evidence")
		}
		if err := record.ValidationReady.ValidatePassed(); err != nil {
			return fmt.Errorf("journal: invalid recorded VALIDATION_READY evidence: %w", err)
		}
	} else if record.ValidationReady != nil {
		return errors.New("journal: native readiness evidence is attached to a non-VALIDATION_READY record")
	}
	if previous.Sequence == 0 {
		if record.Sequence != 1 || record.State != StateCreated || record.Outcome != "" || record.ResultSHA256 != "" {
			return errors.New("journal: first record must be CREATED at sequence 1")
		}
		return nil
	}
	if record.Sequence != previous.Sequence+1 || record.ElapsedNanos < previous.ElapsedNanos {
		return errors.New("journal: noncontiguous sequence or decreasing monotonic elapsed time")
	}
	if previous.State == StateFinished || !validTransition(previous.State, record.State) {
		return fmt.Errorf("journal: invalid recorded transition %s -> %s", previous.State, record.State)
	}
	if record.State == StateFinished {
		if !validOutcome(record.Outcome) || record.ResultSHA256 == "" {
			return errors.New("journal: FINISHED record requires an outcome and result digest")
		}
		if previous.State == StatePreflight && record.Outcome != OutcomeBlocked {
			return errors.New("journal: direct PREFLIGHT finalization requires BLOCKED outcome")
		}
		if previous.State != StatePreflight && previous.State != StateStopping {
			return fmt.Errorf("journal: cannot finish from %s", previous.State)
		}
	} else if record.Outcome != "" || record.ResultSHA256 != "" {
		return errors.New("journal: outcome and result digest are only valid on FINISHED")
	}
	return nil
}

func validateResultFile(dir string, terminal JournalRecord, snapshot RecoveredRun) (RecoveredRun, error) {
	path := filepath.Join(dir, "result.json")
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) && terminal.State == StateFinished {
			snapshot.Finalization = "incomplete_missing_result"
			return snapshot, nil
		}
		if errors.Is(err, os.ErrNotExist) {
			snapshot.Finalization = "in_progress"
			return snapshot, nil
		}
		return RecoveredRun{}, fmt.Errorf("journal: read final result: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o077 != 0 {
		snapshot.Finalization = "invalid_result_file"
		return snapshot, nil
	}
	if info.Size() > maxFinalRunResultBytes {
		snapshot.Finalization = "invalid_result_file"
		return snapshot, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return RecoveredRun{}, fmt.Errorf("journal: read final result: %w", err)
	}
	if terminal.State != StateFinished {
		snapshot.Finalization = "uncommitted_result"
		return snapshot, nil
	}
	digest := sha256.Sum256(data)
	if hex.EncodeToString(digest[:]) != terminal.ResultSHA256 {
		snapshot.Finalization = "result_hash_mismatch"
		return snapshot, nil
	}
	var result FinalRunResult
	if err := json.Unmarshal(data, &result); err != nil {
		snapshot.Finalization = "invalid_result"
		return snapshot, nil
	}
	if result.Version != journalVersion || result.RunID != terminal.RunID || result.Outcome != terminal.Outcome ||
		result.TerminationReason != terminal.Reason || !result.CompletedAt.Equal(terminal.ObservedAt) ||
		result.ElapsedNanos < 0 || result.ElapsedNanos > terminal.ElapsedNanos {
		snapshot.Finalization = "result_identity_mismatch"
		return snapshot, nil
	}
	if result.SchemaVersion != 0 {
		if err := validateFinalRunResult(result); err != nil {
			snapshot.Finalization = "invalid_result"
			return snapshot, nil
		}
		if result.NativeReadiness != nil && result.NativeReadiness.ExecutableArtifact != "" {
			if err := verifyNativeReadinessArtifact(filepath.Dir(filepath.Dir(dir)), *result.NativeReadiness); err != nil {
				snapshot.Finalization = "invalid_result"
				return snapshot, nil
			}
		}
	}
	snapshot.Finalization = "complete"
	snapshot.Result = &result
	return snapshot, nil
}

func validTransition(from, to LifecycleState) bool {
	if to == StateFinished && (from == StateStopping || from == StatePreflight) {
		return true
	}
	if to == StateCollecting || to == StateStopping {
		switch from {
		case StateCreated, StatePreflight, StatePreparing, StateBooting, StateOSReady,
			StateValidatingCapabilities, StateValidationReady, StateJobRunning:
			return true
		}
	}
	switch from {
	case StateCreated:
		return to == StatePreflight
	case StatePreflight:
		return to == StatePreparing
	case StatePreparing:
		return to == StateBooting
	case StateBooting:
		return to == StateOSReady
	case StateOSReady:
		return to == StateValidatingCapabilities
	case StateValidatingCapabilities:
		return to == StateValidationReady
	case StateValidationReady:
		return to == StateJobRunning
	case StateJobRunning:
		return to == StateCollecting
	case StateCollecting:
		return to == StateStopping
	}
	return false
}

func validOutcome(outcome RunOutcome) bool {
	switch outcome {
	case OutcomePassed, OutcomeFailed, OutcomeBlocked, OutcomeCancelled, OutcomeTimedOut,
		OutcomeResultUnknown, OutcomeInfrastructureError, OutcomeHostInterrupted:
		return true
	default:
		return false
	}
}

func validRunID(runID string) bool {
	if runID == "" || len(runID) > 128 {
		return false
	}
	for _, char := range runID {
		if (char >= 'a' && char <= 'z') || (char >= 'A' && char <= 'Z') ||
			(char >= '0' && char <= '9') || char == '-' || char == '_' {
			continue
		}
		return false
	}
	return true
}

func atomicWrite(path string, data []byte) error {
	dir := filepath.Dir(path)
	temp, err := os.CreateTemp(dir, ".result-*.tmp")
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
	return syncDirectory(dir)
}

func syncDirectory(path string) error {
	directory, err := os.Open(path)
	if err != nil {
		return err
	}
	defer directory.Close()
	return directory.Sync()
}
