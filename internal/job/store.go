package job

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	JobRecordSchemaVersion = 1
	maxJobRecordBytes      = 2 << 20
	maxJobResultBytes      = 1 << 20
	maxUnknownReasonBytes  = 2048
)

var (
	ErrRequestConflict   = errors.New("job store: request ID already has a different specification")
	ErrRunAlreadyHasJob  = errors.New("job store: run already has a user job")
	ErrJobNotFound       = errors.New("job store: job not found")
	ErrJobAlreadyStarted = errors.New("job store: job dispatch already started")
	ErrJobStateConflict  = errors.New("job store: invalid state transition")
	ErrJobNonceMismatch  = errors.New("job store: job acknowledgment nonce mismatch")
	ErrJobStoreClosed    = errors.New("job store: store is closed")
	ErrJobStoreFaulted   = errors.New("job store: persistence failed; store is unavailable")
	ErrJobStoreInUse     = errors.New("job store: another supervisor owns this run's job store")
)

// State describes the durable submission and guest-runner acknowledgment state.
type State string

const (
	StateAccepted      State = "accepted"
	StateDispatching   State = "dispatching"
	StateRunning       State = "running"
	StateCompleted     State = "completed"
	StateResultUnknown State = "result_unknown"
)

// Record is the private durable record for the single user job allowed in a run.
type Record struct {
	SchemaVersion    int             `json:"schema_version"`
	RunID            string          `json:"run_id"`
	JobID            string          `json:"job_id"`
	RequestID        string          `json:"request_id"`
	SpecDigest       string          `json:"spec_digest"`
	SpecJSON         json.RawMessage `json:"spec_json"`
	Nonce            string          `json:"nonce"`
	State            State           `json:"state"`
	AcceptedAt       string          `json:"accepted_at"`
	DispatchIntentAt string          `json:"dispatch_intent_at,omitempty"`
	AcknowledgedAt   string          `json:"acknowledged_at,omitempty"`
	FinishedAt       string          `json:"finished_at,omitempty"`
	UnknownReason    string          `json:"unknown_reason,omitempty"`
	Result           json.RawMessage `json:"result,omitempty"`
	ResultSHA256     string          `json:"result_sha256,omitempty"`
}

// Submission identifies whether Accept returned a newly-created record or an idempotent replay.
type Submission struct {
	Record   Record
	Existing bool
}

// DispatchTicket contains the identity that a guest runner must acknowledge before execution.
type DispatchTicket struct {
	RunID      string
	JobID      string
	RequestID  string
	SpecDigest string
	Nonce      string
	SpecJSON   json.RawMessage
}

// Store serializes one job record for one private run directory.
type Store struct {
	mu     sync.Mutex
	runDir string
	runID  string
	root   *os.Root
	lock   *os.File
	record *Record
	fault  error
	closed bool
}

// OpenStore loads the durable one-job record or opens an empty per-run job slot.
func OpenStore(runDir, runID string) (*Store, error) {
	if !validIdentifier(runID, 128) {
		return nil, errors.New("job store: run ID is not a bounded path-safe identifier")
	}
	root, err := openPrivateDirectory(runDir)
	if err != nil {
		return nil, fmt.Errorf("job store: open private run directory: %w", err)
	}
	lockInfo, err := root.Lstat("job.lock")
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		_ = root.Close()
		return nil, fmt.Errorf("job store: stat lock file: %w", err)
	}
	if err == nil && (lockInfo.Mode()&os.ModeSymlink != 0 || !lockInfo.Mode().IsRegular() || lockInfo.Mode().Perm() != 0o600) {
		_ = root.Close()
		return nil, errors.New("job store: lock file must be a mode-0600 regular file")
	}
	lockFile, err := root.OpenFile("job.lock", os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		_ = root.Close()
		return nil, fmt.Errorf("job store: open lock file: %w", err)
	}
	if err := lockFile.Chmod(0o600); err != nil {
		_ = lockFile.Close()
		_ = root.Close()
		return nil, fmt.Errorf("job store: set lock permissions: %w", err)
	}
	if err := syscall.Flock(int(lockFile.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = lockFile.Close()
		_ = root.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return nil, ErrJobStoreInUse
		}
		return nil, fmt.Errorf("job store: acquire supervisor lock: %w", err)
	}
	store := &Store{runDir: runDir, runID: runID, root: root, lock: lockFile}
	info, err := root.Lstat("job.json")
	if errors.Is(err, fs.ErrNotExist) {
		return store, nil
	}
	if err != nil {
		_ = syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN)
		_ = lockFile.Close()
		_ = root.Close()
		return nil, fmt.Errorf("job store: stat durable record: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 || info.Size() <= 0 || info.Size() > maxJobRecordBytes {
		_ = syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN)
		_ = lockFile.Close()
		_ = root.Close()
		return nil, errors.New("job store: durable record must be a bounded mode-0600 regular file")
	}
	recordFile, err := root.Open("job.json")
	if err != nil {
		_ = syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN)
		_ = lockFile.Close()
		_ = root.Close()
		return nil, fmt.Errorf("job store: open durable record: %w", err)
	}
	openedInfo, statErr := recordFile.Stat()
	if statErr != nil || !openedInfo.Mode().IsRegular() || openedInfo.Mode().Perm() != 0o600 || !os.SameFile(info, openedInfo) {
		_ = recordFile.Close()
		_ = syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN)
		_ = lockFile.Close()
		_ = root.Close()
		if statErr != nil {
			return nil, fmt.Errorf("job store: stat opened durable record: %w", statErr)
		}
		return nil, errors.New("job store: durable record changed while opening")
	}
	data, readErr := io.ReadAll(io.LimitReader(recordFile, maxJobRecordBytes+1))
	closeErr := recordFile.Close()
	if readErr != nil || closeErr != nil {
		_ = syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN)
		_ = lockFile.Close()
		_ = root.Close()
		return nil, fmt.Errorf("job store: read durable record: %w", errors.Join(readErr, closeErr))
	}
	if len(data) > maxJobRecordBytes {
		_ = syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN)
		_ = lockFile.Close()
		_ = root.Close()
		return nil, errors.New("job store: durable record exceeds size limit")
	}
	record, err := decodeRecord(data)
	if err != nil {
		_ = syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN)
		_ = lockFile.Close()
		_ = root.Close()
		return nil, err
	}
	if record.RunID != runID {
		_ = syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN)
		_ = lockFile.Close()
		_ = root.Close()
		return nil, errors.New("job store: durable record belongs to another run")
	}
	store.record = &record
	return store, nil
}

// Accept persists a validated job before any dispatch. Repeated submissions with the same
// request ID and canonical digest return the original job identity and state.
func (s *Store) Accept(spec Spec, policy Policy) (Submission, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.availableLocked(); err != nil {
		return Submission{}, err
	}
	if err := spec.Validate(policy); err != nil {
		return Submission{}, err
	}
	identity, err := spec.CanonicalIdentity()
	if err != nil {
		return Submission{}, err
	}
	if s.record != nil {
		if s.record.RequestID != spec.RequestID {
			return Submission{}, ErrRunAlreadyHasJob
		}
		if s.record.SpecDigest != identity.Digest {
			return Submission{}, ErrRequestConflict
		}
		return Submission{Record: cloneRecord(*s.record), Existing: true}, nil
	}
	jobID, err := randomHexID("job-", 16)
	if err != nil {
		return Submission{}, err
	}
	nonce, err := randomHexID("", 32)
	if err != nil {
		return Submission{}, err
	}
	record := Record{
		SchemaVersion: JobRecordSchemaVersion,
		RunID:         s.runID,
		JobID:         jobID,
		RequestID:     spec.RequestID,
		SpecDigest:    identity.Digest,
		SpecJSON:      bytes.Clone(identity.JSON),
		Nonce:         nonce,
		State:         StateAccepted,
		AcceptedAt:    time.Now().UTC().Format(time.RFC3339Nano),
	}
	if err := s.commitLocked(record); err != nil {
		return Submission{}, err
	}
	return Submission{Record: cloneRecord(record)}, nil
}

// BeginDispatch durably records the start intent before returning a guest dispatch ticket.
func (s *Store) BeginDispatch(jobID string) (DispatchTicket, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.availableLocked(); err != nil {
		return DispatchTicket{}, err
	}
	if s.record == nil || s.record.JobID != jobID {
		return DispatchTicket{}, ErrJobNotFound
	}
	if s.record.State != StateAccepted {
		return DispatchTicket{}, ErrJobAlreadyStarted
	}
	record := cloneRecord(*s.record)
	record.State = StateDispatching
	record.DispatchIntentAt = time.Now().UTC().Format(time.RFC3339Nano)
	if err := s.commitLocked(record); err != nil {
		return DispatchTicket{}, err
	}
	return DispatchTicket{
		RunID: record.RunID, JobID: record.JobID, RequestID: record.RequestID,
		SpecDigest: record.SpecDigest, Nonce: record.Nonce, SpecJSON: bytes.Clone(record.SpecJSON),
	}, nil
}

// Acknowledge records the guest runner's matching job identity and nonce.
func (s *Store) Acknowledge(jobID, nonce string) (Record, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.availableLocked(); err != nil {
		return Record{}, err
	}
	if s.record == nil || s.record.JobID != jobID {
		return Record{}, ErrJobNotFound
	}
	if s.record.Nonce != nonce {
		return Record{}, ErrJobNonceMismatch
	}
	if s.record.State == StateRunning {
		return cloneRecord(*s.record), nil
	}
	if s.record.State != StateDispatching && s.record.State != StateResultUnknown {
		return Record{}, ErrJobStateConflict
	}
	record := cloneRecord(*s.record)
	record.State = StateRunning
	record.AcknowledgedAt = time.Now().UTC().Format(time.RFC3339Nano)
	record.FinishedAt = ""
	record.UnknownReason = ""
	record.Result = nil
	record.ResultSHA256 = ""
	if err := s.commitLocked(record); err != nil {
		return Record{}, err
	}
	return cloneRecord(record), nil
}

// Complete persists one bounded JSON result. Matching retries are idempotent.
func (s *Store) Complete(jobID, nonce string, resultJSON []byte) (Record, error) {
	canonical, err := canonicalJSONObject(resultJSON, maxJobResultBytes)
	if err != nil {
		return Record{}, fmt.Errorf("job store: invalid result: %w", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.availableLocked(); err != nil {
		return Record{}, err
	}
	if s.record == nil || s.record.JobID != jobID {
		return Record{}, ErrJobNotFound
	}
	if s.record.Nonce != nonce {
		return Record{}, ErrJobNonceMismatch
	}
	if s.record.State == StateCompleted {
		if bytes.Equal(s.record.Result, canonical) {
			return cloneRecord(*s.record), nil
		}
		return Record{}, ErrRequestConflict
	}
	if s.record.State != StateDispatching && s.record.State != StateRunning && s.record.State != StateResultUnknown {
		return Record{}, ErrJobStateConflict
	}
	record := cloneRecord(*s.record)
	record.State = StateCompleted
	record.FinishedAt = time.Now().UTC().Format(time.RFC3339Nano)
	record.UnknownReason = ""
	record.Result = canonical
	digest := sha256.Sum256(canonical)
	record.ResultSHA256 = "sha256:" + hex.EncodeToString(digest[:])
	if err := s.commitLocked(record); err != nil {
		return Record{}, err
	}
	return cloneRecord(record), nil
}

// MarkUnknown records that a started job's completion cannot currently be established.
func (s *Store) MarkUnknown(jobID, nonce, reason string) (Record, error) {
	return s.MarkUnknownWithResult(jobID, nonce, reason, nil)
}

// MarkUnknownWithResult durably records uncertain completion and its versioned job result
// when available. A later matching acknowledgment or completion can still reconcile it.
func (s *Store) MarkUnknownWithResult(jobID, nonce, reason string, resultJSON []byte) (Record, error) {
	if reason == "" || len(reason) > maxUnknownReasonBytes || strings.ContainsRune(reason, '\x00') {
		return Record{}, errors.New("job store: unknown-result reason must be bounded, non-empty, and contain no NUL")
	}
	var canonical json.RawMessage
	if len(resultJSON) != 0 {
		var err error
		canonical, err = canonicalJSONObject(resultJSON, maxJobResultBytes)
		if err != nil {
			return Record{}, fmt.Errorf("job store: invalid unknown-result document: %w", err)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.availableLocked(); err != nil {
		return Record{}, err
	}
	if s.record == nil || s.record.JobID != jobID {
		return Record{}, ErrJobNotFound
	}
	if s.record.Nonce != nonce {
		return Record{}, ErrJobNonceMismatch
	}
	if s.record.State == StateResultUnknown {
		if s.record.UnknownReason != reason {
			return Record{}, ErrJobStateConflict
		}
		if bytes.Equal(s.record.Result, canonical) || len(canonical) == 0 {
			return cloneRecord(*s.record), nil
		}
		// Upgrade a legacy reason-only record with its first structured unknown result.
		if len(s.record.Result) != 0 {
			return Record{}, ErrRequestConflict
		}
	}
	if s.record.State != StateDispatching && s.record.State != StateRunning && s.record.State != StateResultUnknown {
		return Record{}, ErrJobStateConflict
	}
	record := cloneRecord(*s.record)
	record.State = StateResultUnknown
	record.FinishedAt = time.Now().UTC().Format(time.RFC3339Nano)
	record.UnknownReason = reason
	record.Result = canonical
	record.ResultSHA256 = ""
	if len(canonical) != 0 {
		digest := sha256.Sum256(canonical)
		record.ResultSHA256 = "sha256:" + hex.EncodeToString(digest[:])
	}
	if err := s.commitLocked(record); err != nil {
		return Record{}, err
	}
	return cloneRecord(record), nil
}

// Get returns the current durable job state without exposing mutable record storage.
func (s *Store) Get() (Record, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.availableLocked(); err != nil {
		return Record{}, false, err
	}
	if s.record == nil {
		return Record{}, false, nil
	}
	return cloneRecord(*s.record), true, nil
}

// Close releases the rooted directory handle. A closed store cannot dispatch or mutate jobs.
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	unlockErr := syscall.Flock(int(s.lock.Fd()), syscall.LOCK_UN)
	lockCloseErr := s.lock.Close()
	rootCloseErr := s.root.Close()
	return errors.Join(unlockErr, lockCloseErr, rootCloseErr)
}

func (s *Store) commitLocked(record Record) error {
	if err := s.persistLocked(record); err != nil {
		s.fault = err
		return err
	}
	s.record = &record
	return nil
}

func (s *Store) persistLocked(record Record) error {
	data, err := json.Marshal(record)
	if err != nil {
		return fmt.Errorf("job store: encode record: %w", err)
	}
	if len(data) > maxJobRecordBytes {
		return fmt.Errorf("job store: record exceeds %d bytes", maxJobRecordBytes)
	}
	tempSuffix, err := randomHexID("", 8)
	if err != nil {
		return err
	}
	tempName := ".job-record-" + tempSuffix + ".tmp"
	file, err := s.root.OpenFile(tempName, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("job store: create temporary record: %w", err)
	}
	writeErr := file.Chmod(0o600)
	if writeErr == nil {
		writeErr = writeAll(file, data)
	}
	if writeErr == nil {
		writeErr = file.Sync()
	}
	closeErr := file.Close()
	if writeErr != nil || closeErr != nil {
		_ = s.root.Remove(tempName)
		return fmt.Errorf("job store: write temporary record: %w", errors.Join(writeErr, closeErr))
	}
	if err := s.root.Rename(tempName, "job.json"); err != nil {
		_ = s.root.Remove(tempName)
		return fmt.Errorf("job store: atomically publish record: %w", err)
	}
	directory, err := os.Open(s.runDir)
	if err != nil {
		return fmt.Errorf("job store: open run directory for sync: %w", err)
	}
	syncErr := directory.Sync()
	closeErr = directory.Close()
	if syncErr != nil || closeErr != nil {
		return fmt.Errorf("job store: sync run directory: %w", errors.Join(syncErr, closeErr))
	}
	return nil
}

func (s *Store) availableLocked() error {
	if s.closed {
		return ErrJobStoreClosed
	}
	if s.fault != nil {
		return fmt.Errorf("%w: %v", ErrJobStoreFaulted, s.fault)
	}
	return nil
}

func decodeRecord(data []byte) (Record, error) {
	if len(data) == 0 || len(data) > maxJobRecordBytes {
		return Record{}, errors.New("job store: durable record is empty or oversized")
	}
	if err := rejectDuplicateKeys(data); err != nil {
		return Record{}, fmt.Errorf("job store: %w", err)
	}
	var record Record
	if err := decodeStrictObject(data, &record,
		"schema_version", "run_id", "job_id", "request_id", "spec_digest", "spec_json", "nonce", "state", "accepted_at"); err != nil {
		return Record{}, fmt.Errorf("job store: decode record: %w", err)
	}
	if err := validateRecord(record); err != nil {
		return Record{}, err
	}
	return record, nil
}

func validateRecord(record Record) error {
	if record.SchemaVersion != JobRecordSchemaVersion || !validIdentifier(record.RunID, 128) ||
		!validIdentifier(record.JobID, 128) || !validIdentifier(record.RequestID, maxRequestIDBytes) {
		return errors.New("job store: record has invalid version or identifiers")
	}
	if len(record.SpecDigest) != len("sha256:")+64 || !strings.HasPrefix(record.SpecDigest, "sha256:") {
		return errors.New("job store: record specification digest is invalid")
	}
	if _, err := hex.DecodeString(strings.TrimPrefix(record.SpecDigest, "sha256:")); err != nil {
		return errors.New("job store: record specification digest is invalid")
	}
	if len(record.Nonce) != 64 {
		return errors.New("job store: record nonce is invalid")
	}
	if nonce, err := hex.DecodeString(record.Nonce); err != nil || len(nonce) != 32 {
		return errors.New("job store: record nonce is invalid")
	}
	if !validRecordTime(record.AcceptedAt) {
		return errors.New("job store: record accepted_at timestamp is invalid")
	}
	spec, err := Decode(record.SpecJSON)
	if err != nil {
		return fmt.Errorf("job store: stored specification is invalid: %w", err)
	}
	if spec.RequestID != record.RequestID {
		return errors.New("job store: record request ID does not match stored specification")
	}
	identity, err := spec.CanonicalIdentity()
	if err != nil || identity.Digest != record.SpecDigest || !bytes.Equal(identity.JSON, record.SpecJSON) {
		return errors.New("job store: stored specification digest or canonical encoding mismatch")
	}
	switch record.State {
	case StateAccepted:
		if record.DispatchIntentAt != "" || record.AcknowledgedAt != "" || record.FinishedAt != "" || record.UnknownReason != "" || len(record.Result) != 0 || record.ResultSHA256 != "" {
			return errors.New("job store: accepted record contains later-state fields")
		}
	case StateDispatching:
		if !validRecordTime(record.DispatchIntentAt) || record.AcknowledgedAt != "" || record.FinishedAt != "" || record.UnknownReason != "" || len(record.Result) != 0 || record.ResultSHA256 != "" {
			return errors.New("job store: dispatching record has inconsistent fields")
		}
	case StateRunning:
		if !validRecordTime(record.DispatchIntentAt) || !validRecordTime(record.AcknowledgedAt) || record.FinishedAt != "" || record.UnknownReason != "" || len(record.Result) != 0 || record.ResultSHA256 != "" {
			return errors.New("job store: running record has inconsistent fields")
		}
	case StateCompleted:
		if !validRecordTime(record.DispatchIntentAt) || !validRecordTime(record.FinishedAt) ||
			(record.AcknowledgedAt != "" && !validRecordTime(record.AcknowledgedAt)) || record.UnknownReason != "" {
			return errors.New("job store: completed record has inconsistent fields")
		}
		canonical, err := canonicalJSONObject(record.Result, maxJobResultBytes)
		if err != nil || !bytes.Equal(canonical, record.Result) {
			return errors.New("job store: completed record result is invalid or non-canonical")
		}
		digest := sha256.Sum256(canonical)
		if record.ResultSHA256 != "sha256:"+hex.EncodeToString(digest[:]) {
			return errors.New("job store: completed result digest mismatch")
		}
	case StateResultUnknown:
		if !validRecordTime(record.DispatchIntentAt) || !validRecordTime(record.FinishedAt) ||
			(record.AcknowledgedAt != "" && !validRecordTime(record.AcknowledgedAt)) || record.UnknownReason == "" ||
			len(record.UnknownReason) > maxUnknownReasonBytes || strings.ContainsRune(record.UnknownReason, '\x00') {
			return errors.New("job store: unknown-result record has inconsistent fields")
		}
		if len(record.Result) == 0 {
			if record.ResultSHA256 != "" {
				return errors.New("job store: unknown-result record has a digest without a result")
			}
		} else {
			canonical, err := canonicalJSONObject(record.Result, maxJobResultBytes)
			if err != nil || !bytes.Equal(canonical, record.Result) {
				return errors.New("job store: unknown-result document is invalid or non-canonical")
			}
			digest := sha256.Sum256(canonical)
			if record.ResultSHA256 != "sha256:"+hex.EncodeToString(digest[:]) {
				return errors.New("job store: unknown-result document digest mismatch")
			}
		}
	default:
		return errors.New("job store: record has unknown state")
	}
	return nil
}

func canonicalJSONObject(data []byte, limit int) (json.RawMessage, error) {
	if len(data) == 0 || len(data) > limit {
		return nil, fmt.Errorf("result must be between 1 and %d bytes", limit)
	}
	if err := rejectDuplicateKeys(data); err != nil {
		return nil, err
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, errors.New("result must be a JSON object")
	}
	decoder := json.NewDecoder(bytes.NewReader(trimmed))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return nil, err
	}
	var trailing any
	if !errors.Is(decoder.Decode(&trailing), io.EOF) {
		return nil, errors.New("result has trailing JSON data")
	}
	canonical, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	return canonical, nil
}

func validRecordTime(value string) bool {
	if value == "" {
		return false
	}
	_, err := time.Parse(time.RFC3339Nano, value)
	return err == nil
}

func cloneRecord(record Record) Record {
	record.SpecJSON = bytes.Clone(record.SpecJSON)
	record.Result = bytes.Clone(record.Result)
	return record
}

func randomHexID(prefix string, byteCount int) (string, error) {
	data := make([]byte, byteCount)
	if _, err := rand.Read(data); err != nil {
		return "", fmt.Errorf("job store: generate cryptographic identifier: %w", err)
	}
	return prefix + hex.EncodeToString(data), nil
}

func writeAll(writer io.Writer, data []byte) error {
	for len(data) != 0 {
		written, err := writer.Write(data)
		if err != nil {
			return err
		}
		if written == 0 {
			return io.ErrShortWrite
		}
		data = data[written:]
	}
	return nil
}
