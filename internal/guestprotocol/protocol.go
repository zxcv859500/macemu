// Package guestprotocol implements the bounded stdin/stdout protocol used by
// the pinned macOS guest command runner.
package guestprotocol

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"
)

const (
	Version                       = 1
	Preamble                      = "MACEMU-GUEST-RUNNER/1\n"
	FrameStdout              byte = 1
	FrameStderr              byte = 2
	FrameAck                 byte = 3
	FrameResult              byte = 4
	FrameError               byte = 5
	FrameSecrets             byte = 6
	ControlCommit            byte = 1
	ControlAbort             byte = 2
	ControlCancel            byte = 3
	MaxRequestBytes               = 1 << 20
	MaxFrameBytes                 = 64 << 10
	MaxSecretFrameBytes           = 128 << 10
	MaxSecretValueBytes           = 16 << 10
	MaxSecretValuesBytes          = 64 << 10
	MaxOutputBytes                = 64 << 20
	MaxCommandTimeoutSeconds      = 60 * 60
)

type Request struct {
	Version           int               `json:"version"`
	RunID             string            `json:"run_id"`
	JobID             string            `json:"job_id"`
	RequestID         string            `json:"request_id"`
	Nonce             string            `json:"nonce"`
	SpecDigest        string            `json:"spec_digest"`
	Index             int               `json:"index"`
	Argv              []string          `json:"argv"`
	WorkingDirectory  string            `json:"working_directory"`
	Environment       map[string]string `json:"environment"`
	SecretRefs        []string          `json:"secret_refs"`
	SecretEnvironment map[string]string `json:"secret_environment"`
	TimeoutSeconds    int               `json:"timeout_seconds"`
}

type Ack struct {
	Version    int    `json:"version"`
	RunID      string `json:"run_id"`
	JobID      string `json:"job_id"`
	RequestID  string `json:"request_id"`
	Nonce      string `json:"nonce"`
	SpecDigest string `json:"spec_digest"`
	Index      int    `json:"index"`
}

type Result struct {
	Version        int    `json:"version"`
	RunID          string `json:"run_id"`
	JobID          string `json:"job_id"`
	RequestID      string `json:"request_id"`
	Nonce          string `json:"nonce"`
	SpecDigest     string `json:"spec_digest"`
	Index          int    `json:"index"`
	Status         string `json:"status"`
	ExitCode       *int   `json:"exit_code"`
	Signal         string `json:"signal"`
	CapturedBytes  int64  `json:"captured_bytes"`
	DiscardedBytes int64  `json:"discarded_bytes"`
	ReasonCode     string `json:"reason_code,omitempty"`
}

// ErrorFrame is the bounded machine-readable failure emitted by the runner.
type ErrorFrame struct {
	ReasonCode string `json:"reason_code"`
}

// ReadFrame reads one length-bounded protocol frame. It rejects unknown frame
// types and oversized lengths before allocating the payload.
func ReadFrame(r io.Reader) (byte, []byte, error) {
	var frameType [1]byte
	if _, err := io.ReadFull(r, frameType[:]); err != nil {
		return 0, nil, err
	}
	return ReadFramePayload(r, frameType[0])
}

// ReadFramePayload reads a frame after its type byte has already been read.
func ReadFramePayload(r io.Reader, typ byte) (byte, []byte, error) {
	if typ < FrameStdout || typ > FrameSecrets {
		return 0, nil, errors.New("guest protocol: unknown frame type")
	}
	var length [4]byte
	if _, err := io.ReadFull(r, length[:]); err != nil {
		return 0, nil, err
	}
	size := binary.BigEndian.Uint32(length[:])
	if size > frameLimit(typ) {
		return 0, nil, errors.New("guest protocol: frame exceeds size limit")
	}
	payload := make([]byte, int(size))
	if _, err := io.ReadFull(r, payload); err != nil {
		return 0, nil, err
	}
	return typ, payload, nil
}

// WriteFrame writes one frame with a bounded payload.
func WriteFrame(w io.Writer, typ byte, payload []byte) error {
	if typ < FrameStdout || typ > FrameSecrets || len(payload) > int(frameLimit(typ)) {
		return errors.New("guest protocol: invalid frame type or size")
	}
	var header [5]byte
	header[0] = typ
	binary.BigEndian.PutUint32(header[1:], uint32(len(payload)))
	if err := writeAll(w, header[:]); err != nil {
		return err
	}
	return writeAll(w, payload)
}

// DecodeAck parses a bounded, strict acknowledgment frame. Duplicate and
// unknown fields are rejected so a peer cannot provide ambiguous identity.
func DecodeAck(data []byte) (Ack, error) {
	var ack Ack
	if err := decodeStrictFrameJSON(data, &ack); err != nil {
		return Ack{}, err
	}
	if ack.Version != Version || !safeIdentifier(ack.RunID, 128) || !strings.HasPrefix(ack.JobID, "job-") ||
		!safeIdentifier(ack.JobID, 128) || !safeIdentifier(ack.RequestID, 128) || !hexValue(ack.Nonce, 64) ||
		!strings.HasPrefix(ack.SpecDigest, "sha256:") || !hexValue(strings.TrimPrefix(ack.SpecDigest, "sha256:"), 64) ||
		ack.Index < 0 || ack.Index >= 64 {
		return Ack{}, errors.New("guest protocol: invalid acknowledgment identity")
	}
	return ack, nil
}

// DecodeResult parses a bounded, strict command-result frame.
func DecodeResult(data []byte) (Result, error) {
	var result Result
	if err := decodeStrictFrameJSON(data, &result); err != nil {
		return Result{}, err
	}
	if result.Version != Version || !safeIdentifier(result.RunID, 128) || !strings.HasPrefix(result.JobID, "job-") ||
		!safeIdentifier(result.JobID, 128) || !safeIdentifier(result.RequestID, 128) || !hexValue(result.Nonce, 64) ||
		!strings.HasPrefix(result.SpecDigest, "sha256:") || !hexValue(strings.TrimPrefix(result.SpecDigest, "sha256:"), 64) ||
		result.Index < 0 || result.Index >= 64 || result.CapturedBytes < 0 || result.CapturedBytes > MaxOutputBytes ||
		result.DiscardedBytes < 0 || result.DiscardedBytes > int64(^uint64(0)>>1)-result.CapturedBytes ||
		result.ReasonCode != "" && !safeIdentifier(result.ReasonCode, 128) {
		return Result{}, errors.New("guest protocol: invalid command result")
	}
	switch result.Status {
	case "exited", "signaled", "timed_out", "cancelled", "start_failed", "result_unknown", "aborted":
	default:
		return Result{}, errors.New("guest protocol: invalid command status")
	}
	if result.ExitCode != nil && (*result.ExitCode < 0 || *result.ExitCode > 255) {
		return Result{}, errors.New("guest protocol: exit code is out of range")
	}
	return result, nil
}

// DecodeSecretValues validates the separate secret frame against the exact
// references declared in a request. The caller owns and must clear the result.
func DecodeSecretValues(data []byte, request Request) (map[string][]byte, error) {
	if len(data) == 0 || len(data) > MaxSecretFrameBytes {
		return nil, errors.New("guest protocol: secret frame is empty or oversized")
	}
	if err := rejectDuplicateKeys(data); err != nil {
		return nil, fmt.Errorf("guest protocol: secret frame: %w", err)
	}
	var values map[string][]byte
	if err := json.Unmarshal(data, &values); err != nil {
		wipeSecretValues(values)
		return nil, fmt.Errorf("guest protocol: decode secret frame: %w", err)
	}
	if values == nil {
		return nil, errors.New("guest protocol: secret frame must be an object")
	}
	declared := make(map[string]struct{}, len(request.SecretRefs))
	for _, reference := range request.SecretRefs {
		declared[reference] = struct{}{}
	}
	if len(values) != len(declared) {
		return nil, errors.New("guest protocol: secret frame does not match declared references")
	}
	var total int
	for reference, value := range values {
		if _, ok := declared[reference]; !ok || len(value) == 0 || len(value) > MaxSecretValueBytes ||
			bytes.IndexByte(value, 0) >= 0 || !utf8.Valid(value) {
			wipeSecretValues(values)
			return nil, errors.New("guest protocol: secret frame contains an invalid value or reference")
		}
		total += len(value)
		if total > MaxSecretValuesBytes {
			wipeSecretValues(values)
			return nil, errors.New("guest protocol: secret frame exceeds the aggregate byte limit")
		}
	}
	return values, nil
}

func wipeSecretValues(values map[string][]byte) {
	for reference, value := range values {
		clear(value)
		delete(values, reference)
	}
}

// DecodeErrorFrame parses a strict runner error frame.
func DecodeErrorFrame(data []byte) (ErrorFrame, error) {
	var response ErrorFrame
	if err := decodeStrictFrameJSON(data, &response); err != nil {
		return ErrorFrame{}, err
	}
	if !safeIdentifier(response.ReasonCode, 128) {
		return ErrorFrame{}, errors.New("guest protocol: invalid error reason code")
	}
	return response, nil
}

func decodeStrictFrameJSON(data []byte, target any) error {
	if len(data) == 0 || len(data) > MaxFrameBytes {
		return errors.New("guest protocol: JSON frame is empty or oversized")
	}
	if err := rejectDuplicateKeys(data); err != nil {
		return fmt.Errorf("guest protocol: %w", err)
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("guest protocol: JSON frame has trailing data")
	}
	return nil
}

func ReadRequest(reader *bufio.Reader) (Request, error) {
	var data []byte
	for {
		part, err := reader.ReadSlice('\n')
		if len(data)+len(part) > MaxRequestBytes+1 {
			return Request{}, errors.New("guest protocol: request is empty or oversized")
		}
		data = append(data, part...)
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if err != nil {
			return Request{}, err
		}
		break
	}
	if len(data) <= 1 || len(data) > MaxRequestBytes+1 {
		return Request{}, errors.New("guest protocol: request is empty or oversized")
	}
	data = bytes.TrimSuffix(data, []byte{'\n'})
	if err := rejectDuplicateKeys(data); err != nil {
		return Request{}, fmt.Errorf("guest protocol: %w", err)
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var request Request
	if err := decoder.Decode(&request); err != nil {
		return Request{}, err
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return Request{}, errors.New("guest protocol: request has trailing JSON data")
	}
	if err := request.Validate(); err != nil {
		return Request{}, err
	}
	return request, nil
}

func (r Request) Ack() Ack {
	return Ack{Version: Version, RunID: r.RunID, JobID: r.JobID, RequestID: r.RequestID, Nonce: r.Nonce, SpecDigest: r.SpecDigest, Index: r.Index}
}

func (r Request) Result(status string) Result {
	return Result{Version: Version, RunID: r.RunID, JobID: r.JobID, RequestID: r.RequestID, Nonce: r.Nonce, SpecDigest: r.SpecDigest, Index: r.Index, Status: status}
}

func (r Request) Validate() error {
	if r.Version != Version || !safeIdentifier(r.RunID, 128) || !strings.HasPrefix(r.JobID, "job-") || len(r.JobID) <= len("job-") || !safeIdentifier(r.JobID, 128) || !safeIdentifier(r.RequestID, 128) {
		return errors.New("guest protocol: invalid version or identity")
	}
	if !hexValue(r.Nonce, 64) || !strings.HasPrefix(r.SpecDigest, "sha256:") || !hexValue(strings.TrimPrefix(r.SpecDigest, "sha256:"), 64) {
		return errors.New("guest protocol: invalid nonce or specification digest")
	}
	if r.Index < 0 || r.Index >= 64 || r.TimeoutSeconds < 1 || r.TimeoutSeconds > MaxCommandTimeoutSeconds {
		return errors.New("guest protocol: command index or timeout is out of range")
	}
	if len(r.Argv) == 0 || len(r.Argv) > 128 {
		return errors.New("guest protocol: argv is empty or too large")
	}
	total := 0
	for _, arg := range r.Argv {
		if arg == "" || strings.ContainsRune(arg, 0) || len(arg) > 32<<10 {
			return errors.New("guest protocol: argv contains an empty, NUL, or oversized value")
		}
		total += len(arg)
	}
	if total > 128<<10 {
		return errors.New("guest protocol: total argv exceeds size limit")
	}
	if !strings.HasPrefix(r.Argv[0], "/") {
		if strings.Contains(r.Argv[0], "\\") {
			return errors.New("guest protocol: relative executable contains a backslash")
		}
		for index, part := range strings.Split(r.Argv[0], "/") {
			if part == ".." || part == "" || part == "." && index != 0 {
				return errors.New("guest protocol: relative executable path is unsafe")
			}
		}
	}
	if !safeRelativePath(r.WorkingDirectory) {
		return errors.New("guest protocol: working directory is not a safe relative path")
	}
	if len(r.SecretRefs) > 32 {
		return errors.New("guest protocol: secret reference count exceeds limit")
	}
	declaredSecrets := make(map[string]struct{}, len(r.SecretRefs))
	for _, reference := range r.SecretRefs {
		if !validSecretReference(reference) {
			return errors.New("guest protocol: secret reference is invalid")
		}
		if _, exists := declaredSecrets[reference]; exists {
			return errors.New("guest protocol: secret reference is duplicated")
		}
		declaredSecrets[reference] = struct{}{}
	}
	if len(r.Environment) > 64 {
		return errors.New("guest protocol: environment exceeds entry limit")
	}
	envBytes := 0
	for key, value := range r.Environment {
		if !validEnvKey(key) || strings.ContainsRune(value, 0) || len(value) > 16<<10 || reservedEnvKey(key) {
			return errors.New("guest protocol: environment contains an invalid or reserved entry")
		}
		envBytes += len(key) + len(value)
	}
	if envBytes > 64<<10 {
		return errors.New("guest protocol: environment exceeds byte limit")
	}
	if len(r.SecretEnvironment) > 64 {
		return errors.New("guest protocol: secret environment exceeds entry limit")
	}
	boundSecrets := make(map[string]struct{}, len(declaredSecrets))
	for key, reference := range r.SecretEnvironment {
		if !validEnvKey(key) || reservedEnvKey(key) || len(key) > 128 {
			return errors.New("guest protocol: secret environment contains an invalid or reserved name")
		}
		if _, collision := r.Environment[key]; collision {
			return errors.New("guest protocol: environment name is both public and secret")
		}
		if _, declared := declaredSecrets[reference]; !declared {
			return errors.New("guest protocol: secret environment uses an undeclared reference")
		}
		boundSecrets[reference] = struct{}{}
	}
	if len(boundSecrets) != len(declaredSecrets) {
		return errors.New("guest protocol: every secret reference must be bound to an environment name")
	}
	for _, value := range r.Environment {
		if _, secret := declaredSecrets[value]; secret {
			return errors.New("guest protocol: secret reference was included as a public environment value")
		}
	}
	return nil
}

func frameLimit(frameType byte) uint32 {
	if frameType == FrameSecrets {
		return MaxSecretFrameBytes
	}
	return MaxFrameBytes
}

func validSecretReference(value string) bool {
	return value != "" && len(value) <= 512 && !strings.ContainsAny(value, "\x00\r\n\t ")
}

func safeIdentifier(s string, limit int) bool {
	if s == "" || s == "." || s == ".." || len(s) > limit {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.') {
			return false
		}
	}
	return true
}

func hexValue(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func safeRelativePath(s string) bool {
	if s == "." {
		return true
	}
	if s == "" || strings.HasPrefix(s, "/") || strings.ContainsRune(s, 0) || strings.Contains(s, "\\") {
		return false
	}
	for _, part := range strings.Split(s, "/") {
		if part == "" || part == "." || part == ".." {
			return false
		}
	}
	return true
}

func validEnvKey(s string) bool {
	if s == "" {
		return false
	}
	for i, c := range s {
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c == '_' || i > 0 && c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}

func reservedEnvKey(s string) bool {
	return s == "PATH" || s == "HOME" || s == "SSH_AUTH_SOCK" || strings.HasPrefix(s, "DYLD_") || strings.HasPrefix(s, "MACEMU_")
}

func writeAll(w io.Writer, data []byte) error {
	for len(data) != 0 {
		n, err := w.Write(data)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}

func rejectDuplicateKeys(data []byte) error {
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	var value func() error
	value = func() error {
		tok, err := d.Token()
		if err != nil {
			return err
		}
		delim, ok := tok.(json.Delim)
		if !ok {
			return nil
		}
		switch delim {
		case '{':
			seen := map[string]struct{}{}
			for d.More() {
				keyToken, err := d.Token()
				if err != nil {
					return err
				}
				key, ok := keyToken.(string)
				if !ok {
					return errors.New("invalid object key")
				}
				if _, exists := seen[key]; exists {
					return errors.New("duplicate object key")
				}
				seen[key] = struct{}{}
				if err := value(); err != nil {
					return err
				}
			}
			_, err := d.Token()
			return err
		case '[':
			for d.More() {
				if err := value(); err != nil {
					return err
				}
			}
			_, err := d.Token()
			return err
		default:
			return errors.New("unexpected JSON delimiter")
		}
	}
	if err := value(); err != nil {
		return err
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return errors.New("trailing JSON data")
	}
	return nil
}
