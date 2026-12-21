package guestprotocol

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/zxcv859500/macemu/internal/job"
)

const (
	MaxExtractRequestBytes  = 2 << 20
	MaxExtractResponseBytes = 32 << 10
	GuestJobRootName        = ".macemu-job"
	// GuestRunnerRemotePrefix is directly inside the managed SSH account home,
	// where SFTP can create the per-job private directory. /Library/MacEmu is
	// used by root-owned bootstrap services.
	GuestRunnerRemotePrefix = "/Users/macemu/.macemu-runner-v1-"
)

// SourceExtractRequest carries the canonical job ticket and strict job spec to
// the runner's non-executing source-extraction mode.
type SourceExtractRequest struct {
	Version    int             `json:"version"`
	RunID      string          `json:"run_id"`
	JobID      string          `json:"job_id"`
	RequestID  string          `json:"request_id"`
	Nonce      string          `json:"nonce"`
	SpecDigest string          `json:"spec_digest"`
	SpecJSON   json.RawMessage `json:"spec_json"`
}

// SourceExtractResult binds the verified extraction report to the accepted job.
type SourceExtractResult struct {
	Version    int               `json:"version"`
	RunID      string            `json:"run_id"`
	JobID      string            `json:"job_id"`
	RequestID  string            `json:"request_id"`
	Nonce      string            `json:"nonce"`
	SpecDigest string            `json:"spec_digest"`
	JobRoot    string            `json:"job_root"`
	Archive    job.ArchiveResult `json:"archive"`
}

// NewSourceExtractRequest creates the exact request held by the durable job
// store after checking its canonical digest and ticket identity.
func NewSourceExtractRequest(ticket job.DispatchTicket, spec job.Spec) (SourceExtractRequest, error) {
	identity, err := spec.CanonicalIdentity()
	if err != nil {
		return SourceExtractRequest{}, err
	}
	if ticket.RunID == "" || ticket.JobID == "" || ticket.RequestID != spec.RequestID ||
		ticket.SpecDigest != identity.Digest || !bytes.Equal(ticket.SpecJSON, identity.JSON) ||
		!validExtractTicket(ticket.RunID, ticket.JobID, ticket.RequestID, ticket.Nonce, ticket.SpecDigest) {
		return SourceExtractRequest{}, errors.New("guest protocol: source-extraction ticket does not match the canonical job spec")
	}
	return SourceExtractRequest{
		Version: Version, RunID: ticket.RunID, JobID: ticket.JobID, RequestID: ticket.RequestID,
		Nonce: ticket.Nonce, SpecDigest: ticket.SpecDigest, SpecJSON: bytes.Clone(ticket.SpecJSON),
	}, nil
}

// EncodeSourceExtractRequest returns the bounded strict JSON line sent to the
// guest runner over authenticated SSH stdin.
func EncodeSourceExtractRequest(request SourceExtractRequest) ([]byte, error) {
	data, err := json.Marshal(request)
	if err != nil || len(data) == 0 || len(data)+1 > MaxExtractRequestBytes {
		return nil, errors.New("guest protocol: source-extraction request exceeds its size limit")
	}
	if _, _, err := DecodeSourceExtractRequest(data); err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

// DecodeSourceExtractRequest strictly parses the request and verifies that its
// spec digest is the exact canonical digest in the durable ticket.
func DecodeSourceExtractRequest(data []byte) (SourceExtractRequest, job.Spec, error) {
	if len(data) > 0 && data[len(data)-1] == '\n' {
		data = data[:len(data)-1]
	}
	if len(data) == 0 || len(data) > MaxExtractRequestBytes {
		return SourceExtractRequest{}, job.Spec{}, errors.New("guest protocol: source-extraction request is empty or oversized")
	}
	var request SourceExtractRequest
	if err := decodeStrictJSON(data, &request); err != nil {
		return SourceExtractRequest{}, job.Spec{}, err
	}
	if !validExtractTicket(request.RunID, request.JobID, request.RequestID, request.Nonce, request.SpecDigest) || request.Version != Version {
		return SourceExtractRequest{}, job.Spec{}, errors.New("guest protocol: source-extraction ticket identity is invalid")
	}
	spec, err := job.Decode(request.SpecJSON)
	if err != nil {
		return SourceExtractRequest{}, job.Spec{}, fmt.Errorf("guest protocol: source-extraction job spec is invalid: %w", err)
	}
	identity, err := spec.CanonicalIdentity()
	if err != nil || spec.RequestID != request.RequestID || identity.Digest != request.SpecDigest {
		return SourceExtractRequest{}, job.Spec{}, errors.New("guest protocol: source-extraction spec digest does not match its ticket")
	}
	return request, spec, nil
}

// EncodeSourceExtractResult returns one bounded JSON line for the host to
// validate after extraction succeeds.
func EncodeSourceExtractResult(result SourceExtractResult) ([]byte, error) {
	if err := validateSourceExtractResult(result); err != nil {
		return nil, err
	}
	data, err := json.Marshal(result)
	if err != nil || len(data)+1 > MaxExtractResponseBytes {
		return nil, errors.New("guest protocol: source-extraction response exceeds its size limit")
	}
	return append(data, '\n'), nil
}

// DecodeSourceExtractResult strictly parses one bounded extraction response.
func DecodeSourceExtractResult(data []byte) (SourceExtractResult, error) {
	if len(data) > 0 && data[len(data)-1] == '\n' {
		data = data[:len(data)-1]
	}
	if len(data) == 0 || len(data) > MaxExtractResponseBytes {
		return SourceExtractResult{}, errors.New("guest protocol: source-extraction response is empty or oversized")
	}
	var result SourceExtractResult
	if err := decodeStrictJSON(data, &result); err != nil {
		return SourceExtractResult{}, err
	}
	if err := validateSourceExtractResult(result); err != nil {
		return SourceExtractResult{}, err
	}
	return result, nil
}

func validateSourceExtractResult(result SourceExtractResult) error {
	archive := result.Archive
	if result.Version != Version || !validExtractTicket(result.RunID, result.JobID, result.RequestID, result.Nonce, result.SpecDigest) ||
		!strings.HasPrefix(result.JobRoot, "/") || strings.Contains(result.JobRoot, "..") || strings.ContainsAny(result.JobRoot, "\x00\r\n") ||
		!hexValue(archive.SHA256, 64) || archive.ArchiveBytes <= 0 || archive.ExpandedBytes < 0 || archive.FileBytes < 0 ||
		archive.Files < 0 || archive.Directories < 0 || archive.Symlinks < 0 || archive.Hardlinks < 0 {
		return errors.New("guest protocol: source-extraction result is invalid")
	}
	return nil
}

func validExtractTicket(runID, jobID, requestID, nonce, digest string) bool {
	return safeIdentifier(runID, 128) && strings.HasPrefix(jobID, "job-") && safeIdentifier(jobID, 128) &&
		safeIdentifier(requestID, 128) && hexValue(nonce, 64) && strings.HasPrefix(digest, "sha256:") &&
		hexValue(strings.TrimPrefix(digest, "sha256:"), 64)
}

func decodeStrictJSON(data []byte, target any) error {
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
		return errors.New("guest protocol: JSON request has trailing data")
	}
	return nil
}
