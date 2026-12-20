package guestprotocol

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"

	"github.com/zxcv859500/macemu/internal/job"
)

const MaxCleanupMessageBytes = 32 << 10

// CleanupRequest authorizes deletion of the private, nonce-owned guest tree
// for one durable job.
type CleanupRequest struct {
	Version    int    `json:"version"`
	RunID      string `json:"run_id"`
	JobID      string `json:"job_id"`
	RequestID  string `json:"request_id"`
	Nonce      string `json:"nonce"`
	SpecDigest string `json:"spec_digest"`
	RunRoot    string `json:"run_root"`
}

// CleanupResult confirms that the per-run guest root no longer contains the
// job source/output tree.
type CleanupResult struct {
	Version       int    `json:"version"`
	RunID         string `json:"run_id"`
	JobID         string `json:"job_id"`
	RequestID     string `json:"request_id"`
	Nonce         string `json:"nonce"`
	SpecDigest    string `json:"spec_digest"`
	RunRoot       string `json:"run_root"`
	JobTreeAbsent bool   `json:"job_tree_absent"`
}

func NewCleanupRequest(ticket job.DispatchTicket, runRoot string) (CleanupRequest, error) {
	if !validExtractTicket(ticket.RunID, ticket.JobID, ticket.RequestID, ticket.Nonce, ticket.SpecDigest) || !validGuestRunnerRoot(runRoot) {
		return CleanupRequest{}, errors.New("guest protocol: cleanup request identity or run root is invalid")
	}
	return CleanupRequest{
		Version: Version, RunID: ticket.RunID, JobID: ticket.JobID, RequestID: ticket.RequestID,
		Nonce: ticket.Nonce, SpecDigest: ticket.SpecDigest, RunRoot: runRoot,
	}, nil
}

func EncodeCleanupRequest(request CleanupRequest) ([]byte, error) {
	if err := validateCleanupRequest(request); err != nil {
		return nil, err
	}
	data, err := json.Marshal(request)
	if err != nil || len(data)+1 > MaxCleanupMessageBytes {
		return nil, errors.New("guest protocol: cleanup request exceeds its size limit")
	}
	return append(data, '\n'), nil
}

func DecodeCleanupRequest(data []byte) (CleanupRequest, error) {
	if len(data) > 0 && data[len(data)-1] == '\n' {
		data = data[:len(data)-1]
	}
	if len(data) == 0 || len(data) > MaxCleanupMessageBytes {
		return CleanupRequest{}, errors.New("guest protocol: cleanup request is empty or oversized")
	}
	var request CleanupRequest
	if err := decodeStrictJSON(data, &request); err != nil {
		return CleanupRequest{}, err
	}
	if err := validateCleanupRequest(request); err != nil {
		return CleanupRequest{}, err
	}
	return request, nil
}

func EncodeCleanupResult(result CleanupResult) ([]byte, error) {
	if err := validateCleanupResult(result); err != nil {
		return nil, err
	}
	data, err := json.Marshal(result)
	if err != nil || len(data)+1 > MaxCleanupMessageBytes {
		return nil, errors.New("guest protocol: cleanup result exceeds its size limit")
	}
	return append(data, '\n'), nil
}

func DecodeCleanupResult(data []byte) (CleanupResult, error) {
	if len(data) > 0 && data[len(data)-1] == '\n' {
		data = data[:len(data)-1]
	}
	if len(data) == 0 || len(data) > MaxCleanupMessageBytes {
		return CleanupResult{}, errors.New("guest protocol: cleanup result is empty or oversized")
	}
	var result CleanupResult
	if err := decodeStrictJSON(data, &result); err != nil {
		return CleanupResult{}, err
	}
	if err := validateCleanupResult(result); err != nil {
		return CleanupResult{}, err
	}
	return result, nil
}

func CleanupResultMatches(request CleanupRequest, result CleanupResult) bool {
	return result.Version == Version && result.RunID == request.RunID && result.JobID == request.JobID &&
		result.RequestID == request.RequestID && result.Nonce == request.Nonce && result.SpecDigest == request.SpecDigest &&
		result.RunRoot == request.RunRoot && result.JobTreeAbsent
}

func ValidCleanupRunRoot(value string) bool {
	return validGuestRunnerRoot(value)
}

func validateCleanupRequest(request CleanupRequest) error {
	if request.Version != Version || !validExtractTicket(request.RunID, request.JobID, request.RequestID, request.Nonce, request.SpecDigest) ||
		!validGuestRunnerRoot(request.RunRoot) {
		return errors.New("guest protocol: cleanup request is invalid")
	}
	return nil
}

func validateCleanupResult(result CleanupResult) error {
	if result.Version != Version || !validExtractTicket(result.RunID, result.JobID, result.RequestID, result.Nonce, result.SpecDigest) ||
		!validGuestRunnerRoot(result.RunRoot) || !result.JobTreeAbsent {
		return errors.New("guest protocol: cleanup result is invalid")
	}
	return nil
}

func validGuestRunnerRoot(value string) bool {
	parent := filepath.Dir(GuestRunnerRemotePrefix)
	if !filepath.IsAbs(value) || filepath.Clean(value) != value || filepath.Dir(value) != parent {
		return false
	}
	runnerName := filepath.Base(value)
	runnerPrefix := strings.TrimPrefix(GuestRunnerRemotePrefix, parent+string(filepath.Separator))
	if !strings.HasPrefix(runnerName, runnerPrefix) {
		return false
	}
	nonce := strings.TrimPrefix(runnerName, runnerPrefix)
	return len(nonce) == 64 && hexValue(nonce, 64) && strings.ToLower(nonce) == nonce
}
