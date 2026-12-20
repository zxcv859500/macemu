package supervisor

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
)

// ControlJobRequest contains the host-side inputs required to submit one job.
// The spec remains raw JSON here so job.Decode owns its versioned validation.
type ControlJobRequest struct {
	SpecJSON          json.RawMessage `json:"spec_json"`
	SourceArchivePath string          `json:"source_archive_path"`
	RunnerBinaryPath  string          `json:"runner_binary_path"`
	RunnerSHA256      string          `json:"runner_sha256"`
}

// ControlJobResponse exposes durable job state without conflating it with QEMU
// process status. Result contains the versioned job-result JSON when complete.
type ControlJobResponse struct {
	JobID  string          `json:"job_id"`
	State  string          `json:"state"`
	Result json.RawMessage `json:"result,omitempty"`
}

// ControlJobHandlers delegates accepted job work to the run-owned supervisor.
// Handlers must not use a client connection as the job lifetime context.
type ControlJobHandlers struct {
	Run                   func(context.Context, ControlJobRequest) (ControlJobResponse, error)
	Status                func(context.Context, string) (ControlJobResponse, error)
	Cancel                func(context.Context, string) (ControlJobResponse, error)
	Finalize              func(context.Context) error
	StorageProgress       func(context.Context, ControlStorageProgress) error
	NativeValidationStart func(context.Context, *NativeReadinessEvidence) error
}

func (request ControlJobRequest) validate() error {
	if len(request.SpecJSON) == 0 || len(request.SpecJSON) > 1<<20 {
		return errors.New("job control request: spec JSON is empty or oversized")
	}
	if !json.Valid(request.SpecJSON) || strings.TrimSpace(string(request.SpecJSON))[0] != '{' {
		return errors.New("job control request: spec JSON must be one object")
	}
	for name, value := range map[string]string{
		"source archive": request.SourceArchivePath,
		"runner binary":  request.RunnerBinaryPath,
	} {
		if !filepath.IsAbs(value) || filepath.Clean(value) != value || strings.ContainsAny(value, "\x00\r\n") {
			return errors.New("job control request: " + name + " path must be absolute and clean")
		}
	}
	digest, err := hex.DecodeString(request.RunnerSHA256)
	if err != nil || len(digest) != 32 {
		return errors.New("job control request: runner SHA-256 must be 64 hexadecimal characters")
	}
	return nil
}

func validControlJobID(value string) bool {
	if !strings.HasPrefix(value, "job-") || len(value) > 128 {
		return false
	}
	for _, char := range value {
		if char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z' || char >= '0' && char <= '9' || char == '-' || char == '_' {
			continue
		}
		return false
	}
	return true
}
