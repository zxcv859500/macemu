package guestprotocol

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"strings"

	"github.com/zxcv859500/macemu/internal/job"
)

const MaxArtifactInspectResponseBytes = 2 << 20

// ArtifactInspectRequest carries the canonical dispatch ticket and job spec
// to the runner's non-executing artifact-inspection mode.
type ArtifactInspectRequest struct {
	Version    int             `json:"version"`
	RunID      string          `json:"run_id"`
	JobID      string          `json:"job_id"`
	RequestID  string          `json:"request_id"`
	Nonce      string          `json:"nonce"`
	SpecDigest string          `json:"spec_digest"`
	SpecJSON   json.RawMessage `json:"spec_json"`
}

// ArtifactInspectResult binds ordered per-path evidence to the dispatch ticket.
type ArtifactInspectResult struct {
	Version    int                    `json:"version"`
	RunID      string                 `json:"run_id"`
	JobID      string                 `json:"job_id"`
	RequestID  string                 `json:"request_id"`
	Nonce      string                 `json:"nonce"`
	SpecDigest string                 `json:"spec_digest"`
	Evidence   []job.ArtifactEvidence `json:"evidence"`
}

// NewArtifactInspectRequest accepts only the exact canonical spec recorded in
// the durable dispatch ticket.
func NewArtifactInspectRequest(ticket job.DispatchTicket, spec job.Spec) (ArtifactInspectRequest, error) {
	identity, err := spec.CanonicalIdentity()
	if err != nil {
		return ArtifactInspectRequest{}, err
	}
	if len(spec.Artifacts) == 0 || ticket.RunID == "" || ticket.JobID == "" || ticket.RequestID != spec.RequestID ||
		ticket.SpecDigest != identity.Digest || !bytes.Equal(ticket.SpecJSON, identity.JSON) ||
		!validExtractTicket(ticket.RunID, ticket.JobID, ticket.RequestID, ticket.Nonce, ticket.SpecDigest) {
		return ArtifactInspectRequest{}, errors.New("guest protocol: artifact-inspection ticket does not match the canonical job spec")
	}
	return ArtifactInspectRequest{
		Version: Version, RunID: ticket.RunID, JobID: ticket.JobID, RequestID: ticket.RequestID,
		Nonce: ticket.Nonce, SpecDigest: ticket.SpecDigest, SpecJSON: bytes.Clone(ticket.SpecJSON),
	}, nil
}

// EncodeArtifactInspectRequest returns a bounded strict JSON line for the
// authenticated runner's stdin.
func EncodeArtifactInspectRequest(request ArtifactInspectRequest) ([]byte, error) {
	data, err := json.Marshal(request)
	if err != nil || len(data) == 0 || len(data)+1 > MaxExtractRequestBytes {
		return nil, errors.New("guest protocol: artifact-inspection request exceeds its size limit")
	}
	if _, _, err := DecodeArtifactInspectRequest(data); err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

// DecodeArtifactInspectRequest strictly parses the request and verifies its
// canonical spec digest, path list, and dispatch identity.
func DecodeArtifactInspectRequest(data []byte) (ArtifactInspectRequest, job.Spec, error) {
	if len(data) > 0 && data[len(data)-1] == '\n' {
		data = data[:len(data)-1]
	}
	if len(data) == 0 || len(data) > MaxExtractRequestBytes {
		return ArtifactInspectRequest{}, job.Spec{}, errors.New("guest protocol: artifact-inspection request is empty or oversized")
	}
	var request ArtifactInspectRequest
	if err := decodeStrictJSON(data, &request); err != nil {
		return ArtifactInspectRequest{}, job.Spec{}, err
	}
	if !validExtractTicket(request.RunID, request.JobID, request.RequestID, request.Nonce, request.SpecDigest) || request.Version != Version {
		return ArtifactInspectRequest{}, job.Spec{}, errors.New("guest protocol: artifact-inspection ticket identity is invalid")
	}
	spec, err := job.Decode(request.SpecJSON)
	if err != nil {
		return ArtifactInspectRequest{}, job.Spec{}, fmt.Errorf("guest protocol: artifact-inspection job spec is invalid: %w", err)
	}
	identity, err := spec.CanonicalIdentity()
	if err != nil || len(spec.Artifacts) == 0 || spec.RequestID != request.RequestID || identity.Digest != request.SpecDigest || !bytes.Equal(request.SpecJSON, identity.JSON) {
		return ArtifactInspectRequest{}, job.Spec{}, errors.New("guest protocol: artifact-inspection spec does not match its ticket or has no artifacts")
	}
	return request, spec, nil
}

// EncodeArtifactInspectResult returns one bounded response line after checking
// the ticket and evidence shapes.
func EncodeArtifactInspectResult(result ArtifactInspectResult) ([]byte, error) {
	if err := validateArtifactInspectResult(result); err != nil {
		return nil, err
	}
	data, err := json.Marshal(result)
	if err != nil || len(data)+1 > MaxArtifactInspectResponseBytes {
		return nil, errors.New("guest protocol: artifact-inspection response exceeds its size limit")
	}
	return append(data, '\n'), nil
}

// DecodeArtifactInspectResult strictly parses one bounded response line.
func DecodeArtifactInspectResult(data []byte) (ArtifactInspectResult, error) {
	if len(data) > 0 && data[len(data)-1] == '\n' {
		data = data[:len(data)-1]
	}
	if len(data) == 0 || len(data) > MaxArtifactInspectResponseBytes {
		return ArtifactInspectResult{}, errors.New("guest protocol: artifact-inspection response is empty or oversized")
	}
	var result ArtifactInspectResult
	if err := decodeStrictJSON(data, &result); err != nil {
		return ArtifactInspectResult{}, err
	}
	if err := validateArtifactInspectResult(result); err != nil {
		return ArtifactInspectResult{}, err
	}
	return result, nil
}

func validateArtifactInspectResult(result ArtifactInspectResult) error {
	if result.Version != Version || !validExtractTicket(result.RunID, result.JobID, result.RequestID, result.Nonce, result.SpecDigest) ||
		len(result.Evidence) == 0 || len(result.Evidence) > job.DefaultPolicy().MaxArtifacts {
		return errors.New("guest protocol: artifact-inspection result identity or item count is invalid")
	}
	seen := make(map[string]struct{}, len(result.Evidence))
	for _, item := range result.Evidence {
		if item.Path == "" || strings.ContainsAny(item.Path, "\\\x00\r\n") || path.IsAbs(item.Path) || path.Clean(item.Path) != item.Path {
			return errors.New("guest protocol: artifact-inspection result contains an invalid path")
		}
		for _, component := range strings.Split(item.Path, "/") {
			if component == "" || component == "." || component == ".." {
				return errors.New("guest protocol: artifact-inspection result contains an unsafe path")
			}
		}
		if _, exists := seen[item.Path]; exists {
			return errors.New("guest protocol: artifact-inspection result contains a duplicate path")
		}
		seen[item.Path] = struct{}{}
		switch item.Status {
		case job.ArtifactPresent:
			if item.Size < 0 || !strings.HasPrefix(item.SHA256, "sha256:") || !hexValue(strings.TrimPrefix(item.SHA256, "sha256:"), 64) {
				return errors.New("guest protocol: present artifact evidence has an invalid size or digest")
			}
		case job.ArtifactMissing, job.ArtifactUnknown:
			if item.Size != 0 || item.SHA256 != "" {
				return errors.New("guest protocol: missing or unknown artifact evidence contains size or digest")
			}
		default:
			return errors.New("guest protocol: artifact-inspection result contains an unsupported status")
		}
	}
	return nil
}
