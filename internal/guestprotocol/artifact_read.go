package guestprotocol

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/zxcv859500/macemu/internal/job"
)

// ArtifactReadRequest authorizes one bounded raw artifact stream. The runner
// verifies the same dispatch ticket and canonical spec used for inspection.
type ArtifactReadRequest struct {
	Version    int                  `json:"version"`
	RunID      string               `json:"run_id"`
	JobID      string               `json:"job_id"`
	RequestID  string               `json:"request_id"`
	Nonce      string               `json:"nonce"`
	SpecDigest string               `json:"spec_digest"`
	SpecJSON   json.RawMessage      `json:"spec_json"`
	Path       string               `json:"path"`
	Evidence   job.ArtifactEvidence `json:"evidence"`
}

// NewArtifactReadRequest binds one present inspection result to the exact
// canonical dispatch ticket before requesting its raw bytes.
func NewArtifactReadRequest(ticket job.DispatchTicket, spec job.Spec, evidence job.ArtifactEvidence) (ArtifactReadRequest, error) {
	identity, err := spec.CanonicalIdentity()
	if err != nil {
		return ArtifactReadRequest{}, err
	}
	if ticket.RunID == "" || ticket.JobID == "" || ticket.RequestID != spec.RequestID || ticket.SpecDigest != identity.Digest ||
		!bytes.Equal(ticket.SpecJSON, identity.JSON) || !validExtractTicket(ticket.RunID, ticket.JobID, ticket.RequestID, ticket.Nonce, ticket.SpecDigest) {
		return ArtifactReadRequest{}, errors.New("guest protocol: artifact-read ticket does not match the canonical job spec")
	}
	if err := validateArtifactReadEvidence(spec, evidence); err != nil {
		return ArtifactReadRequest{}, err
	}
	return ArtifactReadRequest{
		Version: Version, RunID: ticket.RunID, JobID: ticket.JobID, RequestID: ticket.RequestID,
		Nonce: ticket.Nonce, SpecDigest: ticket.SpecDigest, SpecJSON: bytes.Clone(ticket.SpecJSON),
		Path: evidence.Path, Evidence: evidence,
	}, nil
}

// EncodeArtifactReadRequest emits one bounded strict JSON line. The SSH
// stdout after this request is reserved for raw artifact bytes only.
func EncodeArtifactReadRequest(request ArtifactReadRequest) ([]byte, error) {
	data, err := json.Marshal(request)
	if err != nil || len(data) == 0 || len(data)+1 > MaxExtractRequestBytes {
		return nil, errors.New("guest protocol: artifact-read request exceeds its size limit")
	}
	if _, _, err := DecodeArtifactReadRequest(data); err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

// DecodeArtifactReadRequest strictly validates one requested path and its
// inspection evidence. The evidence size is also the maximum stream length.
func DecodeArtifactReadRequest(data []byte) (ArtifactReadRequest, job.Spec, error) {
	if len(data) > 0 && data[len(data)-1] == '\n' {
		data = data[:len(data)-1]
	}
	if len(data) == 0 || len(data) > MaxExtractRequestBytes {
		return ArtifactReadRequest{}, job.Spec{}, errors.New("guest protocol: artifact-read request is empty or oversized")
	}
	var request ArtifactReadRequest
	if err := decodeStrictJSON(data, &request); err != nil {
		return ArtifactReadRequest{}, job.Spec{}, err
	}
	if request.Version != Version || !validExtractTicket(request.RunID, request.JobID, request.RequestID, request.Nonce, request.SpecDigest) {
		return ArtifactReadRequest{}, job.Spec{}, errors.New("guest protocol: artifact-read ticket identity is invalid")
	}
	spec, err := job.Decode(request.SpecJSON)
	if err != nil {
		return ArtifactReadRequest{}, job.Spec{}, fmt.Errorf("guest protocol: artifact-read job spec is invalid: %w", err)
	}
	identity, err := spec.CanonicalIdentity()
	if err != nil || identity.Digest != request.SpecDigest || spec.RequestID != request.RequestID || !bytes.Equal(request.SpecJSON, identity.JSON) {
		return ArtifactReadRequest{}, job.Spec{}, errors.New("guest protocol: artifact-read spec does not match its ticket")
	}
	if request.Path != request.Evidence.Path {
		return ArtifactReadRequest{}, job.Spec{}, errors.New("guest protocol: artifact-read path differs from its inspection evidence")
	}
	if err := validateArtifactReadEvidence(spec, request.Evidence); err != nil {
		return ArtifactReadRequest{}, job.Spec{}, err
	}
	return request, spec, nil
}

func validateArtifactReadEvidence(spec job.Spec, evidence job.ArtifactEvidence) error {
	var declaration *job.Artifact
	for index := range spec.Artifacts {
		if spec.Artifacts[index].Path == evidence.Path {
			declaration = &spec.Artifacts[index]
			break
		}
	}
	if declaration == nil || evidence.Status != job.ArtifactPresent {
		return errors.New("guest protocol: artifact-read path is not a declared present artifact")
	}
	subset := spec
	subset.Artifacts = []job.Artifact{*declaration}
	if err := job.ValidateArtifactEvidence(subset, []job.ArtifactEvidence{evidence}); err != nil {
		return fmt.Errorf("guest protocol: artifact-read evidence is invalid: %w", err)
	}
	if evidence.Size > int64(spec.ArtifactLimitMiB)<<20 {
		return errors.New("guest protocol: artifact-read evidence exceeds the declared aggregate size limit")
	}
	return nil
}
