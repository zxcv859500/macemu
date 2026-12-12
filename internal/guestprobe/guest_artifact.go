package guestprobe

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"time"

	"github.com/zxcv859500/macemu/internal/guestprotocol"
	"github.com/zxcv859500/macemu/internal/job"
)

// InspectGuestArtifacts asks the pinned runner to inspect only the declared
// artifacts under the extracted job root and validates the ticket-bound reply.
func InspectGuestArtifacts(ctx context.Context, session GuestCommandSession, ticket job.DispatchTicket, spec job.Spec) ([]job.ArtifactEvidence, error) {
	if ctx == nil {
		return nil, probeError("GUEST_ARTIFACT_INSPECTION_INVALID", errors.New("context is required"))
	}
	if err := validateGuestCommandSession(session); err != nil {
		return nil, probeError("GUEST_ARTIFACT_INSPECTION_INVALID", err)
	}
	if err := spec.Validate(job.DefaultPolicy()); err != nil {
		return nil, probeError("GUEST_ARTIFACT_INSPECTION_INVALID", err)
	}
	request, err := guestprotocol.NewArtifactInspectRequest(ticket, spec)
	if err != nil {
		return nil, probeError("GUEST_ARTIFACT_INSPECTION_INVALID", err)
	}
	encoded, err := guestprotocol.EncodeArtifactInspectRequest(request)
	if err != nil {
		return nil, probeError("GUEST_ARTIFACT_INSPECTION_INVALID", err)
	}
	opsTimeout := time.Duration(spec.TimeoutSeconds)*time.Second + 5*time.Second
	if session.Timeout < opsTimeout {
		return nil, probeError("GUEST_ARTIFACT_INSPECTION_INVALID", errors.New("SSH session timeout must cover the artifact-inspection deadline"))
	}
	opsCtx, cancel := context.WithTimeout(ctx, opsTimeout)
	defer cancel()
	connectTimeout := session.Timeout
	if connectTimeout > 10*time.Second {
		connectTimeout = 10 * time.Second
	}
	target := Request{Port: session.Port, Credentials: session.Credentials, Timeout: connectTimeout}
	remoteCommand := "exec " + session.Deployment.RemoteRunnerPath + " --inspect-artifacts " + session.Deployment.RemoteDirectory + "/" + guestprotocol.GuestJobRootName
	cmd := exec.CommandContext(opsCtx, session.SSHProgram, sshCommandArgs(target, remoteCommand)...)
	cmd.Dir = session.RunDir
	cmd.Env = []string{"HOME=" + session.RunDir, "PATH=/usr/bin:/bin", "LC_ALL=C"}
	cmd.Stdin = bytes.NewReader(encoded)
	stdout := &boundedBuffer{limit: guestprotocol.MaxArtifactInspectResponseBytes}
	stderr := &boundedBuffer{limit: maximumOutputSize}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	if err := cmd.Run(); err != nil {
		return nil, classifySSHFailure(ctx, opsCtx, err, stderr.String())
	}
	if stdout.Overflow || stderr.Overflow {
		return nil, probeError("GUEST_ARTIFACT_INSPECTION_PROTOCOL_ERROR", errors.New("artifact-inspection output exceeded its limit"))
	}
	result, err := guestprotocol.DecodeArtifactInspectResult([]byte(stdout.String()))
	if err != nil {
		return nil, probeError("GUEST_ARTIFACT_INSPECTION_PROTOCOL_ERROR", err)
	}
	if result.RunID != ticket.RunID || result.JobID != ticket.JobID || result.RequestID != ticket.RequestID ||
		result.Nonce != ticket.Nonce || result.SpecDigest != ticket.SpecDigest {
		return nil, probeError("GUEST_ARTIFACT_INSPECTION_PROTOCOL_ERROR", errors.New("artifact-inspection result does not match the dispatch ticket"))
	}
	if err := job.ValidateArtifactEvidence(spec, result.Evidence); err != nil {
		return nil, probeError("GUEST_ARTIFACT_INSPECTION_PROTOCOL_ERROR", err)
	}
	for index, artifact := range spec.Artifacts {
		if result.Evidence[index].Path != artifact.Path {
			return nil, probeError("GUEST_ARTIFACT_INSPECTION_PROTOCOL_ERROR", fmt.Errorf("artifact-inspection result order differs at index %d", index))
		}
	}
	return append([]job.ArtifactEvidence(nil), result.Evidence...), nil
}
