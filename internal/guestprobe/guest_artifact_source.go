package guestprobe

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os/exec"
	"sync"
	"time"

	"github.com/zxcv859500/macemu/internal/guestprotocol"
	"github.com/zxcv859500/macemu/internal/job"
)

// GuestArtifactSource streams ticket-bound artifact bytes directly over the
// pinned SSH channel. It does not stage untrusted guest-sized files locally.
type GuestArtifactSource struct {
	session  GuestCommandSession
	ticket   job.DispatchTicket
	spec     job.Spec
	evidence map[string]job.ArtifactEvidence
}

// NewGuestArtifactSource validates the inspection evidence and binds the
// source to one deployed runner session and canonical job ticket.
func NewGuestArtifactSource(session GuestCommandSession, ticket job.DispatchTicket, spec job.Spec, evidence []job.ArtifactEvidence) (*GuestArtifactSource, error) {
	if err := validateGuestCommandSession(session); err != nil {
		return nil, probeError("GUEST_ARTIFACT_TRANSFER_INVALID", err)
	}
	if err := spec.Validate(job.DefaultPolicy()); err != nil {
		return nil, probeError("GUEST_ARTIFACT_TRANSFER_INVALID", err)
	}
	if _, err := guestprotocol.NewArtifactInspectRequest(ticket, spec); err != nil {
		return nil, probeError("GUEST_ARTIFACT_TRANSFER_INVALID", err)
	}
	if err := job.ValidateArtifactEvidence(spec, evidence); err != nil {
		return nil, probeError("GUEST_ARTIFACT_TRANSFER_INVALID", err)
	}
	for index, artifact := range spec.Artifacts {
		if evidence[index].Path != artifact.Path {
			return nil, probeError("GUEST_ARTIFACT_TRANSFER_INVALID", errors.New("artifact evidence order differs from the declared spec"))
		}
	}
	if session.Timeout < time.Duration(spec.TimeoutSeconds)*time.Second+5*time.Second {
		return nil, probeError("GUEST_ARTIFACT_TRANSFER_INVALID", errors.New("SSH session timeout must cover artifact transfer"))
	}
	observed := make(map[string]job.ArtifactEvidence, len(evidence))
	for _, item := range evidence {
		observed[item.Path] = item
	}
	return &GuestArtifactSource{session: session, ticket: ticket, spec: spec, evidence: observed}, nil
}

// OpenArtifact starts one bounded remote read for a path previously reported
// present by the guest inspector. The collector hashes the stream again.
func (source *GuestArtifactSource) OpenArtifact(ctx context.Context, name string) (io.ReadCloser, error) {
	if ctx == nil || source == nil {
		return nil, probeError("GUEST_ARTIFACT_TRANSFER_INVALID", errors.New("context and artifact source are required"))
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	evidence, ok := source.evidence[name]
	if !ok || evidence.Status != job.ArtifactPresent {
		return nil, probeError("GUEST_ARTIFACT_TRANSFER_INVALID", errors.New("artifact was not reported present by the matching inspection"))
	}
	request, err := guestprotocol.NewArtifactReadRequest(source.ticket, source.spec, evidence)
	if err != nil {
		return nil, probeError("GUEST_ARTIFACT_TRANSFER_INVALID", err)
	}
	encoded, err := guestprotocol.EncodeArtifactReadRequest(request)
	if err != nil {
		return nil, probeError("GUEST_ARTIFACT_TRANSFER_INVALID", err)
	}
	operationContext, cancel := context.WithTimeout(ctx, source.session.Timeout)
	connectTimeout := source.session.Timeout
	if connectTimeout > 10*time.Second {
		connectTimeout = 10 * time.Second
	}
	target := Request{Port: source.session.Port, Credentials: source.session.Credentials, Timeout: connectTimeout}
	remoteCommand := "exec " + source.session.Deployment.RemoteRunnerPath + " --read-artifact " + source.session.Deployment.RemoteDirectory + "/" + guestprotocol.GuestJobRootName
	cmd := exec.CommandContext(operationContext, source.session.SSHProgram, sshCommandArgs(target, remoteCommand)...)
	cmd.Dir = source.session.RunDir
	cmd.Env = []string{"HOME=" + source.session.RunDir, "PATH=/usr/bin:/bin", "LC_ALL=C"}
	cmd.Stdin = bytes.NewReader(encoded)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		cancel()
		return nil, probeError("GUEST_ARTIFACT_TRANSFER_FAILED", errors.New("could not open artifact SSH stream"))
	}
	stderr := &boundedBuffer{limit: maximumOutputSize}
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		_ = stdout.Close()
		cancel()
		return nil, classifySSHFailure(ctx, operationContext, err, stderr.String())
	}
	return &guestArtifactStream{reader: stdout, command: cmd, stderr: stderr, parent: ctx, operation: operationContext, cancel: cancel}, nil
}

type guestArtifactStream struct {
	reader    io.ReadCloser
	command   *exec.Cmd
	stderr    *boundedBuffer
	parent    context.Context
	operation context.Context
	cancel    context.CancelFunc
	once      sync.Once
	closeErr  error
}

func (stream *guestArtifactStream) Read(buffer []byte) (int, error) {
	return stream.reader.Read(buffer)
}

func (stream *guestArtifactStream) Close() error {
	stream.once.Do(func() {
		_ = stream.reader.Close()
		waitErr := stream.command.Wait()
		if stream.stderr.Overflow {
			stream.closeErr = probeError("GUEST_ARTIFACT_TRANSFER_FAILED", errors.New("artifact SSH diagnostics exceeded their limit"))
		} else if waitErr != nil {
			stream.closeErr = classifySSHFailure(stream.parent, stream.operation, waitErr, stream.stderr.String())
		} else if err := stream.parent.Err(); err != nil {
			stream.closeErr = err
		}
		stream.cancel()
	})
	return stream.closeErr
}
