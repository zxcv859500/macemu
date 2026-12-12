// macemu-guest-runner is the pinned Darwin/arm64 helper copied into a private
// run directory and invoked by the host over authenticated SSH.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/zxcv859500/macemu/internal/guestprotocol"
	"github.com/zxcv859500/macemu/internal/job"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) == 2 && args[0] == "--handshake" {
		if err := guestprotocol.Handshake(os.Stdout, args[1]); err != nil {
			fmt.Fprintln(os.Stderr, "guest runner handshake failed")
			return 2
		}
		return 0
	}
	if len(args) == 2 && args[0] == "--extract" {
		return extractSource(args[1])
	}
	if len(args) == 2 && args[0] == "--inspect-artifacts" {
		return inspectArtifacts(args[1])
	}
	if len(args) != 2 || args[0] != "--run" || args[1] == "" {
		fmt.Fprintln(os.Stderr, "usage: macemu-guest-runner --handshake NONCE | --extract RUN_ROOT | --inspect-artifacts JOB_ROOT | --run JOB_ROOT")
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := guestprotocol.Serve(ctx, args[1], os.Stdin, os.Stdout); err != nil {
		if !errors.Is(err, context.Canceled) {
			fmt.Fprintln(os.Stderr, "guest runner protocol failed")
		}
		return 4
	}
	return 0
}

func inspectArtifacts(jobRoot string) int {
	return inspectArtifactsWithStreams(jobRoot, os.Stdin, os.Stdout, os.Stderr)
}

func inspectArtifactsWithStreams(jobRoot string, input io.Reader, output, diagnostics io.Writer) int {
	if !filepath.IsAbs(jobRoot) || filepath.Clean(jobRoot) != jobRoot || strings.Contains(jobRoot, "..") {
		fmt.Fprintln(diagnostics, "guest runner artifact inspection rejected an invalid job root")
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	requestBytes, err := readArtifactInspectRequest(input)
	if err != nil {
		fmt.Fprintln(diagnostics, "guest runner artifact inspection rejected an invalid request")
		return 2
	}
	request, spec, err := guestprotocol.DecodeArtifactInspectRequest(requestBytes)
	if err != nil {
		fmt.Fprintln(diagnostics, "guest runner artifact inspection rejected an invalid ticket or job spec")
		return 2
	}
	inspectCtx, cancel := context.WithTimeout(ctx, time.Duration(spec.TimeoutSeconds)*time.Second)
	defer cancel()
	evidence, err := job.InspectArtifacts(inspectCtx, jobRoot, spec, job.DefaultPolicy())
	if err != nil {
		fmt.Fprintln(diagnostics, "guest runner artifact inspection failed")
		return 4
	}
	if err := job.ValidateArtifactEvidence(spec, evidence); err != nil {
		fmt.Fprintln(diagnostics, "guest runner artifact inspection produced invalid evidence")
		return 4
	}
	response := guestprotocol.ArtifactInspectResult{
		Version: guestprotocol.Version, RunID: request.RunID, JobID: request.JobID,
		RequestID: request.RequestID, Nonce: request.Nonce, SpecDigest: request.SpecDigest,
		Evidence: evidence,
	}
	encoded, err := guestprotocol.EncodeArtifactInspectResult(response)
	if err != nil {
		fmt.Fprintln(diagnostics, "guest runner artifact inspection produced an oversized or invalid response")
		return 4
	}
	if _, err := output.Write(encoded); err != nil {
		fmt.Fprintln(diagnostics, "guest runner could not return artifact inspection evidence")
		return 4
	}
	return 0
}

func extractSource(runRoot string) int {
	return extractSourceWithStreams(runRoot, os.Stdin, os.Stdout, os.Stderr)
}

func extractSourceWithStreams(runRoot string, input io.Reader, output, diagnostics io.Writer) int {
	if !filepath.IsAbs(runRoot) || filepath.Clean(runRoot) != runRoot || strings.Contains(runRoot, "..") {
		fmt.Fprintln(diagnostics, "guest runner source extraction rejected an invalid root")
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	requestBytes, err := readSourceExtractRequest(input)
	if err != nil {
		fmt.Fprintln(diagnostics, "guest runner source extraction rejected an invalid request")
		return 2
	}
	request, spec, err := guestprotocol.DecodeSourceExtractRequest(requestBytes)
	if err != nil {
		fmt.Fprintln(diagnostics, "guest runner source extraction rejected an invalid ticket or job spec")
		return 2
	}
	archiveParts := strings.Split(spec.Source.Archive, "/")
	if archiveParts[0] == guestprotocol.GuestJobRootName || archiveParts[0] == "macemu-guest-runner" {
		fmt.Fprintln(diagnostics, "guest runner source archive uses a reserved path")
		return 2
	}
	extractCtx, cancel := context.WithTimeout(ctx, time.Duration(spec.TimeoutSeconds)*time.Second)
	defer cancel()
	jobRoot := filepath.Join(runRoot, guestprotocol.GuestJobRootName)
	archive, err := job.ExtractSourceArchive(extractCtx, runRoot, jobRoot, spec, job.DefaultPolicy())
	if err != nil {
		fmt.Fprintln(diagnostics, "guest runner source extraction failed")
		return 4
	}
	response := guestprotocol.SourceExtractResult{
		Version: guestprotocol.Version, RunID: request.RunID, JobID: request.JobID,
		RequestID: request.RequestID, Nonce: request.Nonce, SpecDigest: request.SpecDigest,
		JobRoot: jobRoot, Archive: archive,
	}
	encoded, err := guestprotocol.EncodeSourceExtractResult(response)
	if err != nil {
		fmt.Fprintln(diagnostics, "guest runner source extraction produced invalid evidence")
		return 4
	}
	if _, err := output.Write(encoded); err != nil {
		fmt.Fprintln(diagnostics, "guest runner could not return extraction evidence")
		return 4
	}
	return 0
}

func readSourceExtractRequest(input io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(input, guestprotocol.MaxExtractRequestBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) == 0 || len(data) > guestprotocol.MaxExtractRequestBytes {
		return nil, errors.New("guest runner: source-extraction request exceeds its limit")
	}
	return data, nil
}

func readArtifactInspectRequest(input io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(input, guestprotocol.MaxExtractRequestBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) == 0 || len(data) > guestprotocol.MaxExtractRequestBytes {
		return nil, errors.New("guest runner: artifact-inspection request exceeds its limit")
	}
	return data, nil
}
