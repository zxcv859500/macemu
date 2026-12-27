// macemu-guest-runner is the pinned Darwin/arm64 helper copied into a private
// run directory and invoked by the host over authenticated SSH.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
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
	"github.com/zxcv859500/macemu/internal/guestprovision"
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
	if len(args) == 2 && args[0] == "--cleanup-job-tree" {
		return cleanupJobTree(args[1])
	}
	if len(args) == 2 && args[0] == "--inspect-artifacts" {
		return inspectArtifacts(args[1])
	}
	if len(args) == 2 && args[0] == "--read-artifact" {
		return readArtifact(args[1])
	}
	if len(args) == 2 && args[0] == "--install-packages" {
		return installProvisioningPackages(args[1])
	}
	if len(args) != 2 || args[0] != "--run" || args[1] == "" {
		fmt.Fprintln(os.Stderr, "usage: macemu-guest-runner --handshake NONCE | --extract RUN_ROOT | --cleanup-job-tree RUN_ROOT | --inspect-artifacts JOB_ROOT | --read-artifact JOB_ROOT | --install-packages RUN_ROOT | --run JOB_ROOT")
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

func installProvisioningPackages(runRoot string) int {
	return installProvisioningPackagesWithStreams(runRoot, os.Stdin, os.Stdout, os.Stderr, guestprovision.ExecCommandRunner{})
}

func installProvisioningPackagesWithStreams(runRoot string, input io.Reader, output, diagnostics io.Writer, runner guestprovision.CommandRunner) int {
	if !guestprotocol.ValidCleanupRunRoot(runRoot) {
		fmt.Fprintln(diagnostics, "guest runner provisioning rejected an invalid private run root")
		return 2
	}
	data, err := io.ReadAll(io.LimitReader(input, guestprotocol.MaxProvisioningInstallRequestBytes+1))
	if err != nil || len(data) == 0 || len(data) > guestprotocol.MaxProvisioningInstallRequestBytes {
		fmt.Fprintln(diagnostics, "guest runner provisioning rejected an empty or oversized request")
		return 2
	}
	request, err := guestprotocol.DecodeProvisioningInstallRequest(data)
	if err != nil || request.RunRoot != runRoot {
		fmt.Fprintln(diagnostics, "guest runner provisioning rejected an invalid or mismatched request")
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	result, installErr := guestprovision.InstallPackages(ctx, request, runner)
	if len(result.Packages) != 0 {
		encoded, encodeErr := guestprotocol.EncodeProvisioningInstallResult(result)
		if encodeErr != nil {
			fmt.Fprintln(diagnostics, "guest runner provisioning could not encode its result")
			return 4
		}
		written, writeErr := output.Write(encoded)
		if writeErr != nil || written != len(encoded) {
			fmt.Fprintln(diagnostics, "guest runner provisioning could not return its result")
			return 4
		}
	}
	if installErr != nil {
		fmt.Fprintln(diagnostics, "guest runner provisioning failed:", result.FailureCode)
		return 4
	}
	return 0
}

func cleanupJobTree(runRoot string) int {
	return cleanupJobTreeWithStreams(runRoot, os.Stdin, os.Stdout, os.Stderr)
}

func cleanupJobTreeWithStreams(runRoot string, input io.Reader, output, diagnostics io.Writer) int {
	if !guestprotocol.ValidCleanupRunRoot(runRoot) {
		fmt.Fprintln(diagnostics, "guest runner cleanup rejected an invalid private run root")
		return 2
	}
	requestBytes, err := readCleanupRequest(input)
	if err != nil {
		fmt.Fprintln(diagnostics, "guest runner cleanup rejected an invalid request")
		return 2
	}
	request, err := guestprotocol.DecodeCleanupRequest(requestBytes)
	if err != nil || request.RunRoot != runRoot {
		fmt.Fprintln(diagnostics, "guest runner cleanup rejected a mismatched ticket or run root")
		return 2
	}
	if err := removeGuestJobTree(runRoot); err != nil {
		fmt.Fprintln(diagnostics, "guest runner could not remove the private job tree")
		return 4
	}
	result := guestprotocol.CleanupResult{
		Version: guestprotocol.Version, RunID: request.RunID, JobID: request.JobID,
		RequestID: request.RequestID, Nonce: request.Nonce, SpecDigest: request.SpecDigest,
		RunRoot: runRoot, JobTreeAbsent: true,
	}
	encoded, err := guestprotocol.EncodeCleanupResult(result)
	if err != nil {
		fmt.Fprintln(diagnostics, "guest runner cleanup could not encode its result")
		return 4
	}
	if _, err := output.Write(encoded); err != nil {
		fmt.Fprintln(diagnostics, "guest runner cleanup could not return its result")
		return 4
	}
	return 0
}

func removeGuestJobTree(runRoot string) error {
	info, err := os.Lstat(runRoot)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() || info.Mode().Perm()&0o077 != 0 {
		return errors.New("guest runner cleanup: run root is not a private real directory")
	}
	root, err := os.OpenRoot(runRoot)
	if err != nil {
		return err
	}
	defer root.Close()
	openedInfo, err := root.Stat(".")
	if err != nil || !os.SameFile(info, openedInfo) || !openedInfo.IsDir() || openedInfo.Mode().Perm()&0o077 != 0 {
		if err != nil {
			return err
		}
		return errors.New("guest runner cleanup: run root changed while opening")
	}
	if err := root.RemoveAll(guestprotocol.GuestJobRootName); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if _, err := root.Lstat(guestprotocol.GuestJobRootName); !errors.Is(err, os.ErrNotExist) {
		if err == nil {
			return errors.New("guest runner cleanup: job tree still exists")
		}
		return err
	}
	return nil
}

func readCleanupRequest(input io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(input, guestprotocol.MaxCleanupMessageBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) == 0 || len(data) > guestprotocol.MaxCleanupMessageBytes {
		return nil, errors.New("guest runner: cleanup request is empty or oversized")
	}
	return data, nil
}

func readArtifact(jobRoot string) int {
	return readArtifactWithStreams(jobRoot, os.Stdin, os.Stdout, os.Stderr)
}

func readArtifactWithStreams(jobRoot string, input io.Reader, output, diagnostics io.Writer) int {
	if !filepath.IsAbs(jobRoot) || filepath.Clean(jobRoot) != jobRoot || strings.Contains(jobRoot, "..") {
		fmt.Fprintln(diagnostics, "guest runner artifact read rejected an invalid job root")
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	requestBytes, err := readArtifactReadRequest(input)
	if err != nil {
		fmt.Fprintln(diagnostics, "guest runner artifact read rejected an invalid request")
		return 2
	}
	request, _, err := guestprotocol.DecodeArtifactReadRequest(requestBytes)
	if err != nil {
		fmt.Fprintln(diagnostics, "guest runner artifact read rejected an invalid ticket or job spec")
		return 2
	}
	source, err := job.NewLocalArtifactSource(jobRoot)
	if err != nil {
		fmt.Fprintln(diagnostics, "guest runner artifact read could not open the private job root")
		return 4
	}
	defer source.Close()
	reader, err := source.OpenArtifact(ctx, request.Path)
	if err != nil {
		fmt.Fprintln(diagnostics, "guest runner artifact read could not open the declared file")
		return 4
	}
	file, ok := reader.(*os.File)
	if !ok {
		_ = reader.Close()
		fmt.Fprintln(diagnostics, "guest runner artifact read received an invalid file handle")
		return 4
	}
	before, err := file.Stat()
	if err != nil || !before.Mode().IsRegular() || before.Size() != request.Evidence.Size {
		_ = file.Close()
		fmt.Fprintln(diagnostics, "guest runner artifact changed after inspection")
		return 4
	}
	hash := sha256.New()
	readBytes, readErr := io.Copy(hash, io.LimitReader(guestRunnerContextReader{ctx: ctx, reader: file}, before.Size()+1))
	afterHash, statErr := file.Stat()
	if readErr != nil || statErr != nil || readBytes != request.Evidence.Size || !afterHash.Mode().IsRegular() || afterHash.Size() != before.Size() || !os.SameFile(before, afterHash) ||
		"sha256:"+hex.EncodeToString(hash.Sum(nil)) != strings.ToLower(request.Evidence.SHA256) {
		_ = file.Close()
		fmt.Fprintln(diagnostics, "guest runner artifact no longer matches its inspection evidence")
		return 4
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		_ = file.Close()
		fmt.Fprintln(diagnostics, "guest runner artifact could not be rewound")
		return 4
	}
	written, copyErr := io.CopyN(output, guestRunnerContextReader{ctx: ctx, reader: file}, request.Evidence.Size)
	afterRead, afterReadErr := file.Stat()
	closeErr := file.Close()
	if copyErr != nil || afterReadErr != nil || closeErr != nil || written != request.Evidence.Size || !afterRead.Mode().IsRegular() || afterRead.Size() != request.Evidence.Size || !os.SameFile(before, afterRead) {
		fmt.Fprintln(diagnostics, "guest runner artifact stream ended before the inspected size")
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
	return extractSourceWithArchiveExtractor(runRoot, input, output, diagnostics, func(ctx context.Context, root, destination string, spec job.Spec) (job.ArchiveResult, error) {
		return job.ExtractSourceArchive(ctx, root, destination, spec, job.DefaultPolicy())
	})
}

func extractSourceWithArchiveExtractor(runRoot string, input io.Reader, output, diagnostics io.Writer, extract func(context.Context, string, string, job.Spec) (job.ArchiveResult, error)) int {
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
	archive, err := extract(extractCtx, runRoot, jobRoot, spec)
	if err != nil {
		fmt.Fprintln(diagnostics, "guest runner source extraction failed")
		return 4
	}
	if err := validateExtractedWorkingDirectory(jobRoot, spec.WorkingDirectory); err != nil {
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

func validateExtractedWorkingDirectory(jobRoot, workingDirectory string) error {
	rootInfo, err := os.Lstat(jobRoot)
	if err != nil {
		return err
	}
	if !rootInfo.IsDir() || rootInfo.Mode()&os.ModeSymlink != 0 {
		return errors.New("guest runner: extracted job root is not a real directory")
	}
	root, err := filepath.EvalSymlinks(jobRoot)
	if err != nil {
		return err
	}
	workDir, err := filepath.EvalSymlinks(filepath.Join(root, filepath.FromSlash(workingDirectory)))
	if err != nil {
		return err
	}
	rel, err := filepath.Rel(root, workDir)
	if err != nil || filepath.IsAbs(rel) || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return errors.New("guest runner: extracted working directory escapes the job root")
	}
	info, err := os.Stat(workDir)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return errors.New("guest runner: extracted working directory is not a directory")
	}
	return nil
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

func readArtifactReadRequest(input io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(input, guestprotocol.MaxExtractRequestBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) == 0 || len(data) > guestprotocol.MaxExtractRequestBytes {
		return nil, errors.New("guest runner: artifact-read request exceeds its limit")
	}
	return data, nil
}

type guestRunnerContextReader struct {
	ctx    context.Context
	reader io.Reader
}

func (r guestRunnerContextReader) Read(buffer []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.reader.Read(buffer)
}
