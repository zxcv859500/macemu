package provisioning

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/zxcv859500/macemu/internal/storage"
)

const (
	defaultDownloadTimeout = 45 * time.Minute
	maxDownloadTimeout     = 4 * time.Hour
	allocationReportBytes  = 16 << 20
)

var errRedirectPolicy = errors.New("redirect violates the source host policy")

// Fetcher downloads manifest-pinned artifacts through the host's configured
// HTTP(S) proxy and stores them create-only beneath a private run directory.
type Fetcher struct {
	Client   *http.Client
	Timeout  time.Duration
	Progress func(allocatedBytes uint64, complete bool) error
}

// NewFetcher creates a downloader that honors HTTP_PROXY/HTTPS_PROXY while
// keeping Cloud egress policy on the host side.
func NewFetcher() *Fetcher {
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	transport := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           dialer.DialContext,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		ExpectContinueTimeout: time.Second,
		IdleConnTimeout:       30 * time.Second,
	}
	return &Fetcher{Client: &http.Client{Transport: transport}, Timeout: defaultDownloadTimeout}
}

// Result contains only digests, byte counts, and private local paths. Source
// URLs are deliberately omitted from returned values and safe errors.
type Result struct {
	PlanID         string           `json:"plan_id"`
	PlanSHA256     string           `json:"plan_sha256"`
	Artifacts      []ArtifactResult `json:"artifacts"`
	TotalSizeBytes uint64           `json:"total_size_bytes"`
}

type ArtifactResult struct {
	ID        string `json:"id"`
	Path      string `json:"path"`
	SizeBytes uint64 `json:"size_bytes"`
	SHA256    string `json:"sha256"`
	Cached    bool   `json:"cached"`
}

// Fetch validates the manifest again, downloads every source in sequence, and
// verifies its exact size and digest before returning a complete result.
func (fetcher *Fetcher) Fetch(ctx context.Context, manifest Manifest, runDir string) (Result, error) {
	if ctx == nil {
		return Result{}, errors.New("provisioning fetch: context is required")
	}
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	if fetcher == nil || fetcher.Client == nil {
		return Result{}, errors.New("provisioning fetch: HTTP client is required")
	}
	if err := manifest.Validate(); err != nil {
		return Result{}, err
	}
	timeout := fetcher.Timeout
	if timeout == 0 {
		timeout = defaultDownloadTimeout
	}
	if timeout < 0 || timeout > maxDownloadTimeout {
		return Result{}, fmt.Errorf("provisioning fetch: timeout must be in (0,%s]", maxDownloadTimeout)
	}
	if !filepath.IsAbs(runDir) || filepath.Clean(runDir) != runDir {
		return Result{}, errors.New("provisioning fetch: run directory must be absolute and clean")
	}
	if err := requirePrivateDirectory(runDir); err != nil {
		return Result{}, fmt.Errorf("provisioning fetch: run directory: %w", err)
	}
	artifactDir := filepath.Join(runDir, "provisioning-artifacts", manifest.PlanID)
	if err := makePrivateDirectoryPath(filepath.Join(runDir, "provisioning-artifacts")); err != nil {
		return Result{}, fmt.Errorf("provisioning fetch: create artifact directory: %w", err)
	}
	if err := makePrivateDirectoryPath(artifactDir); err != nil {
		return Result{}, fmt.Errorf("provisioning fetch: create plan directory: %w", err)
	}
	manifestBytes, err := jsonMarshalManifest(manifest)
	if err != nil {
		return Result{}, fmt.Errorf("provisioning fetch: encode manifest: %w", err)
	}
	planDigest := sha256.Sum256(manifestBytes)
	result := Result{PlanID: manifest.PlanID, PlanSHA256: hex.EncodeToString(planDigest[:]), Artifacts: make([]ArtifactResult, 0, len(manifest.Artifacts))}
	var allocatedBytes uint64
	allowedHosts := make(map[string]struct{}, len(manifest.SourceHosts))
	for _, host := range manifest.SourceHosts {
		allowedHosts[strings.ToLower(strings.TrimSuffix(host, "."))] = struct{}{}
	}
	client := *fetcher.Client
	client.CheckRedirect = func(request *http.Request, via []*http.Request) error {
		if len(via) >= 3 || !allowedHTTPSURL(request.URL, allowedHosts) {
			return errRedirectPolicy
		}
		return nil
	}
	for _, artifact := range manifest.Artifacts {
		artifactResult, err := fetchArtifact(ctx, &client, timeout, artifactDir, artifact, allocatedBytes, fetcher.Progress)
		if err != nil {
			return Result{}, err
		}
		artifactAllocated, err := storage.AllocatedBytes(artifactResult.Path)
		if err != nil {
			return Result{}, fmt.Errorf("provisioning fetch: measure artifact %q allocation: %w", artifact.ID, err)
		}
		if artifactAllocated < artifact.SizeBytes {
			artifactAllocated = artifact.SizeBytes
		}
		if ^uint64(0)-allocatedBytes < artifactAllocated {
			return Result{}, fmt.Errorf("provisioning fetch: artifact allocation total overflowed")
		}
		allocatedBytes += artifactAllocated
		if fetcher.Progress != nil {
			if err := fetcher.Progress(allocatedBytes, false); err != nil {
				return Result{}, fmt.Errorf("provisioning fetch: report artifact allocation: %w", err)
			}
		}
		result.Artifacts = append(result.Artifacts, artifactResult)
		result.TotalSizeBytes += artifact.SizeBytes
	}
	if fetcher.Progress != nil {
		if err := fetcher.Progress(allocatedBytes, true); err != nil {
			return Result{}, fmt.Errorf("provisioning fetch: complete download allocation phase: %w", err)
		}
	}
	return result, nil
}

func fetchArtifact(ctx context.Context, client *http.Client, timeout time.Duration, artifactDir string, artifact Artifact, allocatedBefore uint64, progress func(uint64, bool) error) (ArtifactResult, error) {
	destination := filepath.Join(artifactDir, artifact.ID)
	if info, err := os.Lstat(destination); err == nil {
		return verifyCachedArtifact(destination, info, artifact)
	} else if !errors.Is(err, os.ErrNotExist) {
		return ArtifactResult{}, fmt.Errorf("provisioning fetch: inspect artifact %q destination: %w", artifact.ID, err)
	}
	requestContext, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	request, err := http.NewRequestWithContext(requestContext, http.MethodGet, artifact.URL, nil)
	if err != nil {
		return ArtifactResult{}, fmt.Errorf("provisioning fetch: artifact %q request is invalid", artifact.ID)
	}
	request.Header.Set("Accept-Encoding", "identity")
	request.Header.Set("User-Agent", "macemu-provisioning/1")
	response, err := client.Do(request)
	if err != nil {
		if errors.Is(err, errRedirectPolicy) {
			return ArtifactResult{}, fmt.Errorf("provisioning fetch: artifact %q redirect violates the source host policy", artifact.ID)
		}
		if requestContext.Err() != nil {
			return ArtifactResult{}, fmt.Errorf("provisioning fetch: artifact %q request ended: %w", artifact.ID, requestContext.Err())
		}
		return ArtifactResult{}, fmt.Errorf("provisioning fetch: artifact %q request failed", artifact.ID)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return ArtifactResult{}, fmt.Errorf("provisioning fetch: artifact %q returned HTTP %d", artifact.ID, response.StatusCode)
	}
	if encoding := response.Header.Get("Content-Encoding"); encoding != "" && !strings.EqualFold(encoding, "identity") {
		return ArtifactResult{}, fmt.Errorf("provisioning fetch: artifact %q used an unexpected content encoding", artifact.ID)
	}
	if response.ContentLength >= 0 && uint64(response.ContentLength) != artifact.SizeBytes {
		return ArtifactResult{}, fmt.Errorf("provisioning fetch: artifact %q content length does not match its manifest", artifact.ID)
	}
	file, err := os.OpenFile(destination, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			if info, statErr := os.Lstat(destination); statErr == nil {
				return verifyCachedArtifact(destination, info, artifact)
			}
		}
		return ArtifactResult{}, fmt.Errorf("provisioning fetch: create artifact %q: %w", artifact.ID, err)
	}
	complete := false
	defer func() {
		if !complete {
			_ = os.Remove(destination)
		}
	}()
	if err := file.Chmod(0o600); err != nil {
		_ = file.Close()
		return ArtifactResult{}, fmt.Errorf("provisioning fetch: secure artifact %q: %w", artifact.ID, err)
	}
	digest := sha256.New()
	var destinationWriter io.Writer = io.MultiWriter(file, digest)
	if progress != nil {
		destinationWriter = &allocationProgressWriter{
			writer: destinationWriter, path: destination, allocatedBefore: allocatedBefore, progress: progress,
		}
	}
	written, copyErr := io.Copy(destinationWriter, io.LimitReader(response.Body, int64(artifact.SizeBytes)+1))
	if copyErr != nil {
		_ = file.Close()
		if requestContext.Err() != nil {
			return ArtifactResult{}, fmt.Errorf("provisioning fetch: artifact %q download ended: %w", artifact.ID, requestContext.Err())
		}
		return ArtifactResult{}, fmt.Errorf("provisioning fetch: artifact %q download failed: %w", artifact.ID, copyErr)
	}
	if uint64(written) != artifact.SizeBytes {
		_ = file.Close()
		return ArtifactResult{}, fmt.Errorf("provisioning fetch: artifact %q byte count does not match its manifest", artifact.ID)
	}
	if got := hex.EncodeToString(digest.Sum(nil)); got != artifact.SHA256 {
		_ = file.Close()
		return ArtifactResult{}, fmt.Errorf("provisioning fetch: artifact %q SHA-256 does not match its manifest", artifact.ID)
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return ArtifactResult{}, fmt.Errorf("provisioning fetch: sync artifact %q: %w", artifact.ID, err)
	}
	if err := file.Close(); err != nil {
		return ArtifactResult{}, fmt.Errorf("provisioning fetch: close artifact %q: %w", artifact.ID, err)
	}
	complete = true
	return ArtifactResult{ID: artifact.ID, Path: destination, SizeBytes: artifact.SizeBytes, SHA256: artifact.SHA256}, nil
}

type allocationProgressWriter struct {
	writer           io.Writer
	path             string
	allocatedBefore  uint64
	progress         func(uint64, bool) error
	bytesWritten     uint64
	bytesSinceReport uint64
}

func (writer *allocationProgressWriter) Write(data []byte) (int, error) {
	written, writeErr := writer.writer.Write(data)
	writer.bytesWritten += uint64(written)
	writer.bytesSinceReport += uint64(written)
	if written != 0 && writer.bytesSinceReport >= allocationReportBytes {
		allocated, err := storage.AllocatedBytes(writer.path)
		if err != nil {
			return written, fmt.Errorf("measure downloaded artifact allocation: %w", err)
		}
		if allocated < writer.bytesWritten {
			allocated = writer.bytesWritten
		}
		if ^uint64(0)-writer.allocatedBefore < allocated {
			return written, errors.New("downloaded artifact allocation total overflowed")
		}
		if err := writer.progress(writer.allocatedBefore+allocated, false); err != nil {
			return written, fmt.Errorf("report downloaded artifact allocation: %w", err)
		}
		writer.bytesSinceReport = 0
	}
	return written, writeErr
}

func verifyCachedArtifact(path string, info os.FileInfo, artifact Artifact) (ArtifactResult, error) {
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 || uint64(info.Size()) != artifact.SizeBytes {
		return ArtifactResult{}, fmt.Errorf("provisioning fetch: existing artifact %q is not a matching private regular file", artifact.ID)
	}
	file, err := os.Open(path)
	if err != nil {
		return ArtifactResult{}, fmt.Errorf("provisioning fetch: open cached artifact %q: %w", artifact.ID, err)
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !os.SameFile(info, opened) || !opened.Mode().IsRegular() || opened.Mode().Perm() != 0o600 || uint64(opened.Size()) != artifact.SizeBytes {
		return ArtifactResult{}, fmt.Errorf("provisioning fetch: cached artifact %q changed while opening", artifact.ID)
	}
	hash := sha256.New()
	written, err := io.Copy(hash, io.LimitReader(file, int64(artifact.SizeBytes)+1))
	if err != nil || uint64(written) != artifact.SizeBytes || hex.EncodeToString(hash.Sum(nil)) != artifact.SHA256 {
		return ArtifactResult{}, fmt.Errorf("provisioning fetch: cached artifact %q does not match its manifest", artifact.ID)
	}
	return ArtifactResult{ID: artifact.ID, Path: path, SizeBytes: artifact.SizeBytes, SHA256: artifact.SHA256, Cached: true}, nil
}

func allowedHTTPSURL(value *url.URL, hosts map[string]struct{}) bool {
	if value == nil || value.Scheme != "https" || value.User != nil || value.Fragment != "" || value.RawQuery != "" || value.Hostname() == "" {
		return false
	}
	if port := value.Port(); port != "" && port != "443" {
		return false
	}
	_, ok := hosts[strings.ToLower(strings.TrimSuffix(value.Hostname(), "."))]
	return ok
}

func requirePrivateDirectory(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o077 != 0 {
		return errors.New("directory must be private, a directory, and not a symlink")
	}
	return nil
}

func makePrivateDirectoryPath(path string) error {
	if err := os.Mkdir(path, 0o700); err == nil {
		return requirePrivateDirectory(path)
	} else if !errors.Is(err, os.ErrExist) {
		return err
	}
	return requirePrivateDirectory(path)
}

func jsonMarshalManifest(manifest Manifest) ([]byte, error) {
	return json.Marshal(manifest)
}
