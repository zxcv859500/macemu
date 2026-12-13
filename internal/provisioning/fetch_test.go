package provisioning

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestFetcherDownloadsVerifiesAndReusesPinnedArtifact(t *testing.T) {
	body := []byte("verified toolchain package bytes")
	var requests atomic.Int32
	server, client := newPackageTestServer(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		requests.Add(1)
		if request.URL.Path != "/swift-tools.pkg" {
			http.NotFound(writer, request)
			return
		}
		writer.WriteHeader(http.StatusOK)
		_, _ = writer.Write(body)
	}))
	defer server.Close()
	manifest := testManifest(server.Listener.Addr().(*net.TCPAddr).Port, body)
	root := t.TempDir()
	fetcher := &Fetcher{Client: client, Timeout: 2 * time.Second}

	first, err := fetcher.Fetch(context.Background(), manifest, root)
	if err != nil {
		t.Fatalf("Fetch first artifact: %v", err)
	}
	if len(first.Artifacts) != 1 || first.Artifacts[0].Cached || first.Artifacts[0].SizeBytes != uint64(len(body)) || first.Artifacts[0].SHA256 != digest(body) {
		t.Fatalf("first fetch result=%+v", first)
	}
	info, err := os.Stat(first.Artifacts[0].Path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("artifact stat=%v error=%v, want mode 0600", info, err)
	}
	got, err := os.ReadFile(first.Artifacts[0].Path)
	if err != nil || string(got) != string(body) {
		t.Fatalf("artifact bytes=%q error=%v", got, err)
	}

	second, err := fetcher.Fetch(context.Background(), manifest, root)
	if err != nil {
		t.Fatalf("Fetch cached artifact: %v", err)
	}
	if len(second.Artifacts) != 1 || !second.Artifacts[0].Cached || requests.Load() != 1 {
		t.Fatalf("cached result=%+v requests=%d, want one network request", second, requests.Load())
	}
}

func TestFetcherReportsAllocatedDownloadProgressAndCompletion(t *testing.T) {
	body := bytes.Repeat([]byte("p"), 20<<20)
	server, client := newPackageTestServer(t, http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		_, _ = writer.Write(body)
	}))
	defer server.Close()
	manifest := testManifest(server.Listener.Addr().(*net.TCPAddr).Port, body)
	var allocated []uint64
	var completed []bool
	fetcher := &Fetcher{Client: client, Timeout: 5 * time.Second}
	fetcher.Progress = func(bytes uint64, complete bool) error {
		allocated = append(allocated, bytes)
		completed = append(completed, complete)
		return nil
	}
	result, err := fetcher.Fetch(context.Background(), manifest, t.TempDir())
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if len(result.Artifacts) != 1 || len(allocated) < 3 {
		t.Fatalf("Fetch result=%+v progress=%v, want intermediate, artifact-complete, and phase-complete reports", result, allocated)
	}
	for index, value := range allocated {
		if index != 0 && value < allocated[index-1] {
			t.Fatalf("allocated progress regressed: %v", allocated)
		}
		if completed[index] != (index == len(completed)-1) {
			t.Fatalf("complete flags=%v, want only the final report to complete the phase", completed)
		}
	}
	if allocated[len(allocated)-1] == 0 || allocated[len(allocated)-1] != allocated[len(allocated)-2] {
		t.Fatalf("phase completion allocation=%v, want final allocation repeated", allocated)
	}
}

func TestFetcherStopsAndRemovesPartialArtifactWhenProgressIsRejected(t *testing.T) {
	body := bytes.Repeat([]byte("p"), 20<<20)
	server, client := newPackageTestServer(t, http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		_, _ = writer.Write(body)
	}))
	defer server.Close()
	manifest := testManifest(server.Listener.Addr().(*net.TCPAddr).Port, body)
	root := t.TempDir()
	monitorErr := errors.New("storage monitor rejected allocation")
	var reported bool
	fetcher := &Fetcher{Client: client, Timeout: 5 * time.Second}
	fetcher.Progress = func(_ uint64, complete bool) error {
		if !complete {
			reported = true
			return monitorErr
		}
		return nil
	}
	if _, err := fetcher.Fetch(context.Background(), manifest, root); !errors.Is(err, monitorErr) {
		t.Fatalf("Fetch progress rejection error=%v, want %v", err, monitorErr)
	}
	if !reported {
		t.Fatal("Fetch never reported intermediate allocation")
	}
	artifactPath := filepath.Join(root, "provisioning-artifacts", manifest.PlanID, manifest.Artifacts[0].ID)
	if _, err := os.Lstat(artifactPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("partial artifact remains after storage rejection: %v", err)
	}
}

func TestFetcherRemovesDigestMismatchAndNeverOverwrites(t *testing.T) {
	body := []byte("unexpected bytes")
	server, client := newPackageTestServer(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		_, _ = writer.Write(body)
	}))
	defer server.Close()
	manifest := testManifest(server.Listener.Addr().(*net.TCPAddr).Port, body)
	manifest.Artifacts[0].SHA256 = strings.Repeat("0", 64)
	root := t.TempDir()
	fetcher := &Fetcher{Client: client, Timeout: 2 * time.Second}
	if _, err := fetcher.Fetch(context.Background(), manifest, root); err == nil || !strings.Contains(err.Error(), "SHA-256") {
		t.Fatalf("Fetch digest mismatch error=%v", err)
	}
	artifactDir := filepath.Join(root, "provisioning-artifacts", manifest.PlanID)
	if _, err := os.Lstat(filepath.Join(artifactDir, manifest.Artifacts[0].ID)); !os.IsNotExist(err) {
		t.Fatalf("partial or mismatched artifact remains: %v", err)
	}
	if err := os.WriteFile(filepath.Join(artifactDir, manifest.Artifacts[0].ID), []byte("caller data"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := fetcher.Fetch(context.Background(), manifest, root); err == nil || !strings.Contains(err.Error(), "existing artifact") {
		t.Fatalf("Fetch overwrote an existing unverified file: %v", err)
	}
}

func TestFetcherRejectsMismatchedLengthAndUnapprovedRedirect(t *testing.T) {
	body := []byte("bounded")
	var redirect bool
	server, client := newPackageTestServer(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if redirect {
			http.Redirect(writer, request, "https://unlisted.example/package", http.StatusFound)
			return
		}
		_, _ = writer.Write(body)
	}))
	defer server.Close()
	root := t.TempDir()
	fetcher := &Fetcher{Client: client, Timeout: 2 * time.Second}
	manifest := testManifest(server.Listener.Addr().(*net.TCPAddr).Port, body)
	manifest.Artifacts[0].SizeBytes++
	if _, err := fetcher.Fetch(context.Background(), manifest, root); err == nil || !strings.Contains(err.Error(), "content length") {
		t.Fatalf("Fetch mismatched Content-Length error=%v", err)
	}
	redirect = true
	manifest = testManifest(server.Listener.Addr().(*net.TCPAddr).Port, body)
	if _, err := fetcher.Fetch(context.Background(), manifest, root); err == nil || !strings.Contains(err.Error(), "redirect violates") {
		t.Fatalf("Fetch unapproved redirect error=%v", err)
	}
}

func TestFetcherHonorsContextCancellation(t *testing.T) {
	started := make(chan struct{})
	server, client := newPackageTestServer(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		close(started)
		<-request.Context().Done()
	}))
	defer server.Close()
	body := []byte("later")
	manifest := testManifest(server.Listener.Addr().(*net.TCPAddr).Port, body)
	root := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan error, 1)
	go func() {
		_, err := (&Fetcher{Client: client, Timeout: time.Minute}).Fetch(ctx, manifest, root)
		result <- err
	}()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		cancel()
		t.Fatal("artifact request did not reach the local source")
	}
	cancel()
	select {
	case err := <-result:
		if err == nil || !strings.Contains(err.Error(), "context canceled") {
			t.Fatalf("Fetch cancellation error=%v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Fetch did not stop after context cancellation")
	}
}

func testManifest(_ int, body []byte) Manifest {
	return Manifest{
		SchemaVersion: ManifestVersion, PlanID: "toolchain-001", SourceHosts: []string{"packages.example"},
		Artifacts: []Artifact{{
			ID: "swift-tools", URL: "https://packages.example/swift-tools.pkg",
			SizeBytes: uint64(len(body)), SHA256: digest(body),
		}},
	}
}

func newPackageTestServer(t *testing.T, handler http.Handler) (*httptest.Server, *http.Client) {
	t.Helper()
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "packages.example"},
		DNSNames: []string{"packages.example"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	certificateBytes, err := x509.CreateCertificate(rand.Reader, template, template, publicKey, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	privateKeyBytes, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := tls.X509KeyPair(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificateBytes}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateKeyBytes}))
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{Certificates: []tls.Certificate{certificate}}
	server.StartTLS()
	t.Cleanup(server.Close)
	client := server.Client()
	transport := client.Transport.(*http.Transport).Clone()
	transport.Proxy = nil
	serverAddress := server.Listener.Addr().String()
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		if _, _, splitErr := net.SplitHostPort(address); splitErr != nil {
			return nil, splitErr
		}
		return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, network, serverAddress)
	}
	client.Transport = transport
	return server, client
}

func TestFetcherRejectsNonPrivateOrUncleanRunDirectory(t *testing.T) {
	manifest := testManifest(443, []byte("x"))
	fetcher := NewFetcher()
	if _, err := fetcher.Fetch(context.Background(), manifest, "."); err == nil || !strings.Contains(err.Error(), "absolute and clean") {
		t.Fatalf("Fetch relative run directory error=%v", err)
	}
}

func TestDigestHelperMatchesSHA256(t *testing.T) {
	want := sha256.Sum256([]byte("x"))
	if got := digest([]byte("x")); got != hex.EncodeToString(want[:]) {
		t.Fatalf("digest=%s, want %s", got, hex.EncodeToString(want[:]))
	}
}
