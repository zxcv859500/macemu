package rangebacked

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zxcv859500/macemu/internal/stripenbd"
)

func TestQEMUUsesRangeBackedNBDAsQCOW2OverlayBase(t *testing.T) {
	qemuImg := os.Getenv("MACEMU_QEMU_IMG")
	qemuIO := os.Getenv("MACEMU_QEMU_IO")
	if qemuImg == "" || qemuIO == "" {
		t.Skip("set MACEMU_QEMU_IMG and MACEMU_QEMU_IO to run the pinned-QEMU range-backed integration")
	}
	for _, path := range []string{qemuImg, qemuIO} {
		info, err := os.Stat(path)
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
			t.Fatalf("QEMU tool %q is unavailable or not executable: %v", path, err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	const sourceSize = 64 << 10
	sourceBytes := make([]byte, sourceSize)
	for i := range sourceBytes {
		sourceBytes[i] = 0x4a
	}
	var rangeRequests atomic.Int32
	httpServer := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodGet || request.Header.Get("Range") != "bytes=0-65535" || request.Header.Get("If-Match") != `"fixture-v1"` {
			http.Error(writer, "unexpected source request", http.StatusBadRequest)
			return
		}
		rangeRequests.Add(1)
		writer.Header().Set("ETag", `"fixture-v1"`)
		writer.Header().Set("Content-Range", "bytes 0-65535/65536")
		writer.Header().Set("Content-Length", "65536")
		writer.WriteHeader(http.StatusPartialContent)
		_, _ = writer.Write(sourceBytes)
	}))
	defer httpServer.Close()
	digest := sha256.Sum256(sourceBytes)
	host := strings.TrimPrefix(httpServer.URL, "http://")
	manifest := Manifest{
		SchemaVersion: manifestVersion,
		SizeBytes:     128 << 10,
		BlockBytes:    4096,
		AllowedHosts:  []string{strings.ToLower(host)},
		Sources:       []Source{{ID: "base", URL: httpServer.URL, SizeBytes: sourceSize, ETag: `"fixture-v1"`}},
		Extents: []Extent{
			{LogicalOffset: 0, Length: sourceSize, SourceID: "base", SHA256: hex.EncodeToString(digest[:])},
			{LogicalOffset: sourceSize, Length: sourceSize, Zero: true},
		},
	}
	device, err := New(manifest, Options{CacheBytes: sourceSize, RequestTimeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	serverDir := t.TempDir()
	if err := os.Chmod(serverDir, 0o700); err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(serverDir, "range.sock")
	nbdServer, err := stripenbd.Start(socket, device)
	if err != nil {
		t.Fatalf("start range-backed NBD: %v", err)
	}
	defer func() {
		if err := nbdServer.Close(); err != nil {
			t.Errorf("close range-backed NBD: %v", err)
		}
	}()
	backingURI, err := stripenbd.UnixSocketURI(socket)
	if err != nil {
		t.Fatal(err)
	}
	workingDir := t.TempDir()
	overlay := filepath.Join(workingDir, "overlay.qcow2")
	if output, err := runRangeQEMU(ctx, qemuImg, workingDir, "create", "-f", "qcow2", "-F", "raw", "-b", backingURI, overlay, fmt.Sprint(128<<10)); err != nil {
		t.Fatalf("create writable QCOW2 overlay over range-backed NBD: %v: %s", err, output)
	}
	output, err := runRangeQEMU(ctx, qemuIO, workingDir, "-f", "qcow2",
		"-c", "read -P 0x4a 0 4096",
		"-c", fmt.Sprintf("read -P 0x00 %d 4096", sourceSize),
		"-c", "write -P 0xa5 0 4096",
		"-c", "read -P 0xa5 0 4096", overlay)
	if err != nil {
		t.Fatalf("read source and write QCOW2 overlay: %v: %s", err, output)
	}
	if rangeRequests.Load() == 0 {
		t.Fatal("QEMU did not request the mapped source range")
	}
	if got := device.SnapshotStats(); got.RangeBytes != sourceSize || got.CacheBytes != sourceSize || got.ActiveFetches != 0 {
		t.Fatalf("range-backed device stats=%+v", got)
	}
}

func runRangeQEMU(ctx context.Context, program, workingDir string, args ...string) ([]byte, error) {
	command := exec.CommandContext(ctx, program, args...)
	command.Dir = workingDir
	command.Env = appendEnvironment(os.Environ(), "LD_LIBRARY_PATH", os.Getenv("MACEMU_QEMU_LIBRARY_PATH"))
	return command.CombinedOutput()
}

func appendEnvironment(environment []string, key, value string) []string {
	if value == "" {
		return environment
	}
	prefix := key + "="
	result := make([]string, 0, len(environment)+1)
	for _, entry := range environment {
		if !strings.HasPrefix(entry, prefix) {
			result = append(result, entry)
		}
	}
	return append(result, prefix+value)
}
