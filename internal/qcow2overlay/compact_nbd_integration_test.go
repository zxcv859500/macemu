package qcow2overlay

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/zxcv859500/macemu/internal/rangebacked"
	"github.com/zxcv859500/macemu/internal/stripenbd"
)

func TestCompactForRetentionIsolatesRangeBackedCompareConnections(t *testing.T) {
	qemuImg := os.Getenv("MACEMU_QEMU_IMG")
	qemuIO := os.Getenv("MACEMU_QEMU_IO")
	libraryPath := os.Getenv("MACEMU_QEMU_LIBRARY_PATH")
	if qemuImg == "" || qemuIO == "" {
		t.Skip("set MACEMU_QEMU_IMG and MACEMU_QEMU_IO to run range-backed compaction integration")
	}
	for _, tool := range []string{qemuImg, qemuIO} {
		info, err := os.Stat(tool)
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
			t.Fatalf("QEMU tool %q is unavailable: %v", tool, err)
		}
	}

	runDir := t.TempDir()
	if err := os.Chmod(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(runDir, "private"), 0o700); err != nil {
		t.Fatal(err)
	}
	const virtualBytes = int64(32 << 20)
	baseDevice, err := rangebacked.New(rangebacked.Manifest{
		SchemaVersion: 1,
		SizeBytes:     uint64(virtualBytes),
		BlockBytes:    4096,
		Extents:       []rangebacked.Extent{{LogicalOffset: 0, Length: uint64(virtualBytes), Zero: true}},
	}, rangebacked.Options{CacheBytes: 4096})
	if err != nil {
		t.Fatal(err)
	}
	rawDir, err := stripenbd.CreatePrivateSocketDir()
	if err != nil {
		_ = baseDevice.Close()
		t.Fatal(err)
	}
	rawSocket := filepath.Join(rawDir, "b.sock")
	baseServer, err := stripenbd.StartReadOnly(rawSocket, baseDevice)
	if err != nil {
		_ = baseDevice.Close()
		_ = os.Remove(rawDir)
		t.Fatal(err)
	}
	backingURI, err := stripenbd.UnixSocketURI(rawSocket)
	if err != nil {
		_ = baseServer.Close()
		_ = baseDevice.Close()
		_ = os.Remove(rawDir)
		t.Fatal(err)
	}
	baseEndpoint := &stripedBaseEndpoint{
		socketDir: rawDir,
		uri:       backingURI,
		rangeMap:  &rangeMapEndpoint{device: baseDevice, rawServer: baseServer, rawDir: rawDir},
	}
	t.Cleanup(func() { _ = baseEndpoint.close() })

	rootPath := filepath.Join(runDir, "root-overlay.qcow2")
	if _, err := runQEMUImg(context.Background(), qemuImg, runDir, libraryPath,
		"create", "-f", "qcow2", "-o", "cluster_size=4096,compression_type=zstd",
		"-b", backingURI, "-F", "raw", rootPath, fmt.Sprint(virtualBytes)); err != nil {
		t.Fatal(err)
	}
	if output, err := exec.Command(qemuIO, "-f", "qcow2", "-c", "write -P 0x6b 0 1048576", rootPath).CombinedOutput(); err != nil {
		t.Fatalf("write compressible overlay data: %v: %s", err, output)
	}
	if err := os.Chmod(rootPath, 0o600); err != nil {
		t.Fatal(err)
	}
	auxPath := filepath.Join(runDir, "aux.img.trimmed")
	aux, err := os.OpenFile(auxPath, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := aux.Truncate(auxBytes); err != nil {
		_ = aux.Close()
		t.Fatal(err)
	}
	if err := aux.Sync(); err != nil {
		_ = aux.Close()
		t.Fatal(err)
	}
	if err := aux.Close(); err != nil {
		t.Fatal(err)
	}

	overlay := Overlay{
		Path: rootPath, AuxPath: auxPath, BaseNBDURI: backingURI, BaseFormat: "raw",
		VirtualBytes: virtualBytes, runDir: runDir, stripedBase: baseEndpoint,
	}
	report, err := overlay.CompactForRetention(context.Background(), qemuImg, libraryPath, 2*time.Minute)
	if err != nil {
		t.Fatalf("CompactForRetention: %v (report=%+v)", err, report)
	}
	if report.Status != "compacted" || !report.BackingPreserved || !report.ComparisonBackingIsolated ||
		!report.ContentComparePassed || !report.Qcow2CheckPassed || report.CompressedClusters == 0 ||
		report.ContentCompareMethod != "root_allocated_ranges" || report.ContentCompareBytes == 0 ||
		report.ContentCompareBytes >= uint64(virtualBytes) || report.ContentCompareRanges == 0 ||
		report.CompactedAllocatedBytes >= report.OriginalAllocatedBytes || report.BytesReclaimed == 0 {
		t.Fatalf("range-backed compaction did not prove safe storage savings: %+v", report)
	}
	t.Logf("bounded comparison checked %d bytes across %d root-owned ranges of a %d-byte virtual disk",
		report.ContentCompareBytes, report.ContentCompareRanges, virtualBytes)
}
