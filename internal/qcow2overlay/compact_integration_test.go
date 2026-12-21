package qcow2overlay

import (
	"context"
	"crypto/rand"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestCompactForRetentionCompressesQCOW2Overlay(t *testing.T) {
	qemuImg := os.Getenv("MACEMU_QEMU_IMG")
	qemuIO := os.Getenv("MACEMU_QEMU_IO")
	libraryPath := os.Getenv("MACEMU_QEMU_LIBRARY_PATH")
	if qemuImg == "" || qemuIO == "" {
		t.Skip("set MACEMU_QEMU_IMG and MACEMU_QEMU_IO to run QCOW2 compaction integration")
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
	privateDir := filepath.Join(runDir, "private")
	if err := os.Mkdir(privateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	const virtualBytes = int64(32 << 20)
	basePath := filepath.Join(t.TempDir(), "backing.raw")
	if _, err := runQEMUImg(context.Background(), qemuImg, runDir, libraryPath,
		"create", "-f", "raw", basePath, fmt.Sprint(virtualBytes)); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(basePath, 0o600); err != nil {
		t.Fatal(err)
	}
	base, err := os.OpenFile(basePath, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	backingData := make([]byte, 8<<20)
	if _, err := rand.Read(backingData); err != nil {
		_ = base.Close()
		t.Fatal(err)
	}
	copy(backingData[16<<10:], []byte("preserve-backing-data"))
	if _, err := base.WriteAt(backingData, 8<<20); err != nil {
		_ = base.Close()
		t.Fatal(err)
	}
	if err := base.Sync(); err != nil {
		_ = base.Close()
		t.Fatal(err)
	}
	if err := base.Close(); err != nil {
		t.Fatal(err)
	}
	rootPath := filepath.Join(runDir, "root-overlay.qcow2")
	if _, err := runQEMUImg(context.Background(), qemuImg, runDir, libraryPath,
		"create", "-f", "qcow2", "-o", "cluster_size=4096,compression_type=zstd",
		"-b", basePath, "-F", "raw", rootPath, fmt.Sprint(virtualBytes)); err != nil {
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
		Path: rootPath, AuxPath: auxPath, BasePath: basePath, BaseFormat: "raw",
		VirtualBytes: virtualBytes, runDir: runDir,
	}
	report, err := overlay.CompactForRetention(context.Background(), qemuImg, libraryPath, 2*time.Minute)
	if err != nil {
		t.Fatalf("CompactForRetention: %v (report=%+v)", err, report)
	}
	if report.Status != "compacted" || !report.BackingPreserved || !report.ContentComparePassed ||
		!report.Qcow2CheckPassed || report.CompressedClusters == 0 || report.CompressedLogicalBytes == 0 ||
		report.CompactedAllocatedBytes >= report.OriginalAllocatedBytes || report.BytesReclaimed == 0 ||
		report.RequiredScratchBytes != compactScratchMarginBytes || report.ScratchReservedBytes != compactScratchMarginBytes {
		t.Fatalf("compaction did not prove safe storage savings: %+v", report)
	}
	if _, err := os.Stat(report.ReportPath); err != nil {
		t.Fatalf("private compaction evidence is missing: %v", err)
	}
	t.Logf("QCOW2 retention compaction allocated %d -> %d bytes; reclaimed %d bytes across %d compressed clusters (%d logical bytes)",
		report.OriginalAllocatedBytes, report.CompactedAllocatedBytes, report.BytesReclaimed,
		report.CompressedClusters, report.CompressedLogicalBytes)
}
