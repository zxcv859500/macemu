package imagemanifest

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestImportRestoreOutputPreservesCompressedQCOW2WithQEMU(t *testing.T) {
	qemuImg := os.Getenv("MACEMU_QEMU_IMG")
	qemuIO := os.Getenv("MACEMU_QEMU_IO")
	if qemuImg == "" || qemuIO == "" {
		t.Skip("set MACEMU_QEMU_IMG and MACEMU_QEMU_IO to run the pinned QEMU integration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	base := t.TempDir()
	restoreDir := filepath.Join(base, "restore")
	storeDir := filepath.Join(base, "store")
	if err := os.Mkdir(restoreDir, 0o700); err != nil {
		t.Fatal(err)
	}
	rootPath := filepath.Join(restoreDir, "disk.img")
	if output, err := exec.CommandContext(ctx, qemuImg, "create", "-f", "qcow2", "-o", "cluster_size=4096,compression_type=zstd", rootPath, "64M").CombinedOutput(); err != nil {
		t.Fatalf("create QEMU QCOW2 root: %v: %s", err, output)
	}
	imageOptions := "driver=compress,file.driver=qcow2,file.file.driver=file,file.file.filename=" + rootPath
	if output, err := exec.CommandContext(ctx, qemuIO, "-c", "write -P 0x41 0 16M", "--image-opts", imageOptions).CombinedOutput(); err != nil {
		t.Fatalf("write compressed QEMU root clusters: %v: %s", err, output)
	}
	if err := os.WriteFile(filepath.Join(restoreDir, "aux.img"), importerAuxFixture(true), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(restoreDir, "machine-identifier.bin"), machineIdentifierPlist(78, 1), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := ImportRestoreOutput(context.Background(), ImportRequest{
		RestoreOutputDir: restoreDir, ImageStoreDir: storeDir, ImageID: "qemu-compressed-root",
		GuestVersion: "14.6.1", ConsumeRestoreOutput: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.Manifest.Root.Format != "qcow2" || result.Manifest.Root.Path != "disk.qcow2" {
		t.Fatalf("imported root metadata=%+v, want QCOW2", result.Manifest.Root)
	}
	imagePath := filepath.Join(result.Directory, result.Manifest.Root.Path)
	verified, err := VerifyFiles(context.Background(), result.Directory, result.Manifest)
	if err != nil || verified.RootFormat != "qcow2" || verified.RootVirtualBytes != 64<<20 {
		t.Fatalf("verify imported root=%+v error=%v", verified, err)
	}
	checkOutput, err := exec.CommandContext(ctx, qemuImg, "check", "--output=json", imagePath).CombinedOutput()
	if err != nil {
		t.Fatalf("check imported QCOW2: %v: %s", err, checkOutput)
	}
	var check struct {
		CheckErrors uint64 `json:"check-errors"`
		Corruptions uint64 `json:"corruptions"`
	}
	if err := json.Unmarshal(checkOutput, &check); err != nil {
		t.Fatalf("decode qemu-img check output %q: %v", checkOutput, err)
	}
	if check.CheckErrors != 0 || check.Corruptions != 0 {
		t.Fatalf("imported QCOW2 check=%+v", check)
	}
	readOutput, err := exec.CommandContext(ctx, qemuIO, "-r", "-f", "qcow2", "-c", "read -P 0x41 0 16M", imagePath).CombinedOutput()
	if err != nil {
		t.Fatalf("read imported compressed QCOW2 payload: %v: %s", err, readOutput)
	}
	if !strings.Contains(string(readOutput), "read 16777216/16777216 bytes") {
		t.Fatalf("qemu-io did not verify the full imported payload: %s", readOutput)
	}
}
