package supervisor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zxcv859500/macemu/internal/imagemanifest"
	"github.com/zxcv859500/macemu/internal/qcow2overlay"
)

func TestCleanupVMappleRunDisksRemovesRunDisksAndVerifiesBase(t *testing.T) {
	config, overlay := runDiskCleanupFixture(t)

	removed, verified, err := cleanupVMappleRunDisks(context.Background(), config, &overlay, true)
	if err != nil {
		t.Fatalf("cleanupVMappleRunDisks: %v", err)
	}
	if !removed || verified == nil || !*verified {
		t.Fatalf("cleanup result removed=%t verified=%v, want true/true", removed, verified)
	}
	for _, path := range []string{overlay.Path, overlay.AuxPath} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("run disk %q remains or could not be inspected: %v", filepath.Base(path), err)
		}
	}
}

func TestCleanupVMappleRunDisksReportsChangedBase(t *testing.T) {
	config, overlay := runDiskCleanupFixture(t)
	if err := os.Chmod(overlay.BasePath, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(overlay.BasePath, []byte("changed root contents"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(overlay.BasePath, 0o400); err != nil {
		t.Fatal(err)
	}

	removed, verified, err := cleanupVMappleRunDisks(context.Background(), config, &overlay, true)
	if err == nil || !strings.Contains(err.Error(), "SHA-256 mismatch") {
		t.Fatalf("cleanup error=%v, want manifest hash mismatch", err)
	}
	if !removed || verified == nil || *verified {
		t.Fatalf("cleanup result removed=%t verified=%v, want true/false", removed, verified)
	}
	for _, path := range []string{overlay.Path, overlay.AuxPath} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("run disk %q remains or could not be inspected: %v", filepath.Base(path), err)
		}
	}
}

func TestCleanupVMappleRunDisksRequiresConfirmedQEMUExit(t *testing.T) {
	config, overlay := runDiskCleanupFixture(t)

	removed, verified, err := cleanupVMappleRunDisks(context.Background(), config, &overlay, false)
	if err == nil || !strings.Contains(err.Error(), "QEMU exit must be confirmed") {
		t.Fatalf("cleanup error=%v, want QEMU exit guard", err)
	}
	if removed || verified != nil {
		t.Fatalf("cleanup result removed=%t verified=%v, want false/nil", removed, verified)
	}
	for _, path := range []string{overlay.Path, overlay.AuxPath} {
		if _, err := os.Lstat(path); err != nil {
			t.Errorf("run disk %q was removed before QEMU exit: %v", filepath.Base(path), err)
		}
	}
}

func runDiskCleanupFixture(t *testing.T) (DaemonConfig, qcow2overlay.Overlay) {
	t.Helper()
	rootData := make([]byte, 64<<10)
	copy(rootData, []byte("synthetic immutable raw root disk for cleanup verification"))
	rootSum := sha256.Sum256(rootData)
	rootDigest := hex.EncodeToString(rootSum[:])
	auxData := make([]byte, vmappleAuxDiskBytes)
	auxSum := sha256.Sum256(auxData)
	auxDigest := hex.EncodeToString(auxSum[:])

	manifest := validOSReadyManifest()
	manifest.ImageID = "run-disk-cleanup-fixture"
	manifest.Root = imagemanifest.Root{Path: "root.raw", Format: "raw", SHA256: &rootDigest}
	manifest.Aux = imagemanifest.Aux{
		Path: "aux.img.trimmed", Format: "normalized-chrp-nvram", SHA256: &auxDigest,
		SourceSHA256: manifest.Aux.SourceSHA256, HeaderRemovedBytes: manifest.Aux.HeaderRemovedBytes,
		NormalizerVersion: manifest.Aux.NormalizerVersion,
	}
	storeDir := filepath.Join(t.TempDir(), "images")
	if _, err := imagemanifest.SavePrivate(storeDir, manifest); err != nil {
		t.Fatal(err)
	}
	imageDir := filepath.Join(storeDir, manifest.ImageID)
	rootPath := filepath.Join(imageDir, manifest.Root.Path)
	if err := os.WriteFile(rootPath, rootData, 0o400); err != nil {
		t.Fatal(err)
	}
	auxPath := filepath.Join(imageDir, manifest.Aux.Path)
	if err := os.WriteFile(auxPath, auxData, 0o400); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(rootPath, 0o400); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(auxPath, 0o400); err != nil {
		t.Fatal(err)
	}

	qemuImg := filepath.Join(t.TempDir(), "qemu-img")
	program := "#!/bin/sh\nset -eu\n" +
		"if [ \"$1\" = create ]; then\n" +
		"  previous=\"\"; last=\"\"; for argument do previous=\"$last\"; last=\"$argument\"; done\n" +
		"  printf '%s' 'synthetic qcow2 overlay' > \"$previous\"\n" +
		"  exit 0\n" +
		"fi\n" +
		"if [ \"$1\" = info ]; then\n" +
		"  printf '{\"filename\":\"%s\",\"format\":\"qcow2\",\"virtual-size\":65536,\"cluster-size\":4096,\"backing-filename\":\"%s\",\"backing-filename-format\":\"raw\",\"format-specific\":{\"type\":\"qcow2\",\"data\":{\"compression-type\":\"zstd\",\"corrupt\":false}}}\\n' \"$3\" " + shellQuote(rootPath) + "\n" +
		"  exit 0\n" +
		"fi\nexit 2\n"
	if err := os.WriteFile(qemuImg, []byte(program), 0o700); err != nil {
		t.Fatal(err)
	}
	runDir := filepath.Join(t.TempDir(), "run")
	if err := os.Mkdir(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	const backendID = "backend-ready-001"
	overlay, err := qcow2overlay.Prepare(context.Background(), qcow2overlay.Request{
		ImageStoreDir: storeDir,
		ImageID:       manifest.ImageID,
		BackendID:     backendID,
		RunDir:        runDir,
		QEMUImg:       qemuImg,
	})
	if err != nil {
		t.Fatalf("qcow2overlay.Prepare fixture: %v\nshim:\n%s", err, program)
	}
	config := DaemonConfig{VMappleDisks: &VMappleDiskConfig{
		ImageStoreDir: storeDir,
		ImageID:       manifest.ImageID,
		BackendID:     backendID,
	}}
	return config, overlay
}
