package vmapple

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/zxcv859500/macemu/internal/imagemanifest"
	"github.com/zxcv859500/macemu/internal/qcow2overlay"
	"github.com/zxcv859500/macemu/internal/qmp"
	"github.com/zxcv859500/macemu/internal/stripenbd"
)

const (
	qcow2ProbeQEMUHash     = "0513684f23c3adb2926e3374b02e72e94b436b90ce4f05c67a98471e06ad8d08"
	qemuFlushPatchHash     = "fa811766072937e49166dfa484b35c1e684f9088426f60bd02835ac9860e89a8"
	qcow2ProbeQEMUImgHash  = "d1b0e38b676adad62e45e0b2362e2c679958a93c7767ee267e1a5a7a44223d80"
	qcow2ProbeQEMUIOHash   = "5cfbd57cd37ed60602abf38e7e3b97a97904b753ce73c0dd9a2fbc876f82426b"
	qcow2ProbeFirmwareHash = "247af2a0ee079325c749146f15f958973aa97620365ba9457c2aee8dda07a6ef"
)

// This integration proves that the pinned vmapple command graph can open an
// immutable root base plus a compressed writable QCOW2 overlay. QEMU stays at
// -S and executes no guest instructions.
func TestQCOW2OverlayVMapplePrelaunch(t *testing.T) {
	if runtime.GOOS != "linux" && !(runtime.GOOS == "darwin" && runtime.GOARCH == "arm64") {
		t.Skip("pinned QEMU overlay integration runs on Linux or native Apple Silicon")
	}
	qemu := os.Getenv("MACEMU_QEMU_BINARY")
	qemuImg := os.Getenv("MACEMU_QEMU_IMG")
	qemuIO := os.Getenv("MACEMU_QEMU_IO")
	firmware := os.Getenv("MACEMU_AMBROSIA_FIRMWARE")
	dataDir := os.Getenv("MACEMU_QEMU_DATA_DIR")
	if qemu == "" || qemuImg == "" || qemuIO == "" || firmware == "" || dataDir == "" {
		t.Skip("set pinned QEMU, qemu-img, qemu-io, Ambrosia firmware, and QEMU data directory variables")
	}
	expectedQEMUHash := qcow2ProbeQEMUHash
	expectedQEMUImgHash := qcow2ProbeQEMUImgHash
	expectedQEMUIOHash := qcow2ProbeQEMUIOHash
	if runtime.GOOS == "darwin" {
		expectedQEMUHash = os.Getenv("MACEMU_QEMU_EXPECTED_SHA256")
		expectedQEMUImgHash = os.Getenv("MACEMU_QEMU_IMG_EXPECTED_SHA256")
		expectedQEMUIOHash = os.Getenv("MACEMU_QEMU_IO_EXPECTED_SHA256")
		if expectedQEMUHash == "" || expectedQEMUImgHash == "" || expectedQEMUIOHash == "" {
			t.Skip("set the three QEMU build hashes from the local backend manifest")
		}
		for name, digest := range map[string]string{
			"QEMU": expectedQEMUHash, "qemu-img": expectedQEMUImgHash, "qemu-io": expectedQEMUIOHash,
		} {
			if len(digest) != 64 {
				t.Fatalf("%s expected SHA-256 has length %d, want 64", name, len(digest))
			}
			if _, err := hex.DecodeString(digest); err != nil {
				t.Fatalf("%s expected SHA-256 is invalid: %v", name, err)
			}
		}
	}
	for _, path := range []string{qemu, qemuImg, qemuIO, firmware, dataDir} {
		if !filepath.IsAbs(path) {
			t.Fatalf("integration path must be absolute: %s", path)
		}
	}
	gotQEMUHash := fileSHA256(t, qemu)
	if runtime.GOOS == "linux" {
		if gotQEMUHash != expectedQEMUHash && gotQEMUHash != qemuFlushPatchHash {
			t.Fatalf("QEMU SHA-256=%s, want stock %s or clean-shutdown-flush patch %s", gotQEMUHash, expectedQEMUHash, qemuFlushPatchHash)
		}
	} else if gotQEMUHash != expectedQEMUHash {
		t.Fatalf("QEMU SHA-256=%s, want local build %s", gotQEMUHash, expectedQEMUHash)
	}
	for _, item := range []struct{ path, want string }{
		{qemuImg, expectedQEMUImgHash}, {qemuIO, expectedQEMUIOHash},
		{firmware, qcow2ProbeFirmwareHash},
	} {
		if got := fileSHA256(t, item.path); got != item.want {
			t.Fatalf("SHA-256(%s)=%s, want %s", item.path, got, item.want)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	storeDir := filepath.Join(t.TempDir(), "images")
	imageDir := filepath.Join(storeDir, "synthetic-qualified-root")
	if err := os.MkdirAll(imageDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(storeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(imageDir, 0o700); err != nil {
		t.Fatal(err)
	}
	rootPath := filepath.Join(imageDir, "disk.qcow2")
	runPinnedTool(t, ctx, qemuImg, "create", "-f", "qcow2", "-o", "cluster_size=4096,compression_type=zstd", rootPath, "64M")
	baseImageOptions := "driver=compress,file.driver=qcow2,file.file.driver=file,file.file.filename=" + rootPath
	runPinnedTool(t, ctx, qemuIO, "-c", "write -P 0x41 0 16M", "--image-opts", baseImageOptions)
	if err := os.Chmod(rootPath, 0o400); err != nil {
		t.Fatal(err)
	}
	rootHash := fileSHA256(t, rootPath)
	auxPath := filepath.Join(imageDir, "aux.img.trimmed")
	auxFile, err := os.OpenFile(auxPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := auxFile.Truncate(32 << 20); err != nil {
		_ = auxFile.Close()
		t.Fatal(err)
	}
	if err := auxFile.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(auxPath, 0o400); err != nil {
		t.Fatal(err)
	}
	auxHash := fileSHA256(t, auxPath)
	sourceDigest := sha256.Sum256([]byte("synthetic test source; not Apple restore output"))
	sourceHash := hex.EncodeToString(sourceDigest[:])
	sourceDigestRef := "sha256:" + sourceHash
	zero := uint64(0)
	sshEnabled := true
	credential := "secret://synthetic/bootstrap"
	hostKey := "hostkey://synthetic/baseline"
	guestBuild := "synthetic-test-build"
	normalizer := "synthetic-normalized-aux"
	ecID := "1"
	manifest := imagemanifest.Manifest{
		SchemaVersion: imagemanifest.SchemaVersion,
		ImageID:       "synthetic-qualified-root",
		Status:        "qualified",
		Source:        imagemanifest.Source{Digest: &sourceDigestRef},
		Guest:         imagemanifest.Guest{OS: "macos", Version: "14.6.1", Build: &guestBuild, Arch: "arm64"},
		Root:          imagemanifest.Root{Path: "disk.qcow2", Format: "qcow2", SHA256: &rootHash},
		Aux: imagemanifest.Aux{
			Path: "aux.img.trimmed", Format: "normalized-chrp-nvram", SHA256: &auxHash,
			SourceSHA256: &auxHash, HeaderRemovedBytes: &zero, NormalizerVersion: &normalizer,
		},
		Machine: imagemanifest.Machine{ECIDDecimal: &ecID, CompatibleBackendIDs: []string{"ambrosia-vmapple-tcg"}},
		Bootstrap: imagemanifest.Bootstrap{
			SSHEnabled: &sshEnabled, CredentialRef: &credential, HostKeyEnrollment: &hostKey,
		},
		Capabilities: imagemanifest.Capabilities{NativeToolchain: "unknown", GUISession: "unknown"},
	}
	fixtureQualification(&manifest, "ambrosia-vmapple-tcg")
	manifestBytes, err := manifest.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(imageDir, "manifest.json"), manifestBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	baseBefore := fileSHA256(t, rootPath)
	runDir := filepath.Join(t.TempDir(), "run")
	if err := os.Mkdir(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	disks, err := qcow2overlay.Prepare(ctx, qcow2overlay.Request{
		ImageStoreDir: storeDir,
		ImageID:       manifest.ImageID,
		BackendID:     "ambrosia-vmapple-tcg",
		RunDir:        runDir,
		QEMUImg:       qemuImg,
		Timeout:       30 * time.Second,
		LibraryPath:   os.Getenv("MACEMU_QEMU_LIBRARY_PATH"),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := disks.RemoveAfterQEMUExit(); err != nil {
			t.Errorf("remove run disks after QEMU exit: %v", err)
		}
	}()
	shardDir := filepath.Join(runDir, "overlay-shards")
	if err := os.Mkdir(shardDir, 0o700); err != nil {
		t.Fatal(err)
	}
	overlayStore, err := stripenbd.CreateShards([]stripenbd.Shard{{
		Path: filepath.Join(shardDir, "root.shard"), SizeBytes: 32 << 20,
	}}, 64<<10)
	if err != nil {
		t.Fatal(err)
	}
	overlaySocketDir, err := stripenbd.CreatePrivateSocketDir()
	if err != nil {
		_ = overlayStore.Close()
		t.Fatal(err)
	}
	overlaySocket := filepath.Join(overlaySocketDir, "o.sock")
	overlayServer, err := stripenbd.Start(overlaySocket, overlayStore)
	if err != nil {
		_ = overlayStore.Close()
		_ = os.Remove(overlaySocketDir)
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := overlayServer.Close(); err != nil {
			t.Errorf("close NBD root overlay server: %v", err)
		}
		if err := overlayStore.Close(); err != nil {
			t.Errorf("close NBD root overlay store: %v", err)
		}
		if err := os.Remove(overlaySocketDir); err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Errorf("remove NBD root overlay socket directory: %v", err)
		}
	})
	overlayURI, err := stripenbd.UnixSocketURI(overlaySocket)
	if err != nil {
		t.Fatal(err)
	}
	runPinnedTool(t, ctx, qemuImg, "create", "-f", "qcow2", "-F", disks.BaseFormat, "-b", disks.BasePath,
		"-o", "cluster_size=4096,compression_type=zstd", overlayURI, "64M")
	args, err := DiskArgs(DiskConfig{
		AuxPath: disks.AuxPath, RootBasePath: disks.BasePath,
		RootBaseFormat: disks.BaseFormat, RootOverlayNBDURI: overlayURI,
	})
	if err != nil {
		t.Fatal(err)
	}
	qmpPath := filepath.Join(runDir, "qmp.sock")
	qemuArgs := []string{
		"-L", dataDir,
		"-machine", "vmapple,uuid=1,graphics=off",
		"-accel", "tcg", "-m", "1G", "-smp", "1", "-nic", "none",
		"-bios", firmware,
	}
	qemuArgs = append(qemuArgs, args...)
	qemuArgs = append(qemuArgs, "-display", "none", "-monitor", "none", "-S", "-qmp", "unix:"+qmpPath+",server=on,wait=off")
	command := exec.CommandContext(ctx, qemu, qemuArgs...)
	command.Dir = runDir
	command.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + runDir, "TMPDIR=" + runDir, "LC_ALL=C"}
	if libraryPath := os.Getenv("MACEMU_QEMU_LIBRARY_PATH"); libraryPath != "" {
		command.Env = append(command.Env, "LD_LIBRARY_PATH="+libraryPath)
	}
	var stdout, stderr boundedBuffer
	command.Stdout = &stdout
	command.Stderr = &stderr
	if err := command.Start(); err != nil {
		t.Fatalf("start pinned QEMU: %v; stderr=%s", err, stderr.String())
	}
	wait := make(chan error, 1)
	go func() { wait <- command.Wait() }()
	processDone := false
	var processErr error
	var client *qmp.Client
	defer func() {
		if client != nil {
			_ = client.Close()
		}
		if !processDone {
			_ = command.Process.Signal(syscall.SIGTERM)
			select {
			case processErr = <-wait:
				processDone = true
			case <-time.After(3 * time.Second):
				_ = command.Process.Kill()
				processErr = <-wait
				processDone = true
			}
		}
		if processErr != nil && !errors.Is(processErr, os.ErrProcessDone) {
			t.Logf("QEMU exit: %v; stdout=%s; stderr=%s", processErr, stdout.String(), stderr.String())
		}
	}()
	for {
		client, err = qmp.Dial(ctx, qmpPath)
		if err == nil {
			break
		}
		select {
		case processErr = <-wait:
			processDone = true
			t.Fatalf("QEMU exited before QMP accepted connections: %v; stdout=%s; stderr=%s", processErr, stdout.String(), stderr.String())
		case <-ctx.Done():
			t.Fatalf("connect to QEMU QMP: %v; stdout=%s; stderr=%s", err, stdout.String(), stderr.String())
		case <-time.After(10 * time.Millisecond):
		}
	}
	var status struct {
		Status  string `json:"status"`
		Running bool   `json:"running"`
	}
	statusBytes, err := client.Execute(ctx, "query-status", nil)
	if err != nil {
		t.Fatalf("query QEMU status: %v", err)
	}
	if err := json.Unmarshal(statusBytes, &status); err != nil {
		t.Fatalf("decode QEMU status %q: %v", statusBytes, err)
	}
	if status.Status != "prelaunch" || status.Running {
		t.Fatalf("QEMU status=%+v, want paused prelaunch", status)
	}
	if _, err := client.Execute(ctx, "quit", nil); err != nil {
		t.Fatalf("quit pinned QEMU: %v", err)
	}
	_ = client.Close()
	client = nil
	select {
	case processErr = <-wait:
		processDone = true
		if processErr != nil {
			t.Fatalf("QEMU exited after QMP quit: %v; stderr=%s", processErr, stderr.String())
		}
	case <-ctx.Done():
		t.Fatal("QEMU did not exit after QMP quit")
	}

	overlayOptions := "driver=qcow2,file.driver=nbd,file.server.type=unix,file.server.path=" + overlaySocket
	runPinnedTool(t, ctx, qemuIO, "-c", "write -P 0x42 4096 512", "--image-opts", overlayOptions)
	runPinnedTool(t, ctx, qemuIO, "-c", "write -P 0x43 4608 512", "--image-opts", overlayOptions)
	runPinnedTool(t, ctx, qemuIO, "-r", "-c", "read -P 0x41 0 4096", "--image-opts", overlayOptions)
	runPinnedTool(t, ctx, qemuIO, "-r", "-c", "read -P 0x42 4096 512", "--image-opts", overlayOptions)
	runPinnedTool(t, ctx, qemuIO, "-r", "-c", "read -P 0x43 4608 512", "--image-opts", overlayOptions)
	checkBytes := runPinnedTool(t, ctx, qemuImg, "check", "-f", "qcow2", "--output=json", overlayURI)
	var check struct {
		CompressedClusters uint64 `json:"compressed-clusters"`
		CheckErrors        uint64 `json:"check-errors"`
		Corruptions        uint64 `json:"corruptions"`
	}
	if err := json.Unmarshal(checkBytes, &check); err != nil {
		t.Fatalf("decode overlay qemu-img check %q: %v", checkBytes, err)
	}
	if check.CheckErrors != 0 || check.Corruptions != 0 {
		t.Fatalf("unexpected overlay QCOW2 check: %+v", check)
	}
	if after := fileSHA256(t, rootPath); after != baseBefore {
		t.Fatalf("immutable base changed through run overlay: before=%s after=%s", baseBefore, after)
	}
	if err := disks.RemoveAfterQEMUExit(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(disks.Path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("root overlay remains after cleanup: %v", err)
	}
	if _, err := os.Stat(disks.AuxPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("writable AUX remains after cleanup: %v", err)
	}
}

func TestQEMUImgOverlayOverRawBase(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("pinned QEMU overlay integration is Linux-only")
	}
	qemuImg := os.Getenv("MACEMU_QEMU_IMG")
	qemuIO := os.Getenv("MACEMU_QEMU_IO")
	if qemuImg == "" || qemuIO == "" {
		t.Skip("set pinned qemu-img and qemu-io variables")
	}
	if got := fileSHA256(t, qemuImg); got != qcow2ProbeQEMUImgHash {
		t.Fatalf("qemu-img SHA-256=%s, want %s", got, qcow2ProbeQEMUImgHash)
	}
	if got := fileSHA256(t, qemuIO); got != qcow2ProbeQEMUIOHash {
		t.Fatalf("qemu-io SHA-256=%s, want %s", got, qcow2ProbeQEMUIOHash)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	storeDir := filepath.Join(t.TempDir(), "images")
	imageDir := filepath.Join(storeDir, "synthetic-qualified-raw-root")
	if err := os.MkdirAll(imageDir, 0o700); err != nil {
		t.Fatal(err)
	}
	rootPath := filepath.Join(imageDir, "disk.raw")
	runPinnedTool(t, ctx, qemuImg, "create", "-f", "raw", rootPath, "64M")
	runPinnedTool(t, ctx, qemuIO, "-f", "raw", "-c", "write -P 0x41 0 16M", rootPath)
	if err := os.Chmod(rootPath, 0o400); err != nil {
		t.Fatal(err)
	}
	baseBefore := fileSHA256(t, rootPath)
	auxPath := filepath.Join(imageDir, "aux.img.trimmed")
	auxFile, err := os.OpenFile(auxPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := auxFile.Truncate(32 << 20); err != nil {
		_ = auxFile.Close()
		t.Fatal(err)
	}
	if err := auxFile.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(auxPath, 0o400); err != nil {
		t.Fatal(err)
	}
	rootHash := baseBefore
	auxHash := fileSHA256(t, auxPath)
	sourceHashBytes := sha256.Sum256([]byte("synthetic raw source; not Apple restore output"))
	sourceHash := "sha256:" + hex.EncodeToString(sourceHashBytes[:])
	zero := uint64(0)
	sshEnabled := true
	guestBuild, normalizer, ecID := "synthetic-test-build", "synthetic-normalized-aux", "1"
	credential, hostKey := "secret://synthetic/bootstrap", "hostkey://synthetic/baseline"
	manifest := imagemanifest.Manifest{
		SchemaVersion: imagemanifest.SchemaVersion,
		ImageID:       "synthetic-qualified-raw-root",
		Status:        "qualified",
		Source:        imagemanifest.Source{Digest: &sourceHash},
		Guest:         imagemanifest.Guest{OS: "macos", Version: "14.6.1", Build: &guestBuild, Arch: "arm64"},
		Root:          imagemanifest.Root{Path: "disk.raw", Format: "raw", SHA256: &rootHash},
		Aux: imagemanifest.Aux{
			Path: "aux.img.trimmed", Format: "normalized-chrp-nvram", SHA256: &auxHash,
			SourceSHA256: &auxHash, HeaderRemovedBytes: &zero, NormalizerVersion: &normalizer,
		},
		Machine: imagemanifest.Machine{ECIDDecimal: &ecID, CompatibleBackendIDs: []string{"ambrosia-vmapple-tcg"}},
		Bootstrap: imagemanifest.Bootstrap{
			SSHEnabled: &sshEnabled, CredentialRef: &credential, HostKeyEnrollment: &hostKey,
		},
		Capabilities: imagemanifest.Capabilities{NativeToolchain: "unknown", GUISession: "unknown"},
	}
	fixtureQualification(&manifest, "ambrosia-vmapple-tcg")
	manifestBytes, err := manifest.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(imageDir, "manifest.json"), manifestBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	runDir := filepath.Join(t.TempDir(), "run")
	if err := os.Mkdir(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	disks, err := qcow2overlay.Prepare(ctx, qcow2overlay.Request{
		ImageStoreDir: storeDir, ImageID: manifest.ImageID, BackendID: "ambrosia-vmapple-tcg",
		RunDir: runDir, QEMUImg: qemuImg, Timeout: 20 * time.Second,
		LibraryPath: os.Getenv("MACEMU_QEMU_LIBRARY_PATH"),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := disks.RemoveAfterQEMUExit(); err != nil {
			t.Errorf("remove raw-base run disks: %v", err)
		}
	}()
	overlayOptions := "driver=compress,file.driver=qcow2,file.file.driver=file,file.file.filename=" + disks.Path
	runPinnedTool(t, ctx, qemuIO, "-r", "-c", "read -P 0x41 0 16M", "--image-opts", overlayOptions)
	runPinnedTool(t, ctx, qemuIO, "-c", "write -P 0x42 4096 4096", "--image-opts", overlayOptions)
	runPinnedTool(t, ctx, qemuIO, "-r", "-c", "read -P 0x42 4096 4096", "--image-opts", overlayOptions)
	checkBytes := runPinnedTool(t, ctx, qemuImg, "check", "--output=json", disks.Path)
	var check struct {
		CompressedClusters uint64 `json:"compressed-clusters"`
		CheckErrors        uint64 `json:"check-errors"`
		Corruptions        uint64 `json:"corruptions"`
	}
	if err := json.Unmarshal(checkBytes, &check); err != nil {
		t.Fatalf("decode raw-backed overlay check %q: %v", checkBytes, err)
	}
	if check.CompressedClusters == 0 || check.CheckErrors != 0 || check.Corruptions != 0 {
		t.Fatalf("unexpected raw-backed overlay QCOW2 check: %+v", check)
	}
	if after := fileSHA256(t, rootPath); after != baseBefore {
		t.Fatalf("raw immutable base changed through overlay: before=%s after=%s", baseBefore, after)
	}
	if err := disks.RemoveAfterQEMUExit(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(disks.Path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("raw-backed overlay remains after cleanup: %v", err)
	}
	if _, err := os.Stat(disks.AuxPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("raw-backed writable AUX remains after cleanup: %v", err)
	}
}

func runPinnedTool(t *testing.T, ctx context.Context, program string, args ...string) []byte {
	t.Helper()
	command := exec.CommandContext(ctx, program, args...)
	command.Env = []string{"PATH=/usr/bin:/bin", "HOME=/tmp", "TMPDIR=/tmp", "LC_ALL=C"}
	if libraryPath := os.Getenv("MACEMU_QEMU_LIBRARY_PATH"); libraryPath != "" {
		command.Env = append(command.Env, "LD_LIBRARY_PATH="+libraryPath)
	}
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("run %s %s: %v: %s", program, strings.Join(args, " "), err, output)
	}
	return output
}

func fileSHA256(t *testing.T, path string) string {
	t.Helper()
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	hasher := sha256.New()
	if _, err := io.Copy(hasher, file); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(hasher.Sum(nil))
}

type boundedBuffer struct{ strings.Builder }

func fixtureQualification(manifest *imagemanifest.Manifest, backendID string) {
	const digest = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	manifest.Qualification = &imagemanifest.Qualification{
		Kind: "baseline-seal-v1", ParentImageID: "fixture-parent-image", ParentManifestSHA256: digest,
		RunID: "fixture-seal-run-001", RunResultSHA256: digest, BackendID: backendID,
		BackendProfileSHA256: digest, BackendFlushReportSHA256: digest, GuestValidationSHA256: digest,
		SupplierAuthenticationAuditSHA256: digest, BootstrapIdentitySHA256: digest,
		RootSHA256: *manifest.Root.SHA256, AuxSHA256: *manifest.Aux.SHA256,
		GuestOSVersion: manifest.Guest.Version, GuestOSBuild: *manifest.Guest.Build,
		GuestArchitecture: manifest.Guest.Arch, SupplierAuthenticationRemoved: true,
		BootstrapIdentityRotated: true, RootAuxFlushConfirmed: true, GuestInitiatedShutdown: true, QEMUExitCode: 0,
	}
}

func (b *boundedBuffer) Write(value []byte) (int, error) {
	const limit = 1 << 20
	if remaining := limit - b.Len(); remaining > 0 {
		if len(value) > remaining {
			_, _ = b.Builder.Write(value[:remaining])
		} else {
			_, _ = b.Builder.Write(value)
		}
	}
	return len(value), nil
}
