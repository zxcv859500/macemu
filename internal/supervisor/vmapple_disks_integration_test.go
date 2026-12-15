package supervisor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/zxcv859500/macemu/internal/guestprobe"
	"github.com/zxcv859500/macemu/internal/imagemanifest"
	"github.com/zxcv859500/macemu/internal/qcow2overlay"
	"github.com/zxcv859500/macemu/internal/runtimeconfig"
	"github.com/zxcv859500/macemu/internal/storage"
	"github.com/zxcv859500/macemu/internal/stripenbd"
)

const (
	daemonProbeQEMUHash     = "0513684f23c3adb2926e3374b02e72e94b436b90ce4f05c67a98471e06ad8d08"
	daemonProbeQEMUImgHash  = "d1b0e38b676adad62e45e0b2362e2c679958a93c7767ee267e1a5a7a44223d80"
	daemonProbeQEMUIOHash   = "5cfbd57cd37ed60602abf38e7e3b97a97904b753ce73c0dd9a2fbc876f82426b"
	daemonProbeFirmwareHash = "247af2a0ee079325c749146f15f958973aa97620365ba9457c2aee8dda07a6ef"
)

// TestRunDaemonWithPreparedVMappleDisks exercises config parsing, tuple checks,
// overlay preparation, the QEMU block graph, and post-exit cleanup. QEMU stays
// at -S; the synthetic manifest is not evidence of macOS bootability.
func TestRunDaemonWithPreparedVMappleDisks(t *testing.T) {
	for _, test := range []struct {
		name        string
		stripedRoot bool
	}{{name: "local-qcow2"}, {name: "descriptor-backed-qcow2", stripedRoot: true}} {
		t.Run(test.name, func(t *testing.T) {
			runDaemonWithPreparedVMappleDisks(t, test.stripedRoot, false)
		})
	}
}

func TestRunDaemonRetainsEACSDiskPairAfterUnexpectedQEMUExit(t *testing.T) {
	runDaemonWithPreparedVMappleDisks(t, false, true)
}

func runDaemonWithPreparedVMappleDisks(t *testing.T, stripedRoot, retainEACS bool) {
	if runtime.GOOS != "linux" {
		t.Skip("pinned QEMU vmapple daemon probe is Linux-only")
	}
	qemu := os.Getenv("MACEMU_QEMU_BINARY")
	qemuImg := os.Getenv("MACEMU_QEMU_IMG")
	qemuIO := os.Getenv("MACEMU_QEMU_IO")
	firmware := os.Getenv("MACEMU_AMBROSIA_FIRMWARE")
	dataDir := os.Getenv("MACEMU_QEMU_DATA_DIR")
	if qemu == "" || qemuImg == "" || qemuIO == "" || firmware == "" || dataDir == "" {
		t.Skip("set pinned QEMU, qemu-img, qemu-io, Ambrosia firmware, and QEMU data directory variables")
	}
	limits, err := runtimeconfig.ReadHostLimits()
	if err != nil {
		t.Skipf("current host limits cannot be measured: %v", err)
	}
	if err := runtimeconfig.ValidateHostResources(runtimeconfig.Resources{VCPUs: 1, GuestMemoryMiB: 1024}, limits); err != nil {
		t.Skipf("current host cannot admit the 1 GiB QEMU probe: %v", err)
	}
	for _, path := range []string{qemu, qemuImg, qemuIO, firmware, dataDir} {
		if !filepath.IsAbs(path) {
			t.Fatalf("integration path must be absolute: %s", path)
		}
	}
	for _, item := range []struct{ path, want string }{
		{qemu, daemonProbeQEMUHash}, {qemuImg, daemonProbeQEMUImgHash},
		{qemuIO, daemonProbeQEMUIOHash}, {firmware, daemonProbeFirmwareHash},
	} {
		if got := daemonProbeSHA256(t, item.path); got != item.want {
			t.Fatalf("SHA-256(%s)=%s, want %s", item.path, got, item.want)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	storeDir := filepath.Join(t.TempDir(), "images")
	imageID := "synthetic-qualified-root"
	imageDir := filepath.Join(storeDir, imageID)
	if err := os.MkdirAll(imageDir, 0o700); err != nil {
		t.Fatal(err)
	}
	rootPath := filepath.Join(imageDir, "root.qcow2")
	rootDescriptorPath := ""
	var stripedStore *stripenbd.Store
	if stripedRoot {
		shardA, shardB := t.TempDir(), t.TempDir()
		stripedStore, err = stripenbd.CreateShards([]stripenbd.Shard{
			{Path: filepath.Join(shardA, "root-a.shard"), SizeBytes: 32 << 20},
			{Path: filepath.Join(shardB, "root-b.shard"), SizeBytes: 32 << 20},
		}, 64<<10)
		if err != nil {
			t.Fatal(err)
		}
		descriptorName := "root.stripes.json"
		rootDescriptorPath = filepath.Join(imageDir, descriptorName)
		if err := stripenbd.WriteDescriptor(rootDescriptorPath, stripedStore.Descriptor()); err != nil {
			t.Fatal(err)
		}
		buildSocketDir, socketErr := stripenbd.CreatePrivateSocketDir()
		if socketErr != nil {
			t.Fatal(socketErr)
		}
		defer os.RemoveAll(buildSocketDir)
		buildSocket := filepath.Join(buildSocketDir, "b.sock")
		buildServer, err := stripenbd.Start(buildSocket, stripedStore)
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			_ = buildServer.Close()
			_ = stripedStore.Close()
			_ = os.RemoveAll(buildSocketDir)
		}()
		buildURI, err := stripenbd.UnixSocketURI(buildSocket)
		if err != nil {
			_ = buildServer.Close()
			t.Fatal(err)
		}
		daemonProbeTool(t, ctx, qemuImg, "create", "-f", "qcow2", "-o", "cluster_size=4096,compression_type=zstd", buildURI, "64M")
		rootOptions := "driver=compress,file.driver=qcow2,file.file.driver=nbd,file.file.server.type=unix,file.file.server.path=" + buildSocket
		daemonProbeTool(t, ctx, qemuIO, "-c", "write -P 0x41 0 16M", "--image-opts", rootOptions)
		if err := buildServer.Close(); err != nil {
			t.Fatal(err)
		}
		rootDescriptorPath = filepath.Join(imageDir, descriptorName)
		rootPath = filepath.Join(imageDir, "disk.img")
		if err := os.WriteFile(rootPath, []byte("MACEMU-STRIPED-QCOW2\n67108864\n"), 0o400); err != nil {
			t.Fatal(err)
		}
		if err := stripedStore.Close(); err != nil {
			t.Fatal(err)
		}
	} else {
		daemonProbeTool(t, ctx, qemuImg, "create", "-f", "qcow2", "-o", "cluster_size=4096,compression_type=zstd", rootPath, "64M")
		rootOptions := "driver=compress,file.driver=qcow2,file.file.driver=file,file.file.filename=" + rootPath
		daemonProbeTool(t, ctx, qemuIO, "-c", "write -P 0x41 0 16M", "--image-opts", rootOptions)
		if err := os.Chmod(rootPath, 0o400); err != nil {
			t.Fatal(err)
		}
	}
	rootHash := ""
	if stripedRoot {
		rootStore, openErr := stripenbd.OpenDescriptor(rootDescriptorPath)
		if openErr != nil {
			t.Fatal(openErr)
		}
		rootHash = daemonProbeStoreSHA256(t, rootStore)
		if err := rootStore.Close(); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(rootDescriptorPath, 0o400); err != nil {
			t.Fatal(err)
		}
	} else {
		rootHash = daemonProbeSHA256(t, rootPath)
	}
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
	auxHash := daemonProbeSHA256(t, auxPath)
	sourceHash := sha256.Sum256([]byte("synthetic supervisor disk wiring test"))
	sourceDigest := "sha256:" + hex.EncodeToString(sourceHash[:])
	zero := uint64(0)
	sshEnabled := true
	build := "synthetic-test-build"
	normalizer := "synthetic-test-normalizer"
	ecID := "1"
	credential := "secret://synthetic/test"
	hostKey := "hostkey://synthetic/test"
	manifestSchema := imagemanifest.SchemaVersion
	rootManifest := imagemanifest.Root{Path: "root.qcow2", Format: "qcow2", SHA256: &rootHash}
	if stripedRoot {
		manifestSchema = imagemanifest.StripedSchemaVersion
		descriptorName := "root.stripes.json"
		rootManifest = imagemanifest.Root{Path: "disk.img", Format: "qcow2", SHA256: &rootHash, StorageDescriptorPath: &descriptorName}
	}
	manifestStatus := "qualified"
	if retainEACS {
		manifestStatus = "unverified"
	}
	manifest := imagemanifest.Manifest{
		SchemaVersion: manifestSchema,
		ImageID:       imageID,
		Status:        manifestStatus,
		Source:        imagemanifest.Source{Digest: &sourceDigest},
		Guest:         imagemanifest.Guest{OS: "macos", Version: "14.6.1", Build: &build, Arch: "arm64"},
		Root:          rootManifest,
		Aux: imagemanifest.Aux{
			Path: "aux.img.trimmed", Format: "normalized-chrp-nvram", SHA256: &auxHash,
			SourceSHA256: &auxHash, HeaderRemovedBytes: &zero, NormalizerVersion: &normalizer,
		},
		Machine:   imagemanifest.Machine{ECIDDecimal: &ecID, CompatibleBackendIDs: []string{"ambrosia-vmapple-tcg"}},
		Bootstrap: imagemanifest.Bootstrap{SSHEnabled: &sshEnabled, CredentialRef: &credential, HostKeyEnrollment: &hostKey},
		Capabilities: imagemanifest.Capabilities{
			NativeToolchain: "unknown", GUISession: "unknown",
		},
	}
	if retainEACS {
		manifest.Bootstrap = imagemanifest.Bootstrap{}
	} else {
		fixtureQualification(&manifest, "ambrosia-vmapple-tcg")
	}
	manifestBytes, err := manifest.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(imageDir, "manifest.json"), manifestBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(storeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(imageDir, 0o700); err != nil {
		t.Fatal(err)
	}

	runDir := filepath.Join(t.TempDir(), "run")
	if err := os.Mkdir(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	qmpPath := filepath.Join(runDir, "qmp.sock")
	sshHostPort := availableLoopbackPort(t)
	sshIdentity := filepath.Join(runDir, "test-client-id_ed25519")
	if err := os.WriteFile(sshIdentity, []byte("synthetic test-only client identity"), 0o600); err != nil {
		t.Fatal(err)
	}
	sshKnownHosts := filepath.Join(runDir, "test-known-hosts")
	knownHostEntry := guestprobe.HostKeyAlias("hostkey://macemu/baseline") + " ssh-ed25519 c3ludGhldGlj\n"
	if err := os.WriteFile(sshKnownHosts, []byte(knownHostEntry), 0o600); err != nil {
		t.Fatal(err)
	}
	budget := emptyStorageBudget()
	budget.RunRootAuxCopyBytes = storage.Bound{Bytes: 32 << 20, Known: true}
	budget.RunWritableGrowthBytes = storage.Bound{Bytes: 64 << 20, Known: true}
	var qemuEnv []string
	if libraryPath := os.Getenv("MACEMU_QEMU_LIBRARY_PATH"); libraryPath != "" {
		key := "LD_LIBRARY_PATH"
		if runtime.GOOS == "darwin" {
			key = "DYLD_LIBRARY_PATH"
		}
		qemuEnv = append(qemuEnv, key+"="+libraryPath)
	}
	config := DaemonConfig{
		Version:            daemonConfigVersion,
		RunID:              fmt.Sprintf("run-vmapple-disks-%d", os.Getpid()),
		Resources:          runtimeconfig.Resources{VCPUs: 1, GuestMemoryMiB: 1024},
		IdleTimeoutSeconds: maxDaemonIdleTimeoutSeconds,
		ControlSocketPath:  filepath.Join(runDir, "control.sock"),
		Network:            NetworkConfig{Mode: NetworkModeOfflineValidation, SSHHostPort: sshHostPort},
		GuestReadiness: &GuestReadinessConfig{
			SSHProgram: "/usr/bin/ssh", Username: "macemu", IdentityFile: sshIdentity,
			KnownHostsFile: sshKnownHosts, HostKeyAlias: guestprobe.HostKeyAlias("hostkey://macemu/baseline"), TimeoutSeconds: 15 * 60,
		},
		VMappleDisks: &VMappleDiskConfig{
			ImageStoreDir: storeDir, ImageID: imageID, BackendID: "ambrosia-vmapple-tcg", QEMUImg: qemuImg,
			Qualification: retainEACS, RetainForEACS: retainEACS,
		},
		Storage: StoragePreflightConfig{Directory: runDir, Budget: budget},
		QEMU: Config{
			Program: qemu,
			Env:     qemuEnv,
			Args: []string{
				"-L", dataDir,
				"-machine", "vmapple,graphics=off",
				"-accel", "tcg",
				"-bios", firmware, "-display", "none", "-monitor", "none", "-S",
				"-qmp", fmt.Sprintf("unix:%s,server=on,wait=off", qmpPath),
			},
			QMPPath: qmpPath, Stdout: filepath.Join(runDir, "qemu.stdout"),
			Stderr: filepath.Join(runDir, "qemu.stderr"), QMPLogPath: filepath.Join(runDir, "qmp.jsonl"),
			ConnectTimeout: 15 * time.Second, CommandTimeout: 2 * time.Second,
			GracefulStopTimeout: 2 * time.Second, QMPQuitTimeout: 2 * time.Second,
			TERMTimeout: 2 * time.Second, KILLTimeout: 2 * time.Second,
		},
	}
	if retainEACS {
		config.Network = NetworkConfig{Mode: NetworkModeDisabled}
		config.GuestReadiness = nil
	}
	configPath := filepath.Join(runDir, "daemon.json")
	if err := WriteDaemonConfig(configPath, config); err != nil {
		t.Fatal(err)
	}
	daemonDone := make(chan error, 1)
	go func() { daemonDone <- RunDaemon(ctx, configPath) }()
	status := daemonProbeWaitForStatus(t, ctx, config, daemonDone)
	if status.Status != "prelaunch" || status.Running {
		t.Fatalf("QEMU status=%+v, want paused prelaunch", status)
	}
	qemuPID, err := waitForPinnedQEMUPID(qemu, qmpPath, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	commandLine, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", qemuPID))
	if err != nil {
		t.Fatal(err)
	}
	expectedRoot := rootPath
	expectedWritableRoot := filepath.Join(runDir, "root-overlay.qcow2")
	if stripedRoot {
		expectedRoot = "nbd+unix:///?socket=%2F"
		expectedWritableRoot = "id=root,driver=qcow2,file.driver=nbd"
	}
	for _, expected := range []string{expectedRoot, filepath.Join(runDir, "aux.img.trimmed"), expectedWritableRoot} {
		if !strings.Contains(string(commandLine), expected) {
			t.Errorf("QEMU command line omits managed disk path %q: %q", expected, commandLine)
		}
	}
	if strings.Contains(string(commandLine), "driver=compress") {
		t.Errorf("QEMU command line enables the partial-write-incompatible compressed-write filter: %q", commandLine)
	}
	if strings.Contains(string(commandLine), auxPath) {
		t.Errorf("QEMU command line references immutable source AUX instead of its run copy: %q", commandLine)
	}
	if !strings.Contains(string(commandLine), "vmapple,graphics=off,uuid=1") {
		t.Errorf("QEMU machine UUID was not bound to the image ECID: %q", commandLine)
	}
	if !retainEACS {
		if !strings.Contains(string(commandLine), fmt.Sprintf("user,id=macemu-net0,restrict=on,ipv6=off,hostfwd=tcp:127.0.0.1:%d-:22", sshHostPort)) ||
			!strings.Contains(string(commandLine), "virtio-net-pci,netdev=macemu-net0,romfile=") {
			t.Errorf("QEMU command line does not contain the managed offline-validation network: %q", commandLine)
		}
	}
	if retainEACS {
		if err := syscall.Kill(qemuPID, syscall.SIGTERM); err != nil {
			t.Fatalf("signal QEMU for unexpected-exit retention probe: %v", err)
		}
		select {
		case <-daemonDone:
		case <-time.After(10 * time.Second):
			t.Fatal("RunDaemon did not finalize after the unexpected QEMU exit")
		}
		completed, err := ReadJournal(filepath.Join(runDir, "journal"), config.RunID)
		if err != nil || completed.State != StateFinished || completed.Result == nil ||
			!completed.Result.Cleanup.EACSOverlayRetained || completed.Result.Cleanup.RunDisksRetained {
			t.Fatalf("unexpected-exit EACS journal=%+v error=%v", completed, err)
		}
		if err := qcow2overlay.VerifyRetainedRun(runDir); err != nil {
			t.Fatalf("unexpected-exit EACS root/AUX pair was not retained: %v", err)
		}
		return
	}
	stop, err := Control(ctx, config.ControlSocketPath, ControlRequest{
		Version: controlProtocolVersion, RunID: config.RunID, Operation: "stop",
	})
	if err != nil || stop.OperationStatus != "succeeded" || stop.StopResult == nil || !stop.StopResult.ProcessExited {
		t.Fatalf("stop=%+v error=%v, want confirmed process exit", stop, err)
	}
	cancel()
	select {
	case err := <-daemonDone:
		if err != nil {
			t.Fatalf("RunDaemon: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("RunDaemon did not finish after confirmed QEMU stop")
	}
	for _, name := range []string{"aux.img.trimmed", "root-overlay.qcow2"} {
		if _, err := os.Lstat(filepath.Join(runDir, name)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("run disk %q remains after QEMU exit: %v", name, err)
		}
	}
	if stripedRoot {
		start := strings.Index(string(commandLine), "nbd+unix:///?socket=")
		if start < 0 {
			t.Fatalf("QEMU command line has no striped root URI: %q", commandLine)
		}
		rest := string(commandLine[start:])
		if comma := strings.IndexByte(rest, ','); comma >= 0 {
			rest = rest[:comma]
		}
		parsed, err := url.Parse(rest)
		if err != nil {
			t.Fatalf("parse QEMU striped root URI %q: %v", rest, err)
		}
		if socketPath := parsed.Query().Get("socket"); socketPath == "" {
			t.Fatalf("QEMU striped root URI has no socket path: %q", rest)
		} else if _, err := os.Lstat(socketPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("root NBD socket remains after QEMU shutdown: %s (%v)", socketPath, err)
		}
	} else if got := daemonProbeSHA256(t, rootPath); got != rootHash {
		t.Fatalf("immutable root hash after QEMU shutdown=%s, want %s", got, rootHash)
	}
	listener, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", sshHostPort))
	if err != nil {
		t.Fatalf("QEMU did not release its loopback SSH host port after exit: %v", err)
	}
	_ = listener.Close()
}

func TestRunDaemonStopsWhenWritableOverlayExceedsComponentBound(t *testing.T) {
	baseDir := filepath.Join(t.TempDir(), "images")
	imageID := "synthetic-growth-bound"
	imageDir := filepath.Join(baseDir, imageID)
	if err := os.MkdirAll(imageDir, 0o700); err != nil {
		t.Fatal(err)
	}
	rootPath := filepath.Join(imageDir, "root.raw")
	rootFile, err := os.OpenFile(rootPath, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := rootFile.Truncate(4 << 20); err != nil {
		_ = rootFile.Close()
		t.Fatal(err)
	}
	if err := rootFile.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(rootPath, 0o400); err != nil {
		t.Fatal(err)
	}
	rootHash := daemonProbeSHA256(t, rootPath)
	auxPath := filepath.Join(imageDir, "aux.img.trimmed")
	auxFile, err := os.OpenFile(auxPath, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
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
	auxHash := daemonProbeSHA256(t, auxPath)
	sourceHash := sha256.Sum256([]byte("synthetic run writable growth test"))
	sourceDigest := "sha256:" + hex.EncodeToString(sourceHash[:])
	zero := uint64(0)
	sshEnabled := true
	build, normalizer := "synthetic-test-build", "synthetic-test-normalizer"
	ecid := "1"
	credential, hostKey := "secret://synthetic/test", "hostkey://synthetic/test"
	manifest := imagemanifest.Manifest{
		SchemaVersion: imagemanifest.SchemaVersion,
		ImageID:       imageID,
		Status:        "qualified",
		Source:        imagemanifest.Source{Digest: &sourceDigest},
		Guest:         imagemanifest.Guest{OS: "macos", Version: "14.6.1", Build: &build, Arch: "arm64"},
		Root:          imagemanifest.Root{Path: "root.raw", Format: "raw", SHA256: &rootHash},
		Aux: imagemanifest.Aux{
			Path: "aux.img.trimmed", Format: "normalized-chrp-nvram", SHA256: &auxHash,
			SourceSHA256: &auxHash, HeaderRemovedBytes: &zero, NormalizerVersion: &normalizer,
		},
		Machine:      imagemanifest.Machine{ECIDDecimal: &ecid, CompatibleBackendIDs: []string{"ambrosia-vmapple-tcg"}},
		Bootstrap:    imagemanifest.Bootstrap{SSHEnabled: &sshEnabled, CredentialRef: &credential, HostKeyEnrollment: &hostKey},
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
	overlayPath := filepath.Join(t.TempDir(), "run", "root-overlay.qcow2")
	if err := os.Mkdir(filepath.Dir(overlayPath), 0o700); err != nil {
		t.Fatal(err)
	}
	qemuImgPath := filepath.Join(t.TempDir(), "qemu-img-shim")
	infoJSON, err := json.Marshal(map[string]any{
		"filename": overlayPath, "format": "qcow2", "virtual-size": 4 << 20, "cluster-size": 4096,
		"backing-filename": rootPath, "backing-filename-format": "raw",
		"format-specific": map[string]any{"type": "qcow2", "data": map[string]any{"compression-type": "zstd", "corrupt": false}},
	})
	if err != nil {
		t.Fatal(err)
	}
	qemuImgScript := fmt.Sprintf("#!/bin/sh\ncase \"$1\" in\n create) : > %s; exit 0 ;;\n info) printf '%%s\\n' %s; exit 0 ;;\nesac\nexit 90\n", shellQuote(overlayPath), shellQuote(string(infoJSON)))
	if err := os.WriteFile(qemuImgPath, []byte(qemuImgScript), 0o700); err != nil {
		t.Fatal(err)
	}

	runDir := filepath.Dir(overlayPath)
	qmpPath := filepath.Join(runDir, "qmp.sock")
	qemuPath := filepath.Join(runDir, "qemu-grow-overlay")
	qemuScript := fmt.Sprintf("#!/bin/sh\ndd if=/dev/zero of=%s bs=1M count=5 conv=notrunc status=none\nexport MACEMU_QEMU_HELPER=1\nexport MACEMU_QMP_PATH=%s\nexport MACEMU_QEMU_HELPER_MODE=graceful\nexec %s -test.run=^TestQEMUHelperProcess$\n", shellQuote(overlayPath), shellQuote(qmpPath), shellQuote(os.Args[0]))
	if err := os.WriteFile(qemuPath, []byte(qemuScript), 0o700); err != nil {
		t.Fatal(err)
	}
	sshIdentity := filepath.Join(runDir, "test-client-id_ed25519")
	if err := os.WriteFile(sshIdentity, []byte("synthetic test-only client identity"), 0o600); err != nil {
		t.Fatal(err)
	}
	sshKnownHosts := filepath.Join(runDir, "test-known-hosts")
	alias := guestprobe.HostKeyAlias("hostkey://macemu/baseline")
	if err := os.WriteFile(sshKnownHosts, []byte(alias+" ssh-ed25519 c3ludGhldGlj\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	budget := emptyStorageBudget()
	budget.RunRootAuxCopyBytes = storage.Bound{Bytes: 32 << 20, Known: true}
	budget.RunWritableGrowthBytes = storage.Bound{Bytes: 4 << 20, Known: true}
	budget.RetainedFreeSpaceBytes = storage.Bound{Bytes: 4 << 20, Known: true}
	port := availableLoopbackPort(t)
	config := DaemonConfig{
		Version: daemonConfigVersion, RunID: fmt.Sprintf("run-growth-bound-%d", os.Getpid()),
		Resources:          runtimeconfig.Resources{VCPUs: 1, GuestMemoryMiB: 1024},
		IdleTimeoutSeconds: maxDaemonIdleTimeoutSeconds,
		ControlSocketPath:  filepath.Join(runDir, "control.sock"),
		Network:            NetworkConfig{Mode: NetworkModeOfflineValidation, SSHHostPort: port},
		GuestReadiness: &GuestReadinessConfig{
			SSHProgram: "/usr/bin/ssh", Username: "macemu", IdentityFile: sshIdentity,
			KnownHostsFile: sshKnownHosts, HostKeyAlias: alias, TimeoutSeconds: 15 * 60,
		},
		VMappleDisks: &VMappleDiskConfig{ImageStoreDir: baseDir, ImageID: imageID, BackendID: "ambrosia-vmapple-tcg", QEMUImg: qemuImgPath},
		Storage:      StoragePreflightConfig{Directory: runDir, Budget: budget},
		QEMU: Config{
			Program: qemuPath,
			Args:    []string{"-machine", "vmapple,graphics=off", "-accel", "tcg", "-qmp", fmt.Sprintf("unix:%s,server=on,wait=off", qmpPath)},
			QMPPath: qmpPath, Stdout: filepath.Join(runDir, "qemu.stdout"),
			Stderr: filepath.Join(runDir, "qemu.stderr"), QMPLogPath: filepath.Join(runDir, "qmp.jsonl"),
			ConnectTimeout: 2 * time.Second, CommandTimeout: 500 * time.Millisecond,
			GracefulStopTimeout: time.Second, QMPQuitTimeout: time.Second,
			TERMTimeout: time.Second, KILLTimeout: time.Second,
		},
	}
	configPath := filepath.Join(runDir, "daemon.json")
	if err := WriteDaemonConfig(configPath, config); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	err = runDaemonWithPreflightProbes(ctx, configPath, 10*time.Millisecond, storage.AvailableBytes, supervisorTestHostLimitsProbe)
	if !errors.Is(err, storage.ErrComponentLimitExceeded) {
		t.Fatalf("RunDaemon error=%v, want writable-growth limit failure", err)
	}
	recovered, err := ReadJournal(filepath.Join(runDir, "journal"), config.RunID)
	if err != nil || recovered.State != StateFinished || recovered.Outcome != OutcomeInfrastructureError ||
		recovered.Finalization != "complete" || recovered.Result == nil || recovered.Result.PrimaryReasonCode != "RUN_WRITABLE_GROWTH_LIMIT_EXCEEDED" ||
		recovered.Result.Cleanup.StopResult == nil || !recovered.Result.Cleanup.StopResult.ProcessExited {
		t.Fatalf("writable-growth result=%+v error=%v", recovered, err)
	}
	for _, name := range []string{"aux.img.trimmed", "root-overlay.qcow2"} {
		if _, err := os.Lstat(filepath.Join(runDir, name)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("run disk %q remains after confirmed QEMU exit: %v", name, err)
		}
	}
}

func availableLoopbackPort(t *testing.T) int {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve loopback port: %v", err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	if err := listener.Close(); err != nil {
		t.Fatalf("release selected loopback port: %v", err)
	}
	return port
}

func daemonProbeWaitForStatus(t *testing.T, ctx context.Context, config DaemonConfig, daemonDone <-chan error) Status {
	t.Helper()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		response, err := Control(ctx, config.ControlSocketPath, ControlRequest{
			Version: controlProtocolVersion, RunID: config.RunID, Operation: "status",
		})
		if err == nil && response.OperationStatus == "succeeded" && response.ProcessRunning && response.QEMUStatus != nil {
			return *response.QEMUStatus
		}
		select {
		case err := <-daemonDone:
			t.Fatalf("RunDaemon exited before QEMU became ready: %v", err)
			return Status{}
		case <-ctx.Done():
			t.Fatalf("wait for daemon QMP status: %v", ctx.Err())
			return Status{}
		case <-ticker.C:
		}
	}
}

func daemonProbeTool(t *testing.T, ctx context.Context, program string, args ...string) {
	t.Helper()
	command := exec.CommandContext(ctx, program, args...)
	command.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C"}
	if libraryPath := os.Getenv("MACEMU_QEMU_LIBRARY_PATH"); libraryPath != "" {
		command.Env = append(command.Env, "LD_LIBRARY_PATH="+libraryPath)
	}
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("%s %s: %v: %s", program, strings.Join(args, " "), err, output)
	}
}

func daemonProbeSHA256(t *testing.T, path string) string {
	t.Helper()
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(hash.Sum(nil))
}

func daemonProbeStoreSHA256(t *testing.T, store *stripenbd.Store) string {
	t.Helper()
	hash := sha256.New()
	buffer := make([]byte, 1<<20)
	for offset := uint64(0); offset < store.Size(); {
		count := min(uint64(len(buffer)), store.Size()-offset)
		n, err := store.ReadAt(buffer[:count], int64(offset))
		if err != nil || uint64(n) != count {
			t.Fatalf("read striped root at %d: read %d bytes, err=%v", offset, n, err)
		}
		_, _ = hash.Write(buffer[:n])
		offset += uint64(n)
	}
	return hex.EncodeToString(hash.Sum(nil))
}
