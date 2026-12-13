package qcow2overlay

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/zxcv859500/macemu/internal/imagemanifest"
)

func TestPrepareCreatesPrivateQualifiedOverlay(t *testing.T) {
	request, rootPath, qemuImg := overlayFixture(t, "raw", true)
	before := fileDigest(t, rootPath)
	overlay, err := Prepare(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(overlay.Path)
	if err != nil || info.Mode().Perm() != 0o600 || !info.Mode().IsRegular() {
		t.Fatalf("overlay info=%v error=%v, want private regular file", info, err)
	}
	if overlay.ECIDDecimal != "1" || overlay.BasePath != rootPath || overlay.BaseFormat != "raw" || overlay.VirtualBytes != 64<<10 || overlay.BaseSHA256 != before {
		t.Fatalf("overlay metadata=%+v", overlay)
	}
	auxInfo, err := os.Stat(overlay.AuxPath)
	if err != nil || auxInfo.Size() != auxBytes || auxInfo.Mode().Perm() != 0o600 {
		t.Fatalf("writable AUX info=%v error=%v, want mode 600 and %d bytes", auxInfo, err, auxBytes)
	}
	if after := fileDigest(t, rootPath); after != before {
		t.Fatalf("immutable base digest changed: before=%s after=%s", before, after)
	}
	if _, err := os.Stat(qemuImg); err != nil {
		t.Fatal(err)
	}
	if err := overlay.RemoveAfterQEMUExit(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(overlay.Path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("overlay remains after cleanup: %v", err)
	}
	if _, err := os.Stat(overlay.AuxPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("writable AUX remains after cleanup: %v", err)
	}
}

func TestPreparePreservesQCOW2BackingFormat(t *testing.T) {
	request, rootPath, _ := overlayFixture(t, "qcow2", true)
	overlay, err := Prepare(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	defer overlay.RemoveAfterQEMUExit()
	if overlay.BasePath != rootPath || overlay.BaseFormat != "qcow2" || overlay.VirtualBytes != 64<<10 {
		t.Fatalf("overlay metadata=%+v", overlay)
	}
}

func TestPrepareReportsAUXAllocationAtBoundedIntervals(t *testing.T) {
	request, _, _ := overlayFixture(t, "raw", true)
	var reports []uint64
	request.Progress = func(allocated uint64) error {
		reports = append(reports, allocated)
		return nil
	}
	overlay, err := Prepare(context.Background(), request)
	if err != nil {
		t.Fatalf("Prepare with progress: %v", err)
	}
	defer overlay.RemoveAfterQEMUExit()
	if len(reports) != int(auxBytes/auxProgressBytes) {
		t.Fatalf("AUX progress reports=%d, want one report per MiB for %d-byte copy", len(reports), auxBytes)
	}
	for index, allocated := range reports {
		if allocated < uint64(index+1)*auxProgressBytes {
			t.Fatalf("AUX allocation report %d=%d, want at least %d bytes written", index, allocated, uint64(index+1)*auxProgressBytes)
		}
		if index != 0 && allocated < reports[index-1] {
			t.Fatalf("AUX allocation regressed: %v", reports)
		}
	}
}

func TestRunQEMUImgPassesOnlyTheExplicitRuntimeLibraryPath(t *testing.T) {
	directory := t.TempDir()
	program := filepath.Join(directory, "qemu-img-probe")
	variable := "LD_LIBRARY_PATH"
	if runtime.GOOS == "darwin" {
		variable = "DYLD_LIBRARY_PATH"
	}
	script := "#!/bin/sh\n[ -n \"$" + variable + "\" ] || exit 41\n[ -z \"${MACEMU_TEST_INHERITED+x}\" ] || exit 42\nprintf 'ok\\n'\n"
	if err := os.WriteFile(program, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MACEMU_TEST_INHERITED", "must-not-be-forwarded")
	output, err := runQEMUImg(context.Background(), program, directory, "/reviewed/runtime/lib:/another/runtime/lib", "probe")
	if err != nil {
		t.Fatalf("runQEMUImg: %v", err)
	}
	if string(output) != "ok\n" {
		t.Fatalf("qemu-img output=%q, want ok", output)
	}
}

func TestValidateRuntimeLibraryPathRequiresCleanAbsoluteDirectories(t *testing.T) {
	for _, test := range []struct {
		value string
		valid bool
	}{
		{value: "", valid: true},
		{value: "/usr/lib", valid: true},
		{value: "/opt/qemu/lib:/opt/ambrosia/lib", valid: true},
		{value: "relative/lib"},
		{value: "/usr/lib:"},
		{value: "/usr/../lib"},
	} {
		err := validateLibraryPath(test.value)
		if test.valid && err != nil {
			t.Errorf("validateLibraryPath(%q): %v, want valid", test.value, err)
		} else if !test.valid && err == nil {
			t.Errorf("validateLibraryPath(%q) succeeded, want invalid", test.value)
		}
	}
}

func TestPrepareStopsAndCleansAUXCopyWhenProgressIsRejected(t *testing.T) {
	request, _, _ := overlayFixture(t, "raw", true)
	monitorErr := errors.New("storage monitor rejected AUX allocation")
	request.Progress = func(allocated uint64) error {
		if allocated >= 2*auxProgressBytes {
			return monitorErr
		}
		return nil
	}
	if _, err := Prepare(context.Background(), request); !errors.Is(err, monitorErr) {
		t.Fatalf("Prepare progress rejection error=%v, want %v", err, monitorErr)
	}
	for _, name := range []string{"aux.img.trimmed", "root-overlay.qcow2"} {
		if _, err := os.Lstat(filepath.Join(request.RunDir, name)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("partial output %q remains after progress rejection: %v", name, err)
		}
	}
}

func TestPrepareRequiresQualifiedMatchingImmutableTuple(t *testing.T) {
	t.Run("unqualified", func(t *testing.T) {
		request, _, _ := overlayFixture(t, "raw", false)
		if _, err := Prepare(context.Background(), request); err == nil || !strings.Contains(err.Error(), "not qualified") {
			t.Fatalf("Prepare error=%v, want qualification error", err)
		}
	})
	t.Run("writable base", func(t *testing.T) {
		request, rootPath, _ := overlayFixture(t, "raw", true)
		if err := os.Chmod(rootPath, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Prepare(context.Background(), request); err == nil || !strings.Contains(err.Error(), "non-writable regular") {
			t.Fatalf("Prepare error=%v, want immutable-root error", err)
		}
	})
	t.Run("wrong backend", func(t *testing.T) {
		request, _, _ := overlayFixture(t, "raw", true)
		request.BackendID = "other-backend"
		if _, err := Prepare(context.Background(), request); err == nil || !strings.Contains(err.Error(), "not qualified for backend") {
			t.Fatalf("Prepare error=%v, want backend qualification error", err)
		}
	})
}

func TestPrepareRejectsUnsafePathsExistingOverlayAndTimeout(t *testing.T) {
	request, _, _ := overlayFixture(t, "raw", true)
	request.RunDir = request.ImageStoreDir
	if _, err := Prepare(context.Background(), request); err == nil || !strings.Contains(err.Error(), "must not overlap") {
		t.Fatalf("overlapping directory error=%v", err)
	}
	request, _, _ = overlayFixture(t, "raw", true)
	request.Timeout = MaxTimeout + time.Nanosecond
	if _, err := Prepare(context.Background(), request); err == nil || !strings.Contains(err.Error(), "timeout") {
		t.Fatalf("oversized timeout error=%v", err)
	}
	request, _, _ = overlayFixture(t, "raw", true)
	path := filepath.Join(request.RunDir, "root-overlay.qcow2")
	if err := os.WriteFile(path, []byte("preserve me"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Prepare(context.Background(), request); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("existing overlay error=%v", err)
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != "preserve me" {
		t.Fatalf("existing file changed: %q, %v", got, err)
	}
}

func TestPrepareRemovesMalformedPartialOverlay(t *testing.T) {
	request, rootPath, qemuImg := overlayFixture(t, "raw", true)
	overlayPath := filepath.Join(request.RunDir, "root-overlay.qcow2")
	if err := os.WriteFile(qemuImg, []byte(fakeQEMUImgScript(32<<10, rootPath, "raw", overlayPath, "")), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := Prepare(context.Background(), request); err == nil || !strings.Contains(err.Error(), "unexpected overlay metadata") {
		t.Fatalf("Prepare error=%v, want qemu-img metadata rejection", err)
	}
	if _, err := os.Lstat(filepath.Join(request.RunDir, "root-overlay.qcow2")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("malformed partial overlay was not removed: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(request.RunDir, "aux.img.trimmed")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("staged AUX was not removed after failure: %v", err)
	}
}

func TestPrepareRejectsQCOW2BaseWithExternalBacking(t *testing.T) {
	request, rootPath, qemuImg := overlayFixture(t, "qcow2", true)
	overlayPath := filepath.Join(request.RunDir, "root-overlay.qcow2")
	if err := os.WriteFile(qemuImg, []byte(fakeQEMUImgScript(64<<10, rootPath, "qcow2", overlayPath, "/external/backing.qcow2")), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := Prepare(context.Background(), request); err == nil || !strings.Contains(err.Error(), "external backing image") {
		t.Fatalf("Prepare error=%v, want external-backing rejection", err)
	}
	for _, path := range []string{overlayPath, filepath.Join(request.RunDir, "aux.img.trimmed")} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("run file %s was created before rejecting base chain: %v", filepath.Base(path), err)
		}
	}
}

func TestValidateOverlayInfoRequiresZstandardAndCleanQCOW2(t *testing.T) {
	valid := `{"filename":"/run/root-overlay.qcow2","format":"qcow2","virtual-size":65536,"cluster-size":4096,"backing-filename":"/images/disk.raw","full-backing-filename":"/images/disk.raw","backing-filename-format":"raw","format-specific":{"type":"qcow2","data":{"compression-type":"zstd","corrupt":false}}}`
	if err := validateOverlayInfo([]byte(valid), "/run/root-overlay.qcow2", "/images/disk.raw", "raw", 64<<10); err != nil {
		t.Fatalf("valid qemu-img info rejected: %v", err)
	}
	for _, test := range []struct {
		name string
		from string
		to   string
	}{
		{name: "wrong compression", from: `"compression-type":"zstd"`, to: `"compression-type":"none"`},
		{name: "corrupt image", from: `"corrupt":false`, to: `"corrupt":true`},
		{name: "wrong qcow2 format type", from: `"type":"qcow2"`, to: `"type":"raw"`},
	} {
		t.Run(test.name, func(t *testing.T) {
			invalid := strings.Replace(valid, test.from, test.to, 1)
			if err := validateOverlayInfo([]byte(invalid), "/run/root-overlay.qcow2", "/images/disk.raw", "raw", 64<<10); err == nil {
				t.Fatal("validateOverlayInfo accepted unexpected qemu-img metadata")
			}
		})
	}
}

func overlayFixture(t *testing.T, rootFormat string, qualified bool) (Request, string, string) {
	t.Helper()
	storeDir := filepath.Join(t.TempDir(), "images")
	imageDir := filepath.Join(storeDir, "fixture-image")
	runDir := filepath.Join(t.TempDir(), "run")
	for _, directory := range []string{storeDir, imageDir, runDir} {
		if err := os.MkdirAll(directory, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(directory, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	rootName := "disk.raw"
	if rootFormat == "qcow2" {
		rootName = "disk.qcow2"
	}
	rootPath := filepath.Join(imageDir, rootName)
	rootBytes := make([]byte, 64<<10)
	if rootFormat == "qcow2" {
		copy(rootBytes, []byte("QFI\xfb"))
		rootBytes[4] = 0
		rootBytes[5] = 0
		rootBytes[6] = 0
		rootBytes[7] = 3
		rootBytes[20] = 0
		rootBytes[21] = 0
		rootBytes[22] = 0
		rootBytes[23] = 12
		rootBytes[29] = 1
	}
	if err := os.WriteFile(rootPath, rootBytes, 0o400); err != nil {
		t.Fatal(err)
	}
	auxPath := filepath.Join(imageDir, "aux.img.trimmed")
	auxFile, err := os.OpenFile(auxPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := auxFile.Truncate(auxBytes); err != nil {
		_ = auxFile.Close()
		t.Fatal(err)
	}
	if err := auxFile.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(auxPath, 0o400); err != nil {
		t.Fatal(err)
	}
	rootHash := digest(rootBytes)
	auxHash := zeroDigest(auxBytes)
	sourceHash := digest([]byte("synthetic IPSW fixture"))
	backend := "ambrosia-vmapple-tcg"
	manifest := imagemanifest.Manifest{
		SchemaVersion: imagemanifest.SchemaVersion,
		ImageID:       "fixture-image",
		Status:        "unverified",
		Source:        imagemanifest.Source{Digest: stringPtr("sha256:" + sourceHash)},
		Guest:         imagemanifest.Guest{OS: "macos", Version: "14.6.1", Build: stringPtr("fixture-build"), Arch: "arm64"},
		Root:          imagemanifest.Root{Path: rootName, Format: rootFormat, SHA256: &rootHash},
		Aux: imagemanifest.Aux{
			Path: "aux.img.trimmed", Format: "normalized-chrp-nvram", SHA256: &auxHash,
			SourceSHA256: &auxHash, HeaderRemovedBytes: uint64Ptr(0), NormalizerVersion: stringPtr("fixture"),
		},
		Machine: imagemanifest.Machine{ECIDDecimal: stringPtr("1"), CompatibleBackendIDs: []string{backend}},
		Bootstrap: imagemanifest.Bootstrap{
			SSHEnabled: boolPtr(true), CredentialRef: stringPtr("secret://fixture/bootstrap"),
			HostKeyEnrollment: stringPtr("hostkey://fixture/baseline"),
		},
		Capabilities: imagemanifest.Capabilities{NativeToolchain: "unknown", GUISession: "unknown"},
	}
	if !qualified {
		manifest.Status = "unverified"
	} else {
		manifest.Status = "qualified"
		fixtureQualification(&manifest, backend)
	}
	encoded, err := manifest.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(imageDir, "manifest.json"), encoded, 0o600); err != nil {
		t.Fatal(err)
	}
	qemuImg := filepath.Join(t.TempDir(), "qemu-img")
	if err := os.WriteFile(qemuImg, []byte(fakeQEMUImgScript(64<<10, rootPath, rootFormat, filepath.Join(runDir, "root-overlay.qcow2"), "")), 0o700); err != nil {
		t.Fatal(err)
	}
	return Request{
		ImageStoreDir: storeDir, ImageID: manifest.ImageID, BackendID: backend,
		RunDir: runDir, QEMUImg: qemuImg,
	}, rootPath, qemuImg
}

func fakeQEMUImgScript(virtualBytes int64, basePath, baseFormat, overlayPath, baseBacking string) string {
	baseInfoFields := map[string]any{"filename": basePath, "format": baseFormat, "virtual-size": virtualBytes}
	if baseFormat == "qcow2" {
		baseInfoFields["format-specific"] = map[string]any{"type": "qcow2", "data": map[string]any{"corrupt": false}}
	}
	if baseBacking != "" {
		baseInfoFields["backing-filename"] = baseBacking
		baseInfoFields["full-backing-filename"] = baseBacking
	}
	baseInfo, _ := json.Marshal(baseInfoFields)
	overlayInfo, _ := json.Marshal(map[string]any{
		"filename": overlayPath, "format": "qcow2", "virtual-size": virtualBytes, "cluster-size": clusterBytes,
		"backing-filename": basePath, "full-backing-filename": basePath,
		"backing-filename-format": baseFormat,
		"format-specific":         map[string]any{"type": "qcow2", "data": map[string]any{"compression-type": "zstd", "corrupt": false}},
	})
	return "#!/bin/sh\nset -eu\n" +
		"if [ \"$1\" = create ]; then shift 9; printf '%s' 'synthetic qcow2' > \"$1\"; exit 0; fi\n" +
		"if [ \"$1\" = info ]; then if [ \"$3\" = " + shellQuote(basePath) + " ]; then printf '%s\\n' " + shellQuote(string(baseInfo)) +
		"; else printf '%s\\n' " + shellQuote(string(overlayInfo)) + "; fi; exit 0; fi\nexit 2\n"
}

func shellQuote(value string) string { return "'" + strings.ReplaceAll(value, "'", "'\\''") + "'" }

func fileDigest(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return digest(data)
}

func digest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func zeroDigest(size int64) string {
	hasher := sha256.New()
	zeroes := make([]byte, 1<<20)
	for remaining := size; remaining > 0; remaining -= int64(len(zeroes)) {
		chunk := zeroes
		if remaining < int64(len(chunk)) {
			chunk = chunk[:remaining]
		}
		_, _ = hasher.Write(chunk)
	}
	return hex.EncodeToString(hasher.Sum(nil))
}

func stringPtr(value string) *string { return &value }

func uint64Ptr(value uint64) *uint64 { return &value }

func boolPtr(value bool) *bool { return &value }

func fixtureQualification(manifest *imagemanifest.Manifest, backendID string) {
	const evidenceDigest = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	manifest.Qualification = &imagemanifest.Qualification{
		Kind: "baseline-seal-v1", ParentImageID: "fixture-parent-image", ParentManifestSHA256: evidenceDigest,
		RunID: "fixture-seal-run-001", RunResultSHA256: evidenceDigest, BackendID: backendID,
		BackendProfileSHA256: evidenceDigest, BackendFlushReportSHA256: evidenceDigest, GuestValidationSHA256: evidenceDigest,
		SupplierAuthenticationAuditSHA256: evidenceDigest, BootstrapIdentitySHA256: evidenceDigest,
		RootSHA256: *manifest.Root.SHA256, AuxSHA256: *manifest.Aux.SHA256,
		GuestOSVersion: manifest.Guest.Version, GuestOSBuild: *manifest.Guest.Build,
		GuestArchitecture: manifest.Guest.Arch, SupplierAuthenticationRemoved: true,
		BootstrapIdentityRotated: true, RootAuxFlushConfirmed: true, GuestInitiatedShutdown: true, QEMUExitCode: 0,
	}
}
