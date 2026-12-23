package supervisor

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"

	"github.com/zxcv859500/macemu/internal/imagemanifest"
)

func TestGarbageCollectImageDryRunAndDeleteOnlySelectedUnreferencedTuple(t *testing.T) {
	privateRoot := imageGCTestRoot(t)
	store := filepath.Join(privateRoot, "images")
	selected := imageGCTestTuple(t, store, "image-gc-selected")
	other := imageGCTestTuple(t, store, "image-gc-preserve")
	for _, path := range []string{filepath.Join(selected, "disk.raw"), filepath.Join(other, "disk.raw")} {
		if err := os.WriteFile(path, []byte(strings.Repeat("x", 32*1024)), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	preview, err := GarbageCollectImage(privateRoot, "image-gc-selected", false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if preview.Status != "eligible" || !preview.DryRun || preview.Deleted || preview.ReclaimableBytes == 0 {
		t.Fatalf("preview=%+v; want an eligible dry run with measured reclaimable bytes", preview)
	}
	if _, err := os.Stat(filepath.Join(selected, "disk.raw")); err != nil {
		t.Fatalf("dry run changed selected tuple: %v", err)
	}

	deleted, err := GarbageCollectImage(privateRoot, "image-gc-selected", true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if deleted.Status != "deleted" || !deleted.Deleted || deleted.DryRun {
		t.Fatalf("delete result=%+v; want selected tuple deleted", deleted)
	}
	if _, err := os.Lstat(selected); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("selected tuple remains or could not be inspected: %v", err)
	}
	if _, err := os.Stat(filepath.Join(other, "disk.raw")); err != nil {
		t.Fatalf("unselected tuple was changed: %v", err)
	}
}

func TestGarbageCollectImageAcceptsDottedVersionImageIDs(t *testing.T) {
	privateRoot := imageGCTestRoot(t)
	imageGCTestTuple(t, filepath.Join(privateRoot, "images"), "macos-14.6.1-23G93-gc-test")
	result, err := GarbageCollectImage(privateRoot, "macos-14.6.1-23G93-gc-test", false, nil)
	if err != nil || result.Status != "eligible" {
		t.Fatalf("result=%+v error=%v; dotted image ID should be valid", result, err)
	}
}

func TestGarbageCollectImageRemovesOnlyUnreferencedManifestlessOutput(t *testing.T) {
	privateRoot := imageGCTestRoot(t)
	imageStore := filepath.Join(privateRoot, "images")
	orphan := filepath.Join(imageStore, "macos-14.6.1-index-output")
	if err := os.Mkdir(orphan, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(orphan, "index.bin"), []byte(strings.Repeat("i", 16*1024)), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := GarbageCollectImage(privateRoot, "macos-14.6.1-index-output", false, nil)
	if err != nil || result.Status != "eligible" || result.ReclaimableBytes == 0 {
		t.Fatalf("orphan preview=%+v error=%v", result, err)
	}
	deleted, err := GarbageCollectImage(privateRoot, "macos-14.6.1-index-output", true, nil)
	if err != nil || !deleted.Deleted {
		t.Fatalf("orphan delete=%+v error=%v", deleted, err)
	}
	if _, err := os.Lstat(orphan); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("orphan output remains or could not be inspected: %v", err)
	}
}

func TestGarbageCollectImageProtectsRuntimeAndEvidenceReferences(t *testing.T) {
	privateRoot := imageGCTestRoot(t)
	store := filepath.Join(privateRoot, "images")
	imageGCTestTuple(t, store, "image-gc-referenced")
	reference := filepath.Join(privateRoot, "evidence", "reference.md")
	if err := os.WriteFile(reference, []byte("retained evidence for image-gc-referenced\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := GarbageCollectImage(privateRoot, "image-gc-referenced", true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != "protected" || result.Deleted || len(result.References) != 1 || !strings.Contains(result.References[0], "reference.md") {
		t.Fatalf("result=%+v; expected evidence reference to protect image", result)
	}
	if _, err := os.Stat(filepath.Join(store, "image-gc-referenced", "manifest.json")); err != nil {
		t.Fatalf("protected image was changed: %v", err)
	}
}

func TestFindImageIDReferencesProtectsRangeBackedParentReferenceAfterLineageRemoval(t *testing.T) {
	privateRoot := imageGCTestRoot(t)
	store := filepath.Join(privateRoot, "images")
	parentID := "macos-14.6.1-qualified-parent"
	parentDir := imageGCTestTuple(t, store, parentID)
	childDir := imageGCTestTuple(t, store, "macos-14.6.1-snapshot-child")
	mapData := []byte("{\"local_roots\":[{\"id\":\"snapshot-parent\",\"path\":\"" + parentDir + "\"}]}\n")
	if err := os.WriteFile(filepath.Join(childDir, "range-map.json"), mapData, 0o400); err != nil {
		t.Fatal(err)
	}

	references, err := findImageIDReferences(store, parentDir, parentID)
	if err != nil {
		t.Fatal(err)
	}
	if len(references) != 1 || !strings.Contains(references[0], filepath.Join("images", "macos-14.6.1-snapshot-child", "range-map.json")) {
		t.Fatalf("references=%v; sealed range-backed child must keep its parent tuple", references)
	}
	if _, err := os.Stat(filepath.Join(parentDir, "manifest.json")); err != nil {
		t.Fatalf("referenced parent image was changed: %v", err)
	}
}

func TestGarbageCollectImageBlocksWhenReferencesCannotBeRead(t *testing.T) {
	privateRoot := imageGCTestRoot(t)
	imageGCTestTuple(t, filepath.Join(privateRoot, "images"), "image-gc-unreadable")
	blockedPath := filepath.Join(privateRoot, "evidence", "unreadable.log")
	if err := os.WriteFile(blockedPath, []byte("unknown reference content"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(blockedPath, 0o000); err != nil {
		t.Fatal(err)
	}
	result, err := GarbageCollectImage(privateRoot, "image-gc-unreadable", true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != "protected" || result.Deleted || !strings.Contains(strings.Join(result.Reasons, " "), "unreadable file") {
		t.Fatalf("result=%+v; unreadable reference file must block deletion", result)
	}
}

func TestGarbageCollectImageKeepsHardLinkedDataOutOfReclaimEstimate(t *testing.T) {
	privateRoot := imageGCTestRoot(t)
	store := filepath.Join(privateRoot, "images")
	imagePath := imageGCTestTuple(t, store, "image-gc-hardlink")
	shared := filepath.Join(imagePath, "shared.raw")
	if err := os.WriteFile(shared, []byte(strings.Repeat("x", 32*1024)), 0o600); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(privateRoot, "evidence", "preserved-hardlink")
	if err := os.Link(shared, outside); err != nil {
		t.Skipf("hard links unavailable on test filesystem: %v", err)
	}
	info, err := os.Stat(shared)
	if err != nil {
		t.Fatal(err)
	}
	wantFileBytes := uint64(info.Sys().(*syscall.Stat_t).Blocks * 512)
	_, reclaimable, err := measureImageTree(imagePath, mustLstat(t, imagePath))
	if err != nil {
		t.Fatal(err)
	}
	if reclaimable >= wantFileBytes {
		t.Fatalf("reclaimable=%d; hard-linked file allocation %d must remain outside deletion estimate", reclaimable, wantFileBytes)
	}
	result, err := GarbageCollectImage(privateRoot, "image-gc-hardlink", true, nil)
	if err != nil || !result.Deleted {
		t.Fatalf("result=%+v error=%v", result, err)
	}
	if _, err := os.Stat(outside); err != nil {
		t.Fatalf("outside hard link was removed: %v", err)
	}
}

func TestGarbageCollectImageRejectsActiveRunRootAndOpenFiles(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("open-file inspection requires Linux /proc")
	}
	privateRoot := imageGCTestRoot(t)
	store := filepath.Join(privateRoot, "images")
	imagePath := imageGCTestTuple(t, store, "image-gc-open")
	openPath := filepath.Join(imagePath, "disk.raw")
	if err := os.WriteFile(openPath, []byte("open during inspection"), 0o600); err != nil {
		t.Fatal(err)
	}
	activeLock, err := acquireActiveRunRootLock(filepath.Join(privateRoot, "runs"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := GarbageCollectImage(privateRoot, "image-gc-open", false, nil); err == nil {
		t.Fatal("active run-root lock did not block image gc")
	}
	if err := activeLock.Close(); err != nil {
		t.Fatal(err)
	}
	openFile, err := os.Open(openPath)
	if err != nil {
		t.Fatal(err)
	}
	defer openFile.Close()
	result, err := GarbageCollectImage(privateRoot, "image-gc-open", true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != "protected" || result.Deleted || !strings.Contains(strings.Join(result.Reasons, " "), "files open") {
		t.Fatalf("result=%+v; expected open image file to protect tuple", result)
	}
}

func TestGarbageCollectImageProtectsQualifiedManifestAndRejectsSymlinkTree(t *testing.T) {
	privateRoot := imageGCTestRoot(t)
	store := filepath.Join(privateRoot, "images")
	qualifiedManifest := imageGCQualifiedManifest("image-gc-qualified")
	qualifiedManifestPath, err := imagemanifest.SavePrivate(store, qualifiedManifest)
	if err != nil {
		t.Fatal(err)
	}
	qualified := filepath.Dir(qualifiedManifestPath)
	result, err := GarbageCollectImage(privateRoot, "image-gc-qualified", true, nil)
	if err != nil || result.Status != "protected" || result.Deleted {
		t.Fatalf("qualified image result=%+v error=%v", result, err)
	}

	unverified := imageGCTestTuple(t, store, "image-gc-symlink")
	target := filepath.Join(t.TempDir(), "target")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(unverified, "external")); err != nil {
		t.Fatal(err)
	}
	if _, err := GarbageCollectImage(privateRoot, "image-gc-symlink", true, nil); err == nil || !strings.Contains(err.Error(), "symlink inside image tuple") {
		t.Fatalf("symlinked image tree error=%v; want refusal", err)
	}
	if _, err := os.Stat(qualified); err != nil {
		t.Fatalf("qualified tuple was changed: %v", err)
	}
}

func imageGCTestRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, directory := range []string{"runs", "images", "runtime-configs", "evidence", "job-inputs", "provisioning"} {
		path := filepath.Join(root, directory)
		if err := os.MkdirAll(path, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func imageGCTestTuple(t *testing.T, imageStore, imageID string) string {
	t.Helper()
	manifestPath, err := imagemanifest.SavePrivate(imageStore, imageGCUnverifiedManifest(imageID))
	if err != nil {
		t.Fatal(err)
	}
	return filepath.Dir(manifestPath)
}

func imageGCUnverifiedManifest(imageID string) imagemanifest.Manifest {
	return imagemanifest.Manifest{
		SchemaVersion: imagemanifest.SchemaVersion,
		ImageID:       imageID,
		Status:        "unverified",
		Source:        imagemanifest.Source{},
		Guest: imagemanifest.Guest{
			OS: "macos", Version: "14.6.1", Arch: "arm64",
		},
		Root:         imagemanifest.Root{Path: "disk.raw", Format: "raw"},
		Aux:          imagemanifest.Aux{Path: "aux.img.trimmed", Format: "normalized-chrp-nvram"},
		Machine:      imagemanifest.Machine{CompatibleBackendIDs: []string{}},
		Bootstrap:    imagemanifest.Bootstrap{},
		Capabilities: imagemanifest.Capabilities{NativeToolchain: "unknown", GUISession: "unknown"},
	}
}

func imageGCQualifiedManifest(imageID string) imagemanifest.Manifest {
	manifest := imageGCUnverifiedManifest(imageID)
	const digestA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	const digestB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	const digestC = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	const digestD = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
	manifest.Status = "qualified"
	manifest.Source.Digest = stringPointer("sha256:" + digestA)
	manifest.Guest.Build = stringPointer("23G93")
	manifest.Root.SHA256 = stringPointer(digestB)
	manifest.Aux.SHA256 = stringPointer(digestC)
	manifest.Aux.SourceSHA256 = stringPointer(digestD)
	manifest.Aux.HeaderRemovedBytes = uint64Pointer(0)
	manifest.Aux.NormalizerVersion = stringPointer("image-gc-test-v1")
	manifest.Machine.ECIDDecimal = stringPointer("123456789")
	manifest.Machine.CompatibleBackendIDs = []string{"backend-gc-test"}
	manifest.Bootstrap.SSHEnabled = boolPointer(true)
	manifest.Bootstrap.CredentialRef = stringPointer("secret://image-gc-test")
	manifest.Bootstrap.HostKeyEnrollment = stringPointer("hostkey://image-gc-test")
	manifest.Qualification = &imagemanifest.Qualification{
		Kind: "baseline-seal-v1", ParentImageID: "image-gc-parent", ParentManifestSHA256: digestA,
		RunID: "run-image-gc-qualified", RunResultSHA256: digestB, BackendID: "backend-gc-test",
		BackendProfileSHA256: digestC, BackendFlushReportSHA256: digestD,
		GuestValidationSHA256: digestA, SupplierAuthenticationAuditSHA256: digestB,
		BootstrapIdentitySHA256: digestC, RootSHA256: digestB, AuxSHA256: digestC,
		GuestOSVersion: manifest.Guest.Version, GuestOSBuild: *manifest.Guest.Build,
		GuestArchitecture: manifest.Guest.Arch, SupplierAuthenticationRemoved: true,
		BootstrapIdentityRotated: true, RootAuxFlushConfirmed: true, GuestInitiatedShutdown: true,
		QEMUExitCode: 0,
	}
	return manifest
}

func mustLstat(t *testing.T, path string) os.FileInfo {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	return info
}
