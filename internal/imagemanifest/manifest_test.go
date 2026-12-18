package imagemanifest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const exampleManifest = `{
  "schema_version": 1,
  "image_id": "macos-14.6.1-arm64-candidate",
  "status": "unverified",
  "source": {"uri": null, "digest": null, "usage_review_ref": null},
  "guest": {"os": "macos", "version": "14.6.1", "build": null, "arch": "arm64"},
  "root": {"path": "disk.raw", "format": "raw", "sha256": null},
  "aux": {
    "path": "aux.img.trimmed",
    "format": "normalized-chrp-nvram",
    "sha256": null,
    "source_sha256": null,
    "header_removed_bytes": null,
    "normalizer_version": null
  },
  "machine": {"ecid_decimal": null, "compatible_backend_ids": []},
  "bootstrap": {"ssh_enabled": null, "credential_ref": null, "host_key_enrollment": null},
  "capabilities": {"native_toolchain": "unknown", "gui_session": "unknown"}
}`

func TestDecodeSpecExampleAndRoundTrip(t *testing.T) {
	manifest, err := Decode([]byte(exampleManifest))
	if err != nil {
		t.Fatal(err)
	}
	if manifest.ImageID != "macos-14.6.1-arm64-candidate" || manifest.Status != "unverified" ||
		manifest.Guest.Build != nil || manifest.Root.SHA256 != nil || manifest.Machine.ECIDDecimal != nil {
		t.Fatalf("decoded manifest=%+v", manifest)
	}
	encoded, err := manifest.Encode()
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := Decode(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if decoded.ImageID != manifest.ImageID || decoded.Aux.Format != manifest.Aux.Format {
		t.Fatalf("round-tripped manifest=%+v", decoded)
	}
}

func TestManifestRetainedRunLineageIsOptionalAndStrict(t *testing.T) {
	without, err := Decode([]byte(exampleManifest))
	if err != nil || without.Lineage != nil {
		t.Fatalf("legacy manifest lineage=%+v err=%v", without.Lineage, err)
	}
	data := strings.Replace(exampleManifest, `"status": "unverified",`, `"status": "unverified", "lineage": {
    "kind": "retained-run-snapshot-v1",
    "parent_image_id": "parent-image",
    "parent_manifest_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "run_id": "run-snapshot-001",
    "run_result_sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    "backend_profile_sha256": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
    "backend_flush_report_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "auth_rotation_sha256": "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "run_root_disk_sha256": "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
    "run_aux_disk_sha256": "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
  },`, 1)
	manifest, err := Decode([]byte(data))
	if err != nil || manifest.Lineage == nil || manifest.Lineage.ParentImageID != "parent-image" || manifest.Status != "unverified" {
		t.Fatalf("lineage manifest=%+v err=%v", manifest.Lineage, err)
	}
	encoded, err := manifest.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Decode(encoded); err != nil {
		t.Fatalf("lineage round trip: %v", err)
	}
	legacySnapshot := strings.Replace(data, "    \"backend_flush_report_sha256\": \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\n", "", 1)
	legacyLineage, err := Decode([]byte(legacySnapshot))
	if err != nil || legacyLineage.Lineage == nil || legacyLineage.Lineage.BackendFlushReportSHA256 != "" {
		t.Fatalf("legacy snapshot lineage=%+v err=%v", legacyLineage.Lineage, err)
	}
	legacyEncoded, err := legacyLineage.Encode()
	if err != nil || strings.Contains(string(legacyEncoded), "backend_flush_report_sha256") {
		t.Fatalf("legacy lineage encoding=%s err=%v", legacyEncoded, err)
	}
	if _, err := Decode(legacyEncoded); err != nil {
		t.Fatalf("legacy lineage round trip: %v", err)
	}

	unknown := strings.Replace(data, `"run_id": "run-snapshot-001",`, `"run_id": "run-snapshot-001", "unexpected": true,`, 1)
	if _, err := Decode([]byte(unknown)); err == nil || !strings.Contains(err.Error(), "unknown field") {
		t.Fatalf("unknown lineage field error=%v", err)
	}
	badAuthDigest := manifest
	badLineage := *manifest.Lineage
	badLineage.AuthRotationSHA256 = "not-a-digest"
	badAuthDigest.Lineage = &badLineage
	if err := badAuthDigest.Validate(); err == nil || !strings.Contains(err.Error(), "lineage contains an invalid SHA-256 digest") {
		t.Fatalf("invalid auth-rotation lineage digest error=%v", err)
	}
	badFlushDigest := manifest
	badFlushLineage := *manifest.Lineage
	badFlushLineage.BackendFlushReportSHA256 = "not-a-digest"
	badFlushDigest.Lineage = &badFlushLineage
	if err := badFlushDigest.Validate(); err == nil || !strings.Contains(err.Error(), "backend flush report SHA-256") {
		t.Fatalf("invalid backend-flush lineage digest error=%v", err)
	}
	qualified := manifest
	qualified.Status = "qualified"
	if err := qualified.Validate(); err == nil || !strings.Contains(err.Error(), "must remain unverified") {
		t.Fatalf("qualified snapshot lineage error=%v", err)
	}
}

func TestDecodeRejectsMissingUnknownAndUnsupportedFields(t *testing.T) {
	for _, test := range []struct {
		name string
		data string
		want string
	}{
		{
			name: "missing required field",
			data: strings.Replace(exampleManifest, `, "arch": "arm64"`, "", 1),
			want: `missing required field "arch"`,
		},
		{
			name: "unknown field",
			data: strings.Replace(exampleManifest, `"status": "unverified",`, `"status": "unverified", "unexpected": true,`, 1),
			want: "unknown field",
		},
		{
			name: "unknown nested field",
			data: strings.Replace(exampleManifest, `"gui_session": "unknown"`, `"gui_session": "unknown", "window_server": "unknown"`, 1),
			want: "unknown field",
		},
		{
			name: "duplicate field",
			data: strings.Replace(exampleManifest, `"status": "unverified",`, `"status": "unverified", "status": "qualified",`, 1),
			want: `duplicate object key "status"`,
		},
		{
			name: "duplicate nested field",
			data: strings.Replace(exampleManifest, `"path": "disk.raw"`, `"path": "disk.raw", "path": "other.raw"`, 1),
			want: `duplicate object key "path"`,
		},
		{
			name: "null object",
			data: strings.Replace(exampleManifest, `"source": {"uri": null, "digest": null, "usage_review_ref": null}`, `"source": null`, 1),
			want: `field "source" must be a JSON object`,
		},
		{
			name: "null required array",
			data: strings.Replace(exampleManifest, `"compatible_backend_ids": []`, `"compatible_backend_ids": null`, 1),
			want: `field "compatible_backend_ids" must be a JSON array`,
		},
		{
			name: "unsupported major version",
			data: strings.Replace(exampleManifest, `"schema_version": 1`, `"schema_version": 3`, 1),
			want: "schema_version must be 1 or 2",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, err := Decode([]byte(test.data))
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("Decode error=%v, want substring %q", err, test.want)
			}
		})
	}
}

func TestValidateRejectsUnsafeTupleMetadata(t *testing.T) {
	for _, test := range []struct {
		name   string
		mutate func(*Manifest)
		want   string
	}{
		{
			name:   "absolute path",
			mutate: func(m *Manifest) { m.Root.Path = "/tmp/disk.raw" },
			want:   "normalized relative path",
		},
		{
			name:   "parent traversal",
			mutate: func(m *Manifest) { m.Root.Path = "images/../disk.raw" },
			want:   "normalized relative path",
		},
		{
			name:   "root aux alias",
			mutate: func(m *Manifest) { m.Aux.Path = m.Root.Path },
			want:   "must be distinct",
		},
		{
			name: "ambiguous aux offset",
			mutate: func(m *Manifest) {
				count := uint64(4096)
				m.Aux.HeaderRemovedBytes = &count
			},
			want: "must be 0 or 16384",
		},
		{
			name: "embedded source credentials",
			mutate: func(m *Manifest) {
				uri := "https://user:password@example.test/image.ipsw"
				m.Source.URI = &uri
			},
			want: "must not contain credentials",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			m, err := Decode([]byte(exampleManifest))
			if err != nil {
				t.Fatal(err)
			}
			test.mutate(&m)
			if err := m.Validate(); err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("Validate error=%v, want substring %q", err, test.want)
			}
		})
	}
}

func TestStripedRootDescriptorRequiresSchemaVersionTwo(t *testing.T) {
	manifest, err := Decode([]byte(exampleManifest))
	if err != nil {
		t.Fatal(err)
	}
	descriptor := "disk.stripes.json"
	manifest.Root.Format = "qcow2"
	manifest.Root.StorageDescriptorPath = &descriptor
	if err := manifest.Validate(); err == nil || !strings.Contains(err.Error(), "schema version 2") {
		t.Fatalf("version-1 striped manifest validation error=%v", err)
	}
	manifest.SchemaVersion = StripedSchemaVersion
	if err := manifest.Validate(); err != nil {
		t.Fatalf("version-2 striped manifest validation: %v", err)
	}
	manifest.Root.StorageDescriptorPath = nil
	manifest.SchemaVersion = 3
	if err := manifest.Validate(); err == nil || !strings.Contains(err.Error(), "schema_version must be 1 or 2") {
		t.Fatalf("unsupported schema validation error=%v", err)
	}
}

func TestSameRestoredDiskIdentityAllowsMetadataOnlyTupleRevision(t *testing.T) {
	left, err := Decode([]byte(exampleManifest))
	if err != nil {
		t.Fatal(err)
	}
	digest := strings.Repeat("a", 64)
	left.Root.SHA256 = &digest
	left.Aux.SHA256 = &digest
	left.Aux.SourceSHA256 = &digest
	header := uint64(16 << 10)
	left.Aux.HeaderRemovedBytes = &header
	normalizer := "chrp-v1"
	left.Aux.NormalizerVersion = &normalizer
	ecid := "123456789"
	left.Machine.ECIDDecimal = &ecid
	build := "23G93"
	left.Guest.Build = &build
	if err := left.Validate(); err != nil {
		t.Fatal(err)
	}
	right := left
	right.ImageID = "restore-config-revision"
	right.RestoreConfig = &Artifact{Path: "config.cpio", Format: "cpio", SHA256: &digest}
	if err := right.Validate(); err != nil {
		t.Fatal(err)
	}
	if !SameRestoredDiskIdentity(left, right) {
		t.Fatal("metadata-only tuple revision did not preserve disk identity")
	}
	otherAux := strings.Repeat("b", 64)
	right.Aux.SHA256 = &otherAux
	if SameRestoredDiskIdentity(left, right) {
		t.Fatal("different AUX bytes were accepted as the same disk identity")
	}
}

func TestValidateECIDIsLosslessUint64Decimal(t *testing.T) {
	if err := ValidateECID("18446744073709551615"); err != nil {
		t.Fatalf("max uint64 ECID: %v", err)
	}
	for _, value := range []string{"", "+1", "-1", "18446744073709551616", "1.0", "0x10"} {
		if err := ValidateECID(value); err == nil {
			t.Errorf("ValidateECID(%q) unexpectedly succeeded", value)
		}
	}
}

func TestQualifiedManifestMustContainTheCompleteTupleAndBootstrap(t *testing.T) {
	manifest, err := Decode([]byte(exampleManifest))
	if err != nil {
		t.Fatal(err)
	}
	manifest.Status = "qualified"
	if err := manifest.Validate(); err == nil || !strings.Contains(err.Error(), "requires pinned source") {
		t.Fatalf("incomplete qualified manifest error=%v", err)
	}

	manifest = qualifiedManifest()
	if err := CheckUsable(manifest, "ambrosia-vmapple-tcg"); err != nil {
		t.Fatalf("matching backend: %v", err)
	}
	if err := CheckUsable(manifest, "other-backend"); err == nil || !strings.Contains(err.Error(), "not qualified for backend") {
		t.Fatalf("mismatched backend error=%v", err)
	}
}

func TestQualifiedManifestRequiresEvidenceBoundBaselineSeal(t *testing.T) {
	manifest := qualifiedManifest()
	if err := manifest.Validate(); err != nil {
		t.Fatalf("complete baseline seal rejected: %v", err)
	}
	without := manifest
	without.Qualification = nil
	if err := without.Validate(); err == nil || !strings.Contains(err.Error(), "baseline-seal provenance") {
		t.Fatalf("qualified manifest without seal provenance error=%v", err)
	}
	for name, mutate := range map[string]func(*Manifest){
		"root digest mismatch":         func(m *Manifest) { m.Qualification.RootSHA256 = strings.Repeat("f", 64) },
		"missing supplier auth audit":  func(m *Manifest) { m.Qualification.SupplierAuthenticationRemoved = false },
		"missing bootstrap rotation":   func(m *Manifest) { m.Qualification.BootstrapIdentityRotated = false },
		"missing root aux flush":       func(m *Manifest) { m.Qualification.RootAuxFlushConfirmed = false },
		"forced or failed shutdown":    func(m *Manifest) { m.Qualification.QEMUExitCode = 1 },
		"backend not listed as usable": func(m *Manifest) { m.Qualification.BackendID = "other-backend" },
	} {
		t.Run(name, func(t *testing.T) {
			candidate := qualifiedManifest()
			mutate(&candidate)
			if err := candidate.Validate(); err == nil {
				t.Fatal("invalid qualification evidence was accepted")
			}
		})
	}
	data, err := manifest.Encode()
	if err != nil {
		t.Fatal(err)
	}
	unknown := strings.Replace(string(data), `"kind": "baseline-seal-v1"`, `"kind": "baseline-seal-v1", "unexpected": true`, 1)
	if _, err := Decode([]byte(unknown)); err == nil || !strings.Contains(err.Error(), "unknown field") {
		t.Fatalf("unknown qualification field error=%v", err)
	}
	unverified := manifest
	unverified.Status = "unverified"
	if err := unverified.Validate(); err == nil || !strings.Contains(err.Error(), "only on a qualified baseline") {
		t.Fatalf("unverified manifest with qualification error=%v", err)
	}
}

func TestPrivateManifestStoreIsPrivateAndImmutable(t *testing.T) {
	root := filepath.Join(t.TempDir(), "images")
	manifest := example()
	manifestPath, err := SavePrivate(root, manifest)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(manifestPath)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("manifest mode info=%v error=%v, want 0600", info, err)
	}
	imageInfo, err := os.Stat(filepath.Dir(manifestPath))
	if err != nil || imageInfo.Mode().Perm() != 0o700 {
		t.Fatalf("image directory mode info=%v error=%v, want 0700", imageInfo, err)
	}
	loaded, err := LoadPrivate(root, manifest.ImageID)
	if err != nil {
		t.Fatal(err)
	}
	want, err := manifest.Encode()
	if err != nil {
		t.Fatal(err)
	}
	got, err := loaded.Encode()
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("loaded manifest=%s error=%v, want %s", got, err, want)
	}
	if _, err := SavePrivate(root, manifest); !errors.Is(err, os.ErrExist) {
		t.Fatalf("second SavePrivate error=%v, want os.ErrExist", err)
	}
}

func TestVerifyFilesHashesRootAndAuxAndRejectsEscape(t *testing.T) {
	dir := t.TempDir()
	rootData := []byte("root tuple bytes")
	auxData := []byte("normalized aux bytes")
	if err := os.WriteFile(filepath.Join(dir, "disk.raw"), rootData, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "aux.img.trimmed"), auxData, 0o600); err != nil {
		t.Fatal(err)
	}
	manifest := example()
	rootHash := sha256Hex(rootData)
	auxHash := sha256Hex(auxData)
	sourceHash := sha256Hex([]byte("source aux bytes"))
	removed := uint64(0)
	normalizer := "chrp-v1"
	ecid := "18446744073709551615"
	manifest.Root.SHA256 = &rootHash
	manifest.Aux.SHA256 = &auxHash
	manifest.Aux.SourceSHA256 = &sourceHash
	manifest.Aux.HeaderRemovedBytes = &removed
	manifest.Aux.NormalizerVersion = &normalizer
	manifest.Machine.ECIDDecimal = &ecid
	verified, err := VerifyFiles(context.Background(), dir, manifest)
	if err != nil {
		t.Fatal(err)
	}
	if verified.RootSHA256 != rootHash || verified.AuxSHA256 != auxHash ||
		verified.RootBytes != int64(len(rootData)) || verified.AuxBytes != int64(len(auxData)) {
		t.Fatalf("verification=%+v", verified)
	}

	if err := os.WriteFile(filepath.Join(dir, "disk.raw"), []byte("tampered"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyFiles(context.Background(), dir, manifest); err == nil || !strings.Contains(err.Error(), "root disk SHA-256 mismatch") {
		t.Fatalf("tampered tuple error=%v", err)
	}

	outside := filepath.Join(t.TempDir(), "outside.raw")
	if err := os.WriteFile(outside, rootData, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, "disk.raw")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "disk.raw")); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyFiles(context.Background(), dir, manifest); err == nil {
		t.Fatal("VerifyFiles accepted a symlink escaping the tuple directory")
	}
}

func TestVerifyAuxAndRestoreConfigDoesNotReadRootContainer(t *testing.T) {
	dir := t.TempDir()
	auxData := []byte("normalized aux bytes")
	configData := []byte("personalized restore config")
	if err := os.WriteFile(filepath.Join(dir, "aux.img.trimmed"), auxData, 0o400); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config.cpio"), configData, 0o400); err != nil {
		t.Fatal(err)
	}
	manifest := example()
	auxHash := sha256Hex(auxData)
	configHash := sha256Hex(configData)
	auxSourceHash := sha256Hex([]byte("source aux bytes"))
	headerRemoved := uint64(0)
	normalizer := "chrp-v1"
	manifest.Aux.SHA256 = &auxHash
	manifest.Aux.SourceSHA256 = &auxSourceHash
	manifest.Aux.HeaderRemovedBytes = &headerRemoved
	manifest.Aux.NormalizerVersion = &normalizer
	manifest.RestoreConfig = &Artifact{Path: "config.cpio", Format: "cpio", SHA256: &configHash}
	verified, err := VerifyAuxAndRestoreConfig(context.Background(), dir, manifest)
	if err != nil {
		t.Fatal(err)
	}
	if verified.AuxSHA256 != auxHash || verified.AuxBytes != int64(len(auxData)) || verified.RootSHA256 != "" {
		t.Fatalf("non-root verification=%+v", verified)
	}
	if _, err := os.Stat(filepath.Join(dir, manifest.Root.Path)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("fixture root=%v, want absent", err)
	}
	if err := os.Chmod(filepath.Join(dir, "config.cpio"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config.cpio"), []byte("tampered"), 0o400); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyAuxAndRestoreConfig(context.Background(), dir, manifest); err == nil || !strings.Contains(err.Error(), "restore config bundle SHA-256 mismatch") {
		t.Fatalf("tampered restore config error=%v", err)
	}
}

func TestVerifyFilesHonorsCancellation(t *testing.T) {
	dir := t.TempDir()
	rootData := bytes.Repeat([]byte("x"), 1<<20)
	auxData := []byte("aux")
	if err := os.WriteFile(filepath.Join(dir, "disk.raw"), rootData, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "aux.img.trimmed"), auxData, 0o600); err != nil {
		t.Fatal(err)
	}
	manifest := qualifiedManifest()
	manifest.Status = "unverified"
	manifest.Qualification = nil
	rootHash := sha256Hex(rootData)
	auxHash := sha256Hex(auxData)
	manifest.Root.SHA256 = &rootHash
	manifest.Aux.SHA256 = &auxHash
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := VerifyFiles(ctx, dir, manifest); !errors.Is(err, context.Canceled) {
		t.Fatalf("VerifyFiles error=%v, want context.Canceled", err)
	}
}

type cacheDiscardTrackingReader struct {
	size         int64
	discardCalls int
}

func (reader *cacheDiscardTrackingReader) ReadAt(buffer []byte, offset int64) (int, error) {
	if offset < 0 || offset >= reader.size {
		return 0, io.EOF
	}
	count := len(buffer)
	if remaining := reader.size - offset; int64(count) > remaining {
		count = int(remaining)
	}
	clear(buffer[:count])
	if count < len(buffer) {
		return count, io.EOF
	}
	return count, nil
}

func (reader *cacheDiscardTrackingReader) DiscardReadCache() error {
	reader.discardCalls++
	return nil
}

func TestHashReaderAtDiscardsReadCacheWithoutChangingDigest(t *testing.T) {
	size := int64(2*rootHashReadCacheDiscardBytes + 1)
	reader := &cacheDiscardTrackingReader{size: size}
	gotDigest, gotBytes, err := hashReaderAt(context.Background(), reader, size)
	if err != nil {
		t.Fatal(err)
	}
	if gotBytes != size {
		t.Fatalf("hashed %d bytes, want %d", gotBytes, size)
	}
	if reader.discardCalls != 2 {
		t.Fatalf("read-cache discard calls=%d, want 2", reader.discardCalls)
	}

	wantHash := sha256.New()
	zeroes := make([]byte, 8<<20)
	for remaining := size; remaining > 0; {
		chunk := int64(len(zeroes))
		if remaining < chunk {
			chunk = remaining
		}
		_, _ = wantHash.Write(zeroes[:int(chunk)])
		remaining -= chunk
	}
	if want := hex.EncodeToString(wantHash.Sum(nil)); gotDigest != want {
		t.Fatalf("digest=%s, want %s", gotDigest, want)
	}
}

func example() Manifest {
	manifest, err := Decode([]byte(exampleManifest))
	if err != nil {
		panic(err)
	}
	return manifest
}

func qualifiedManifest() Manifest {
	manifest := example()
	sourceDigest := "sha256:" + strings.Repeat("a", 64)
	guestBuild := "23G93"
	rootHash := strings.Repeat("b", 64)
	auxHash := strings.Repeat("c", 64)
	sourceAuxHash := strings.Repeat("d", 64)
	headerRemoved := uint64(16 << 10)
	normalizer := "chrp-v1"
	ecid := "123456789"
	sshEnabled := true
	credentialRef := "secret://macemu/bootstrap"
	hostKey := "hostkey://macemu/baseline"
	manifest.Status = "qualified"
	manifest.Source.Digest = &sourceDigest
	manifest.Guest.Build = &guestBuild
	manifest.Root.SHA256 = &rootHash
	manifest.Aux.SHA256 = &auxHash
	manifest.Aux.SourceSHA256 = &sourceAuxHash
	manifest.Aux.HeaderRemovedBytes = &headerRemoved
	manifest.Aux.NormalizerVersion = &normalizer
	manifest.Machine.ECIDDecimal = &ecid
	manifest.Machine.CompatibleBackendIDs = []string{"ambrosia-vmapple-tcg"}
	manifest.Bootstrap.SSHEnabled = &sshEnabled
	manifest.Bootstrap.CredentialRef = &credentialRef
	manifest.Bootstrap.HostKeyEnrollment = &hostKey
	fixtureQualification(&manifest, "ambrosia-vmapple-tcg")
	return manifest
}

func fixtureQualification(manifest *Manifest, backendID string) {
	const digest = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	manifest.Qualification = &Qualification{
		Kind: "baseline-seal-v1", ParentImageID: "source-qualified-image", ParentManifestSHA256: digest,
		RunID: "fixture-seal-run-001", RunResultSHA256: digest, BackendID: backendID,
		BackendProfileSHA256: digest, BackendFlushReportSHA256: digest, GuestValidationSHA256: digest,
		SupplierAuthenticationAuditSHA256: digest, BootstrapIdentitySHA256: digest,
		RootSHA256: stringValue(manifest.Root.SHA256), AuxSHA256: stringValue(manifest.Aux.SHA256),
		GuestOSVersion: manifest.Guest.Version, GuestOSBuild: stringValue(manifest.Guest.Build),
		GuestArchitecture: manifest.Guest.Arch, SupplierAuthenticationRemoved: true,
		BootstrapIdentityRotated: true, RootAuxFlushConfirmed: true, GuestInitiatedShutdown: true, QEMUExitCode: 0,
	}
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
