package secretrefs

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zxcv859500/macemu/internal/guestprobe"
	"github.com/zxcv859500/macemu/internal/imagemanifest"
)

const (
	credentialReference = "secret://macemu/bootstrap"
	hostKeyReference    = "hostkey://macemu/baseline"
)

func TestResolveQualifiedImageReferencesToPrivateSSHInputs(t *testing.T) {
	fixture := newFixture(t)
	credentials, err := Resolve(fixture.manifest, fixture.root, fixture.indexPath)
	if err != nil {
		t.Fatal(err)
	}
	if credentials.Username != "macemu" || credentials.IdentityFile != fixture.identityPath ||
		credentials.KnownHostsFile != fixture.knownHostsPath || credentials.HostKeyAlias != guestprobe.HostKeyAlias(hostKeyReference) {
		t.Fatalf("resolved credentials=%+v", credentials)
	}
}

func TestResolveBootstrapReferencesForUnverifiedCandidate(t *testing.T) {
	fixture := newFixture(t)
	credentials, err := ResolveBootstrapReferences(credentialReference, hostKeyReference, fixture.root, fixture.indexPath)
	if err != nil {
		t.Fatal(err)
	}
	if credentials.Username != "macemu" || credentials.IdentityFile != fixture.identityPath ||
		credentials.KnownHostsFile != fixture.knownHostsPath || credentials.HostKeyAlias != guestprobe.HostKeyAlias(hostKeyReference) {
		t.Fatalf("resolved candidate credentials=%+v", credentials)
	}
	if _, err := ResolveBootstrapReferences("", hostKeyReference, fixture.root, fixture.indexPath); err == nil || !strings.Contains(err.Error(), "credential reference") {
		t.Fatalf("empty candidate credential reference error=%v", err)
	}
}

func TestResolveBootstrapReferencesForFirstBootAllowsOnlyMissingPrivatePin(t *testing.T) {
	fixture := newFixture(t)
	const reference = "hostkey://macemu/firstboot"
	index := Index{
		SchemaVersion: SchemaVersion,
		Credentials: map[string]CredentialRecord{
			credentialReference: {Username: "macemu", IdentityFile: "keys/bootstrap"},
		},
		HostKeys: map[string]string{reference: "hostkeys/firstboot"},
	}
	data, err := json.Marshal(index)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fixture.indexPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	credentials, err := ResolveBootstrapReferencesForFirstBoot(credentialReference, reference, fixture.root, fixture.indexPath)
	if err != nil || credentials.KnownHostsFile != filepath.Join(fixture.root, "hostkeys", "firstboot") {
		t.Fatalf("first-boot resolve=%+v error=%v", credentials, err)
	}
	if _, err := ResolveBootstrapReferences(credentialReference, reference, fixture.root, fixture.indexPath); err == nil {
		t.Fatal("ordinary bootstrap resolution accepted a missing host-key pin")
	}
	if err := os.WriteFile(credentials.KnownHostsFile, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveBootstrapReferencesForFirstBoot(credentialReference, reference, fixture.root, fixture.indexPath); err != nil {
		t.Fatalf("first-boot resolve rejected an empty private target: %v", err)
	}
	if err := os.Chmod(credentials.KnownHostsFile, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveBootstrapReferencesForFirstBoot(credentialReference, reference, fixture.root, fixture.indexPath); err == nil || !strings.Contains(err.Error(), "private") {
		t.Fatalf("first-boot resolve accepted a public host-key target: %v", err)
	}
}

func TestResolveCredentialResolvesDistinctReplacementWithSameHostPin(t *testing.T) {
	fixture := newFixture(t)
	newReference := "secret://macemu/rotated"
	newIdentityPath := filepath.Join(fixture.root, "keys", "rotated")
	if err := os.WriteFile(newIdentityPath, []byte("synthetic replacement private key"), 0o600); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(fixture.indexPath)
	if err != nil {
		t.Fatal(err)
	}
	index, err := ParseIndex(data)
	if err != nil {
		t.Fatal(err)
	}
	index.Credentials[newReference] = CredentialRecord{Username: "macemu", IdentityFile: "keys/rotated"}
	data, err = json.Marshal(index)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fixture.indexPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	credentials, err := ResolveCredential(fixture.manifest, newReference, fixture.root, fixture.indexPath)
	if err != nil {
		t.Fatal(err)
	}
	if credentials.Username != "macemu" || credentials.IdentityFile != newIdentityPath ||
		credentials.KnownHostsFile != fixture.knownHostsPath || credentials.HostKeyAlias != guestprobe.HostKeyAlias(hostKeyReference) {
		t.Fatalf("replacement credentials=%+v", credentials)
	}
	if _, err := ResolveCredential(fixture.manifest, credentialReference, fixture.root, fixture.indexPath); err == nil {
		t.Fatal("ResolveCredential accepted the current baseline reference as its replacement")
	}
}

func TestParseIndexRejectsDuplicateUnknownAndUnsafeEntries(t *testing.T) {
	valid := `{"schema_version":1,"credentials":{"secret://macemu/bootstrap":{"username":"macemu","identity_file":"keys/bootstrap"}},"host_keys":{"hostkey://macemu/baseline":"hostkeys/baseline"}}`
	cases := map[string]string{
		"duplicate field":         strings.Replace(valid, `"schema_version":1`, `"schema_version":1,"schema_version":1`, 1),
		"unknown field":           strings.Replace(valid, `"schema_version":1`, `"schema_version":1,"extra":true`, 1),
		"trailing value":          valid + `{}`,
		"credential traversal":    strings.Replace(valid, `"keys/bootstrap"`, `"../bootstrap"`, 1),
		"credential wrong scheme": strings.Replace(valid, credentialReference, "hostkey://macemu/bootstrap", 1),
		"host key traversal":      strings.Replace(valid, `"hostkeys/baseline"`, `"hostkeys/../outside"`, 1),
		"job-value traversal":     strings.Replace(valid, `"host_keys":{`, `"job_values":{"vault://team/token":"../../outside"},"host_keys":{`, 1),
	}
	for name, data := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseIndex([]byte(data)); err == nil {
				t.Fatal("ParseIndex accepted invalid input")
			}
		})
	}
}

func TestResolveJobValuesReadsOnlyRequestedPrivateFiles(t *testing.T) {
	fixture := newFixture(t)
	reference := "vault://team/build-token"
	writeJobSecretStore(t, fixture, reference, "job/build-token", "synthetic-private-token", 0o600)
	resolved, err := ResolveJobValues(fixture.root, fixture.indexPath, []string{reference})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		for _, value := range resolved {
			clear(value)
		}
	}()
	if len(resolved) != 1 || string(resolved[reference]) != "synthetic-private-token" {
		t.Fatalf("resolved job values=%v", resolved)
	}
}

func TestResolveJobValuesRejectsMissingSymlinkedAndInsecureValues(t *testing.T) {
	t.Run("unresolved reference", func(t *testing.T) {
		fixture := newFixture(t)
		if _, err := ResolveJobValues(fixture.root, fixture.indexPath, []string{"vault://team/missing"}); err == nil || !strings.Contains(err.Error(), "unresolved") {
			t.Fatalf("ResolveJobValues error=%v", err)
		}
	})
	t.Run("symlink value", func(t *testing.T) {
		fixture := newFixture(t)
		outside := filepath.Join(t.TempDir(), "outside")
		if err := os.WriteFile(outside, []byte("synthetic-private-token"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(filepath.Join(fixture.root, "job"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(fixture.root, "job", "token")); err != nil {
			t.Fatal(err)
		}
		writeJobSecretIndex(t, fixture, map[string]string{"vault://team/token": "job/token"})
		if _, err := ResolveJobValues(fixture.root, fixture.indexPath, []string{"vault://team/token"}); err == nil || !strings.Contains(err.Error(), "symlink") {
			t.Fatalf("ResolveJobValues error=%v", err)
		}
	})
	t.Run("group-readable value", func(t *testing.T) {
		fixture := newFixture(t)
		writeJobSecretStore(t, fixture, "vault://team/token", "job/token", "synthetic-private-token", 0o640)
		if _, err := ResolveJobValues(fixture.root, fixture.indexPath, []string{"vault://team/token"}); err == nil || !strings.Contains(err.Error(), "private") {
			t.Fatalf("ResolveJobValues error=%v", err)
		}
	})
}

func writeJobSecretStore(t *testing.T, fixture resolveFixture, reference, relative, value string, mode os.FileMode) {
	t.Helper()
	directory := filepath.Join(fixture.root, filepath.Dir(relative))
	if err := os.MkdirAll(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fixture.root, filepath.FromSlash(relative)), []byte(value), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(fixture.root, filepath.FromSlash(relative)), mode); err != nil {
		t.Fatal(err)
	}
	writeJobSecretIndex(t, fixture, map[string]string{reference: relative})
}

func writeJobSecretIndex(t *testing.T, fixture resolveFixture, values map[string]string) {
	t.Helper()
	indexData, err := os.ReadFile(fixture.indexPath)
	if err != nil {
		t.Fatal(err)
	}
	index, err := ParseIndex(indexData)
	if err != nil {
		t.Fatal(err)
	}
	index.JobValues = values
	data, err := json.Marshal(index)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fixture.indexPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestResolveRejectsUnresolvedReferencesAndWrongHostKeyAlias(t *testing.T) {
	t.Run("unresolved credential", func(t *testing.T) {
		fixture := newFixture(t)
		fixture.manifest.Bootstrap.CredentialRef = stringPointer("secret://macemu/missing")
		if _, err := Resolve(fixture.manifest, fixture.root, fixture.indexPath); err == nil || !strings.Contains(err.Error(), "unresolved") {
			t.Fatalf("Resolve error=%v, want unresolved reference", err)
		}
	})
	t.Run("unresolved host key", func(t *testing.T) {
		fixture := newFixture(t)
		fixture.manifest.Bootstrap.HostKeyEnrollment = stringPointer("hostkey://macemu/missing")
		if _, err := Resolve(fixture.manifest, fixture.root, fixture.indexPath); err == nil || !strings.Contains(err.Error(), "unresolved") {
			t.Fatalf("Resolve error=%v, want unresolved reference", err)
		}
	})
	t.Run("wrong known hosts alias", func(t *testing.T) {
		fixture := newFixture(t)
		if err := os.WriteFile(fixture.knownHostsPath, []byte("some-other-alias ssh-ed25519 c3ludGhldGlj\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Resolve(fixture.manifest, fixture.root, fixture.indexPath); err == nil || !strings.Contains(err.Error(), "no valid pinned key") {
			t.Fatalf("Resolve error=%v, want unresolved host-key alias", err)
		}
	})
}

func TestResolveRejectsSymlinksAndInsecureSecretFiles(t *testing.T) {
	t.Run("identity symlink", func(t *testing.T) {
		fixture := newFixture(t)
		outside := filepath.Join(t.TempDir(), "outside")
		if err := os.WriteFile(outside, []byte("synthetic private key"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(fixture.identityPath); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, fixture.identityPath); err != nil {
			t.Fatal(err)
		}
		if _, err := Resolve(fixture.manifest, fixture.root, fixture.indexPath); err == nil || !strings.Contains(err.Error(), "symlink") {
			t.Fatalf("Resolve error=%v, want symlink rejection", err)
		}
	})
	t.Run("world readable identity", func(t *testing.T) {
		fixture := newFixture(t)
		if err := os.Chmod(fixture.identityPath, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := Resolve(fixture.manifest, fixture.root, fixture.indexPath); err == nil {
			t.Fatal("Resolve accepted a group/world-readable identity")
		}
	})
	t.Run("index outside root", func(t *testing.T) {
		fixture := newFixture(t)
		outside := filepath.Join(t.TempDir(), "index.json")
		data, err := os.ReadFile(fixture.indexPath)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(outside, data, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Resolve(fixture.manifest, fixture.root, outside); err == nil || !strings.Contains(err.Error(), "beneath") {
			t.Fatalf("Resolve error=%v, want index-root rejection", err)
		}
	})
}

func TestResolveRejectsManifestWithoutBootstrapReferences(t *testing.T) {
	fixture := newFixture(t)
	fixture.manifest.Bootstrap.SSHEnabled = boolPointer(false)
	if _, err := Resolve(fixture.manifest, fixture.root, fixture.indexPath); err == nil {
		t.Fatal("Resolve accepted an image without enabled SSH bootstrap")
	}
}

type resolveFixture struct {
	manifest       imagemanifest.Manifest
	root           string
	indexPath      string
	identityPath   string
	knownHostsPath string
}

func newFixture(t *testing.T) resolveFixture {
	t.Helper()
	root := filepath.Join(t.TempDir(), "secrets")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	keys := filepath.Join(root, "keys")
	hostKeys := filepath.Join(root, "hostkeys")
	if err := os.Mkdir(keys, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(hostKeys, 0o700); err != nil {
		t.Fatal(err)
	}
	identity := filepath.Join(keys, "bootstrap")
	knownHosts := filepath.Join(hostKeys, "baseline")
	if err := os.WriteFile(identity, []byte("synthetic private key"), 0o600); err != nil {
		t.Fatal(err)
	}
	alias := guestprobe.HostKeyAlias(hostKeyReference)
	if err := os.WriteFile(knownHosts, []byte(alias+" ssh-ed25519 c3ludGhldGlj\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	index := Index{
		SchemaVersion: SchemaVersion,
		Credentials: map[string]CredentialRecord{
			credentialReference: {Username: "macemu", IdentityFile: "keys/bootstrap"},
		},
		HostKeys: map[string]string{hostKeyReference: "hostkeys/baseline"},
	}
	data, err := json.Marshal(index)
	if err != nil {
		t.Fatal(err)
	}
	indexPath := filepath.Join(root, "index.json")
	if err := os.WriteFile(indexPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return resolveFixture{
		manifest: qualifiedManifest(), root: root, indexPath: indexPath,
		identityPath: identity, knownHostsPath: knownHosts,
	}
}

func qualifiedManifest() imagemanifest.Manifest {
	sshEnabled := true
	manifest := imagemanifest.Manifest{
		SchemaVersion: imagemanifest.SchemaVersion, ImageID: "qualified-image-001", Status: "qualified",
		Source: imagemanifest.Source{Digest: stringPointer("sha256:" + strings.Repeat("a", 64))},
		Guest:  imagemanifest.Guest{OS: "macos", Version: "14.6.1", Build: stringPointer("23G93"), Arch: "arm64"},
		Root:   imagemanifest.Root{Path: "disk.raw", Format: "raw", SHA256: stringPointer(strings.Repeat("b", 64))},
		Aux: imagemanifest.Aux{
			Path: "aux.img.trimmed", Format: "normalized-chrp-nvram", SHA256: stringPointer(strings.Repeat("c", 64)),
			SourceSHA256: stringPointer(strings.Repeat("d", 64)), HeaderRemovedBytes: uint64Pointer(16 << 10), NormalizerVersion: stringPointer("chrp-v1"),
		},
		Machine: imagemanifest.Machine{ECIDDecimal: stringPointer("123456789"), CompatibleBackendIDs: []string{"backend-ready-001"}},
		Bootstrap: imagemanifest.Bootstrap{
			SSHEnabled: &sshEnabled, CredentialRef: stringPointer(credentialReference), HostKeyEnrollment: stringPointer(hostKeyReference),
		},
		Capabilities: imagemanifest.Capabilities{NativeToolchain: "unknown", GUISession: "unknown"},
	}
	fixtureQualification(&manifest, "backend-ready-001")
	return manifest
}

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

func stringPointer(value string) *string { return &value }
func boolPointer(value bool) *bool       { return &value }
func uint64Pointer(value uint64) *uint64 { return &value }
