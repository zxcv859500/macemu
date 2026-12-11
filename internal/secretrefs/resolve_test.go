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

func TestParseIndexRejectsDuplicateUnknownAndUnsafeEntries(t *testing.T) {
	valid := `{"schema_version":1,"credentials":{"secret://macemu/bootstrap":{"username":"macemu","identity_file":"keys/bootstrap"}},"host_keys":{"hostkey://macemu/baseline":"hostkeys/baseline"}}`
	cases := map[string]string{
		"duplicate field":         strings.Replace(valid, `"schema_version":1`, `"schema_version":1,"schema_version":1`, 1),
		"unknown field":           strings.Replace(valid, `"schema_version":1`, `"schema_version":1,"extra":true`, 1),
		"trailing value":          valid + `{}`,
		"credential traversal":    strings.Replace(valid, `"keys/bootstrap"`, `"../bootstrap"`, 1),
		"credential wrong scheme": strings.Replace(valid, credentialReference, "hostkey://macemu/bootstrap", 1),
		"host key traversal":      strings.Replace(valid, `"hostkeys/baseline"`, `"hostkeys/../outside"`, 1),
	}
	for name, data := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseIndex([]byte(data)); err == nil {
				t.Fatal("ParseIndex accepted invalid input")
			}
		})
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
	return imagemanifest.Manifest{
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
}

func stringPointer(value string) *string { return &value }
func boolPointer(value bool) *bool       { return &value }
func uint64Pointer(value uint64) *uint64 { return &value }
