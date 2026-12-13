package provisioning

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
)

func TestManifestParseAndValidate(t *testing.T) {
	body := []byte("pinned provisioning package")
	data, err := json.Marshal(Manifest{
		SchemaVersion: ManifestVersion,
		PlanID:        "toolchain-001",
		SourceHosts:   []string{"Packages.Example."},
		Artifacts: []Artifact{{
			ID: "swift-tools", URL: "https://packages.example/swift-tools.pkg",
			SizeBytes: uint64(len(body)), SHA256: digest(body),
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := Parse(data)
	if err != nil {
		t.Fatalf("Parse valid manifest: %v", err)
	}
	if got.PlanID != "toolchain-001" || len(got.Artifacts) != 1 || got.Artifacts[0].SHA256 != digest(body) {
		t.Fatalf("parsed manifest=%+v", got)
	}
}

func TestManifestRejectsMalformedAndUnpinnedInputs(t *testing.T) {
	base := Manifest{
		SchemaVersion: ManifestVersion, PlanID: "toolchain-001", SourceHosts: []string{"packages.example"},
		Artifacts: []Artifact{{ID: "package", URL: "https://packages.example/pkg", SizeBytes: 1, SHA256: strings.Repeat("a", 64)}},
	}
	cases := []struct {
		name   string
		mutate func(*Manifest)
		want   string
	}{
		{name: "unsupported version", mutate: func(m *Manifest) { m.SchemaVersion++ }, want: "schema_version"},
		{name: "unsafe plan id", mutate: func(m *Manifest) { m.PlanID = "../outside" }, want: "plan_id"},
		{name: "empty source list", mutate: func(m *Manifest) { m.SourceHosts = nil }, want: "source_hosts count"},
		{name: "wildcard host", mutate: func(m *Manifest) { m.SourceHosts = []string{"*.example"} }, want: "invalid source host"},
		{name: "IP host", mutate: func(m *Manifest) { m.SourceHosts = []string{"192.0.2.1"} }, want: "invalid source host"},
		{name: "host not allowlisted", mutate: func(m *Manifest) { m.Artifacts[0].URL = "https://other.example/pkg" }, want: "not in source_hosts"},
		{name: "plain HTTP", mutate: func(m *Manifest) { m.Artifacts[0].URL = "http://packages.example/pkg" }, want: "HTTPS URL"},
		{name: "nonstandard port", mutate: func(m *Manifest) { m.Artifacts[0].URL = "https://packages.example:8443/pkg" }, want: "port 443"},
		{name: "credentials in URL", mutate: func(m *Manifest) { m.Artifacts[0].URL = "https://user:secret@packages.example/pkg" }, want: "credential-free"},
		{name: "query in URL", mutate: func(m *Manifest) { m.Artifacts[0].URL = "https://packages.example/pkg?token=secret" }, want: "credential-free"},
		{name: "duplicate artifact ID", mutate: func(m *Manifest) { m.Artifacts = append(m.Artifacts, m.Artifacts[0]) }, want: "duplicate artifact id"},
		{name: "bad SHA-256", mutate: func(m *Manifest) { m.Artifacts[0].SHA256 = "not-a-digest" }, want: "SHA-256"},
		{name: "oversized artifact", mutate: func(m *Manifest) { m.Artifacts[0].SizeBytes = maxArtifactBytes + 1 }, want: "size exceeds"},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			manifest := base
			manifest.SourceHosts = append([]string(nil), base.SourceHosts...)
			manifest.Artifacts = append([]Artifact(nil), base.Artifacts...)
			test.mutate(&manifest)
			if err := manifest.Validate(); err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("Validate error=%v, want %q", err, test.want)
			}
		})
	}
}

func TestManifestValidatesPinnedPackageInstallActions(t *testing.T) {
	base := Manifest{
		SchemaVersion: ManifestVersion, PlanID: "toolchain-001", SourceHosts: []string{"packages.example"},
		Artifacts: []Artifact{{ID: "swift-tools.pkg", URL: "https://packages.example/swift-tools.pkg", SizeBytes: 1, SHA256: strings.Repeat("a", 64)}},
		Packages:  []Package{{ArtifactID: "swift-tools.pkg", PackageID: "org.swift.toolchain", Version: "6.2.1", TeamID: "A1B2C3D4E5"}},
	}
	if err := base.Validate(); err != nil {
		t.Fatalf("valid pinned package action rejected: %v", err)
	}
	cases := []struct {
		name   string
		mutate func(*Manifest)
		want   string
	}{
		{name: "unknown artifact", mutate: func(m *Manifest) { m.Packages[0].ArtifactID = "missing.pkg" }, want: "unknown artifact"},
		{name: "unsafe package identifier", mutate: func(m *Manifest) { m.Packages[0].PackageID = "org.swift;touch" }, want: "package_id"},
		{name: "invalid package version", mutate: func(m *Manifest) { m.Packages[0].Version = "6.2.1;touch" }, want: "package version"},
		{name: "invalid team id", mutate: func(m *Manifest) { m.Packages[0].TeamID = "a1b2c3d4e5" }, want: "team_id"},
		{name: "duplicate artifact action", mutate: func(m *Manifest) { m.Packages = append(m.Packages, m.Packages[0]) }, want: "more than one package action"},
		{name: "duplicate package receipt", mutate: func(m *Manifest) {
			m.Artifacts = append(m.Artifacts, Artifact{ID: "other.pkg", URL: "https://packages.example/other.pkg", SizeBytes: 1, SHA256: strings.Repeat("b", 64)})
			m.Packages = append(m.Packages, Package{ArtifactID: "other.pkg", PackageID: m.Packages[0].PackageID, Version: "6.2.1", TeamID: "A1B2C3D4E5"})
		}, want: "duplicate package_id"},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			manifest := base
			manifest.Artifacts = append([]Artifact(nil), base.Artifacts...)
			manifest.Packages = append([]Package(nil), base.Packages...)
			test.mutate(&manifest)
			if err := manifest.Validate(); err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("Validate error=%v, want %q", err, test.want)
			}
		})
	}
}

func TestParseRejectsDuplicateAndUnknownJSONFields(t *testing.T) {
	for name, data := range map[string]string{
		"duplicate": `{"schema_version":1,"schema_version":1}`,
		"unknown":   `{"schema_version":1,"unexpected":true}`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse([]byte(data)); err == nil {
				t.Fatal("Parse accepted malformed manifest JSON")
			}
		})
	}
}

func digest(data []byte) string {
	hash := sha256.Sum256(data)
	return hex.EncodeToString(hash[:])
}
