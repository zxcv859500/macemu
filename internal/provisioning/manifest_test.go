package provisioning

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSwift624ToolchainProfileHasPublisherPinnedInputs(t *testing.T) {
	path := filepath.Join("..", "..", "profiles", "toolchains", "swift-6.2.4.macos.json")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := Parse(data)
	if err != nil {
		t.Fatalf("Parse Swift 6.2.4 profile: %v", err)
	}
	if manifest.PlanID != "swift-6.2.4-release-20260224" || len(manifest.Artifacts) != 1 || len(manifest.Packages) != 1 {
		t.Fatalf("profile plan=%q artifacts=%d packages=%d", manifest.PlanID, len(manifest.Artifacts), len(manifest.Packages))
	}
	artifact, pkg := manifest.Artifacts[0], manifest.Packages[0]
	if artifact.URL != "https://download.swift.org/swift-6.2.4-release/xcode/swift-6.2.4-RELEASE/swift-6.2.4-RELEASE-osx.pkg" ||
		artifact.SizeBytes != 1727023063 || artifact.SHA256 != "9c94637fda8312901a08e572a651c3a18a672689ad867f96c9257b43775159e9" ||
		pkg.ArtifactID != artifact.ID || pkg.PackageID != "org.swift.624202602241a" ||
		pkg.Version != "6.2.4.20260224101" || pkg.TeamID != "V9AUD2URP3" {
		t.Fatalf("Swift 6.2.4 package profile has unexpected pins: artifact=%+v package=%+v", artifact, pkg)
	}
}

func TestNativeSmokeProvisioningProfilePinsSwiftToolchainAndAppleSDK(t *testing.T) {
	path := filepath.Join("..", "..", "profiles", "toolchains", "native-smoke-macos14.6.json")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := Parse(data)
	if err != nil {
		t.Fatalf("Parse native-smoke provisioning profile: %v", err)
	}
	if manifest.PlanID != "native-smoke-macos14.6-tools" || len(manifest.Artifacts) != 2 || len(manifest.Packages) != 2 {
		t.Fatalf("profile plan=%q artifacts=%d packages=%d", manifest.PlanID, len(manifest.Artifacts), len(manifest.Packages))
	}
	if manifest.Artifacts[0].ID != "swift-6.2.4-RELEASE-osx.pkg" || manifest.Artifacts[0].SHA256 != "9c94637fda8312901a08e572a651c3a18a672689ad867f96c9257b43775159e9" ||
		manifest.Artifacts[1].ID != "CLTools_macOSNMOS_SDK.pkg" || manifest.Artifacts[1].SHA256 != "ba3453d62b3d2babf67f3a4a44e8073d6555c85f114856f4390a1f53bd76e24a" ||
		manifest.Packages[0].ArtifactID != manifest.Artifacts[0].ID || manifest.Packages[0].TeamID != "V9AUD2URP3" || manifest.Packages[0].SignerCertificateSHA256 != "" ||
		manifest.Packages[1].TeamID != "" || manifest.Packages[1].SignerCertificateSHA256 != "e074d204ac2498e9dc904a7bc7ced8464119b79d05668028920583b1e896ebb4" ||
		manifest.Packages[1].ArtifactID != manifest.Artifacts[1].ID || manifest.Packages[1].PackageID != "com.apple.pkg.CLTools_SDK_macOS_NMOS" || manifest.Packages[1].Version != "16.4.0.0.1.1747106510" {
		t.Fatalf("profile package signer or receipt pins are incorrect: %+v", manifest.Packages)
	}
}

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
		{name: "both signer pins", mutate: func(m *Manifest) { m.Packages[0].SignerCertificateSHA256 = strings.Repeat("a", 64) }, want: "exactly one valid"},
		{name: "invalid certificate pin", mutate: func(m *Manifest) { m.Packages[0].TeamID = ""; m.Packages[0].SignerCertificateSHA256 = "not-a-digest" }, want: "exactly one valid"},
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

func TestCloudNativeSmokePlanPinsMatchedAppleCLTAndSDKPackages(t *testing.T) {
	path := filepath.Join("..", "..", "profiles", "toolchains", "native-smoke-macos14.6-clt-6.1.2.json")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := Parse(data)
	if err != nil {
		t.Fatalf("parse Cloud native-smoke package plan: %v", err)
	}
	if manifest.PlanID != "native-smoke-macos14.6-clt-6.1.2-sdk-15.5" || len(manifest.Artifacts) != 2 || len(manifest.Packages) != 2 {
		t.Fatalf("Cloud native-smoke manifest=%+v", manifest)
	}
	for _, pkg := range manifest.Packages {
		if pkg.TeamID != "" || pkg.SignerCertificateSHA256 != "e074d204ac2498e9dc904a7bc7ced8464119b79d05668028920583b1e896ebb4" {
			t.Fatalf("package %q does not use Apple's pinned Software Update signer: %+v", pkg.PackageID, pkg)
		}
	}
}

func TestStreamedAppleToolchainPlanDoesNotReserveInstallerDownloads(t *testing.T) {
	path := filepath.Join("..", "..", "profiles", "toolchains", "native-smoke-cloud-range-v1.json")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := Parse(data)
	if err != nil || parsed.StreamedToolchainProfile != CloudNativeSmokeStreamProfile {
		t.Fatalf("parse streamed Apple toolchain plan=%+v error=%v", parsed, err)
	}
	manifest := Manifest{
		SchemaVersion:            ManifestVersion,
		PlanID:                   "native-smoke-cloud-range-v1",
		SourceHosts:              []string{"swcdn.apple.com"},
		StreamedToolchainProfile: CloudNativeSmokeStreamProfile,
	}
	if err := manifest.Validate(); err != nil {
		t.Fatalf("validate streamed Apple toolchain plan: %v", err)
	}
	manifest.Artifacts = []Artifact{{ID: "full-installer", URL: "https://swcdn.apple.com/full.pkg", SizeBytes: 1, SHA256: strings.Repeat("a", 64)}}
	if err := manifest.Validate(); err == nil {
		t.Fatal("streaming plan accepted a host-materialized installer")
	}
	manifest.Artifacts = nil
	manifest.StreamedToolchainProfile = "unknown-profile"
	if err := manifest.Validate(); err == nil {
		t.Fatal("streaming plan accepted an unknown profile")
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
