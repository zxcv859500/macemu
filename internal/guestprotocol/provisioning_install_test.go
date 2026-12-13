package guestprotocol

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

func TestProvisioningInstallRequestAndResultRoundTrip(t *testing.T) {
	request := provisioningInstallTestRequest()
	encoded, err := EncodeProvisioningInstallRequest(request)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeProvisioningInstallRequest(encoded)
	if err != nil || !provisioningInstallRequestsEqual(request, decoded) {
		t.Fatalf("decoded request=%+v error=%v", decoded, err)
	}
	result := provisioningInstallTestResult(request)
	encodedResult, err := EncodeProvisioningInstallResult(result)
	if err != nil {
		t.Fatal(err)
	}
	decodedResult, err := DecodeProvisioningInstallResult(encodedResult)
	if err != nil || !ProvisioningInstallResultMatches(request, decodedResult) {
		t.Fatalf("decoded result=%+v error=%v", decodedResult, err)
	}
}

func TestProvisioningInstallRequestRejectsUnsafeAndUnboundInputs(t *testing.T) {
	base := provisioningInstallTestRequest()
	cases := []struct {
		name   string
		mutate func(*ProvisioningInstallRequest)
	}{
		{name: "relative path", mutate: func(request *ProvisioningInstallRequest) { request.Packages[0].Path = "package.pkg" }},
		{name: "traversal id", mutate: func(request *ProvisioningInstallRequest) { request.Packages[0].ArtifactID = "../package" }},
		{name: "argument-like version", mutate: func(request *ProvisioningInstallRequest) { request.Packages[0].Version = "1; touch /tmp/pwned" }},
		{name: "wrong transfer identity", mutate: func(request *ProvisioningInstallRequest) {
			request.Packages[0].Path = filepath.Join(request.RunRoot, ".macemu-provisioning-"+strings.Repeat("0", 24)+"-swift.pkg")
		}},
		{name: "wrong team ID", mutate: func(request *ProvisioningInstallRequest) { request.Packages[0].TeamID = "lowercase1" }},
		{name: "ambiguous signer pins", mutate: func(request *ProvisioningInstallRequest) {
			request.Packages[0].SignerCertificateSHA256 = strings.Repeat("a", 64)
		}},
		{name: "invalid signer certificate digest", mutate: func(request *ProvisioningInstallRequest) {
			request.Packages[1].SignerCertificateSHA256 = "not-a-digest"
		}},
		{name: "duplicate package ID", mutate: func(request *ProvisioningInstallRequest) {
			request.Packages[1].PackageID = request.Packages[0].PackageID
		}},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			request := cloneProvisioningInstallRequest(base)
			test.mutate(&request)
			if _, err := EncodeProvisioningInstallRequest(request); err == nil {
				t.Fatal("EncodeProvisioningInstallRequest accepted invalid input")
			}
		})
	}
	encoded, err := EncodeProvisioningInstallRequest(base)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeProvisioningInstallRequest(bytes.TrimSuffix(encoded, []byte{'\n'})[:len(encoded)-2]); err == nil {
		t.Fatal("DecodeProvisioningInstallRequest accepted truncated JSON")
	}
	duplicate := bytes.Replace(encoded, []byte(`"plan_id":"plan-1"`), []byte(`"plan_id":"plan-1","plan_id":"plan-2"`), 1)
	if _, err := DecodeProvisioningInstallRequest(duplicate); err == nil {
		t.Fatal("DecodeProvisioningInstallRequest accepted duplicate fields")
	}
	unknown := bytes.TrimSuffix(encoded, []byte{'\n'})
	unknown = append(unknown[:len(unknown)-1], []byte(`,"shell":"/bin/sh"}`)...)
	if _, err := DecodeProvisioningInstallRequest(unknown); err == nil {
		t.Fatal("DecodeProvisioningInstallRequest accepted an arbitrary command field")
	}
}

func TestProvisioningInstallResultMustMatchRequestedPackages(t *testing.T) {
	request := provisioningInstallTestRequest()
	result := provisioningInstallTestResult(request)
	result.Packages[0].ReceiptVersion = "different"
	if ProvisioningInstallResultMatches(request, result) {
		t.Fatal("result with a different package receipt version matched the request")
	}
	if _, err := EncodeProvisioningInstallResult(result); err == nil {
		t.Fatal("result encoder accepted a receipt version mismatch")
	}
	result = provisioningInstallTestResult(request)
	result.Packages[1].PackageID = result.Packages[0].PackageID
	if _, err := EncodeProvisioningInstallResult(result); err == nil {
		t.Fatal("result encoder accepted duplicate package IDs")
	}
	result = provisioningInstallTestResult(request)
	result.Packages[1].SignerCertificateSHA256 = strings.Repeat("c", 64)
	if ProvisioningInstallResultMatches(request, result) {
		t.Fatal("result with a different pinned signer certificate matched the request")
	}
	valid := provisioningInstallTestResult(request)
	data, err := json.Marshal(valid)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeProvisioningInstallResult(data); err != nil {
		t.Fatal(err)
	}
}

func provisioningInstallTestRequest() ProvisioningInstallRequest {
	runRoot := GuestRunnerRemotePrefix + strings.Repeat("b", 64)
	transfer := strings.Repeat("a", 24)
	packages := []ProvisioningPackage{
		{ArtifactID: "swift.pkg", PackageID: "org.swift.toolchain", Version: "6.2.1", TeamID: "A1B2C3D4E5", SHA256: strings.Repeat("1", 64), SizeBytes: 10},
		{ArtifactID: "sdk.pkg", PackageID: "org.example.sdk", Version: "14.6.0", SignerCertificateSHA256: strings.Repeat("b", 64), SHA256: strings.Repeat("2", 64), SizeBytes: 20},
	}
	for index := range packages {
		packages[index].Path = filepath.Join(runRoot, ".macemu-provisioning-"+transfer+"-"+packages[index].ArtifactID)
	}
	return ProvisioningInstallRequest{Version: ProvisioningInstallVersion, RunID: "run-001", PlanID: "plan-1", TransferID: transfer, RunRoot: runRoot, Packages: packages}
}

func provisioningInstallTestResult(request ProvisioningInstallRequest) ProvisioningInstallResult {
	result := ProvisioningInstallResult{
		Version: request.Version, RunID: request.RunID, PlanID: request.PlanID,
		TransferID: request.TransferID, Status: "installed", Packages: make([]ProvisioningPackageResult, 0, len(request.Packages)),
	}
	for _, pkg := range request.Packages {
		result.Packages = append(result.Packages, ProvisioningPackageResult{
			ArtifactID: pkg.ArtifactID, PackageID: pkg.PackageID, ExpectedVersion: pkg.Version,
			ReceiptVersion: pkg.Version, TeamID: pkg.TeamID, SignerCertificateSHA256: pkg.SignerCertificateSHA256, Status: "installed",
		})
	}
	return result
}

func cloneProvisioningInstallRequest(request ProvisioningInstallRequest) ProvisioningInstallRequest {
	request.Packages = append([]ProvisioningPackage(nil), request.Packages...)
	return request
}

func provisioningInstallRequestsEqual(a, b ProvisioningInstallRequest) bool {
	if a.Version != b.Version || a.RunID != b.RunID || a.PlanID != b.PlanID || a.TransferID != b.TransferID || a.RunRoot != b.RunRoot || len(a.Packages) != len(b.Packages) {
		return false
	}
	for index := range a.Packages {
		if a.Packages[index] != b.Packages[index] {
			return false
		}
	}
	return true
}
