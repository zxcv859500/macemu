package guestprotocol

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
)

const (
	ProvisioningInstallVersion         = 2
	MaxProvisioningInstallRequestBytes = 256 << 10
	MaxProvisioningInstallResultBytes  = 64 << 10
	MaxProvisioningPackageCount        = 64
	MaxProvisioningPackageBytes        = uint64(8) << 30
)

// ProvisioningPackage authorizes one fixed system-installer action for one
// transfer-owned artifact. It contains no caller-selected command or target.
type ProvisioningPackage struct {
	ArtifactID              string `json:"artifact_id"`
	Path                    string `json:"path"`
	SizeBytes               uint64 `json:"size_bytes"`
	SHA256                  string `json:"sha256"`
	PackageID               string `json:"package_id"`
	Version                 string `json:"version"`
	TeamID                  string `json:"team_id,omitempty"`
	SignerCertificateSHA256 string `json:"signer_certificate_sha256,omitempty"`
}

// ProvisioningInstallRequest is a bounded internal operation, separate from
// user jobs. The guest runner uses only macOS package-verification tools and
// the fixed /usr/sbin/installer target.
type ProvisioningInstallRequest struct {
	Version    int                   `json:"version"`
	RunID      string                `json:"run_id"`
	PlanID     string                `json:"plan_id"`
	TransferID string                `json:"transfer_id"`
	RunRoot    string                `json:"run_root"`
	Packages   []ProvisioningPackage `json:"packages"`
}

type ProvisioningPackageResult struct {
	ArtifactID              string `json:"artifact_id"`
	PackageID               string `json:"package_id"`
	ExpectedVersion         string `json:"expected_version"`
	ReceiptVersion          string `json:"receipt_version"`
	TeamID                  string `json:"team_id,omitempty"`
	SignerCertificateSHA256 string `json:"signer_certificate_sha256,omitempty"`
	Status                  string `json:"status"`
}

type ProvisioningInstallResult struct {
	Version     int                         `json:"version"`
	RunID       string                      `json:"run_id"`
	PlanID      string                      `json:"plan_id"`
	TransferID  string                      `json:"transfer_id"`
	Status      string                      `json:"status"`
	FailureCode string                      `json:"failure_code,omitempty"`
	Packages    []ProvisioningPackageResult `json:"packages"`
}

func EncodeProvisioningInstallRequest(request ProvisioningInstallRequest) ([]byte, error) {
	if err := validateProvisioningInstallRequest(request); err != nil {
		return nil, err
	}
	data, err := json.Marshal(request)
	if err != nil || len(data)+1 > MaxProvisioningInstallRequestBytes {
		return nil, errors.New("guest protocol: provisioning install request exceeds its size limit")
	}
	return append(data, '\n'), nil
}

func DecodeProvisioningInstallRequest(data []byte) (ProvisioningInstallRequest, error) {
	if len(data) > 0 && data[len(data)-1] == '\n' {
		data = data[:len(data)-1]
	}
	if len(data) == 0 || len(data) > MaxProvisioningInstallRequestBytes {
		return ProvisioningInstallRequest{}, errors.New("guest protocol: provisioning install request is empty or oversized")
	}
	var request ProvisioningInstallRequest
	if err := decodeStrictJSON(data, &request); err != nil {
		return ProvisioningInstallRequest{}, err
	}
	if err := validateProvisioningInstallRequest(request); err != nil {
		return ProvisioningInstallRequest{}, err
	}
	return request, nil
}

func EncodeProvisioningInstallResult(result ProvisioningInstallResult) ([]byte, error) {
	if err := validateProvisioningInstallResult(result); err != nil {
		return nil, err
	}
	data, err := json.Marshal(result)
	if err != nil || len(data)+1 > MaxProvisioningInstallResultBytes {
		return nil, errors.New("guest protocol: provisioning install result exceeds its size limit")
	}
	return append(data, '\n'), nil
}

func DecodeProvisioningInstallResult(data []byte) (ProvisioningInstallResult, error) {
	if len(data) > 0 && data[len(data)-1] == '\n' {
		data = data[:len(data)-1]
	}
	if len(data) == 0 || len(data) > MaxProvisioningInstallResultBytes {
		return ProvisioningInstallResult{}, errors.New("guest protocol: provisioning install result is empty or oversized")
	}
	var result ProvisioningInstallResult
	if err := decodeStrictJSON(data, &result); err != nil {
		return ProvisioningInstallResult{}, err
	}
	if err := validateProvisioningInstallResult(result); err != nil {
		return ProvisioningInstallResult{}, err
	}
	return result, nil
}

func ProvisioningInstallResultMatches(request ProvisioningInstallRequest, result ProvisioningInstallResult) bool {
	if result.Status != "installed" || !ProvisioningInstallResultCorrelates(request, result) {
		return false
	}
	for index, pkg := range request.Packages {
		observed := result.Packages[index]
		if observed.ExpectedVersion != pkg.Version || observed.ReceiptVersion != pkg.Version ||
			observed.TeamID != pkg.TeamID || observed.SignerCertificateSHA256 != pkg.SignerCertificateSHA256 || observed.Status != "installed" {
			return false
		}
	}
	return true
}

func ProvisioningInstallResultCorrelates(request ProvisioningInstallRequest, result ProvisioningInstallResult) bool {
	if result.Version != request.Version || result.RunID != request.RunID || result.PlanID != request.PlanID ||
		result.TransferID != request.TransferID || len(result.Packages) != len(request.Packages) {
		return false
	}
	for index, pkg := range request.Packages {
		observed := result.Packages[index]
		if observed.ArtifactID != pkg.ArtifactID || observed.PackageID != pkg.PackageID ||
			observed.ExpectedVersion != pkg.Version || observed.TeamID != pkg.TeamID || observed.SignerCertificateSHA256 != pkg.SignerCertificateSHA256 {
			return false
		}
	}
	return result.Status == "installed" || result.Status == "failed"
}

func validateProvisioningInstallRequest(request ProvisioningInstallRequest) error {
	if request.Version != ProvisioningInstallVersion || !safeIdentifier(request.RunID, 128) || !safeIdentifier(request.PlanID, 128) ||
		!validProvisioningTransferID(request.TransferID) || !validGuestRunnerRoot(request.RunRoot) ||
		len(request.Packages) == 0 || len(request.Packages) > MaxProvisioningPackageCount {
		return errors.New("guest protocol: provisioning install request identity or package count is invalid")
	}
	seenArtifacts := make(map[string]struct{}, len(request.Packages))
	seenPackageIDs := make(map[string]struct{}, len(request.Packages))
	var total uint64
	for _, pkg := range request.Packages {
		if !validProvisioningID(pkg.ArtifactID) || pkg.SizeBytes == 0 || pkg.SizeBytes > MaxProvisioningPackageBytes ||
			len(pkg.SHA256) != 64 || strings.ToLower(pkg.SHA256) != pkg.SHA256 || !hexValue(pkg.SHA256, 64) ||
			!validProvisioningPackageIdentifier(pkg.PackageID) || !validProvisioningPackageVersion(pkg.Version) ||
			!validProvisioningSignerPin(pkg.TeamID, pkg.SignerCertificateSHA256) {
			return errors.New("guest protocol: provisioning package metadata is invalid")
		}
		if _, exists := seenArtifacts[pkg.ArtifactID]; exists {
			return errors.New("guest protocol: provisioning package artifact IDs are not unique")
		}
		seenArtifacts[pkg.ArtifactID] = struct{}{}
		if _, exists := seenPackageIDs[pkg.PackageID]; exists {
			return errors.New("guest protocol: provisioning package receipt IDs are not unique")
		}
		seenPackageIDs[pkg.PackageID] = struct{}{}
		if total > MaxProvisioningPackageBytes-pkg.SizeBytes {
			return errors.New("guest protocol: provisioning package total exceeds its limit")
		}
		total += pkg.SizeBytes
		wantPath := filepath.Join(request.RunRoot, ".macemu-provisioning-"+request.TransferID+"-"+pkg.ArtifactID)
		if pkg.Path != wantPath {
			return fmt.Errorf("guest protocol: package %q path does not match its transfer identity", pkg.ArtifactID)
		}
	}
	return nil
}

func validateProvisioningInstallResult(result ProvisioningInstallResult) error {
	if result.Version != ProvisioningInstallVersion || !safeIdentifier(result.RunID, 128) || !safeIdentifier(result.PlanID, 128) ||
		!validProvisioningTransferID(result.TransferID) || result.Status != "installed" && result.Status != "failed" ||
		len(result.Packages) == 0 || len(result.Packages) > MaxProvisioningPackageCount {
		return errors.New("guest protocol: provisioning install result identity or status is invalid")
	}
	if result.Status == "installed" && result.FailureCode != "" || result.Status == "failed" && !safeIdentifier(result.FailureCode, 128) {
		return errors.New("guest protocol: provisioning install result failure code is invalid")
	}
	seenArtifacts := make(map[string]struct{}, len(result.Packages))
	seenPackageIDs := make(map[string]struct{}, len(result.Packages))
	failed := false
	for _, pkg := range result.Packages {
		if !validProvisioningID(pkg.ArtifactID) || !validProvisioningPackageIdentifier(pkg.PackageID) ||
			!validProvisioningPackageVersion(pkg.ExpectedVersion) || !validProvisioningSignerPin(pkg.TeamID, pkg.SignerCertificateSHA256) {
			return errors.New("guest protocol: provisioning install package result is invalid")
		}
		switch pkg.Status {
		case "installed":
			if failed || pkg.ReceiptVersion != pkg.ExpectedVersion {
				return errors.New("guest protocol: installed package receipt is invalid or follows a failure")
			}
		case "failed":
			if failed || pkg.ReceiptVersion != "" {
				return errors.New("guest protocol: failed package result is invalid")
			}
			failed = true
		case "not_started":
			if !failed || pkg.ReceiptVersion != "" {
				return errors.New("guest protocol: not-started package result is out of order")
			}
		default:
			return errors.New("guest protocol: provisioning install package status is invalid")
		}
		if _, exists := seenArtifacts[pkg.ArtifactID]; exists {
			return errors.New("guest protocol: provisioning install result repeats an artifact")
		}
		seenArtifacts[pkg.ArtifactID] = struct{}{}
		if _, exists := seenPackageIDs[pkg.PackageID]; exists {
			return errors.New("guest protocol: provisioning install result repeats a package ID")
		}
		seenPackageIDs[pkg.PackageID] = struct{}{}
	}
	if result.Status == "installed" && failed || result.Status == "failed" && !failed {
		return errors.New("guest protocol: provisioning install result status does not match package outcomes")
	}
	return nil
}

func validProvisioningTransferID(value string) bool {
	return len(value) == 24 && strings.ToLower(value) == value && hexValue(value, 24)
}

func validProvisioningID(value string) bool {
	if value == "" || len(value) > 128 || value == "." || value == ".." || strings.TrimSpace(value) != value {
		return false
	}
	for index, char := range value {
		valid := char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z' || char >= '0' && char <= '9' || char == '-' || char == '_' || char == '.'
		if !valid || index == 0 && !(char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z' || char >= '0' && char <= '9') {
			return false
		}
	}
	return true
}

func validProvisioningPackageIdentifier(value string) bool {
	if len(value) < 3 || len(value) > 255 || strings.TrimSpace(value) != value {
		return false
	}
	segments := strings.Split(value, ".")
	if len(segments) < 2 {
		return false
	}
	for _, segment := range segments {
		if segment == "" {
			return false
		}
		for _, char := range segment {
			if !(char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z' || char >= '0' && char <= '9' || char == '_' || char == '-') {
				return false
			}
		}
	}
	return true
}

func validProvisioningPackageVersion(value string) bool {
	if value == "" || len(value) > 128 || strings.TrimSpace(value) != value {
		return false
	}
	for _, char := range value {
		if !(char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z' || char >= '0' && char <= '9' || strings.ContainsRune("._+-", char)) {
			return false
		}
	}
	return true
}

func validProvisioningTeamID(value string) bool {
	if len(value) != 10 || strings.ToUpper(value) != value {
		return false
	}
	for _, char := range value {
		if !(char >= 'A' && char <= 'Z' || char >= '0' && char <= '9') {
			return false
		}
	}
	return true
}

func validProvisioningSignerPin(teamID, certificateSHA256 string) bool {
	if teamID != "" && certificateSHA256 != "" {
		return false
	}
	if teamID != "" {
		return validProvisioningTeamID(teamID)
	}
	return len(certificateSHA256) == 64 && strings.ToLower(certificateSHA256) == certificateSHA256 && hexValue(certificateSHA256, 64)
}
