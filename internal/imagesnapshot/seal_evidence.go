package imagesnapshot

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/zxcv859500/macemu/internal/guestprobe"
	"github.com/zxcv859500/macemu/internal/imagemanifest"
	"github.com/zxcv859500/macemu/internal/runconfig"
	"github.com/zxcv859500/macemu/internal/supervisor"
)

const (
	sealEvidenceSchemaVersion           = 1
	bootstrapIdentityAuditSchemaVersion = 2
)

type SupplierAuthenticationAudit struct {
	SchemaVersion                  int    `json:"schema_version"`
	ImageID                        string `json:"image_id"`
	RunID                          string `json:"run_id"`
	GuestOSVersion                 string `json:"guest_os_version"`
	GuestOSBuild                   string `json:"guest_os_build"`
	GuestArchitecture              string `json:"guest_architecture"`
	SupplierAuthenticationSHA256   string `json:"supplier_authentication_sha256"`
	SupplierAuthenticationRemoved  bool   `json:"supplier_authentication_removed"`
	SupplierAuthenticationRejected bool   `json:"supplier_authentication_rejected"`
}

type BackendFlushReport struct {
	SchemaVersion      int                             `json:"schema_version"`
	RunID              string                          `json:"run_id"`
	BackendID          string                          `json:"backend_id"`
	QEMUSHA256         string                          `json:"qemu_sha256"`
	QMPLogSHA256       string                          `json:"qmp_log_sha256"`
	GuestOSVersion     string                          `json:"guest_os_version"`
	GuestOSBuild       string                          `json:"guest_os_build"`
	GuestArchitecture  string                          `json:"guest_architecture"`
	RootSHA256         string                          `json:"root_sha256"`
	AuxSHA256          string                          `json:"aux_sha256"`
	RootFlushConfirmed bool                            `json:"root_flush_confirmed"`
	AuxFlushConfirmed  bool                            `json:"aux_flush_confirmed"`
	ShutdownEvent      string                          `json:"shutdown_event"`
	ShutdownGuest      bool                            `json:"shutdown_guest"`
	ShutdownReason     string                          `json:"shutdown_reason"`
	ShutdownTimestamp  supervisor.QMPShutdownTimestamp `json:"shutdown_timestamp"`
	QEMUExitCode       int                             `json:"qemu_exit_code"`
}

type BootstrapIdentityAudit struct {
	SchemaVersion                   int    `json:"schema_version"`
	RunID                           string `json:"run_id"`
	ParentImageID                   string `json:"parent_image_id"`
	PreviousBootstrapIdentitySHA256 string `json:"previous_bootstrap_identity_sha256"`
	PerRunIdentitySHA256            string `json:"per_run_identity_sha256"`
	PerRunIdentityRemoved           bool   `json:"per_run_identity_removed"`
	NewBootstrapIdentitySHA256      string `json:"new_bootstrap_identity_sha256"`
	CredentialRef                   string `json:"credential_ref"`
	HostKeyEnrollment               string `json:"host_key_enrollment"`
	HostKeySHA256                   string `json:"host_key_sha256"`
	PublicKeyInstalled              bool   `json:"public_key_installed"`
	NewIdentityAuthenticated        bool   `json:"new_identity_authenticated"`
	PreviousIdentityRejected        bool   `json:"previous_identity_rejected"`
	PrivateKeyOutsideImage          bool   `json:"private_key_outside_image"`
}

type BaselineChangesAudit struct {
	SchemaVersion  int      `json:"schema_version"`
	RunID          string   `json:"run_id"`
	AccountChanges []string `json:"account_changes"`
	KeyChanges     []string `json:"key_changes"`
	PackageChanges []string `json:"package_changes"`
	SettingChanges []string `json:"setting_changes"`
}

type GuestValidationEvidence struct {
	SchemaVersion                     int                                `json:"schema_version"`
	RunID                             string                             `json:"run_id"`
	RunResultSHA256                   string                             `json:"run_result_sha256"`
	BackendFlushReportSHA256          string                             `json:"backend_flush_report_sha256"`
	SupplierAuthenticationAuditSHA256 string                             `json:"supplier_authentication_audit_sha256"`
	BootstrapIdentityAuditSHA256      string                             `json:"bootstrap_identity_audit_sha256"`
	AuthRotationSHA256                string                             `json:"auth_rotation_sha256"`
	BaselineChangesSHA256             string                             `json:"baseline_changes_sha256"`
	OSReady                           supervisor.OSReadyEvidence         `json:"os_ready"`
	NativeReadiness                   supervisor.NativeReadinessEvidence `json:"native_readiness"`
	BaselineChanges                   BaselineChangesAudit               `json:"baseline_changes"`
}

func encodeSealEvidence[T any](value T) ([]byte, error) {
	data, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

func parseSealEvidence[T any](data []byte, label string) (T, error) {
	var value T
	if len(data) == 0 || int64(len(data)) > maxEvidence {
		return value, fmt.Errorf("%s evidence is empty or oversized", label)
	}
	if err := rejectDuplicateSealJSONKeys(data); err != nil {
		return value, fmt.Errorf("%s evidence JSON: %w", label, err)
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&value); err != nil {
		return value, fmt.Errorf("decode %s evidence: %w", label, err)
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return value, fmt.Errorf("%s evidence has trailing JSON data", label)
	}
	return value, nil
}

func validateSupplierAuthenticationAudit(data []byte, parent imagemanifest.Manifest) (SupplierAuthenticationAudit, error) {
	audit, err := parseSealEvidence[SupplierAuthenticationAudit](data, "supplier-authentication")
	if err != nil {
		return audit, err
	}
	qualification := parent.Qualification
	if qualification == nil || audit.SchemaVersion != sealEvidenceSchemaVersion || audit.ImageID != parent.ImageID ||
		audit.RunID != qualification.RunID || audit.GuestOSVersion != parent.Guest.Version || parent.Guest.Build == nil ||
		audit.GuestOSBuild != *parent.Guest.Build || audit.GuestArchitecture != parent.Guest.Arch ||
		!validSHA256(audit.SupplierAuthenticationSHA256) || !audit.SupplierAuthenticationRemoved || !audit.SupplierAuthenticationRejected {
		return audit, errors.New("supplier-authentication audit does not match the qualified parent or prove removal")
	}
	if digestBytes(data) != qualification.SupplierAuthenticationAuditSHA256 {
		return audit, errors.New("supplier-authentication audit digest does not match the qualified parent")
	}
	return audit, nil
}

func validateBackendFlushReport(data []byte, runID string, backend runconfig.Backend, guest imagemanifest.Guest,
	rootSHA256, auxSHA256 string, qemuExitCode int, shutdown supervisor.QMPShutdownEvidence, qmpLogSHA256 string) (BackendFlushReport, error) {
	report, err := parseSealEvidence[BackendFlushReport](data, "backend-flush")
	if err != nil {
		return report, err
	}
	if guest.Build == nil || report.SchemaVersion != sealEvidenceSchemaVersion || report.RunID != runID ||
		report.BackendID != backend.ID || report.QEMUSHA256 != backend.QEMUProgramSHA256 ||
		report.QMPLogSHA256 != qmpLogSHA256 ||
		report.GuestOSVersion != guest.Version || report.GuestOSBuild != *guest.Build || report.GuestArchitecture != guest.Arch ||
		report.RootSHA256 != rootSHA256 || report.AuxSHA256 != auxSHA256 || !report.RootFlushConfirmed || !report.AuxFlushConfirmed ||
		report.ShutdownEvent != shutdown.Event || !report.ShutdownGuest || !shutdown.Guest ||
		report.ShutdownReason != shutdown.Reason || report.ShutdownTimestamp != shutdown.Timestamp ||
		report.ShutdownEvent != "SHUTDOWN" || report.ShutdownReason != "guest-shutdown" ||
		report.QEMUExitCode != 0 || qemuExitCode != 0 {
		return report, errors.New("backend-flush report does not prove the selected backend flushed this guest root/AUX tuple on guest shutdown")
	}
	if !validSHA256(report.QEMUSHA256) || !validSHA256(report.QMPLogSHA256) || !validSHA256(report.RootSHA256) || !validSHA256(report.AuxSHA256) ||
		report.ShutdownTimestamp.Seconds <= 0 || report.ShutdownTimestamp.Microseconds < 0 || report.ShutdownTimestamp.Microseconds >= 1_000_000 {
		return report, errors.New("backend-flush report contains an invalid SHA-256 digest")
	}
	return report, nil
}

func validateBootstrapIdentityAudit(data []byte, runID string, parent imagemanifest.Manifest, auth guestprobe.AuthRotationEvidence, ready *supervisor.OSReadyEvidence) (BootstrapIdentityAudit, error) {
	audit, err := parseSealEvidence[BootstrapIdentityAudit](data, "bootstrap-identity")
	if err != nil {
		return audit, err
	}
	if ready == nil || parent.Qualification == nil || parent.Bootstrap.CredentialRef == nil || parent.Bootstrap.HostKeyEnrollment == nil ||
		audit.SchemaVersion != bootstrapIdentityAuditSchemaVersion || audit.RunID != runID || audit.ParentImageID != parent.ImageID ||
		audit.PreviousBootstrapIdentitySHA256 != parent.Qualification.BootstrapIdentitySHA256 ||
		audit.PreviousBootstrapIdentitySHA256 != auth.BootstrapPublicKeySHA256 ||
		audit.PerRunIdentitySHA256 != auth.PerRunPublicKeySHA256 || !audit.PerRunIdentityRemoved ||
		audit.NewBootstrapIdentitySHA256 == audit.PreviousBootstrapIdentitySHA256 ||
		audit.NewBootstrapIdentitySHA256 == audit.PerRunIdentitySHA256 ||
		audit.CredentialRef == *parent.Bootstrap.CredentialRef || audit.HostKeyEnrollment != *parent.Bootstrap.HostKeyEnrollment ||
		audit.HostKeySHA256 != ready.KnownHostsSHA256 || !audit.PublicKeyInstalled || !audit.NewIdentityAuthenticated ||
		!audit.PreviousIdentityRejected || !audit.PrivateKeyOutsideImage ||
		!validSHA256(audit.PerRunIdentitySHA256) || !validSHA256(audit.NewBootstrapIdentitySHA256) {
		return audit, errors.New("bootstrap-identity audit must bind a distinct new baseline key, record per-run key removal, and match the retained guest")
	}
	return audit, nil
}

func validateBaselineChanges(data []byte, runID string) (BaselineChangesAudit, error) {
	changes, err := parseSealEvidence[BaselineChangesAudit](data, "baseline-changes")
	if err != nil {
		return changes, err
	}
	if changes.SchemaVersion != sealEvidenceSchemaVersion || changes.RunID != runID || changes.AccountChanges == nil ||
		changes.KeyChanges == nil || changes.PackageChanges == nil || changes.SettingChanges == nil {
		return changes, errors.New("baseline-changes audit must identify the run and provide all four change lists")
	}
	total := 0
	for _, group := range [][]string{changes.AccountChanges, changes.KeyChanges, changes.PackageChanges, changes.SettingChanges} {
		if len(group) > 256 {
			return changes, errors.New("baseline-changes audit contains too many entries")
		}
		for _, item := range group {
			if item == "" || strings.TrimSpace(item) != item || len(item) > 1024 || strings.ContainsRune(item, 0) {
				return changes, errors.New("baseline-changes audit contains an invalid entry")
			}
			total += len(item)
			if total > 64<<10 {
				return changes, errors.New("baseline-changes audit exceeds its text limit")
			}
		}
	}
	return changes, nil
}

func buildGuestValidationEvidence(runID, runResultSHA256, backendFlushSHA256, supplierAuthSHA256, bootstrapAuditSHA256, authRotationSHA256, changesSHA256 string, ready *supervisor.OSReadyEvidence, result supervisor.FinalRunResult, changes BaselineChangesAudit) ([]byte, error) {
	if ready == nil || ready.Validate() != nil || result.RunID != runID || result.NativeReadiness == nil || result.NativeReadiness.ValidatePassed() != nil ||
		result.Guest.OSVersion == nil || result.Guest.OSBuild == nil || result.Guest.Arch == nil ||
		*result.Guest.OSVersion != ready.GuestOSVersion || *result.Guest.OSBuild != ready.GuestOSBuild ||
		*result.Guest.Arch != ready.GuestArchitecture || result.NativeReadiness.Observation.GuestOSVersion != ready.GuestOSVersion ||
		result.NativeReadiness.Observation.GuestOSBuild != ready.GuestOSBuild ||
		result.NativeReadiness.Observation.GuestArchitecture != ready.GuestArchitecture {
		return nil, errors.New("guest-validation evidence does not match OS_READY, native-smoke, and the final run result")
	}
	evidence := GuestValidationEvidence{
		SchemaVersion: sealEvidenceSchemaVersion, RunID: runID, RunResultSHA256: runResultSHA256,
		BackendFlushReportSHA256: backendFlushSHA256, SupplierAuthenticationAuditSHA256: supplierAuthSHA256,
		BootstrapIdentityAuditSHA256: bootstrapAuditSHA256, AuthRotationSHA256: authRotationSHA256,
		BaselineChangesSHA256: changesSHA256, OSReady: *ready, NativeReadiness: *result.NativeReadiness,
		BaselineChanges: changes,
	}
	for _, digest := range []string{runResultSHA256, backendFlushSHA256, supplierAuthSHA256,
		bootstrapAuditSHA256, authRotationSHA256, changesSHA256} {
		if !validSHA256(digest) {
			return nil, errors.New("guest-validation evidence contains an invalid referenced digest")
		}
	}
	data, err := json.MarshalIndent(evidence, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

func validSHA256(value string) bool {
	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == 32
}

func rejectDuplicateSealJSONKeys(data []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	var walk func() error
	walk = func() error {
		token, err := decoder.Token()
		if err != nil {
			return err
		}
		delimiter, ok := token.(json.Delim)
		if !ok {
			return nil
		}
		switch delimiter {
		case '{':
			seen := make(map[string]struct{})
			for decoder.More() {
				token, err := decoder.Token()
				if err != nil {
					return err
				}
				key, ok := token.(string)
				if !ok {
					return errors.New("object key is not a string")
				}
				if _, exists := seen[key]; exists {
					return fmt.Errorf("duplicate object key %q", key)
				}
				seen[key] = struct{}{}
				if err := walk(); err != nil {
					return err
				}
			}
			_, err := decoder.Token()
			return err
		case '[':
			for decoder.More() {
				if err := walk(); err != nil {
					return err
				}
			}
			_, err := decoder.Token()
			return err
		default:
			return errors.New("unexpected JSON delimiter")
		}
	}
	if err := walk(); err != nil {
		return err
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return errors.New("trailing JSON data")
	}
	return nil
}
