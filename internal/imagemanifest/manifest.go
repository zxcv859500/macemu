// Package imagemanifest validates private, versioned macOS image tuple manifests.
package imagemanifest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/zxcv859500/macemu/internal/rangebacked"
	"github.com/zxcv859500/macemu/internal/stripenbd"
)

const (
	SchemaVersion        = 1
	StripedSchemaVersion = 2
	maxManifestBytes     = 1 << 20
	maxImageIDBytes      = 128
	auxHeaderBytes       = 16 << 10
)

// Manifest binds one root disk, normalized aux image, ECID, and their provenance.
// It records metadata only; validating it does not qualify the image for boot.
type Manifest struct {
	SchemaVersion int            `json:"schema_version"`
	ImageID       string         `json:"image_id"`
	Status        string         `json:"status"`
	Source        Source         `json:"source"`
	Guest         Guest          `json:"guest"`
	Root          Root           `json:"root"`
	Aux           Aux            `json:"aux"`
	RestoreConfig *Artifact      `json:"restore_config,omitempty"`
	Machine       Machine        `json:"machine"`
	Bootstrap     Bootstrap      `json:"bootstrap"`
	Capabilities  Capabilities   `json:"capabilities"`
	Lineage       *Lineage       `json:"lineage,omitempty"`
	Qualification *Qualification `json:"qualification,omitempty"`
}

// Lineage binds a derived, still-unverified disk snapshot to the immutable
// source tuple and the finalized run that produced its writable disks.
type Lineage struct {
	Kind                     string `json:"kind"`
	ParentImageID            string `json:"parent_image_id"`
	ParentManifestSHA256     string `json:"parent_manifest_sha256"`
	RunID                    string `json:"run_id"`
	RunResultSHA256          string `json:"run_result_sha256"`
	BackendProfileSHA256     string `json:"backend_profile_sha256"`
	BackendFlushReportSHA256 string `json:"backend_flush_report_sha256,omitempty"`
	AuthRotationSHA256       string `json:"auth_rotation_sha256"`
	RunRootDiskSHA256        string `json:"run_root_disk_sha256"`
	RunAuxDiskSHA256         string `json:"run_aux_disk_sha256"`
}

// Qualification records the inputs and outcomes asserted by a baseline-seal
// operation. The digests provide traceable references; they are not signatures
// and must be checked against the referenced evidence before sealing.
type Qualification struct {
	Kind                              string `json:"kind"`
	ParentImageID                     string `json:"parent_image_id"`
	ParentManifestSHA256              string `json:"parent_manifest_sha256"`
	RunID                             string `json:"run_id"`
	RunResultSHA256                   string `json:"run_result_sha256"`
	BackendID                         string `json:"backend_id"`
	BackendProfileSHA256              string `json:"backend_profile_sha256"`
	BackendFlushReportSHA256          string `json:"backend_flush_report_sha256"`
	GuestValidationSHA256             string `json:"guest_validation_sha256"`
	SupplierAuthenticationAuditSHA256 string `json:"supplier_authentication_audit_sha256"`
	BootstrapIdentitySHA256           string `json:"bootstrap_identity_sha256"`
	RootSHA256                        string `json:"root_sha256"`
	AuxSHA256                         string `json:"aux_sha256"`
	GuestOSVersion                    string `json:"guest_os_version"`
	GuestOSBuild                      string `json:"guest_os_build"`
	GuestArchitecture                 string `json:"guest_architecture"`
	SupplierAuthenticationRemoved     bool   `json:"supplier_authentication_removed"`
	BootstrapIdentityRotated          bool   `json:"bootstrap_identity_rotated"`
	RootAuxFlushConfirmed             bool   `json:"root_aux_flush_confirmed"`
	GuestInitiatedShutdown            bool   `json:"guest_initiated_shutdown"`
	QEMUExitCode                      int    `json:"qemu_exit_code"`
}

// Source describes the acquired image source. Digest uses the form sha256:<hex>.
type Source struct {
	URI            *string `json:"uri"`
	Digest         *string `json:"digest"`
	UsageReviewRef *string `json:"usage_review_ref"`
}

// Guest identifies the operating system represented by the image tuple.
type Guest struct {
	OS      string  `json:"os"`
	Version string  `json:"version"`
	Build   *string `json:"build"`
	Arch    string  `json:"arch"`
}

// Root identifies the main virtual disk.
type Root struct {
	Path                      string  `json:"path"`
	Format                    string  `json:"format"`
	SHA256                    *string `json:"sha256"`
	StorageDescriptorPath     *string `json:"storage_descriptor_path,omitempty"`
	RangeBackedManifestPath   *string `json:"range_backed_manifest_path,omitempty"`
	RangeBackedManifestSHA256 *string `json:"range_backed_manifest_sha256,omitempty"`
}

// Artifact identifies an immutable, hashed file produced by the restore flow.
// RestoreConfig is the cpio bundle containing boot-policy patches from IPSW
// personalization; it must travel with the root/AUX tuple into the QEMU guest.
type Artifact struct {
	Path   string  `json:"path"`
	Format string  `json:"format"`
	SHA256 *string `json:"sha256"`
}

// Aux identifies the normalized CHRP NVRAM disk and its normalization lineage.
type Aux struct {
	Path               string  `json:"path"`
	Format             string  `json:"format"`
	SHA256             *string `json:"sha256"`
	SourceSHA256       *string `json:"source_sha256"`
	HeaderRemovedBytes *uint64 `json:"header_removed_bytes"`
	NormalizerVersion  *string `json:"normalizer_version"`
}

// Machine identifies the ECID and candidate backend contracts for this tuple.
type Machine struct {
	ECIDDecimal          *string  `json:"ecid_decimal"`
	CompatibleBackendIDs []string `json:"compatible_backend_ids"`
}

// Bootstrap records guest access state and secret references, never credentials.
type Bootstrap struct {
	SSHEnabled        *bool   `json:"ssh_enabled"`
	CredentialRef     *string `json:"credential_ref"`
	HostKeyEnrollment *string `json:"host_key_enrollment"`
}

// Capabilities records image-level capability knowledge without inferring it from metadata.
type Capabilities struct {
	NativeToolchain string `json:"native_toolchain"`
	GUISession      string `json:"gui_session"`
}

// FileVerification reports the root container and virtual sizes plus the hashes and
// file lengths of both files in an image tuple. For a range-backed root, RootSHA256
// is the source identity pinned by the range map and RootBytes is the sparse anchor's
// logical file length; the mapped local extents are verified by the range-backed read path.
type FileVerification struct {
	RootFormat       string
	RootSHA256       string
	RootBytes        int64
	RootVirtualBytes int64
	AuxSHA256        string
	AuxBytes         int64
}

// Decode parses a bounded, strict version-1 manifest and validates its fields.
func Decode(data []byte) (Manifest, error) {
	if len(data) > maxManifestBytes {
		return Manifest{}, fmt.Errorf("image manifest: exceeds %d bytes", maxManifestBytes)
	}
	if err := rejectDuplicateKeys(data); err != nil {
		return Manifest{}, fmt.Errorf("image manifest: %w", err)
	}
	var manifest Manifest
	if err := json.Unmarshal(data, &manifest); err != nil {
		return Manifest{}, fmt.Errorf("image manifest: decode JSON: %w", err)
	}
	if err := manifest.Validate(); err != nil {
		return Manifest{}, err
	}
	return manifest, nil
}

// Encode returns canonical indented JSON after validation.
func (m Manifest) Encode() ([]byte, error) {
	if err := m.Validate(); err != nil {
		return nil, err
	}
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("image manifest: encode JSON: %w", err)
	}
	return append(data, '\n'), nil
}

// Validate checks the versioned schema, path safety, tuple metadata, and provenance shape.
func (m Manifest) Validate() error {
	if m.SchemaVersion != SchemaVersion && m.SchemaVersion != StripedSchemaVersion {
		return fmt.Errorf("image manifest: schema_version must be %d or %d", SchemaVersion, StripedSchemaVersion)
	}
	if !validIdentifier(m.ImageID, maxImageIDBytes) {
		return errors.New("image manifest: image_id is not a bounded path-safe identifier")
	}
	if m.Status != "unverified" && m.Status != "qualified" {
		return fmt.Errorf("image manifest: unsupported status %q", m.Status)
	}
	if m.Source.URI != nil {
		if err := validateReference(*m.Source.URI, "source.uri"); err != nil {
			return err
		}
		parsed, err := url.Parse(*m.Source.URI)
		if err != nil {
			return fmt.Errorf("image manifest: invalid source.uri: %w", err)
		}
		if parsed.User != nil {
			return errors.New("image manifest: source.uri must not contain credentials")
		}
	}
	if m.Source.Digest != nil {
		prefix, value, ok := strings.Cut(*m.Source.Digest, ":")
		if !ok || prefix != "sha256" || !validSHA256(value) {
			return errors.New("image manifest: source.digest must be sha256:<64 hexadecimal characters>")
		}
	}
	if m.Source.UsageReviewRef != nil {
		if err := validateReference(*m.Source.UsageReviewRef, "source.usage_review_ref"); err != nil {
			return err
		}
	}
	if m.Guest.OS != "macos" || m.Guest.Arch != "arm64" || strings.TrimSpace(m.Guest.Version) == "" {
		return errors.New("image manifest: guest must identify macos, a version, and arm64")
	}
	if m.Guest.Build != nil && strings.TrimSpace(*m.Guest.Build) == "" {
		return errors.New("image manifest: guest.build must be non-empty or null")
	}
	if err := validateRelativePath(m.Root.Path, "root.path"); err != nil {
		return err
	}
	if m.Root.Format != "raw" && m.Root.Format != "qcow2" {
		return fmt.Errorf("image manifest: unsupported root.format %q", m.Root.Format)
	}
	if err := validateOptionalSHA256(m.Root.SHA256, "root.sha256"); err != nil {
		return err
	}
	if (m.Root.RangeBackedManifestPath == nil) != (m.Root.RangeBackedManifestSHA256 == nil) {
		return errors.New("image manifest: range-backed root requires both manifest path and SHA-256")
	}
	if m.Root.RangeBackedManifestPath != nil {
		if m.Root.Format != "raw" || m.Root.SHA256 == nil || m.Root.StorageDescriptorPath != nil {
			return errors.New("image manifest: range-backed root requires a pinned raw root and no striped descriptor")
		}
		if err := validateRelativePath(*m.Root.RangeBackedManifestPath, "root.range_backed_manifest_path"); err != nil {
			return err
		}
		if err := validateOptionalSHA256(m.Root.RangeBackedManifestSHA256, "root.range_backed_manifest_sha256"); err != nil {
			return err
		}
		if *m.Root.RangeBackedManifestSHA256 == "" {
			return errors.New("image manifest: root.range_backed_manifest_sha256 is required")
		}
		if *m.Root.RangeBackedManifestPath == m.Root.Path {
			return errors.New("image manifest: range-backed manifest path must differ from root path")
		}
	}
	if m.Root.StorageDescriptorPath != nil {
		if m.SchemaVersion != StripedSchemaVersion {
			return errors.New("image manifest: striped root storage requires schema version 2")
		}
		if m.Root.Format != "qcow2" {
			return errors.New("image manifest: striped root storage requires qcow2 format")
		}
		if err := validateRelativePath(*m.Root.StorageDescriptorPath, "root.storage_descriptor_path"); err != nil {
			return err
		}
		if m.Root.Path == *m.Root.StorageDescriptorPath {
			return errors.New("image manifest: root marker and storage descriptor paths must be distinct")
		}
	}
	if err := validateRelativePath(m.Aux.Path, "aux.path"); err != nil {
		return err
	}
	if m.Root.Path == m.Aux.Path {
		return errors.New("image manifest: root.path and aux.path must be distinct")
	}
	if m.Root.StorageDescriptorPath != nil && *m.Root.StorageDescriptorPath == m.Aux.Path {
		return errors.New("image manifest: root storage descriptor and aux paths must be distinct")
	}
	if m.Root.RangeBackedManifestPath != nil && *m.Root.RangeBackedManifestPath == m.Aux.Path {
		return errors.New("image manifest: range-backed manifest and aux paths must be distinct")
	}
	if m.RestoreConfig != nil {
		if err := validateRelativePath(m.RestoreConfig.Path, "restore_config.path"); err != nil {
			return err
		}
		if m.RestoreConfig.Format != "cpio" {
			return fmt.Errorf("image manifest: unsupported restore_config.format %q", m.RestoreConfig.Format)
		}
		if err := validateOptionalSHA256(m.RestoreConfig.SHA256, "restore_config.sha256"); err != nil {
			return err
		}
		if m.RestoreConfig.SHA256 == nil {
			return errors.New("image manifest: restore_config.sha256 is required")
		}
		if m.RestoreConfig.Path == m.Root.Path || m.RestoreConfig.Path == m.Aux.Path ||
			(m.Root.StorageDescriptorPath != nil && m.RestoreConfig.Path == *m.Root.StorageDescriptorPath) ||
			(m.Root.RangeBackedManifestPath != nil && m.RestoreConfig.Path == *m.Root.RangeBackedManifestPath) {
			return errors.New("image manifest: restore config path must be distinct from root, aux, and root metadata paths")
		}
	}
	if m.Aux.Format != "normalized-chrp-nvram" {
		return fmt.Errorf("image manifest: unsupported aux.format %q", m.Aux.Format)
	}
	if err := validateOptionalSHA256(m.Aux.SHA256, "aux.sha256"); err != nil {
		return err
	}
	if err := validateOptionalSHA256(m.Aux.SourceSHA256, "aux.source_sha256"); err != nil {
		return err
	}
	if m.Aux.NormalizerVersion != nil && strings.TrimSpace(*m.Aux.NormalizerVersion) == "" {
		return errors.New("image manifest: aux.normalizer_version must be non-empty or null")
	}
	if m.Aux.HeaderRemovedBytes != nil && *m.Aux.HeaderRemovedBytes != 0 && *m.Aux.HeaderRemovedBytes != auxHeaderBytes {
		return fmt.Errorf("image manifest: aux.header_removed_bytes must be 0 or %d for the supported CHRP adapter", auxHeaderBytes)
	}
	if m.Aux.SHA256 != nil && (m.Aux.SourceSHA256 == nil || m.Aux.HeaderRemovedBytes == nil || m.Aux.NormalizerVersion == nil) {
		return errors.New("image manifest: normalized aux digest requires source digest, removed-byte count, and normalizer version")
	}
	if m.Machine.ECIDDecimal != nil {
		if err := ValidateECID(*m.Machine.ECIDDecimal); err != nil {
			return err
		}
	}
	seenBackends := make(map[string]struct{}, len(m.Machine.CompatibleBackendIDs))
	for _, backendID := range m.Machine.CompatibleBackendIDs {
		if !validIdentifier(backendID, maxImageIDBytes) {
			return fmt.Errorf("image manifest: invalid compatible backend ID %q", backendID)
		}
		if _, exists := seenBackends[backendID]; exists {
			return fmt.Errorf("image manifest: duplicate compatible backend ID %q", backendID)
		}
		seenBackends[backendID] = struct{}{}
	}
	if m.Bootstrap.CredentialRef != nil {
		if err := validateReference(*m.Bootstrap.CredentialRef, "bootstrap.credential_ref"); err != nil {
			return err
		}
	}
	if m.Bootstrap.HostKeyEnrollment != nil {
		if err := validateReference(*m.Bootstrap.HostKeyEnrollment, "bootstrap.host_key_enrollment"); err != nil {
			return err
		}
	}
	if m.Bootstrap.SSHEnabled != nil && *m.Bootstrap.SSHEnabled &&
		(m.Bootstrap.CredentialRef == nil || m.Bootstrap.HostKeyEnrollment == nil) {
		return errors.New("image manifest: enabled SSH requires credential and host-key references")
	}
	if strings.TrimSpace(m.Capabilities.NativeToolchain) == "" || strings.TrimSpace(m.Capabilities.GUISession) == "" {
		return errors.New("image manifest: capability states must be explicit")
	}
	if m.Lineage != nil {
		lineage := m.Lineage
		if lineage.Kind != "retained-run-snapshot-v1" || !validIdentifier(lineage.ParentImageID, maxImageIDBytes) ||
			lineage.ParentImageID == m.ImageID || !validRunIdentifier(lineage.RunID) {
			return errors.New("image manifest: lineage kind, parent image ID, or run ID is invalid")
		}
		for _, digest := range []string{
			lineage.ParentManifestSHA256, lineage.RunResultSHA256, lineage.BackendProfileSHA256,
			lineage.AuthRotationSHA256, lineage.RunRootDiskSHA256, lineage.RunAuxDiskSHA256,
		} {
			if !validSHA256(digest) {
				return errors.New("image manifest: lineage contains an invalid SHA-256 digest")
			}
		}
		if lineage.BackendFlushReportSHA256 != "" && !validSHA256(lineage.BackendFlushReportSHA256) {
			return errors.New("image manifest: lineage contains an invalid backend flush report SHA-256 digest")
		}
		if m.Status != "unverified" {
			return errors.New("image manifest: retained-run snapshots must remain unverified")
		}
	}
	if m.Qualification != nil {
		qualification := m.Qualification
		if m.Status != "qualified" {
			return errors.New("image manifest: qualification provenance is allowed only on a qualified baseline")
		}
		if m.Lineage != nil {
			return errors.New("image manifest: an unverified retained-run lineage cannot be sealed in place")
		}
		if qualification.Kind != "baseline-seal-v1" || !validIdentifier(qualification.ParentImageID, maxImageIDBytes) ||
			qualification.ParentImageID == m.ImageID || !validRunIdentifier(qualification.RunID) ||
			!validIdentifier(qualification.BackendID, maxImageIDBytes) {
			return errors.New("image manifest: qualification kind, parent, run, or backend identity is invalid")
		}
		for _, digest := range []string{
			qualification.ParentManifestSHA256, qualification.RunResultSHA256, qualification.BackendProfileSHA256,
			qualification.BackendFlushReportSHA256, qualification.GuestValidationSHA256,
			qualification.SupplierAuthenticationAuditSHA256, qualification.BootstrapIdentitySHA256,
			qualification.RootSHA256, qualification.AuxSHA256,
		} {
			if !validSHA256(digest) {
				return errors.New("image manifest: qualification contains an invalid SHA-256 digest")
			}
		}
		if qualification.RootSHA256 != stringValue(m.Root.SHA256) || qualification.AuxSHA256 != stringValue(m.Aux.SHA256) ||
			qualification.GuestOSVersion != m.Guest.Version || m.Guest.Build == nil || qualification.GuestOSBuild != *m.Guest.Build ||
			qualification.GuestArchitecture != m.Guest.Arch {
			return errors.New("image manifest: qualification guest identity or root/AUX digests do not match the sealed tuple")
		}
		backendFound := false
		for _, backendID := range m.Machine.CompatibleBackendIDs {
			if backendID == qualification.BackendID {
				backendFound = true
				break
			}
		}
		if !backendFound || !qualification.SupplierAuthenticationRemoved || !qualification.BootstrapIdentityRotated ||
			!qualification.RootAuxFlushConfirmed || !qualification.GuestInitiatedShutdown || qualification.QEMUExitCode != 0 {
			return errors.New("image manifest: qualification does not record all required baseline-seal outcomes")
		}
	}
	if m.Status == "qualified" {
		if m.Source.Digest == nil || m.Guest.Build == nil || m.Root.SHA256 == nil || m.Aux.SHA256 == nil ||
			m.Machine.ECIDDecimal == nil || len(m.Machine.CompatibleBackendIDs) == 0 ||
			m.Bootstrap.SSHEnabled == nil || !*m.Bootstrap.SSHEnabled || m.Bootstrap.CredentialRef == nil ||
			m.Bootstrap.HostKeyEnrollment == nil || m.Qualification == nil {
			return errors.New("image manifest: qualified status requires pinned source, complete tuple, bootstrap metadata, and baseline-seal provenance")
		}
	}
	if m.Status == "unverified" && m.Qualification != nil {
		return errors.New("image manifest: unverified images cannot carry baseline-seal qualification")
	}
	return nil
}

func validRunIdentifier(value string) bool {
	if value == "" || len(value) > 128 {
		return false
	}
	for index, char := range value {
		if (char >= 'a' && char <= 'z') || (char >= 'A' && char <= 'Z') ||
			(char >= '0' && char <= '9') || (index > 0 && (char == '.' || char == '_' || char == '-')) {
			continue
		}
		return false
	}
	return true
}

func stringValue(value *string) string {
	if value == nil {
		return ""
	}
	return *value
}

// ValidateECID accepts a lossless unsigned 64-bit decimal string.
func ValidateECID(ecid string) error {
	if ecid == "" || len(ecid) > 20 {
		return errors.New("image manifest: machine.ecid_decimal must be an unsigned 64-bit decimal string")
	}
	for _, digit := range ecid {
		if digit < '0' || digit > '9' {
			return errors.New("image manifest: machine.ecid_decimal must contain decimal digits only")
		}
	}
	if _, err := strconv.ParseUint(ecid, 10, 64); err != nil {
		return fmt.Errorf("image manifest: invalid machine.ecid_decimal: %w", err)
	}
	return nil
}

// VerifyFiles hashes the root and aux files beneath imageDir and compares them with the manifest.
// It does not establish guest bootability, backend qualification, or ECID provenance.
func VerifyFiles(ctx context.Context, imageDir string, manifest Manifest) (FileVerification, error) {
	if ctx == nil {
		return FileVerification{}, errors.New("image manifest: nil verification context")
	}
	if err := manifest.Validate(); err != nil {
		return FileVerification{}, err
	}
	if manifest.Root.SHA256 == nil || manifest.Aux.SHA256 == nil || manifest.Machine.ECIDDecimal == nil {
		return FileVerification{}, errors.New("image manifest: tuple verification requires root/aux digests and ECID")
	}
	root, err := os.OpenRoot(imageDir)
	if err != nil {
		return FileVerification{}, fmt.Errorf("image manifest: open tuple directory: %w", err)
	}
	defer root.Close()

	rootFile, rootInfo, err := openRegular(root, manifest.Root.Path, "root disk")
	if err != nil {
		return FileVerification{}, err
	}
	defer rootFile.Close()
	auxFile, auxInfo, err := openRegular(root, manifest.Aux.Path, "aux disk")
	if err != nil {
		return FileVerification{}, err
	}
	defer auxFile.Close()
	if os.SameFile(rootInfo, auxInfo) {
		return FileVerification{}, errors.New("image manifest: root and aux paths resolve to the same file")
	}
	var rootFormat string
	var rootVirtualBytes int64
	var rootHash string
	var rootBytes int64
	if manifest.Root.RangeBackedManifestPath != nil {
		rootFormat, rootVirtualBytes, err = inspectRootImage(rootFile, rootInfo.Size())
		if err == nil && rootFormat != "raw" {
			err = errors.New("range-backed root identity anchor must be a flat raw file")
		}
		if err != nil {
			return FileVerification{}, fmt.Errorf("image manifest: inspect range-backed root identity anchor: %w", err)
		}
		rootHash = *manifest.Root.SHA256
		rootBytes = rootInfo.Size()
	} else if manifest.Root.StorageDescriptorPath != nil {
		markerSize, markerErr := readStripedQCOW2Marker(rootFile, rootInfo.Size())
		if markerErr != nil {
			return FileVerification{}, fmt.Errorf("image manifest: validate striped root marker: %w", markerErr)
		}
		descriptorPath := filepath.Join(imageDir, filepath.FromSlash(*manifest.Root.StorageDescriptorPath))
		store, openErr := openStripedRoot(descriptorPath)
		if openErr != nil {
			return FileVerification{}, fmt.Errorf("image manifest: open striped root storage: %w", openErr)
		}
		rootFormat, rootVirtualBytes, err = inspectRootImageReaderAt(store, int64(store.Size()))
		if err == nil && rootFormat == "qcow2" && rootVirtualBytes != markerSize {
			err = errors.New("striped root marker virtual size does not match the QCOW2 header")
		}
		if err == nil {
			rootHash, rootBytes, err = hashReaderAt(ctx, store, int64(store.Size()))
		}
		cacheErr := store.DiscardReadCache()
		closeErr := errors.Join(cacheErr, store.Close())
		if err != nil {
			return FileVerification{}, errors.Join(fmt.Errorf("image manifest: inspect striped root: %w", err), closeErr)
		}
		if closeErr != nil {
			return FileVerification{}, fmt.Errorf("image manifest: close striped root storage: %w", closeErr)
		}
	} else {
		rootFormat, rootVirtualBytes, err = inspectRootImage(rootFile, rootInfo.Size())
		if err != nil {
			return FileVerification{}, fmt.Errorf("image manifest: inspect root disk format: %w", err)
		}
		rootHash, rootBytes, err = hashFile(ctx, rootFile)
		if err != nil {
			return FileVerification{}, fmt.Errorf("image manifest: hash root disk: %w", err)
		}
	}
	if rootFormat != manifest.Root.Format {
		return FileVerification{}, fmt.Errorf("image manifest: root.format %q does not match file format %q", manifest.Root.Format, rootFormat)
	}
	if !strings.EqualFold(rootHash, *manifest.Root.SHA256) {
		return FileVerification{}, errors.New("image manifest: root disk SHA-256 mismatch")
	}
	auxHash, auxBytes, err := hashFile(ctx, auxFile)
	if err != nil {
		return FileVerification{}, fmt.Errorf("image manifest: hash aux disk: %w", err)
	}
	if !strings.EqualFold(auxHash, *manifest.Aux.SHA256) {
		return FileVerification{}, errors.New("image manifest: aux disk SHA-256 mismatch")
	}
	if manifest.RestoreConfig != nil {
		configFile, _, err := openRegular(root, manifest.RestoreConfig.Path, "restore config bundle")
		if err != nil {
			return FileVerification{}, err
		}
		configHash, _, hashErr := hashFile(ctx, configFile)
		closeErr := configFile.Close()
		if hashErr != nil || closeErr != nil {
			return FileVerification{}, errors.Join(fmt.Errorf("image manifest: verify restore config bundle: %w", hashErr), closeErr)
		}
		if !strings.EqualFold(configHash, *manifest.RestoreConfig.SHA256) {
			return FileVerification{}, errors.New("image manifest: restore config bundle SHA-256 mismatch")
		}
	}
	if err := verifyRangeBackedManifest(ctx, root, imageDir, manifest.Root, rootVirtualBytes, true); err != nil {
		return FileVerification{}, err
	}
	return FileVerification{
		RootFormat: rootFormat, RootSHA256: rootHash, RootBytes: rootBytes, RootVirtualBytes: rootVirtualBytes,
		AuxSHA256: auxHash, AuxBytes: auxBytes,
	}, nil
}

// VerifyAuxAndRestoreConfig verifies the non-root files in an image tuple.
// It is used when a separately authenticated range map supplies the root disk,
// so a run can validate its active inputs without rereading the full source
// QCOW2 container.
func VerifyAuxAndRestoreConfig(ctx context.Context, imageDir string, manifest Manifest) (FileVerification, error) {
	if ctx == nil {
		return FileVerification{}, errors.New("image manifest: nil verification context")
	}
	if err := ctx.Err(); err != nil {
		return FileVerification{}, err
	}
	if err := manifest.Validate(); err != nil {
		return FileVerification{}, err
	}
	if manifest.Aux.SHA256 == nil {
		return FileVerification{}, errors.New("image manifest: tuple verification requires an aux digest")
	}
	root, err := os.OpenRoot(imageDir)
	if err != nil {
		return FileVerification{}, fmt.Errorf("image manifest: open tuple directory: %w", err)
	}
	defer root.Close()

	auxFile, auxInfo, err := openRegular(root, manifest.Aux.Path, "aux disk")
	if err != nil {
		return FileVerification{}, err
	}
	defer auxFile.Close()
	auxHash, auxBytes, err := hashFile(ctx, auxFile)
	if err != nil {
		return FileVerification{}, fmt.Errorf("image manifest: hash aux disk: %w", err)
	}
	if auxBytes != auxInfo.Size() || !strings.EqualFold(auxHash, *manifest.Aux.SHA256) {
		return FileVerification{}, errors.New("image manifest: aux disk SHA-256 mismatch")
	}
	if manifest.RestoreConfig != nil {
		configFile, _, err := openRegular(root, manifest.RestoreConfig.Path, "restore config bundle")
		if err != nil {
			return FileVerification{}, err
		}
		configHash, _, hashErr := hashFile(ctx, configFile)
		closeErr := configFile.Close()
		if hashErr != nil || closeErr != nil {
			return FileVerification{}, errors.Join(fmt.Errorf("image manifest: verify restore config bundle: %w", hashErr), closeErr)
		}
		if !strings.EqualFold(configHash, *manifest.RestoreConfig.SHA256) {
			return FileVerification{}, errors.New("image manifest: restore config bundle SHA-256 mismatch")
		}
	}
	if err := verifyRangeBackedManifest(ctx, root, imageDir, manifest.Root, 0, false); err != nil {
		return FileVerification{}, err
	}
	return FileVerification{AuxSHA256: auxHash, AuxBytes: auxBytes}, nil
}

func verifyRangeBackedManifest(ctx context.Context, root *os.Root, imageDir string, disk Root, expectedSize int64, verifyLocalExtents bool) error {
	if disk.RangeBackedManifestPath == nil {
		return nil
	}
	mapFile, _, err := openRegular(root, *disk.RangeBackedManifestPath, "range-backed source map")
	if err != nil {
		return err
	}
	mapHash, _, hashErr := hashFile(ctx, mapFile)
	closeErr := mapFile.Close()
	if hashErr != nil || closeErr != nil {
		return errors.Join(fmt.Errorf("image manifest: verify range-backed source map: %w", hashErr), closeErr)
	}
	if disk.RangeBackedManifestSHA256 == nil || !strings.EqualFold(mapHash, *disk.RangeBackedManifestSHA256) {
		return errors.New("image manifest: range-backed source map SHA-256 mismatch")
	}
	if disk.SHA256 == nil {
		return errors.New("image manifest: range-backed source map has no pinned root identity")
	}
	imageDirAbs, err := filepath.Abs(imageDir)
	if err != nil {
		return fmt.Errorf("image manifest: resolve range-backed tuple directory: %w", err)
	}
	parsed, err := rangebacked.InspectManifest(filepath.Join(imageDirAbs, filepath.FromSlash(*disk.RangeBackedManifestPath)), rangebacked.Options{LocalDir: imageDirAbs, CacheBytes: 64 << 20})
	if err != nil {
		return fmt.Errorf("image manifest: inspect pinned range-backed source map: %w", err)
	}
	if !strings.EqualFold(parsed.SourceRootSHA256, *disk.SHA256) {
		return errors.New("image manifest: range-backed source map root identity differs from the image manifest")
	}
	if expectedSize > 0 && parsed.SizeBytes != uint64(expectedSize) {
		return errors.New("image manifest: range-backed source map virtual size differs from the root disk")
	}
	if verifyLocalExtents {
		device, err := rangebacked.New(parsed, rangebacked.Options{LocalDir: imageDirAbs, CacheBytes: 64 << 20})
		if err != nil {
			return fmt.Errorf("image manifest: open local range-backed extents: %w", err)
		}
		_, verifyErr := device.VerifyLocalExtents(ctx)
		closeErr := device.Close()
		if verifyErr != nil || closeErr != nil {
			return errors.Join(fmt.Errorf("image manifest: verify local range-backed extents: %w", verifyErr), closeErr)
		}
	}
	return nil
}

func openRegular(root *os.Root, relativePath, label string) (*os.File, os.FileInfo, error) {
	name := filepath.FromSlash(relativePath)
	before, err := root.Lstat(name)
	if err != nil {
		return nil, nil, fmt.Errorf("image manifest: inspect %s: %w", label, err)
	}
	if before.Mode()&os.ModeSymlink != 0 || !before.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("image manifest: %s must be a regular non-symlink file", label)
	}
	file, err := root.Open(name)
	if err != nil {
		return nil, nil, fmt.Errorf("image manifest: open %s: %w", label, err)
	}
	after, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, nil, fmt.Errorf("image manifest: stat opened %s: %w", label, err)
	}
	if !after.Mode().IsRegular() || !os.SameFile(before, after) {
		_ = file.Close()
		return nil, nil, fmt.Errorf("image manifest: %s changed while opening or is not regular", label)
	}
	return file, after, nil
}

// CheckUsable requires a technically qualified image and an explicitly compatible backend ID.
// Call VerifyFiles separately when the tuple's current on-disk contents must also be checked.
func CheckUsable(manifest Manifest, backendID string) error {
	if err := manifest.Validate(); err != nil {
		return err
	}
	if manifest.Status != "qualified" {
		return errors.New("image manifest: image is not qualified")
	}
	for _, compatible := range manifest.Machine.CompatibleBackendIDs {
		if compatible == backendID {
			return nil
		}
	}
	return fmt.Errorf("image manifest: image is not qualified for backend %q", backendID)
}

// SameRestoredDiskIdentity reports whether two imported manifests identify the
// same root bytes, normalized AUX state, ECID, and guest build. It supports
// resuming retained first-boot state after adding restore metadata to a new
// immutable image tuple; an image ID or metadata-only change cannot silently
// redirect the resume to a different guest disk.
func SameRestoredDiskIdentity(left, right Manifest) bool {
	if left.Validate() != nil || right.Validate() != nil ||
		left.Guest.OS != right.Guest.OS || left.Guest.Version != right.Guest.Version ||
		left.Guest.Arch != right.Guest.Arch || stringValue(left.Guest.Build) != stringValue(right.Guest.Build) ||
		left.Root.Format != right.Root.Format || left.Root.SHA256 == nil || right.Root.SHA256 == nil ||
		left.Aux.SHA256 == nil || right.Aux.SHA256 == nil || left.Machine.ECIDDecimal == nil || right.Machine.ECIDDecimal == nil {
		return false
	}
	return strings.EqualFold(*left.Root.SHA256, *right.Root.SHA256) &&
		strings.EqualFold(*left.Aux.SHA256, *right.Aux.SHA256) && *left.Machine.ECIDDecimal == *right.Machine.ECIDDecimal
}

// SavePrivate creates an immutable mode-0600 manifest under a mode-0700 image directory.
func SavePrivate(rootDir string, manifest Manifest) (string, error) {
	if !filepath.IsAbs(rootDir) {
		return "", errors.New("image manifest: private store path must be absolute")
	}
	if err := manifest.Validate(); err != nil {
		return "", err
	}
	if err := os.MkdirAll(rootDir, 0o700); err != nil {
		return "", fmt.Errorf("image manifest: create private store: %w", err)
	}
	if err := requirePrivateDirectory(rootDir); err != nil {
		return "", err
	}
	imageDir := filepath.Join(rootDir, manifest.ImageID)
	if err := os.Mkdir(imageDir, 0o700); err != nil {
		return "", fmt.Errorf("image manifest: create immutable image directory: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = os.RemoveAll(imageDir)
		}
	}()
	data, err := manifest.Encode()
	if err != nil {
		return "", err
	}
	manifestPath := filepath.Join(imageDir, "manifest.json")
	file, err := os.OpenFile(manifestPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return "", fmt.Errorf("image manifest: create manifest: %w", err)
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		return "", fmt.Errorf("image manifest: write manifest: %w", err)
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return "", fmt.Errorf("image manifest: sync manifest: %w", err)
	}
	if err := file.Close(); err != nil {
		return "", fmt.Errorf("image manifest: close manifest: %w", err)
	}
	if err := syncDirectory(imageDir); err != nil {
		return "", fmt.Errorf("image manifest: sync image directory: %w", err)
	}
	if err := syncDirectory(rootDir); err != nil {
		return "", fmt.Errorf("image manifest: sync private store: %w", err)
	}
	committed = true
	return manifestPath, nil
}

// LoadPrivate opens and validates an immutable manifest from its private image directory.
func LoadPrivate(rootDir, imageID string) (Manifest, error) {
	if !filepath.IsAbs(rootDir) || !validIdentifier(imageID, maxImageIDBytes) {
		return Manifest{}, errors.New("image manifest: invalid private store or image ID")
	}
	if err := requirePrivateDirectory(rootDir); err != nil {
		return Manifest{}, err
	}
	imageDir := filepath.Join(rootDir, imageID)
	if err := requirePrivateDirectory(imageDir); err != nil {
		return Manifest{}, err
	}
	manifestPath := filepath.Join(imageDir, "manifest.json")
	info, err := os.Lstat(manifestPath)
	if err != nil {
		return Manifest{}, fmt.Errorf("image manifest: inspect manifest: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 || info.Size() > maxManifestBytes {
		return Manifest{}, errors.New("image manifest: manifest must be a private regular file within the size limit")
	}
	file, err := os.Open(manifestPath)
	if err != nil {
		return Manifest{}, fmt.Errorf("image manifest: open manifest: %w", err)
	}
	defer file.Close()
	openedInfo, err := file.Stat()
	if err != nil {
		return Manifest{}, fmt.Errorf("image manifest: stat opened manifest: %w", err)
	}
	if !os.SameFile(info, openedInfo) || !openedInfo.Mode().IsRegular() || openedInfo.Mode().Perm()&0o077 != 0 {
		return Manifest{}, errors.New("image manifest: manifest changed while opening or is not private")
	}
	data, err := io.ReadAll(io.LimitReader(file, maxManifestBytes+1))
	if err != nil {
		return Manifest{}, fmt.Errorf("image manifest: read manifest: %w", err)
	}
	manifest, err := Decode(data)
	if err != nil {
		return Manifest{}, err
	}
	if manifest.ImageID != imageID {
		return Manifest{}, errors.New("image manifest: directory image ID does not match manifest")
	}
	return manifest, nil
}

func (m *Manifest) UnmarshalJSON(data []byte) error {
	type wire Manifest
	var value wire
	if err := requireObjectValues(data, "source", "guest", "root", "aux", "machine", "bootstrap", "capabilities"); err != nil {
		return err
	}
	if err := decodeStrictObjectOptional(data, &value,
		[]string{"schema_version", "image_id", "status", "source", "guest", "root", "aux", "machine", "bootstrap", "capabilities"}, []string{"lineage", "qualification", "restore_config"}); err != nil {
		return err
	}
	*m = Manifest(value)
	return nil
}

func (l *Lineage) UnmarshalJSON(data []byte) error {
	type wire Lineage
	var value wire
	if err := decodeStrictObjectOptional(data, &value,
		[]string{"kind", "parent_image_id", "parent_manifest_sha256", "run_id", "run_result_sha256",
			"backend_profile_sha256", "auth_rotation_sha256", "run_root_disk_sha256", "run_aux_disk_sha256"},
		[]string{"backend_flush_report_sha256"}); err != nil {
		return err
	}
	*l = Lineage(value)
	return nil
}

func (q *Qualification) UnmarshalJSON(data []byte) error {
	type wire Qualification
	var value wire
	if err := decodeStrictObject(data, &value,
		"kind", "parent_image_id", "parent_manifest_sha256", "run_id", "run_result_sha256", "backend_id",
		"backend_profile_sha256", "backend_flush_report_sha256", "guest_validation_sha256",
		"supplier_authentication_audit_sha256", "bootstrap_identity_sha256", "root_sha256", "aux_sha256",
		"guest_os_version", "guest_os_build", "guest_architecture", "supplier_authentication_removed",
		"bootstrap_identity_rotated", "root_aux_flush_confirmed", "guest_initiated_shutdown", "qemu_exit_code"); err != nil {
		return err
	}
	*q = Qualification(value)
	return nil
}

func (s *Source) UnmarshalJSON(data []byte) error {
	type wire Source
	var value wire
	if err := decodeStrictObject(data, &value, "uri", "digest", "usage_review_ref"); err != nil {
		return err
	}
	*s = Source(value)
	return nil
}

func (g *Guest) UnmarshalJSON(data []byte) error {
	type wire Guest
	var value wire
	if err := decodeStrictObject(data, &value, "os", "version", "build", "arch"); err != nil {
		return err
	}
	*g = Guest(value)
	return nil
}

func (r *Root) UnmarshalJSON(data []byte) error {
	type wire Root
	var value wire
	if err := decodeStrictObjectOptional(data, &value, []string{"path", "format", "sha256"},
		[]string{"storage_descriptor_path", "range_backed_manifest_path", "range_backed_manifest_sha256"}); err != nil {
		return err
	}
	*r = Root(value)
	return nil
}

func (a *Artifact) UnmarshalJSON(data []byte) error {
	type wire Artifact
	var value wire
	if err := decodeStrictObject(data, &value, "path", "format", "sha256"); err != nil {
		return err
	}
	*a = Artifact(value)
	return nil
}

func (a *Aux) UnmarshalJSON(data []byte) error {
	type wire Aux
	var value wire
	if err := decodeStrictObject(data, &value, "path", "format", "sha256", "source_sha256", "header_removed_bytes", "normalizer_version"); err != nil {
		return err
	}
	*a = Aux(value)
	return nil
}

func (m *Machine) UnmarshalJSON(data []byte) error {
	type wire Machine
	var value wire
	if err := decodeStrictObject(data, &value, "ecid_decimal", "compatible_backend_ids"); err != nil {
		return err
	}
	if err := requireArrayValues(data, "compatible_backend_ids"); err != nil {
		return err
	}
	*m = Machine(value)
	return nil
}

func (b *Bootstrap) UnmarshalJSON(data []byte) error {
	type wire Bootstrap
	var value wire
	if err := decodeStrictObject(data, &value, "ssh_enabled", "credential_ref", "host_key_enrollment"); err != nil {
		return err
	}
	*b = Bootstrap(value)
	return nil
}

func (c *Capabilities) UnmarshalJSON(data []byte) error {
	type wire Capabilities
	var value wire
	if err := decodeStrictObject(data, &value, "native_toolchain", "gui_session"); err != nil {
		return err
	}
	*c = Capabilities(value)
	return nil
}

func decodeStrictObject(data []byte, dst any, required ...string) error {
	return decodeStrictObjectOptional(data, dst, required, nil)
}

func decodeStrictObjectOptional(data []byte, dst any, required, optional []string) error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return err
	}
	if fields == nil {
		return errors.New("expected JSON object")
	}
	for _, field := range required {
		if _, ok := fields[field]; !ok {
			return fmt.Errorf("missing required field %q", field)
		}
	}
	allowed := make(map[string]struct{}, len(required)+len(optional))
	for _, field := range required {
		allowed[field] = struct{}{}
	}
	for _, field := range optional {
		allowed[field] = struct{}{}
	}
	for field := range fields {
		if _, ok := allowed[field]; !ok {
			return fmt.Errorf("unknown field %q", field)
		}
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(dst); err != nil {
		return err
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("trailing JSON value")
		}
		return fmt.Errorf("trailing JSON data: %w", err)
	}
	return nil
}

func requireObjectValues(data []byte, names ...string) error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return err
	}
	for _, name := range names {
		if bytes.Equal(bytes.TrimSpace(fields[name]), []byte("null")) {
			return fmt.Errorf("field %q must be a JSON object, not null", name)
		}
	}
	return nil
}

func requireArrayValues(data []byte, names ...string) error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return err
	}
	for _, name := range names {
		value := bytes.TrimSpace(fields[name])
		if len(value) == 0 || value[0] != '[' {
			return fmt.Errorf("field %q must be a JSON array", name)
		}
	}
	return nil
}

func rejectDuplicateKeys(data []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	var value func() error
	value = func() error {
		token, err := decoder.Token()
		if err != nil {
			return err
		}
		delim, isDelim := token.(json.Delim)
		if !isDelim {
			return nil
		}
		switch delim {
		case '{':
			seen := make(map[string]struct{})
			for decoder.More() {
				keyToken, err := decoder.Token()
				if err != nil {
					return err
				}
				key, ok := keyToken.(string)
				if !ok {
					return errors.New("invalid JSON object key")
				}
				if _, exists := seen[key]; exists {
					return fmt.Errorf("duplicate object key %q", key)
				}
				seen[key] = struct{}{}
				if err := value(); err != nil {
					return err
				}
			}
			closing, err := decoder.Token()
			if err != nil || closing != json.Delim('}') {
				return errors.New("invalid JSON object")
			}
		case '[':
			for decoder.More() {
				if err := value(); err != nil {
					return err
				}
			}
			closing, err := decoder.Token()
			if err != nil || closing != json.Delim(']') {
				return errors.New("invalid JSON array")
			}
		default:
			return fmt.Errorf("unexpected JSON delimiter %q", delim)
		}
		return nil
	}
	if err := value(); err != nil {
		return err
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("trailing JSON value")
		}
		return fmt.Errorf("trailing JSON data: %w", err)
	}
	return nil
}

func validateRelativePath(value, field string) error {
	if value == "" || strings.Contains(value, "\\") || path.IsAbs(value) || path.Clean(value) != value {
		return fmt.Errorf("image manifest: %s must be a normalized relative path", field)
	}
	for _, part := range strings.Split(value, "/") {
		if part == "" || part == "." || part == ".." {
			return fmt.Errorf("image manifest: %s contains an unsafe path component", field)
		}
	}
	return nil
}

func validIdentifier(value string, limit int) bool {
	if value == "" || len(value) > limit || value == "." || value == ".." {
		return false
	}
	for _, char := range value {
		if (char >= 'a' && char <= 'z') || (char >= 'A' && char <= 'Z') ||
			(char >= '0' && char <= '9') || char == '-' || char == '_' || char == '.' {
			continue
		}
		return false
	}
	return true
}

func validateReference(value, field string) error {
	if value == "" || len(value) > 2048 || strings.ContainsAny(value, "\x00\r\n") {
		return fmt.Errorf("image manifest: %s must be a non-empty bounded reference", field)
	}
	return nil
}

func validateOptionalSHA256(value *string, field string) error {
	if value != nil && !validSHA256(*value) {
		return fmt.Errorf("image manifest: %s must contain 64 hexadecimal characters or null", field)
	}
	return nil
}

func validSHA256(value string) bool {
	if len(value) != sha256.Size*2 {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func hashFile(ctx context.Context, file *os.File) (string, int64, error) {
	hash := sha256.New()
	buf := make([]byte, 1<<20)
	var total int64
	for {
		if err := ctx.Err(); err != nil {
			return "", total, err
		}
		n, err := file.Read(buf)
		if n > 0 {
			written, writeErr := hash.Write(buf[:n])
			if writeErr != nil {
				return "", total, writeErr
			}
			if written != n {
				return "", total, io.ErrShortWrite
			}
			total += int64(n)
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return "", total, err
		}
		if n == 0 {
			return "", total, io.ErrNoProgress
		}
	}
	return hex.EncodeToString(hash.Sum(nil)), total, nil
}

const rootHashReadCacheDiscardBytes = 64 << 20

type readCacheDiscarder interface {
	DiscardReadCache() error
}

func hashReaderAt(ctx context.Context, reader io.ReaderAt, size int64) (string, int64, error) {
	if ctx == nil || reader == nil || size <= 0 {
		return "", 0, errors.New("image manifest: invalid bounded reader for hashing")
	}
	hash := sha256.New()
	buffer := make([]byte, 8<<20)
	discarder, canDiscardReadCache := reader.(readCacheDiscarder)
	var count int64
	nextDiscard := int64(rootHashReadCacheDiscardBytes)
	for count < size {
		if err := ctx.Err(); err != nil {
			return "", count, err
		}
		chunkBytes := int64(len(buffer))
		if remaining := size - count; remaining < chunkBytes {
			chunkBytes = remaining
		}
		n, readErr := reader.ReadAt(buffer[:int(chunkBytes)], count)
		if n > 0 {
			written, writeErr := hash.Write(buffer[:n])
			if writeErr != nil {
				return "", count, writeErr
			}
			if written != n {
				return "", count, io.ErrShortWrite
			}
			count += int64(n)
		}
		if n != int(chunkBytes) {
			if readErr == nil {
				readErr = io.ErrUnexpectedEOF
			}
			return "", count, readErr
		}
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return "", count, readErr
		}
		if canDiscardReadCache && count < size && count >= nextDiscard {
			if err := discarder.DiscardReadCache(); err != nil {
				return "", count, fmt.Errorf("image manifest: discard root read cache: %w", err)
			}
			if size-count > int64(rootHashReadCacheDiscardBytes) {
				nextDiscard = count + int64(rootHashReadCacheDiscardBytes)
			} else {
				nextDiscard = size
			}
		}
	}
	if count != size {
		return "", count, fmt.Errorf("image manifest: read %d root bytes, expected %d", count, size)
	}
	return hex.EncodeToString(hash.Sum(nil)), count, nil
}

const stripedQCOW2Marker = "MACEMU-STRIPED-QCOW2\n"

func readStripedQCOW2Marker(file *os.File, fileBytes int64) (int64, error) {
	if file == nil || fileBytes <= int64(len(stripedQCOW2Marker)) || fileBytes > 128 {
		return 0, errors.New("marker size is invalid")
	}
	data := make([]byte, fileBytes)
	if n, err := file.ReadAt(data, 0); err != nil && !errors.Is(err, io.EOF) || n != len(data) {
		return 0, errors.New("marker could not be read completely")
	}
	if !bytes.HasPrefix(data, []byte(stripedQCOW2Marker)) || data[len(data)-1] != '\n' {
		return 0, errors.New("marker header or terminator is invalid")
	}
	value := string(data[len(stripedQCOW2Marker) : len(data)-1])
	if value == "" || strings.TrimSpace(value) != value {
		return 0, errors.New("marker virtual size is invalid")
	}
	for _, digit := range value {
		if digit < '0' || digit > '9' {
			return 0, errors.New("marker virtual size is invalid")
		}
	}
	size, err := strconv.ParseUint(value, 10, 64)
	if err != nil || size == 0 || size%4096 != 0 || size > uint64(maxRestoreRootBytes) {
		return 0, errors.New("marker virtual size is out of range")
	}
	return int64(size), nil
}

func openStripedRoot(descriptorPath string) (*stripenbd.Store, error) {
	if !filepath.IsAbs(descriptorPath) || filepath.Clean(descriptorPath) != descriptorPath {
		return nil, errors.New("striped root descriptor path must be absolute and clean")
	}
	return stripenbd.OpenDescriptor(descriptorPath)
}

func requirePrivateDirectory(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("image manifest: inspect private directory %s: %w", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() || info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("image manifest: directory must be private and not a symlink: %s", path)
	}
	return nil
}

func syncDirectory(path string) error {
	directory, err := os.Open(path)
	if err != nil {
		return err
	}
	defer directory.Close()
	return directory.Sync()
}
