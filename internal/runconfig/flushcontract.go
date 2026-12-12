package runconfig

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const (
	maxFlushEvidenceBytes = 32 << 10
	flushProbeBoundary    = "Linux guest poweroff and QEMU flush-error status only; no macOS guest, root/aux tuple, or T24/M2 acceptance"
	flushProbeKernelSHA   = "1fd263aa52f56210dc314f4d128a31734faffd68bc9674b8b10f742488f42f83"
	flushProbeInitrdSHA   = "3a15c5b9bdef86b3a4762d7988e61be9c78da4503a67f2c4ab56838742ee6470"
)

// QEMUFlushContract binds the exact probe report to the QEMU digest in a
// backend profile. It records Linux synthetic-guest behavior only.
type QEMUFlushContract struct {
	ReportSHA256 string `json:"report_sha256"`
	ReportJSON   string `json:"report_json"`
}

type qemuFlushProbeReport struct {
	SchemaVersion         int                      `json:"schema_version"`
	QEMUSHA256            string                   `json:"qemu_sha256"`
	GuestKernelSHA256     string                   `json:"guest_kernel_sha256"`
	GuestInitramfsSHA256  string                   `json:"guest_initramfs_sha256"`
	TestInitramfsSHA256   string                   `json:"test_initramfs_sha256"`
	Guest                 string                   `json:"guest"`
	Cases                 map[string]qemuFlushCase `json:"cases"`
	QualificationBoundary string                   `json:"qualification_boundary"`
	PinnedKernelSHA256    string                   `json:"pinned_kernel_sha256"`
	PinnedInitramfsSHA256 string                   `json:"pinned_initramfs_sha256"`
	Outcome               string                   `json:"outcome"`
}

type qemuFlushCase struct {
	FlushErrorInjected      bool              `json:"flush_error_injected"`
	ExpectedExitCode        int               `json:"expected_exit_code"`
	QEMUExitCode            int               `json:"qemu_exit_code"`
	QMPShutdownEvent        qemuShutdownEvent `json:"qmp_shutdown_event"`
	GuestPoweroffMarker     bool              `json:"guest_poweroff_marker_observed"`
	TestBlockWritePersisted bool              `json:"test_block_write_persisted"`
	SerialTail              string            `json:"serial_tail"`
	QEMUStderrTail          string            `json:"qemu_stderr_tail"`
}

type qemuShutdownEvent struct {
	Event string `json:"event"`
	Data  struct {
		Guest  bool   `json:"guest"`
		Reason string `json:"reason"`
	} `json:"data"`
	Timestamp struct {
		Seconds      int64 `json:"seconds"`
		Microseconds int64 `json:"microseconds"`
	} `json:"timestamp"`
}

// ReadQEMUFlushContract ingests a bounded probe report, validates its complete
// schema and outcomes, and pins the report bytes into the backend profile.
func ReadQEMUFlushContract(filename, qemuSHA256 string) (QEMUFlushContract, error) {
	if filename == "" || !filepath.IsAbs(filename) {
		return QEMUFlushContract{}, errors.New("evidence path must be absolute")
	}
	before, err := os.Lstat(filename)
	if err != nil {
		return QEMUFlushContract{}, fmt.Errorf("inspect report: %w", err)
	}
	if before.Mode()&os.ModeSymlink != 0 || !before.Mode().IsRegular() || before.Size() <= 0 || before.Size() > maxFlushEvidenceBytes {
		return QEMUFlushContract{}, errors.New("report must be a non-empty regular non-symlink file at most 32 KiB")
	}
	file, err := os.Open(filename)
	if err != nil {
		return QEMUFlushContract{}, fmt.Errorf("open report: %w", err)
	}
	defer file.Close()
	after, err := file.Stat()
	if err != nil {
		return QEMUFlushContract{}, fmt.Errorf("stat report: %w", err)
	}
	if !os.SameFile(before, after) || !after.Mode().IsRegular() {
		return QEMUFlushContract{}, errors.New("report changed while opening or is not a regular file")
	}
	data, err := io.ReadAll(io.LimitReader(file, maxFlushEvidenceBytes+1))
	if err != nil {
		return QEMUFlushContract{}, fmt.Errorf("read report: %w", err)
	}
	if len(data) == 0 || len(data) > maxFlushEvidenceBytes {
		return QEMUFlushContract{}, errors.New("report must be non-empty and at most 32 KiB")
	}
	report, err := decodeQEMUFlushReport(data)
	if err != nil {
		return QEMUFlushContract{}, err
	}
	if err := validateQEMUFlushReport(report, qemuSHA256); err != nil {
		return QEMUFlushContract{}, err
	}
	digest := sha256.Sum256(data)
	return QEMUFlushContract{ReportSHA256: hex.EncodeToString(digest[:]), ReportJSON: string(data)}, nil
}

// VerifyQEMUFlushContract rechecks the embedded report each time a backend
// profile is loaded or used, and ensures it applies to the selected QEMU.
func VerifyQEMUFlushContract(contract QEMUFlushContract, qemuSHA256 string) error {
	if !validSHA256(contract.ReportSHA256) || len(contract.ReportJSON) == 0 || len(contract.ReportJSON) > maxFlushEvidenceBytes {
		return errors.New("report digest and bounded report JSON are required")
	}
	digest := sha256.Sum256([]byte(contract.ReportJSON))
	if !strings.EqualFold(hex.EncodeToString(digest[:]), contract.ReportSHA256) {
		return errors.New("report SHA-256 does not match embedded report")
	}
	report, err := decodeQEMUFlushReport([]byte(contract.ReportJSON))
	if err != nil {
		return err
	}
	return validateQEMUFlushReport(report, qemuSHA256)
}

func decodeQEMUFlushReport(data []byte) (qemuFlushProbeReport, error) {
	if err := rejectDuplicateJSONKeys(data); err != nil {
		return qemuFlushProbeReport{}, fmt.Errorf("invalid report JSON: %w", err)
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var report qemuFlushProbeReport
	if err := decoder.Decode(&report); err != nil {
		return qemuFlushProbeReport{}, fmt.Errorf("decode report: %w", err)
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return qemuFlushProbeReport{}, errors.New("report contains trailing JSON data")
	}
	return report, nil
}

func validateQEMUFlushReport(report qemuFlushProbeReport, qemuSHA256 string) error {
	if report.SchemaVersion != 1 || report.Outcome != "passed" || report.Guest != "Alpine Linux ARM64 test initramfs" || report.QualificationBoundary != flushProbeBoundary {
		return errors.New("report does not match the supported Linux guest poweroff probe schema or boundary")
	}
	if !validSHA256(qemuSHA256) || !strings.EqualFold(report.QEMUSHA256, qemuSHA256) {
		return errors.New("report QEMU digest does not match the backend executable")
	}
	if report.GuestKernelSHA256 != flushProbeKernelSHA || report.PinnedKernelSHA256 != flushProbeKernelSHA ||
		report.GuestInitramfsSHA256 != flushProbeInitrdSHA || report.PinnedInitramfsSHA256 != flushProbeInitrdSHA ||
		!validSHA256(report.TestInitramfsSHA256) {
		return errors.New("report guest input digests do not match the pinned probe assets")
	}
	if len(report.Cases) != 2 {
		return errors.New("report must contain exactly normal_flush and injected_flush_error cases")
	}
	if err := validateFlushCase(report.Cases["normal_flush"], false, 0); err != nil {
		return fmt.Errorf("normal flush case: %w", err)
	}
	if err := validateFlushCase(report.Cases["injected_flush_error"], true, 1); err != nil {
		return fmt.Errorf("injected flush error case: %w", err)
	}
	return nil
}

func validateFlushCase(result qemuFlushCase, inject bool, exitCode int) error {
	if result.FlushErrorInjected != inject || result.ExpectedExitCode != exitCode || result.QEMUExitCode != exitCode ||
		!result.GuestPoweroffMarker || !result.TestBlockWritePersisted || result.QMPShutdownEvent.Event != "SHUTDOWN" ||
		!result.QMPShutdownEvent.Data.Guest || result.QMPShutdownEvent.Data.Reason != "guest-shutdown" ||
		result.QMPShutdownEvent.Timestamp.Seconds <= 0 || result.QMPShutdownEvent.Timestamp.Microseconds < 0 ||
		result.QMPShutdownEvent.Timestamp.Microseconds >= 1_000_000 || !strings.Contains(result.SerialTail, "MACEMU_GUEST_POWEROFF_TEST") {
		return errors.New("guest shutdown, marker, persisted block write, or expected QEMU exit was not observed")
	}
	if inject {
		if !strings.Contains(result.QEMUStderrTail, "VM shutdown failed with error -5") {
			return errors.New("injected flush failure diagnostic is missing")
		}
	} else if result.QEMUStderrTail != "" {
		return errors.New("normal flush case unexpectedly reported a QEMU error")
	}
	return nil
}
