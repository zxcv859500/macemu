package supervisor

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/zxcv859500/macemu/internal/job"
)

const finalRunSchemaVersion = 1
const maxFinalRunResultBytes = 4 << 20

// RunHostEvidence describes host limits measured by the supervisor process.
// Unreadable or unlimited cgroup limits remain null and are explained in
// ResourceObservations instead of being guessed.
type RunHostEvidence struct {
	Arch                 string            `json:"arch"`
	CPUQuota             *float64          `json:"cpu_quota"`
	EffectiveCPUCount    int               `json:"effective_cpu_count"`
	MemoryLimitBytes     *uint64           `json:"memory_limit_bytes"`
	ResourceObservations map[string]string `json:"resource_observations"`
}

// RunGuestIdentity uses explicit nulls when the guest identity was not reached.
type RunGuestIdentity struct {
	OSVersion          *string `json:"os_version"`
	OSBuild            *string `json:"os_build"`
	Arch               *string `json:"arch"`
	BootIdentity       *string `json:"boot_identity"`
	SSHHost            *string `json:"ssh_host"`
	SSHPort            *int    `json:"ssh_port"`
	SSHAuthenticated   *bool   `json:"ssh_authenticated"`
	FileIOVerified     *bool   `json:"file_io_verified"`
	IdentityFileSHA256 *string `json:"identity_file_sha256"`
	KnownHostsSHA256   *string `json:"known_hosts_sha256"`
}

// RunCleanupEvidence records shutdown and cleanup observations available to the
// finalizer. Unknown evidence is represented by null pointers.
type RunCleanupEvidence struct {
	ShutdownMode           *string     `json:"shutdown_mode"`
	StopResult             *StopResult `json:"stop_result"`
	QEMUProcessExited      *bool       `json:"qemu_process_exited"`
	QEMUExitCode           *int        `json:"qemu_exit_code"`
	GuestShutdown          *bool       `json:"guest_shutdown"`
	ProcessCleanupVerified *bool       `json:"process_cleanup_verified"`
	PortCleanupVerified    *bool       `json:"port_cleanup_verified"`
	BaseIntegrityVerified  *bool       `json:"base_integrity_verified"`
	RunDisksRetained       bool        `json:"run_disks_retained"`
	EACSOverlayRetained    bool        `json:"eacs_overlay_retained,omitempty"`
	Errors                 []string    `json:"errors"`
}

// RunArtifactEvidence includes declarations even when collection was not reached.
type RunArtifactEvidence struct {
	Path       string  `json:"path"`
	Required   bool    `json:"required"`
	Status     string  `json:"status"`
	ReasonCode *string `json:"reason_code"`
	SizeBytes  *int64  `json:"size_bytes"`
	SHA256     *string `json:"sha256"`
}

// RunResultEvidence is supplied by run orchestration as qualification and job
// adapters become available. Unset fields remain explicit nulls in result.json.
type RunResultEvidence struct {
	BackendManifestSHA256 *string
	ImageManifestSHA256   *string
	RuntimeSHA256         *string
	ProfileSHA256         *string
	Guest                 RunGuestIdentity
	PhaseDeadlinesUTC     map[string]string
	PhaseTimeoutsMS       map[string]int64
	Capabilities          map[string]string
	JobResult             *job.JobResultDocument
	NativeReadiness       *NativeReadinessEvidence
	Cleanup               RunCleanupEvidence
	EvidenceLevel         string
	PrimaryReasonCode     string
	TransportError        *bool
	InfrastructureError   *string
	TimeoutPhase          *string
	CancellationPhase     *string
	UncertaintyReason     *string
	Limitations           []string
}

// FinalRunResult is the versioned SPEC run-level result. Version and
// completed_at remain as compatibility fields for early journal readers.
type FinalRunResult struct {
	Version               int                      `json:"version"`
	SchemaVersion         int                      `json:"schema_version"`
	RunID                 string                   `json:"run_id"`
	JobID                 *string                  `json:"job_id"`
	RequestID             *string                  `json:"request_id"`
	JobSpecDigest         *string                  `json:"job_spec_digest"`
	StartedAtUTC          time.Time                `json:"started_at_utc"`
	CompletedAtUTC        time.Time                `json:"completed_at_utc"`
	CompletedAt           time.Time                `json:"completed_at"`
	ElapsedNanos          int64                    `json:"elapsed_nanos"`
	PhaseDeadlinesUTC     map[string]string        `json:"phase_deadlines_utc"`
	PhaseTimeoutsMS       map[string]int64         `json:"phase_timeouts_ms"`
	BackendManifestSHA256 *string                  `json:"backend_manifest_sha256"`
	ImageManifestSHA256   *string                  `json:"image_manifest_sha256"`
	RuntimeSHA256         *string                  `json:"runtime_sha256"`
	Profile               *job.Profile             `json:"profile"`
	ProfileSHA256         *string                  `json:"profile_sha256"`
	SourceArchiveSHA256   *string                  `json:"source_archive_sha256"`
	Host                  RunHostEvidence          `json:"host"`
	Guest                 RunGuestIdentity         `json:"guest"`
	Outcome               RunOutcome               `json:"outcome"`
	ReasonCode            string                   `json:"reason_code"`
	PrimaryReasonCode     string                   `json:"primary_reason_code"`
	TerminationReason     string                   `json:"termination_reason"`
	EvidenceLevel         string                   `json:"evidence_level"`
	GuestJobOutcome       *job.GuestJobOutcome     `json:"guest_job_outcome"`
	GuestExitCode         *int                     `json:"guest_exit_code"`
	TerminationSignal     *string                  `json:"termination_signal"`
	TransportError        *bool                    `json:"transport_error"`
	InfrastructureError   *string                  `json:"infrastructure_error"`
	TimeoutPhase          *string                  `json:"timeout_phase"`
	CancellationPhase     *string                  `json:"cancellation_phase"`
	UncertaintyReason     *string                  `json:"uncertainty_reason"`
	Capabilities          map[string]string        `json:"capabilities"`
	Commands              []job.JobCommandResult   `json:"commands"`
	Assertions            []job.JobAssertionResult `json:"assertions"`
	ExpectedArtifacts     []job.Artifact           `json:"expected_artifacts"`
	Artifacts             []RunArtifactEvidence    `json:"artifacts"`
	Collection            *job.CollectionResult    `json:"collection"`
	Cleanup               RunCleanupEvidence       `json:"cleanup"`
	JobResult             *job.JobResultDocument   `json:"job_result"`
	NativeReadiness       *NativeReadinessEvidence `json:"native_readiness"`
	Limitations           []string                 `json:"limitations"`
}

func buildFinalRunResult(runID string, startedAt, completedAt time.Time, elapsed time.Duration, outcome RunOutcome, reason string, state LifecycleState, evidence RunResultEvidence) (FinalRunResult, error) {
	if !validEvidenceLevel(evidence.EvidenceLevel) && evidence.EvidenceLevel != "" {
		return FinalRunResult{}, errors.New("journal: result evidence level is invalid")
	}
	if elapsed < 0 || startedAt.IsZero() || completedAt.IsZero() || completedAt.Before(startedAt) {
		return FinalRunResult{}, errors.New("journal: final result timing is invalid")
	}
	if err := validateRunResultEvidence(evidence); err != nil {
		return FinalRunResult{}, err
	}
	if outcome == OutcomePassed {
		if err := validatePassedRunEvidence(evidence); err != nil {
			return FinalRunResult{}, err
		}
	}

	capabilities := map[string]string{"native_toolchain": "unknown", "gui_session": "unknown", "guest_boot": "unknown"}
	for name, status := range evidence.Capabilities {
		capabilities[name] = status
	}
	phaseTimeouts := cloneTimeouts(evidence.PhaseTimeoutsMS)
	host := measureRunHost()
	limitations := append([]string{}, evidence.Limitations...)
	if evidence.Guest.OSVersion == nil || evidence.Guest.OSBuild == nil || evidence.Guest.Arch == nil || evidence.Guest.BootIdentity == nil {
		limitations = appendUniqueString(limitations, "Guest OS identity and boot identity were not fully recorded.")
	}
	if evidence.BackendManifestSHA256 == nil || evidence.ImageManifestSHA256 == nil || evidence.RuntimeSHA256 == nil {
		limitations = appendUniqueString(limitations, "Backend, image, or runtime manifest digest was not supplied to the run journal.")
	}
	if evidence.JobResult == nil {
		limitations = appendUniqueString(limitations, "No job command, assertion, or artifact result was recorded.")
	}
	if evidence.Cleanup.StopResult == nil || evidence.Cleanup.QEMUProcessExited == nil || evidence.Cleanup.QEMUExitCode == nil ||
		evidence.Cleanup.GuestShutdown == nil || evidence.Cleanup.ProcessCleanupVerified == nil || evidence.Cleanup.PortCleanupVerified == nil {
		limitations = appendUniqueString(limitations, "Structured QEMU shutdown and process/socket cleanup evidence was incomplete.")
	}
	if evidence.Cleanup.BaseIntegrityVerified == nil {
		limitations = appendUniqueString(limitations, "Post-run immutable base-image hash verification was not recorded.")
	}
	if len(evidence.PhaseDeadlinesUTC) == 0 || len(evidence.PhaseTimeoutsMS) == 0 {
		limitations = appendUniqueString(limitations, "One or more phase deadlines or timeout settings were not supplied to the run journal.")
	}
	if host.ResourceObservations["cpu_quota"] == "unknown" || host.ResourceObservations["cpu_quota"] == "unreadable" {
		limitations = appendUniqueString(limitations, "The host CPU quota could not be measured.")
	}
	if host.ResourceObservations["memory_limit"] == "unknown" || host.ResourceObservations["memory_limit"] == "unreadable" {
		limitations = appendUniqueString(limitations, "The host memory limit could not be measured.")
	}

	jobID, requestID, specDigest := (*string)(nil), (*string)(nil), (*string)(nil)
	var profile *job.Profile
	var sourceDigest *string
	var guestJobOutcome *job.GuestJobOutcome
	var guestExitCode *int
	var terminationSignal *string
	var transportError = cloneBool(evidence.TransportError)
	commands := []job.JobCommandResult{}
	assertions := []job.JobAssertionResult{}
	expectedArtifacts := []job.Artifact{}
	artifacts := []RunArtifactEvidence{}
	var collection *job.CollectionResult
	if evidence.JobResult != nil {
		result := evidence.JobResult
		jobID, requestID, specDigest = stringPointer(result.JobID), stringPointer(result.RequestID), stringPointer(result.JobSpecDigest)
		profileCopy := result.Profile
		profile = &profileCopy
		sourceDigest = stringPointer(result.SourceSHA256)
		guestJobOutcome = guestJobOutcomePointer(result.GuestJobOutcome)
		guestExitCode = cloneIntPointer(result.GuestExitCode)
		terminationSignal = cloneStringPointer(result.TerminationSignal)
		if transportError == nil || result.TransportError {
			transportError = boolPointer(result.TransportError || (transportError != nil && *transportError))
		}
		commands = append(commands, result.Commands...)
		assertions = append(assertions, result.Assertions...)
		expectedArtifacts = append(expectedArtifacts, result.ExpectedArtifacts...)
		collection = cloneJobCollection(result.Collection)
		artifacts = buildRunArtifacts(result.ExpectedArtifacts, result.Collection)
		for _, reason := range result.CleanupReasonCodes {
			evidence.Cleanup.Errors = appendUniqueString(evidence.Cleanup.Errors, reason)
		}
		if result.PrimaryReasonCode != "" && evidence.PrimaryReasonCode == "" && outcome == RunOutcome(result.Outcome) {
			evidence.PrimaryReasonCode = result.PrimaryReasonCode
		}
	}
	primaryReason := evidence.PrimaryReasonCode
	if primaryReason == "" {
		primaryReason = defaultRunReasonCode(outcome)
	}
	evidenceLevel := evidence.EvidenceLevel
	if evidenceLevel == "" {
		if state == StatePreflight || state == StatePreparing {
			evidenceLevel = "source-inspected"
		} else {
			evidenceLevel = "reproduced"
		}
	}
	infrastructureError := cloneStringPointer(evidence.InfrastructureError)
	if infrastructureError == nil && outcome == OutcomeInfrastructureError && reason != "" {
		infrastructureError = stringPointer(reason)
	}
	uncertaintyReason := cloneStringPointer(evidence.UncertaintyReason)
	if uncertaintyReason == nil && (outcome == OutcomeResultUnknown || outcome == OutcomeHostInterrupted) && reason != "" {
		uncertaintyReason = stringPointer(reason)
	}

	result := FinalRunResult{
		Version: journalVersion, SchemaVersion: finalRunSchemaVersion, RunID: runID,
		JobID: jobID, RequestID: requestID, JobSpecDigest: specDigest,
		StartedAtUTC: startedAt.UTC(), CompletedAtUTC: completedAt.UTC(), CompletedAt: completedAt.UTC(),
		ElapsedNanos: elapsed.Nanoseconds(), PhaseDeadlinesUTC: cloneStringMap(evidence.PhaseDeadlinesUTC), PhaseTimeoutsMS: phaseTimeouts,
		BackendManifestSHA256: cloneStringPointer(evidence.BackendManifestSHA256),
		ImageManifestSHA256:   cloneStringPointer(evidence.ImageManifestSHA256), RuntimeSHA256: cloneStringPointer(evidence.RuntimeSHA256),
		Profile: profile, ProfileSHA256: cloneStringPointer(evidence.ProfileSHA256), SourceArchiveSHA256: sourceDigest,
		Host: host, Guest: cloneRunGuest(evidence.Guest), Outcome: outcome,
		ReasonCode: primaryReason, PrimaryReasonCode: primaryReason, TerminationReason: reason,
		EvidenceLevel: evidenceLevel, GuestJobOutcome: guestJobOutcome, GuestExitCode: guestExitCode,
		TerminationSignal: terminationSignal, TransportError: transportError,
		InfrastructureError: infrastructureError, TimeoutPhase: cloneStringPointer(evidence.TimeoutPhase),
		CancellationPhase: cloneStringPointer(evidence.CancellationPhase), UncertaintyReason: uncertaintyReason,
		Capabilities: capabilities, Commands: commands,
		Assertions: assertions, ExpectedArtifacts: expectedArtifacts, Artifacts: artifacts,
		Collection: collection, Cleanup: cloneRunCleanup(evidence.Cleanup), JobResult: cloneJobResult(evidence.JobResult),
		NativeReadiness: cloneNativeReadinessEvidence(evidence.NativeReadiness),
		Limitations:     limitations,
	}
	return result, validateFinalRunResult(result)
}

func validateFinalRunResult(result FinalRunResult) error {
	if result.Version != journalVersion || result.SchemaVersion != finalRunSchemaVersion || !validRunID(result.RunID) ||
		result.StartedAtUTC.IsZero() || result.CompletedAtUTC.IsZero() || result.CompletedAt.IsZero() ||
		result.CompletedAtUTC.Before(result.StartedAtUTC) || !result.CompletedAt.Equal(result.CompletedAtUTC) || result.ElapsedNanos < 0 ||
		!validEvidenceLevel(result.EvidenceLevel) || !validResultOutcome(result.Outcome) || result.ReasonCode == "" || result.PrimaryReasonCode != result.ReasonCode {
		return errors.New("journal: final run result has invalid schema, identity, timing, or outcome")
	}
	if result.TimeoutPhase != nil && strings.TrimSpace(*result.TimeoutPhase) == "" ||
		result.CancellationPhase != nil && strings.TrimSpace(*result.CancellationPhase) == "" ||
		result.UncertaintyReason != nil && strings.TrimSpace(*result.UncertaintyReason) == "" ||
		result.InfrastructureError != nil && strings.TrimSpace(*result.InfrastructureError) == "" {
		return errors.New("journal: final run result failure phase or reason is empty")
	}
	if result.Host.Arch == "" || result.Host.EffectiveCPUCount < 1 || result.Host.ResourceObservations == nil {
		return errors.New("journal: final run result host or guest identity is invalid")
	}
	if err := validateRunGuestIdentity(result.Guest); err != nil {
		return fmt.Errorf("journal: final run result guest identity is invalid: %w", err)
	}
	if result.Cleanup.RunDisksRetained {
		stop := result.Cleanup.StopResult
		jobResult := result.JobResult
		if jobResult == nil || jobResult.Outcome != job.OutcomePassed || jobResult.GuestJobOutcome != job.GuestJobPassed ||
			jobResult.GuestExitCode == nil || *jobResult.GuestExitCode != 0 || result.NativeReadiness == nil ||
			result.NativeReadiness.ValidatePassed() != nil || result.Cleanup.BaseIntegrityVerified == nil || !*result.Cleanup.BaseIntegrityVerified ||
			stop == nil || !stop.ProcessExited || stop.Forced || !stop.GuestShutdown ||
			(stop.Method != "guest-powerdown" && stop.Method != "guest-shutdown") || stop.ExitCode != 0 {
			return errors.New("journal: retained run disks require a passed native-smoke job, verified base, and clean guest-initiated QEMU exit")
		}
	}
	if result.Cleanup.EACSOverlayRetained {
		stop := result.Cleanup.StopResult
		if result.Cleanup.RunDisksRetained || result.Outcome == OutcomePassed || result.JobResult != nil ||
			result.Cleanup.QEMUProcessExited == nil || !*result.Cleanup.QEMUProcessExited ||
			result.Cleanup.ProcessCleanupVerified == nil || !*result.Cleanup.ProcessCleanupVerified ||
			stop != nil && !stop.ProcessExited {
			return errors.New("journal: EACS-retained overlay requires a stopped non-promoted qualification run")
		}
	}
	if result.PhaseDeadlinesUTC == nil || result.PhaseTimeoutsMS == nil || result.Capabilities == nil || result.Commands == nil || result.Assertions == nil ||
		result.ExpectedArtifacts == nil || result.Artifacts == nil || result.Cleanup.Errors == nil || result.Limitations == nil {
		return errors.New("journal: final run result mandatory arrays and objects must be present")
	}
	for name, timeout := range result.PhaseTimeoutsMS {
		if name == "" || timeout <= 0 {
			return errors.New("journal: final run result phase timeout is invalid")
		}
	}
	for name, deadline := range result.PhaseDeadlinesUTC {
		if name == "" {
			return errors.New("journal: final run result phase deadline is invalid")
		}
		if _, err := time.Parse(time.RFC3339Nano, deadline); err != nil {
			return errors.New("journal: final run result phase deadline is invalid")
		}
	}
	for name, status := range result.Capabilities {
		if name == "" || !validCapabilityStatus(status) {
			return errors.New("journal: final run result capability status is invalid")
		}
	}
	for _, name := range []string{"native_toolchain", "gui_session", "guest_boot"} {
		if _, ok := result.Capabilities[name]; !ok {
			return errors.New("journal: final run result is missing a required capability status")
		}
	}
	for _, name := range []string{"cpu_quota", "memory_limit", "cpuset_cpus"} {
		if value, ok := result.Host.ResourceObservations[name]; !ok || !validHostResourceObservation(name, value) {
			return errors.New("journal: final run result is missing a required host resource observation")
		}
	}
	if result.Host.CPUQuota != nil && (*result.Host.CPUQuota <= 0 || math.IsNaN(*result.Host.CPUQuota) || math.IsInf(*result.Host.CPUQuota, 0)) {
		return errors.New("journal: final run result CPU quota is invalid")
	}
	if result.Host.MemoryLimitBytes != nil && *result.Host.MemoryLimitBytes == 0 {
		return errors.New("journal: final run result memory limit is invalid")
	}
	cpuQuotaMeasured := result.Host.ResourceObservations["cpu_quota"] == "measured"
	memoryLimitMeasured := result.Host.ResourceObservations["memory_limit"] == "measured"
	if cpuQuotaMeasured != (result.Host.CPUQuota != nil) || memoryLimitMeasured != (result.Host.MemoryLimitBytes != nil) {
		return errors.New("journal: final run result host resource values disagree with their observation status")
	}
	if result.JobResult != nil {
		jobResult := result.JobResult
		if jobResult.SchemaVersion != job.JobResultSchemaVersion || jobResult.RunID != result.RunID ||
			result.JobID == nil || *result.JobID != jobResult.JobID || result.RequestID == nil || *result.RequestID != jobResult.RequestID ||
			result.JobSpecDigest == nil || *result.JobSpecDigest != jobResult.JobSpecDigest || result.GuestJobOutcome == nil ||
			*result.GuestJobOutcome != jobResult.GuestJobOutcome {
			return errors.New("journal: nested job result identity differs from the run result")
		}
	}
	if result.NativeReadiness != nil {
		if err := result.NativeReadiness.Validate(); err != nil {
			return fmt.Errorf("journal: final run result native readiness evidence is invalid: %w", err)
		}
	}
	for _, digest := range []*string{result.BackendManifestSHA256, result.ImageManifestSHA256, result.RuntimeSHA256, result.ProfileSHA256} {
		if !validPrefixedSHA256(digest) {
			return errors.New("journal: final run result contains an invalid manifest digest")
		}
	}
	if result.SourceArchiveSHA256 != nil && !validSHA256Hex(*result.SourceArchiveSHA256) && !validPrefixedSHA256(result.SourceArchiveSHA256) {
		return errors.New("journal: final run result source digest is invalid")
	}
	for _, artifact := range result.Artifacts {
		if artifact.Path == "" || artifact.Status == "" || artifact.SizeBytes != nil && *artifact.SizeBytes < 0 || !validPrefixedSHA256(artifact.SHA256) {
			return errors.New("journal: final run result artifact evidence is invalid")
		}
	}
	return nil
}

func validateRunResultEvidence(evidence RunResultEvidence) error {
	if err := validateRunGuestIdentity(evidence.Guest); err != nil {
		return fmt.Errorf("journal: supplied guest identity is invalid: %w", err)
	}
	for _, digest := range []*string{evidence.BackendManifestSHA256, evidence.ImageManifestSHA256, evidence.RuntimeSHA256, evidence.ProfileSHA256} {
		if !validPrefixedSHA256(digest) {
			return errors.New("journal: supplied run manifest digest is invalid")
		}
	}
	for name, timeout := range evidence.PhaseTimeoutsMS {
		if name == "" || timeout <= 0 {
			return errors.New("journal: supplied phase timeout is invalid")
		}
	}
	for name, deadline := range evidence.PhaseDeadlinesUTC {
		if name == "" {
			return errors.New("journal: supplied phase deadline is invalid")
		}
		if _, err := time.Parse(time.RFC3339Nano, deadline); err != nil {
			return errors.New("journal: supplied phase deadline is invalid")
		}
	}
	for name, status := range evidence.Capabilities {
		if name == "" || !validCapabilityStatus(status) {
			return errors.New("journal: supplied capability status is invalid")
		}
	}
	if evidence.JobResult != nil && evidence.JobResult.RunID == "" {
		return errors.New("journal: nested job result has no run identity")
	}
	if evidence.NativeReadiness != nil {
		if err := evidence.NativeReadiness.Validate(); err != nil {
			return fmt.Errorf("journal: supplied native readiness evidence is invalid: %w", err)
		}
	}
	if evidence.Cleanup.QEMUExitCode != nil && *evidence.Cleanup.QEMUExitCode < 0 {
		return errors.New("journal: supplied QEMU exit code is invalid")
	}
	return nil
}

func validatePassedRunEvidence(evidence RunResultEvidence) error {
	jobResult := evidence.JobResult
	if jobResult == nil || jobResult.Outcome != job.OutcomePassed || jobResult.GuestJobOutcome != job.GuestJobPassed ||
		evidence.Guest.OSVersion == nil || evidence.Guest.OSBuild == nil || evidence.Guest.Arch == nil || evidence.Guest.BootIdentity == nil ||
		evidence.Guest.SSHHost == nil || evidence.Guest.SSHPort == nil || evidence.Guest.SSHAuthenticated == nil || !*evidence.Guest.SSHAuthenticated ||
		evidence.Guest.FileIOVerified == nil || !*evidence.Guest.FileIOVerified || evidence.Guest.IdentityFileSHA256 == nil || evidence.Guest.KnownHostsSHA256 == nil ||
		evidence.BackendManifestSHA256 == nil || evidence.ImageManifestSHA256 == nil || evidence.RuntimeSHA256 == nil || evidence.ProfileSHA256 == nil ||
		evidence.Cleanup.QEMUProcessExited == nil || !*evidence.Cleanup.QEMUProcessExited ||
		evidence.Cleanup.GuestShutdown == nil || !*evidence.Cleanup.GuestShutdown ||
		evidence.Cleanup.ProcessCleanupVerified == nil || !*evidence.Cleanup.ProcessCleanupVerified ||
		evidence.Cleanup.PortCleanupVerified == nil || !*evidence.Cleanup.PortCleanupVerified ||
		evidence.Cleanup.BaseIntegrityVerified == nil || !*evidence.Cleanup.BaseIntegrityVerified || len(evidence.Cleanup.Errors) != 0 {
		return errors.New("journal: PASSED requires a passing job, guest identity, input digests, verified shutdown, and clean cleanup evidence")
	}
	stop := evidence.Cleanup.StopResult
	if stop == nil || !stop.ProcessExited || stop.Forced || !stop.GuestShutdown ||
		(stop.Method != "guest-powerdown" && stop.Method != "guest-shutdown") || stop.ExitCode != 0 {
		return errors.New("journal: PASSED requires unforced guest-initiated QEMU exit after observed guest shutdown")
	}
	if evidence.NativeReadiness == nil {
		return errors.New("journal: PASSED requires durable native-smoke VALIDATION_READY evidence")
	}
	if err := evidence.NativeReadiness.ValidatePassed(); err != nil {
		return fmt.Errorf("journal: PASSED requires passing native-smoke assertions: %w", err)
	}
	if evidence.Capabilities["native_toolchain"] != "available" {
		return errors.New("journal: PASSED requires the native toolchain capability to be available")
	}
	if evidence.Capabilities["guest_boot"] != "available" || evidence.TransportError != nil && *evidence.TransportError ||
		evidence.InfrastructureError != nil || evidence.TimeoutPhase != nil || evidence.UncertaintyReason != nil {
		return errors.New("journal: PASSED conflicts with unresolved guest or infrastructure evidence")
	}
	return nil
}

func measureRunHost() RunHostEvidence {
	host := RunHostEvidence{
		Arch: normalizeHostArch(runtime.GOARCH), EffectiveCPUCount: runtime.GOMAXPROCS(0),
		ResourceObservations: map[string]string{},
	}
	if raw, err := readHostEvidenceFile("/sys/fs/cgroup/cpu.max", 128); err == nil {
		fields := strings.Fields(string(raw))
		if len(fields) == 2 {
			if fields[0] == "max" {
				host.ResourceObservations["cpu_quota"] = "unlimited"
			} else {
				quota, quotaErr := strconv.ParseUint(fields[0], 10, 64)
				period, periodErr := strconv.ParseUint(fields[1], 10, 64)
				if quotaErr == nil && periodErr == nil && quota != 0 && period != 0 {
					cores := float64(quota) / float64(period)
					host.CPUQuota = &cores
					host.ResourceObservations["cpu_quota"] = "measured"
				} else {
					host.ResourceObservations["cpu_quota"] = "unreadable"
				}
			}
		} else {
			host.ResourceObservations["cpu_quota"] = "unreadable"
		}
	} else {
		host.ResourceObservations["cpu_quota"] = "unknown"
	}
	if raw, err := readHostEvidenceFile("/sys/fs/cgroup/memory.max", 128); err == nil {
		value := strings.TrimSpace(string(raw))
		if value == "max" {
			host.ResourceObservations["memory_limit"] = "unlimited"
		} else if limit, parseErr := strconv.ParseUint(value, 10, 64); parseErr == nil && limit > 0 {
			host.MemoryLimitBytes = &limit
			host.ResourceObservations["memory_limit"] = "measured"
		} else {
			host.ResourceObservations["memory_limit"] = "unreadable"
		}
	} else {
		host.ResourceObservations["memory_limit"] = "unknown"
	}
	if raw, err := readHostEvidenceFile("/proc/self/status", 64<<10); err == nil {
		host.ResourceObservations["cpuset_cpus"] = cpuSetFromProcStatus(raw)
	} else {
		host.ResourceObservations["cpuset_cpus"] = "unknown"
	}
	return host
}

func readHostEvidenceFile(path string, maxBytes int64) ([]byte, error) {
	if maxBytes <= 0 {
		return nil, errors.New("host evidence file size limit must be positive")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("host evidence file exceeds %d bytes", maxBytes)
	}
	return data, nil
}

func cpuSetFromProcStatus(status []byte) string {
	for _, line := range strings.Split(string(status), "\n") {
		name, value, ok := strings.Cut(line, ":")
		if !ok || name != "Cpus_allowed_list" {
			continue
		}
		value = strings.TrimSpace(value)
		if value == "" {
			return "empty"
		}
		if validHostResourceObservation("cpuset_cpus", value) {
			return value
		}
		return "unknown"
	}
	return "unknown"
}

func normalizeHostArch(value string) string {
	switch value {
	case "amd64":
		return "x86_64"
	case "arm64":
		return "aarch64"
	default:
		return value
	}
}

func validEvidenceLevel(value string) bool {
	switch value {
	case "reported", "source-inspected", "reproduced", "accepted":
		return true
	default:
		return false
	}
}

func validResultOutcome(value RunOutcome) bool {
	switch value {
	case OutcomePassed, OutcomeFailed, OutcomeBlocked, OutcomeCancelled, OutcomeTimedOut, OutcomeResultUnknown, OutcomeInfrastructureError, OutcomeHostInterrupted:
		return true
	default:
		return false
	}
}

func validCapabilityStatus(value string) bool {
	switch value {
	case "available", "unavailable", "unknown", "failed":
		return true
	default:
		return false
	}
}

func validHostResourceObservation(name, value string) bool {
	switch name {
	case "cpu_quota", "memory_limit":
		switch value {
		case "measured", "unlimited", "unknown", "unreadable":
			return true
		default:
			return false
		}
	case "cpuset_cpus":
		if value == "unknown" || value == "empty" {
			return true
		}
		for _, part := range strings.Split(value, ",") {
			startText, endText, hasRange := strings.Cut(part, "-")
			start, err := strconv.ParseUint(startText, 10, 32)
			if err != nil || part == "" {
				return false
			}
			if hasRange {
				end, err := strconv.ParseUint(endText, 10, 32)
				if err != nil || end < start {
					return false
				}
			}
		}
		return true
	default:
		return false
	}
}

func defaultRunReasonCode(outcome RunOutcome) string {
	switch outcome {
	case OutcomePassed:
		return "RUN_PASSED"
	case OutcomeFailed:
		return "RUN_FAILED"
	case OutcomeBlocked:
		return "RUN_BLOCKED"
	case OutcomeCancelled:
		return "RUN_CANCELLED"
	case OutcomeTimedOut:
		return "RUN_TIMEOUT"
	case OutcomeResultUnknown:
		return "RESULT_UNKNOWN"
	case OutcomeInfrastructureError:
		return "RUN_INFRASTRUCTURE_ERROR"
	case OutcomeHostInterrupted:
		return "HOST_INTERRUPTED"
	default:
		return "RUN_OUTCOME_UNKNOWN"
	}
}

func buildRunArtifacts(expected []job.Artifact, collection *job.CollectionResult) []RunArtifactEvidence {
	items := make(map[string]job.ArtifactItemResult)
	if collection != nil {
		for _, item := range collection.Items {
			items[item.Path] = item
		}
	}
	result := make([]RunArtifactEvidence, 0, len(expected))
	for _, artifact := range expected {
		item, exists := items[artifact.Path]
		status := "not_attempted"
		var reasonCode, digest *string
		var size *int64
		if exists {
			status = item.Status
			if item.ReasonCode != "" {
				reasonCode = stringPointer(item.ReasonCode)
			}
			if item.Status == job.ArtifactCollected {
				value := item.Size
				size = &value
				if item.SHA256 != "" {
					digest = stringPointer(item.SHA256)
				}
			}
		}
		result = append(result, RunArtifactEvidence{Path: artifact.Path, Required: artifact.Required, Status: status, ReasonCode: reasonCode, SizeBytes: size, SHA256: digest})
	}
	return result
}

func cloneTimeouts(values map[string]int64) map[string]int64 {
	result := make(map[string]int64, len(values))
	for key, value := range values {
		result[key] = value
	}
	return result
}

func cloneStringMap(values map[string]string) map[string]string {
	result := make(map[string]string, len(values))
	for key, value := range values {
		result[key] = value
	}
	return result
}

func appendUniqueString(values []string, item string) []string {
	if item == "" {
		return values
	}
	for _, existing := range values {
		if existing == item {
			return values
		}
	}
	return append(values, item)
}

func cloneRunGuest(value RunGuestIdentity) RunGuestIdentity {
	return RunGuestIdentity{
		OSVersion: cloneStringPointer(value.OSVersion), OSBuild: cloneStringPointer(value.OSBuild),
		Arch: cloneStringPointer(value.Arch), BootIdentity: cloneStringPointer(value.BootIdentity),
		SSHHost: cloneStringPointer(value.SSHHost), SSHPort: cloneIntPointer(value.SSHPort),
		SSHAuthenticated: cloneBool(value.SSHAuthenticated), FileIOVerified: cloneBool(value.FileIOVerified),
		IdentityFileSHA256: cloneStringPointer(value.IdentityFileSHA256), KnownHostsSHA256: cloneStringPointer(value.KnownHostsSHA256),
	}
}

func validateRunGuestIdentity(guest RunGuestIdentity) error {
	if guest.OSVersion != nil && strings.TrimSpace(*guest.OSVersion) == "" ||
		guest.OSBuild != nil && strings.TrimSpace(*guest.OSBuild) == "" ||
		guest.Arch != nil && strings.TrimSpace(*guest.Arch) == "" ||
		guest.BootIdentity != nil && strings.TrimSpace(*guest.BootIdentity) == "" {
		return errors.New("guest identity contains an empty value")
	}
	readiness := []any{guest.SSHHost, guest.SSHPort, guest.SSHAuthenticated, guest.FileIOVerified, guest.IdentityFileSHA256, guest.KnownHostsSHA256}
	anyReadiness := false
	allReadiness := true
	for _, value := range readiness {
		present := false
		switch pointer := value.(type) {
		case *string:
			present = pointer != nil
		case *int:
			present = pointer != nil
		case *bool:
			present = pointer != nil
		}
		anyReadiness = anyReadiness || present
		allReadiness = allReadiness && present
	}
	if !anyReadiness {
		return nil
	}
	if !allReadiness || guest.OSVersion == nil || guest.OSBuild == nil || guest.Arch == nil || guest.BootIdentity == nil {
		return errors.New("guest readiness evidence is incomplete")
	}
	return OSReadyEvidence{
		Authenticated: *guest.SSHAuthenticated, Host: *guest.SSHHost, Port: *guest.SSHPort,
		GuestOSVersion: *guest.OSVersion, GuestOSBuild: *guest.OSBuild, GuestArchitecture: *guest.Arch,
		BootIdentity: *guest.BootIdentity, FileIOVerified: *guest.FileIOVerified,
		IdentityFileSHA256: *guest.IdentityFileSHA256, KnownHostsSHA256: *guest.KnownHostsSHA256,
	}.Validate()
}

func cloneRunCleanup(value RunCleanupEvidence) RunCleanupEvidence {
	var stopResult *StopResult
	if value.StopResult != nil {
		copy := *value.StopResult
		stopResult = &copy
	}
	return RunCleanupEvidence{
		ShutdownMode: cloneStringPointer(value.ShutdownMode), StopResult: stopResult, QEMUProcessExited: cloneBool(value.QEMUProcessExited),
		QEMUExitCode: cloneIntPointer(value.QEMUExitCode), GuestShutdown: cloneBool(value.GuestShutdown),
		ProcessCleanupVerified: cloneBool(value.ProcessCleanupVerified), PortCleanupVerified: cloneBool(value.PortCleanupVerified),
		BaseIntegrityVerified: cloneBool(value.BaseIntegrityVerified), RunDisksRetained: value.RunDisksRetained,
		EACSOverlayRetained: value.EACSOverlayRetained,
		Errors:              append([]string{}, value.Errors...),
	}
}

func cloneJobCollection(value *job.CollectionResult) *job.CollectionResult {
	if value == nil {
		return nil
	}
	copy := *value
	copy.RequiredMissing = append([]string{}, value.RequiredMissing...)
	copy.Warnings = append([]string{}, value.Warnings...)
	copy.InfrastructureReasons = append([]string{}, value.InfrastructureReasons...)
	copy.Items = append([]job.ArtifactItemResult{}, value.Items...)
	return &copy
}

func cloneJobResult(value *job.JobResultDocument) *job.JobResultDocument {
	if value == nil {
		return nil
	}
	copy := *value
	copy.GuestExitCode = cloneIntPointer(value.GuestExitCode)
	copy.TerminationSignal = cloneStringPointer(value.TerminationSignal)
	copy.StartedAtUTC = cloneStringPointer(value.StartedAtUTC)
	copy.ExecutionState = cloneStringPointer(value.ExecutionState)
	copy.OutputDirectory = cloneStringPointer(value.OutputDirectory)
	copy.InfrastructureReasons = append([]string{}, value.InfrastructureReasons...)
	copy.Warnings = append([]string{}, value.Warnings...)
	copy.Commands = append([]job.JobCommandResult{}, value.Commands...)
	copy.Assertions = append([]job.JobAssertionResult{}, value.Assertions...)
	copy.ExpectedArtifacts = append([]job.Artifact{}, value.ExpectedArtifacts...)
	copy.CleanupReasonCodes = append([]string{}, value.CleanupReasonCodes...)
	copy.Collection = cloneJobCollection(value.Collection)
	return &copy
}

func cloneStringPointer(value *string) *string {
	if value == nil {
		return nil
	}
	copy := *value
	return &copy
}

func stringPointer(value string) *string { return &value }

func cloneBool(value *bool) *bool {
	if value == nil {
		return nil
	}
	copy := *value
	return &copy
}

func boolPointer(value bool) *bool { return &value }

func cloneIntPointer(value *int) *int {
	if value == nil {
		return nil
	}
	copy := *value
	return &copy
}

func guestJobOutcomePointer(value job.GuestJobOutcome) *job.GuestJobOutcome {
	copy := value
	return &copy
}

func validPrefixedSHA256(value *string) bool {
	if value == nil {
		return true
	}
	if len(*value) != len("sha256:")+64 || !strings.HasPrefix(*value, "sha256:") {
		return false
	}
	_, err := hex.DecodeString(strings.TrimPrefix(*value, "sha256:"))
	return err == nil
}

func validSHA256Hex(value string) bool {
	if len(value) != 64 {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}
