package supervisor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/zxcv859500/macemu/internal/guestprobe"
	"github.com/zxcv859500/macemu/internal/job"
	"github.com/zxcv859500/macemu/internal/secretrefs"
	"github.com/zxcv859500/macemu/internal/storage"
)

// Deploying and validating the pinned ARM64 runner includes an SFTP upload,
// ad hoc code signing, and a guest-side handshake. Under software-emulated
// QEMU these steps can take substantially longer than the command's startup
// path, so keep a bounded timeout that matches the provisioning deployment.
const guestJobDeploymentTimeout = 10 * time.Minute
const guestJobCancelMargin = 8 * time.Second
const guestJobSourceArchiveAllocationSlackBytes = uint64(1 << 20)

type daemonGuestJobOps struct {
	rotateAuth      func(context.Context, guestprobe.AuthRotationRequest) (guestprobe.Credentials, func() error, error)
	rotateBaseline  func(context.Context, guestprobe.BaselineAuthRotationRequest) (guestprobe.BaselineAuthRotationEvidence, error)
	requestShutdown func(context.Context, guestprobe.Request) error
	deploy          func(context.Context, ControlJobRequest, string, guestprobe.Credentials, int) (guestprobe.RunnerDeployment, error)
	transfer        func(context.Context, ControlJobRequest, guestprobe.RunnerDeployment, string, guestprobe.Credentials, int, job.DispatchTicket, job.Spec) error
	execute         func(context.Context, string, guestprobe.GuestCommandSession, *job.Store, job.DispatchTicket, job.Spec, map[string][]byte) (job.CommandExecutionSummary, error)
	secrets         func(DaemonConfig, []string) (map[string][]byte, error)
	collect         func(context.Context, string, guestprobe.GuestCommandSession, job.DispatchTicket, job.Spec, string, *storage.Monitor) (job.CollectionResult, error)
	cleanup         func(context.Context, guestprobe.GuestCommandSession, job.DispatchTicket) error
}

type daemonGuestJobService struct {
	ctx                   context.Context
	config                DaemonConfig
	runDir                string
	storageMonitor        *storage.Monitor
	admit                 func() error
	ready                 func() error
	networkIsolationReady func() bool
	start                 func() error
	finish                func(*job.JobResultDocument, error) error
	deadlineObserver      func(string, time.Time, time.Duration)
	ops                   daemonGuestJobOps
	mu                    sync.Mutex
	store                 *job.Store
	jobCredentials        guestprobe.Credentials
	authReady             bool
	authAttempted         bool
	authCleanup           func() error
	promotionEvidence     *guestprobe.BaselineAuthRotationEvidence
	promotionRetained     bool
	promotionAuditOnce    sync.Once
	promotionAuditErr     error
	activeID              string
	cancel                context.CancelCauseFunc
	done                  chan struct{}
}

func newDaemonGuestJobService(ctx context.Context, config DaemonConfig, start func() error, finish func(*job.JobResultDocument, error) error) *daemonGuestJobService {
	return newDaemonGuestJobServiceWithOps(ctx, config, start, finish, daemonGuestJobOps{
		rotateAuth: func(ctx context.Context, request guestprobe.AuthRotationRequest) (guestprobe.Credentials, func() error, error) {
			rotation, err := guestprobe.RotateToPerRunCredentials(ctx, request)
			if err != nil {
				return guestprobe.Credentials{}, nil, err
			}
			return rotation.Credentials, rotation.Cleanup, nil
		},
		rotateBaseline: guestprobe.RotateRunCloneToBaselineCredentials,
		deploy: func(ctx context.Context, request ControlJobRequest, runDir string, credentials guestprobe.Credentials, port int) (guestprobe.RunnerDeployment, error) {
			return guestprobe.DeployGuestRunner(ctx, guestprobe.RunnerDeploymentRequest{
				SSHProgram: guestprobe.DefaultSSHProgram, SFTPProgram: guestprobe.DefaultSFTPProgram,
				Port: port, Credentials: credentials, RunDir: runDir,
				RunnerBinaryPath: request.RunnerBinaryPath, RunnerSHA256: request.RunnerSHA256,
				Timeout: guestJobDeploymentTimeout,
			})
		},
		transfer: func(ctx context.Context, request ControlJobRequest, deployment guestprobe.RunnerDeployment, runDir string, credentials guestprobe.Credentials, port int, ticket job.DispatchTicket, spec job.Spec) error {
			_, err := guestprobe.TransferAndExtractGuestSource(ctx, guestprobe.GuestSourceTransferRequest{
				SSHProgram: guestprobe.DefaultSSHProgram, SFTPProgram: guestprobe.DefaultSFTPProgram,
				Port: port, Credentials: credentials, RunDir: runDir, Deployment: deployment,
				Ticket: ticket, Spec: spec, SourceArchivePath: request.SourceArchivePath,
				Timeout: time.Duration(spec.TimeoutSeconds)*time.Second + 5*time.Second,
			})
			return err
		},
		execute: func(ctx context.Context, runDir string, session guestprobe.GuestCommandSession, store *job.Store, ticket job.DispatchTicket, spec job.Spec, secrets map[string][]byte) (job.CommandExecutionSummary, error) {
			runner := daemonGuestCommandRunner{session: session, store: store, ticket: ticket}
			return job.ExecuteCommandSequence(ctx, runDir, spec, ticket, secrets, runner, job.DefaultPolicy())
		},
		secrets: func(config DaemonConfig, references []string) (map[string][]byte, error) {
			if len(references) == 0 {
				return map[string][]byte{}, nil
			}
			if config.JobSecretStore == nil {
				return nil, errors.New("private job secret store is not configured")
			}
			return secretrefs.ResolveJobValues(config.JobSecretStore.Root, config.JobSecretStore.IndexPath, references)
		},
		collect: collectGuestJobArtifacts,
		cleanup: guestprobe.CleanupGuestJobTree,
	})
}

func newDaemonGuestJobServiceWithOps(ctx context.Context, config DaemonConfig, start func() error, finish func(*job.JobResultDocument, error) error, ops daemonGuestJobOps) *daemonGuestJobService {
	if ops.collect == nil {
		ops.collect = collectGuestJobArtifacts
	}
	if ops.secrets == nil {
		ops.secrets = func(config DaemonConfig, references []string) (map[string][]byte, error) {
			if len(references) == 0 {
				return map[string][]byte{}, nil
			}
			if config.JobSecretStore == nil {
				return nil, errors.New("private job secret store is not configured")
			}
			return secretrefs.ResolveJobValues(config.JobSecretStore.Root, config.JobSecretStore.IndexPath, references)
		}
	}
	if ops.cleanup == nil {
		ops.cleanup = guestprobe.CleanupGuestJobTree
	}
	return &daemonGuestJobService{
		ctx: ctx, config: config, runDir: filepath.Dir(config.QEMU.QMPPath), start: start, finish: finish,
		ops: ops,
	}
}

func (service *daemonGuestJobService) handlers() ControlJobHandlers {
	return ControlJobHandlers{
		Run: service.submit, Status: service.status, Cancel: service.cancelJob, Finalize: service.finalize,
		StorageProgress: service.reportStorageProgress,
	}
}

func (service *daemonGuestJobService) reportStorageProgress(ctx context.Context, progress ControlStorageProgress) error {
	if ctx == nil || ctx.Err() != nil {
		return errors.New("storage progress context is unavailable")
	}
	if progress.Component != storage.ComponentDownloadExtractionPeak {
		return errors.New("storage progress component is not permitted")
	}
	if service.storageMonitor == nil {
		return errors.New("run storage monitor is unavailable")
	}
	if progress.Complete {
		_, err := service.storageMonitor.CompletePhase(progress.Component, progress.AllocatedBytes)
		return err
	}
	_, err := service.storageMonitor.ReportAllocated(progress.Component, progress.AllocatedBytes)
	return err
}

func (service *daemonGuestJobService) finalize(ctx context.Context) error {
	if ctx == nil || ctx.Err() != nil {
		return errors.New("run finalization context is unavailable")
	}
	service.mu.Lock()
	activeID, done, store := service.activeID, service.done, service.store
	service.mu.Unlock()
	if activeID != "" {
		if done == nil {
			return errors.New("guest job completion is still active")
		}
		select {
		case <-done:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	if store != nil {
		record, exists, err := store.Get()
		if err != nil {
			return err
		}
		if exists && record.State != job.StateAccepted && record.State != job.StateCompleted && record.State != job.StateResultUnknown {
			return fmt.Errorf("guest job %q is not complete; run finalization is premature", record.JobID)
		}
	}
	if err := service.cleanupRunAuth(); err != nil {
		return fmt.Errorf("remove per-run SSH identity: %w", err)
	}
	service.promotionAuditOnce.Do(func() {
		service.promotionAuditErr = service.writePromotionBootstrapAudit()
	})
	return service.promotionAuditErr
}

func (service *daemonGuestJobService) rotateToBaselineBeforeShutdown(ctx context.Context) (*guestprobe.BaselineAuthRotationEvidence, error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, errors.New("baseline credential handoff context is unavailable")
	}
	if service.config.VMappleDisks == nil || !service.config.VMappleDisks.RetainForPromotion ||
		service.config.GuestReadiness == nil || service.config.PromotionBootstrap == nil {
		return nil, errors.New("retained run is missing its replacement baseline identity")
	}
	service.mu.Lock()
	perRun := service.jobCredentials
	ready := service.authReady
	service.mu.Unlock()
	if !ready {
		return nil, errors.New("per-run guest identity is unavailable for baseline handoff")
	}
	config := service.config.GuestReadiness
	previous := guestprobe.Credentials{
		Username: config.Username, IdentityFile: config.IdentityFile,
		KnownHostsFile: config.KnownHostsFile, HostKeyAlias: config.HostKeyAlias,
	}
	replacement := guestprobe.Credentials{
		Username: config.Username, IdentityFile: service.config.PromotionBootstrap.IdentityFile,
		KnownHostsFile: config.KnownHostsFile, HostKeyAlias: config.HostKeyAlias,
	}
	if service.ops.rotateBaseline == nil {
		return nil, errors.New("baseline credential handoff operation is unavailable")
	}
	request := guestprobe.BaselineAuthRotationRequest{
		SSHProgram: config.SSHProgram, RunID: service.config.RunID,
		Port: service.config.Network.SSHHostPort, PreviousBootstrap: previous,
		PerRun: perRun, NewBaseline: replacement, RunDir: service.runDir,
		Timeout: 60 * time.Second,
	}
	evidence, err := service.ops.rotateBaseline(ctx, request)
	if err != nil {
		return nil, fmt.Errorf("rotate guest clone to replacement baseline identity: %w", err)
	}
	if err := evidence.Validate(); err != nil || evidence.RunID != service.config.RunID ||
		evidence.PreviousBootstrapPublicKeySHA256 != service.config.PromotionBootstrap.PreviousBootstrapIdentitySHA256 ||
		evidence.GuestHostKeySHA256 == "" {
		return nil, errors.New("baseline credential handoff returned inconsistent evidence")
	}
	service.mu.Lock()
	copy := evidence
	service.promotionEvidence = &copy
	service.mu.Unlock()
	return &copy, nil
}

func (service *daemonGuestJobService) markPromotionRetained(retained bool) {
	service.mu.Lock()
	service.promotionRetained = retained
	service.mu.Unlock()
}

type promotionBootstrapAudit struct {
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

func (service *daemonGuestJobService) writePromotionBootstrapAudit() error {
	service.mu.Lock()
	retained := service.promotionRetained
	evidence := service.promotionEvidence
	service.mu.Unlock()
	if !retained {
		return nil
	}
	if evidence == nil || service.config.PromotionBootstrap == nil || service.config.VMappleDisks == nil {
		return errors.New("retained candidate lacks baseline handoff evidence")
	}
	authPath := filepath.Join(service.runDir, "auth-rotation.json")
	authInfo, err := os.Lstat(authPath)
	if err != nil || authInfo.Mode()&os.ModeSymlink != 0 || !authInfo.Mode().IsRegular() || authInfo.Mode().Perm() != 0o600 || authInfo.Size() <= 0 || authInfo.Size() > 16<<10 {
		return errors.New("retained candidate lacks private authentication cleanup evidence")
	}
	authFile, err := os.Open(authPath)
	if err != nil {
		return errors.New("retained candidate authentication cleanup evidence is unavailable")
	}
	openedInfo, statErr := authFile.Stat()
	if statErr == nil && (!openedInfo.Mode().IsRegular() || openedInfo.Mode().Perm() != 0o600 || !os.SameFile(authInfo, openedInfo)) {
		statErr = errors.New("authentication cleanup evidence changed while opening")
	}
	var authData []byte
	if statErr == nil {
		authData, statErr = io.ReadAll(io.LimitReader(authFile, (16<<10)+1))
	}
	closeErr := authFile.Close()
	if err := errors.Join(statErr, closeErr); err != nil || len(authData) > 16<<10 {
		return errors.New("retained candidate authentication cleanup evidence could not be read safely")
	}
	auth, err := guestprobe.ParseAuthRotationEvidence(authData, service.config.RunID)
	if err != nil || !auth.PrivateIdentityRemoved || !evidence.PerRunAuthorizationRemoved ||
		auth.BootstrapPublicKeySHA256 != evidence.PreviousBootstrapPublicKeySHA256 ||
		auth.PerRunPublicKeySHA256 != evidence.PerRunPublicKeySHA256 ||
		auth.GuestHostKeySHA256 != evidence.GuestHostKeySHA256 ||
		evidence.NewBaselinePublicKeySHA256 == auth.BootstrapPublicKeySHA256 ||
		evidence.NewBaselinePublicKeySHA256 == auth.PerRunPublicKeySHA256 {
		return errors.New("retained candidate key handoff does not match per-run cleanup evidence")
	}
	promotion := service.config.PromotionBootstrap
	if service.config.JobSecretStore == nil || !pathIsWithin(service.config.JobSecretStore.Root, promotion.IdentityFile) ||
		pathIsWithin(service.config.VMappleDisks.ImageStoreDir, promotion.IdentityFile) {
		return errors.New("replacement baseline private identity is not confined to the external secret store")
	}
	audit := promotionBootstrapAudit{
		SchemaVersion: 2, RunID: service.config.RunID, ParentImageID: service.config.VMappleDisks.ImageID,
		PreviousBootstrapIdentitySHA256: evidence.PreviousBootstrapPublicKeySHA256,
		PerRunIdentitySHA256:            evidence.PerRunPublicKeySHA256, PerRunIdentityRemoved: auth.PrivateIdentityRemoved && evidence.PerRunAuthorizationRemoved,
		NewBootstrapIdentitySHA256: evidence.NewBaselinePublicKeySHA256, CredentialRef: promotion.CredentialRef,
		HostKeyEnrollment: promotion.HostKeyEnrollment, HostKeySHA256: evidence.GuestHostKeySHA256,
		PublicKeyInstalled:       evidence.NewBaselineAuthorizationInstalled,
		NewIdentityAuthenticated: evidence.NewBaselineAuthenticationVerified,
		PreviousIdentityRejected: evidence.PreviousBootstrapAuthenticationDenied,
		PrivateKeyOutsideImage:   evidence.NewBaselinePrivateKeyOutsideRun,
	}
	data, err := json.Marshal(audit)
	if err != nil {
		return fmt.Errorf("encode retained candidate bootstrap audit: %w", err)
	}
	data = append(data, '\n')
	qualificationDir := filepath.Join(service.runDir, "qualification")
	if err := os.Mkdir(qualificationDir, 0o700); err != nil {
		if !errors.Is(err, os.ErrExist) {
			return fmt.Errorf("create private candidate qualification directory: %w", err)
		}
		if err := requirePrivateDirectory(qualificationDir); err != nil {
			return err
		}
	}
	if err := requirePrivateDirectory(service.runDir); err != nil {
		return err
	}
	filePath := filepath.Join(qualificationDir, "bootstrap-identity.json")
	file, err := os.OpenFile(filePath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("create retained candidate bootstrap audit exclusively: %w", err)
	}
	writeErr := file.Chmod(0o600)
	if writeErr == nil {
		_, writeErr = file.Write(data)
	}
	if writeErr == nil {
		writeErr = file.Sync()
	}
	closeErr = file.Close()
	if err := errors.Join(writeErr, closeErr); err != nil {
		_ = os.Remove(filePath)
		return fmt.Errorf("persist retained candidate bootstrap audit: %w", err)
	}
	if err := syncDirectory(qualificationDir); err != nil {
		_ = os.Remove(filePath)
		return fmt.Errorf("sync retained candidate bootstrap audit: %w", err)
	}
	if err := syncDirectory(service.runDir); err != nil {
		_ = os.Remove(filePath)
		return fmt.Errorf("sync retained candidate run directory: %w", err)
	}
	return nil
}

func (service *daemonGuestJobService) submit(ctx context.Context, request ControlJobRequest) (ControlJobResponse, error) {
	if ctx == nil || ctx.Err() != nil {
		return ControlJobResponse{}, errors.New("job submission context is unavailable")
	}
	if service.ctx.Err() != nil {
		return ControlJobResponse{}, errors.New("supervisor is stopping")
	}
	if service.admit != nil {
		if err := service.admit(); err != nil {
			return ControlJobResponse{}, err
		}
	}
	if service.config.GuestReadiness == nil || service.config.ValidationReadiness == nil ||
		!JobNetworkIsIsolated(service.config.Network, nil) &&
			(service.networkIsolationReady == nil || !service.networkIsolationReady()) {
		return ControlJobResponse{}, errors.New("job execution requires the configured native-smoke validation profile, loopback SSH, and disabled guest egress")
	}
	spec, err := job.Decode(request.SpecJSON)
	if err != nil {
		return ControlJobResponse{}, err
	}
	resolvedSecrets, err := service.ops.secrets(service.config, spec.SecretRefs)
	if err != nil {
		wipeSecretValueMap(resolvedSecrets)
		return ControlJobResponse{}, errors.New("job secret references are unresolved or the private store is unavailable")
	}
	if err := spec.ValidateResolvedJobSecrets(resolvedSecrets); err != nil {
		wipeSecretValueMap(resolvedSecrets)
		return ControlJobResponse{}, err
	}
	secretsHandedOff := false
	defer func() {
		if !secretsHandedOff {
			wipeSecretValueMap(resolvedSecrets)
		}
	}()
	if len(spec.Artifacts) != 0 {
		reserved := service.config.Storage.Budget.JobArtifactBytes
		requested := uint64(spec.ArtifactLimitMiB) << 20
		if !reserved.Known || reserved.Bytes < requested {
			return ControlJobResponse{}, fmt.Errorf("job artifact limit requires %d bytes of reserved run storage; configured bound is %d bytes (known=%t)", requested, reserved.Bytes, reserved.Known)
		}
	}
	service.mu.Lock()
	defer service.mu.Unlock()
	if service.store == nil {
		store, err := job.OpenStore(service.runDir, service.config.RunID)
		if err != nil {
			return ControlJobResponse{}, fmt.Errorf("open durable guest-job store: %w", err)
		}
		service.store = store
	}
	_, hasExisting, err := service.store.Get()
	if err != nil {
		return ControlJobResponse{}, err
	}
	if !hasExisting && service.ready != nil {
		if err := service.ready(); err != nil {
			return ControlJobResponse{}, err
		}
	}
	submission, err := service.store.Accept(spec, job.DefaultPolicy())
	if err != nil {
		return ControlJobResponse{}, err
	}
	if submission.Existing {
		if service.activeID == submission.Record.JobID {
			return controlJobResponseForRecord(submission.Record), nil
		}
		switch submission.Record.State {
		case job.StateCompleted, job.StateResultUnknown:
			return controlJobResponseForRecord(submission.Record), nil
		case job.StateAccepted:
			// An accepted record has no durable dispatch intent and is safe to start.
		default:
			return controlJobResponseForRecord(submission.Record), nil
		}
	}
	if err := service.reserveJobSourceArchiveStorage(request.SourceArchivePath); err != nil {
		return ControlJobResponse{}, fmt.Errorf("reserve measured guest-job source archive storage: %w", err)
	}
	if service.ready != nil {
		if err := service.ready(); err != nil {
			return ControlJobResponse{}, err
		}
	}
	ticket, err := service.store.BeginDispatch(submission.Record.JobID)
	if err != nil {
		return ControlJobResponse{}, err
	}
	if service.start != nil {
		if err := service.start(); err != nil {
			_, _ = service.store.MarkUnknown(ticket.JobID, ticket.Nonce, "JOB_START_STATE_UNAVAILABLE")
			return ControlJobResponse{}, err
		}
	}
	jobContext, cancel := context.WithCancelCause(service.ctx)
	service.activeID = ticket.JobID
	service.cancel = cancel
	service.done = make(chan struct{})
	secretsHandedOff = true
	go service.execute(jobContext, cancel, request, spec, ticket, resolvedSecrets)
	record, _, err := service.store.Get()
	if err != nil {
		cancel(context.Canceled)
		return ControlJobResponse{}, err
	}
	return controlJobResponseForRecord(record), nil
}

func (service *daemonGuestJobService) reserveJobSourceArchiveStorage(sourcePath string) error {
	if service.storageMonitor == nil {
		return nil
	}
	bound := service.config.Storage.Budget.JobSourceArchiveBytes
	if !filepath.IsAbs(sourcePath) || filepath.Clean(sourcePath) != sourcePath {
		return errors.New("source archive path must be absolute and clean")
	}
	info, err := os.Lstat(sourcePath)
	if err != nil {
		return fmt.Errorf("inspect source archive: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return errors.New("source archive must be a regular non-symlink file")
	}
	if err := job.ValidateArchiveSize(info.Size(), job.DefaultPolicy()); err != nil {
		return err
	}
	requested := uint64(info.Size())
	if requested > ^uint64(0)-guestJobSourceArchiveAllocationSlackBytes {
		return errors.New("source archive storage reservation overflows uint64")
	}
	requested += guestJobSourceArchiveAllocationSlackBytes
	if bound.Known && requested <= bound.Bytes {
		return nil
	}
	if _, err := service.storageMonitor.SetUnstartedLimit(storage.ComponentJobSourceArchive, requested); err != nil {
		return fmt.Errorf("reserve %d bytes against current filesystem capacity: %w", requested, err)
	}
	return nil
}

func (service *daemonGuestJobService) execute(ctx context.Context, cancel context.CancelCauseFunc, request ControlJobRequest, spec job.Spec, ticket job.DispatchTicket, resolvedSecrets map[string][]byte) {
	started := time.Now()
	jobTimeout := time.Duration(spec.TimeoutSeconds) * time.Second
	jobDeadline := started.Add(jobTimeout)
	if service.deadlineObserver != nil {
		service.deadlineObserver("guest_job", started, jobTimeout)
	}
	jobContext, cancelDeadline := context.WithDeadline(ctx, jobDeadline)
	defer cancelDeadline()
	defer cancel(nil)
	defer wipeSecretValueMap(resolvedSecrets)

	var execution job.CommandExecutionSummary
	var executionErr error
	var guestSession *guestprobe.GuestCommandSession
	archiveStaged := false
	credentials, authErr := service.credentialsForJob(jobContext, jobTimeout)
	if authErr != nil {
		execution, executionErr = service.preDispatchFailure(spec, jobContext, authErr, "GUEST_AUTH_ROTATION_FAILED")
	} else {
		stagedArchivePath, stageErr := job.StageSourceArchiveWithMonitor(jobContext, request.SourceArchivePath, service.runDir, spec.RequestID, spec.Source.SHA256, service.storageMonitor)
		archiveStaged = stageErr == nil
		if stageErr != nil {
			execution, executionErr = service.preDispatchFailure(spec, jobContext, stageErr, "JOB_SOURCE_ARCHIVE_STAGE_FAILED")
		} else {
			request.SourceArchivePath = stagedArchivePath
			deployment, deployErr := service.ops.deploy(jobContext, request, service.runDir, credentials, service.config.Network.SSHHostPort)
			if deployErr != nil {
				execution, executionErr = service.preDispatchFailure(spec, jobContext, deployErr, "GUEST_RUNNER_DEPLOY_FAILED")
			} else {
				session := guestprobe.GuestCommandSession{
					SSHProgram: guestprobe.DefaultSSHProgram, Port: service.config.Network.SSHHostPort,
					Credentials: credentials, RunDir: service.runDir, Deployment: deployment,
					Timeout: time.Duration(spec.TimeoutSeconds)*time.Second + guestJobCancelMargin,
				}
				guestSession = &session
				transferErr := service.ops.transfer(jobContext, request, deployment, service.runDir, credentials, service.config.Network.SSHHostPort, ticket, spec)
				if transferErr != nil {
					execution, executionErr = service.preDispatchFailure(spec, jobContext, transferErr, "GUEST_SOURCE_TRANSFER_FAILED")
				} else {
					execution, executionErr = service.ops.execute(jobContext, service.runDir, session, service.store, ticket, spec, resolvedSecrets)
				}
			}
		}
	}
	wipeSecretValueMap(resolvedSecrets)
	if executionErr != nil {
		execution = notStartedExecution(spec, service.executionInterruption(jobContext, executionErr))
	}
	if reason, interruptedBySupervisor := supervisorInterruptionReason(jobContext); interruptedBySupervisor {
		// A supervisor storage/resource stop may make the guest command result
		// unknowable. Preserve that cause in the durable job result instead of
		// labeling the run-owned cancellation as a user cancellation.
		execution.State = job.ExecutionResultUnknown
		execution.PrimaryReasonCode = reason
		execution.InfrastructureReasons = appendUniqueString(execution.InfrastructureReasons, reason)
	}
	cleanupReasons := []string{}
	sourceCleanupErr := job.RemoveStagedSourceArchive(service.runDir, spec.RequestID)
	if sourceCleanupErr != nil {
		cleanupReasons = append(cleanupReasons, "JOB_SOURCE_CLEANUP_FAILED")
	}
	var sourceStorageErr error
	if service.storageMonitor != nil && archiveStaged {
		if sourceCleanupErr == nil {
			_, sourceStorageErr = service.storageMonitor.CompletePhase(storage.ComponentJobSourceArchive, 0)
		} else {
			stagedPath, pathErr := job.StagedSourceArchivePath(service.runDir, spec.RequestID)
			if pathErr != nil {
				sourceStorageErr = pathErr
			} else if allocated, measureErr := storage.AllocatedBytes(stagedPath); measureErr != nil {
				sourceStorageErr = measureErr
			} else {
				_, sourceStorageErr = service.storageMonitor.ReportAllocated(storage.ComponentJobSourceArchive, allocated)
			}
		}
		if sourceStorageErr != nil {
			cleanupReasons = append(cleanupReasons, "JOB_SOURCE_STORAGE_ACCOUNTING_FAILED")
		}
	}
	var collection *job.CollectionResult
	if len(spec.Artifacts) != 0 {
		collectionResult := job.CollectionResult{}
		var collectionErr error
		if guestSession != nil && execution.OutputDirectory != "" {
			// A user cancellation stops the command context, but the SPEC still
			// requires collecting available results. Keep collection inside the
			// original global job deadline and the supervisor lifetime while
			// decoupling it from the per-job cancellation signal.
			collectionContext, cancelCollection := context.WithDeadline(service.ctx, jobDeadline)
			collectionResult, collectionErr = service.ops.collect(collectionContext, service.runDir, *guestSession, ticket, spec, execution.OutputDirectory, service.storageMonitor)
			cancelCollection()
		} else {
			reasonCode := job.ArtifactReasonGuestUnknown
			if jobContext.Err() != nil {
				reasonCode = job.ArtifactReasonCancelled
			}
			collectionResult, collectionErr = job.ArtifactCollectionFailure(spec, reasonCode)
		}
		if collectionErr != nil {
			collectionResult, collectionErr = job.ArtifactCollectionFailure(spec, job.ArtifactReasonStoreFailed)
		}
		if execution.OutputDirectory == "" {
			execution.OutputDirectory = job.JobOutputDirectory(ticket)
		}
		if collectionErr == nil {
			if err := job.WriteArtifactManifest(service.runDir, ticket, spec, collectionResult); err != nil {
				collectionResult, collectionErr = job.ArtifactCollectionFailure(spec, job.ArtifactReasonStoreFailed)
			}
		}
		if collectionErr == nil {
			collection = &collectionResult
		}
	}
	var guestTreeCleanupErr error
	if guestSession != nil {
		cleanupContext, cleanupCancel := context.WithTimeout(context.Background(), 20*time.Second)
		guestTreeCleanupErr = service.ops.cleanup(cleanupContext, *guestSession, ticket)
		cleanupCancel()
		if guestTreeCleanupErr != nil {
			cleanupReasons = append(cleanupReasons, "GUEST_JOB_TREE_CLEANUP_FAILED")
		}
	}
	completedAt := time.Now()
	input := job.OutcomeInput{
		Execution: &execution, ExpectedArtifacts: append([]job.Artifact{}, spec.Artifacts...),
		Collection: collection, CleanupReasonCodes: cleanupReasons,
	}
	_, document, persistErr := service.store.CompleteOutcome(ticket, spec, input, completedAt, completedAt.Sub(started))
	if persistErr != nil {
		_, unknownErr := service.store.MarkUnknown(ticket.JobID, ticket.Nonce, "JOB_RESULT_PERSIST_FAILED")
		persistErr = errors.Join(persistErr, unknownErr)
		document = job.JobResultDocument{}
	}
	persistErr = errors.Join(persistErr, sourceCleanupErr, sourceStorageErr, guestTreeCleanupErr)
	var result *job.JobResultDocument
	if document.RunID != "" {
		result = &document
	}
	if service.finish != nil {
		if err := service.finish(result, persistErr); err != nil {
			persistErr = errors.Join(persistErr, err)
		}
	}
	service.mu.Lock()
	if service.activeID == ticket.JobID {
		service.activeID = ""
		service.cancel = nil
		close(service.done)
	}
	service.mu.Unlock()
}

func wipeSecretValueMap(values map[string][]byte) {
	for reference, value := range values {
		clear(value)
		delete(values, reference)
	}
}

func collectGuestJobArtifacts(ctx context.Context, runDir string, session guestprobe.GuestCommandSession, ticket job.DispatchTicket, spec job.Spec, outputDirectory string, monitor *storage.Monitor) (job.CollectionResult, error) {
	if ticket.JobID == "" || outputDirectory != job.JobOutputDirectory(ticket) {
		return job.ArtifactCollectionFailure(spec, job.ArtifactReasonStoreFailed)
	}
	evidence, err := guestprobe.InspectGuestArtifacts(ctx, session, ticket, spec)
	if err != nil {
		reasonCode := job.ArtifactReasonGuestUnknown
		if ctx != nil && ctx.Err() != nil {
			reasonCode = job.ArtifactReasonCancelled
		}
		return job.ArtifactCollectionFailure(spec, reasonCode)
	}
	source, err := guestprobe.NewGuestArtifactSource(session, ticket, spec, evidence)
	if err != nil {
		return job.ArtifactCollectionFailure(spec, job.ArtifactReasonTransferFailed)
	}
	destination := filepath.Join(runDir, filepath.FromSlash(outputDirectory), "artifacts")
	collection, err := job.CollectArtifactsWithMonitor(ctx, spec, evidence, source, destination, job.DefaultPolicy(), monitor)
	if err != nil {
		return job.ArtifactCollectionFailure(spec, job.ArtifactReasonStoreFailed)
	}
	return collection, nil
}

func (service *daemonGuestJobService) preDispatchFailure(spec job.Spec, ctx context.Context, cause error, fallback string) (job.CommandExecutionSummary, error) {
	if ctx.Err() != nil {
		return notStartedExecution(spec, service.executionInterruption(ctx, ctx.Err())), nil
	}
	var probeErr *guestprobe.ProbeError
	if errors.As(cause, &probeErr) && validJobReasonCode(probeErr.Code) {
		fallback = probeErr.Code
		if detail := probeErr.PrivateDiagnostic(); detail != "" {
			_ = writeGuestJobPreDispatchFailure(service.runDir, service.config.RunID, spec.RequestID, probeErr.Code, probeErr.Error(), detail)
		}
	}
	return notStartedExecution(spec, fallback), nil
}

func (service *daemonGuestJobService) executionInterruption(ctx context.Context, err error) string {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return job.ExecutionReasonJobTimeout
	}
	if reason, interruptedBySupervisor := supervisorInterruptionReason(ctx); interruptedBySupervisor {
		return reason
	}
	if errors.Is(err, context.Canceled) || errors.Is(ctx.Err(), context.Canceled) {
		return job.ExecutionReasonCancelled
	}
	return job.ExecutionReasonTransportError
}

func supervisorInterruptionReason(ctx context.Context) (string, bool) {
	if ctx == nil {
		return "", false
	}
	if cause := context.Cause(ctx); cause != nil && !errors.Is(cause, context.Canceled) && !errors.Is(cause, context.DeadlineExceeded) {
		return storageReasonCode(cause), true
	}
	return "", false
}

func notStartedExecution(spec job.Spec, reason string) job.CommandExecutionSummary {
	state := job.ExecutionInfrastructureError
	switch reason {
	case job.ExecutionReasonJobTimeout:
		state = job.ExecutionTimedOut
	case job.ExecutionReasonCancelled:
		state = job.ExecutionCancelled
	}
	commands := make([]job.CommandRecord, len(spec.Commands))
	for index, command := range spec.Commands {
		commands[index] = job.CommandRecord{Index: index, Status: job.CommandNotStarted, TimeoutSeconds: command.TimeoutSeconds}
	}
	infrastructure := []string{}
	if state == job.ExecutionInfrastructureError {
		infrastructure = append(infrastructure, reason)
	}
	return job.CommandExecutionSummary{
		State: state, PrimaryReasonCode: reason, InfrastructureReasons: infrastructure,
		Commands: commands,
	}
}

func validJobReasonCode(value string) bool {
	if value == "" || len(value) > 128 {
		return false
	}
	for _, char := range value {
		if char >= 'A' && char <= 'Z' || char >= '0' && char <= '9' || char == '_' {
			continue
		}
		return false
	}
	return true
}

func (service *daemonGuestJobService) status(ctx context.Context, jobID string) (ControlJobResponse, error) {
	if ctx == nil || ctx.Err() != nil {
		return ControlJobResponse{}, errors.New("job status context is unavailable")
	}
	service.mu.Lock()
	store := service.store
	service.mu.Unlock()
	if store == nil {
		return ControlJobResponse{}, job.ErrJobNotFound
	}
	record, exists, err := store.Get()
	if err != nil {
		return ControlJobResponse{}, err
	}
	if !exists || record.JobID != jobID {
		return ControlJobResponse{}, job.ErrJobNotFound
	}
	return controlJobResponseForRecord(record), nil
}

func (service *daemonGuestJobService) cancelJob(ctx context.Context, jobID string) (ControlJobResponse, error) {
	if ctx == nil || ctx.Err() != nil {
		return ControlJobResponse{}, errors.New("job cancellation context is unavailable")
	}
	service.mu.Lock()
	store := service.store
	cancel := service.cancel
	activeID := service.activeID
	service.mu.Unlock()
	if store == nil {
		return ControlJobResponse{}, job.ErrJobNotFound
	}
	record, exists, err := store.Get()
	if err != nil {
		return ControlJobResponse{}, err
	}
	if !exists || record.JobID != jobID {
		return ControlJobResponse{}, job.ErrJobNotFound
	}
	if activeID == jobID && cancel != nil {
		cancel(context.Canceled)
	}
	return controlJobResponseForRecord(record), nil
}

func (service *daemonGuestJobService) cancelAndWait(cause error) {
	service.mu.Lock()
	cancel, done := service.cancel, service.done
	service.mu.Unlock()
	if cancel == nil || done == nil {
		return
	}
	if cause == nil {
		cause = context.Canceled
	}
	cancel(cause)
	<-done
}

func (service *daemonGuestJobService) close() error {
	service.cancelAndWait(nil)
	service.mu.Lock()
	store := service.store
	service.store = nil
	service.mu.Unlock()
	var err error
	if store != nil {
		err = store.Close()
	}
	return errors.Join(err, service.cleanupRunAuth())
}

func (service *daemonGuestJobService) credentialsForJob(ctx context.Context, timeout time.Duration) (guestprobe.Credentials, error) {
	service.mu.Lock()
	if service.authReady {
		credentials := service.jobCredentials
		service.mu.Unlock()
		return credentials, nil
	}
	if service.authAttempted {
		service.mu.Unlock()
		return guestprobe.Credentials{}, errors.New("per-run SSH authentication rotation has already failed or is active")
	}
	service.authAttempted = true
	config := service.config.GuestReadiness
	rotateAuth := service.ops.rotateAuth
	service.mu.Unlock()
	if config == nil {
		return guestprobe.Credentials{}, errors.New("per-run SSH authentication requires guest readiness inputs")
	}
	bootstrap := guestprobe.Credentials{
		Username: config.Username, IdentityFile: config.IdentityFile,
		KnownHostsFile: config.KnownHostsFile, HostKeyAlias: config.HostKeyAlias,
	}
	if service.config.VMappleDisks != nil && service.config.VMappleDisks.RetainForEACS {
		// Retained qualification runs are resumable snapshots. Rotating the
		// bootstrap identity inside a user job would leave the persisted guest
		// locked out of the private run-local credential needed to resume it.
		service.mu.Lock()
		service.jobCredentials = bootstrap
		service.authReady = true
		service.mu.Unlock()
		return bootstrap, nil
	}
	if rotateAuth == nil {
		service.mu.Lock()
		service.jobCredentials = bootstrap
		service.authReady = true
		service.mu.Unlock()
		return bootstrap, nil
	}
	credentials, cleanup, err := rotateAuth(ctx, guestprobe.AuthRotationRequest{
		SSHProgram: config.SSHProgram, RunID: service.config.RunID, Port: service.config.Network.SSHHostPort,
		Bootstrap: bootstrap, RunDir: service.runDir, Timeout: timeout,
	})
	if err != nil {
		if cleanup != nil {
			_ = cleanup()
		}
		return guestprobe.Credentials{}, err
	}
	if cleanup == nil || credentials.Username != bootstrap.Username || credentials.IdentityFile == bootstrap.IdentityFile ||
		credentials.KnownHostsFile != bootstrap.KnownHostsFile || credentials.HostKeyAlias != bootstrap.HostKeyAlias {
		if cleanup != nil {
			_ = cleanup()
		}
		return guestprobe.Credentials{}, errors.New("per-run SSH identity did not preserve the pinned guest and host identity")
	}
	if err := guestprobe.ValidateInputs(config.SSHProgram, credentials); err != nil {
		if cleanup != nil {
			_ = cleanup()
		}
		return guestprobe.Credentials{}, errors.New("per-run SSH identity is not a valid private key with the pinned host key")
	}
	service.mu.Lock()
	service.jobCredentials = credentials
	service.authCleanup = cleanup
	service.authReady = true
	service.mu.Unlock()
	return credentials, nil
}

func (service *daemonGuestJobService) cleanupRunAuth() error {
	service.mu.Lock()
	cleanup := service.authCleanup
	service.mu.Unlock()
	if cleanup == nil {
		return nil
	}
	if err := cleanup(); err != nil {
		return err
	}
	service.mu.Lock()
	service.authCleanup = nil
	service.mu.Unlock()
	return nil
}

func controlJobResponseForRecord(record job.Record) ControlJobResponse {
	return ControlJobResponse{JobID: record.JobID, State: string(record.State), Result: append(json.RawMessage(nil), record.Result...)}
}

type daemonGuestCommandRunner struct {
	session guestprobe.GuestCommandSession
	store   *job.Store
	ticket  job.DispatchTicket
}

func (runner daemonGuestCommandRunner) RunCommand(ctx context.Context, request job.CommandRequest, stdout, stderr io.Writer) (job.CommandTermination, error) {
	return guestprobe.RunGuestCommand(ctx, runner.session, request, stdout, stderr, guestprobe.DurableJobAcknowledger(runner.store, runner.ticket))
}
