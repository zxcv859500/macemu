package supervisor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/zxcv859500/macemu/internal/guestprobe"
	"github.com/zxcv859500/macemu/internal/imagemanifest"
	"github.com/zxcv859500/macemu/internal/job"
	"github.com/zxcv859500/macemu/internal/qcow2overlay"
	"github.com/zxcv859500/macemu/internal/readiness"
	"github.com/zxcv859500/macemu/internal/runevidence"
	"github.com/zxcv859500/macemu/internal/storage"
)

const runBaseIntegrityTimeout = 10 * time.Minute

const maxRunInputEvidenceBytes = 1 << 20

// applyRunInputDigestEvidence binds a final job result to the private input
// records written by runconfig.Resolve. It checks those records against this
// run's daemon config and the current immutable image manifest before copying
// their digests into the run-level result.
func applyRunInputDigestEvidence(config DaemonConfig, evidence *RunResultEvidence) error {
	if evidence == nil || config.VMappleDisks == nil {
		return errors.New("resolved managed image inputs are unavailable")
	}
	runDir := filepath.Clean(filepath.Dir(config.QEMU.QMPPath))
	buildBytes, err := readPrivateRunInputEvidence(runDir, "build-manifest.json")
	if err != nil {
		return fmt.Errorf("read build manifest: %w", err)
	}
	build, err := runevidence.ParseBuildManifest(buildBytes)
	if err != nil {
		return fmt.Errorf("parse build manifest: %w", err)
	}
	runtimeBytes, err := readPrivateRunInputEvidence(runDir, "runtime-resolved.json")
	if err != nil {
		return fmt.Errorf("read resolved runtime: %w", err)
	}
	runtimeEvidence, err := runevidence.ParseRuntimeResolved(runtimeBytes)
	if err != nil {
		return fmt.Errorf("parse resolved runtime: %w", err)
	}
	disks := config.VMappleDisks
	if build.Status != "resolved" || runtimeEvidence.Status != "resolved" ||
		build.RunID != config.RunID || runtimeEvidence.RunID != config.RunID ||
		build.BackendID != disks.BackendID || runtimeEvidence.BackendID != disks.BackendID ||
		build.BackendProfileSHA256 != runtimeEvidence.BackendProfileSHA256 || runtimeEvidence.ImageID != disks.ImageID {
		return errors.New("resolved build/runtime records do not match this run's backend and image tuple")
	}
	imageDir := filepath.Join(disks.ImageStoreDir, disks.ImageID)
	manifestBytes, err := readPrivateRunInputEvidence(imageDir, "manifest.json")
	if err != nil {
		return fmt.Errorf("read immutable image manifest: %w", err)
	}
	manifest, err := imagemanifest.Decode(manifestBytes)
	if err != nil {
		return fmt.Errorf("parse immutable image manifest: %w", err)
	}
	manifestDigest := sha256.Sum256(manifestBytes)
	if manifest.ImageID != disks.ImageID || hex.EncodeToString(manifestDigest[:]) != runtimeEvidence.ImageManifestSHA256 ||
		manifest.Root.SHA256 == nil || *manifest.Root.SHA256 != runtimeEvidence.ImageRootSHA256 ||
		manifest.Aux.SHA256 == nil || *manifest.Aux.SHA256 != runtimeEvidence.ImageAuxSHA256 {
		return errors.New("resolved runtime image digests do not match the immutable image manifest")
	}
	evidence.BackendManifestSHA256 = stringPointer("sha256:" + build.BackendProfileSHA256)
	evidence.ImageManifestSHA256 = stringPointer("sha256:" + runtimeEvidence.ImageManifestSHA256)
	evidence.RuntimeSHA256 = stringPointer("sha256:" + runtimeEvidence.RuntimeSHA256)
	if evidence.JobResult != nil {
		if !validPrefixedSHA256(&evidence.JobResult.JobSpecDigest) {
			return errors.New("job specification digest is invalid")
		}
		evidence.ProfileSHA256 = stringPointer(evidence.JobResult.JobSpecDigest)
	}
	return nil
}

func readPrivateRunInputEvidence(directory, name string) ([]byte, error) {
	if err := requirePrivateDirectory(directory); err != nil {
		return nil, err
	}
	path := filepath.Join(directory, name)
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 || info.Size() > maxRunInputEvidenceBytes {
		return nil, errors.New("record must be a private regular file within the size limit")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	opened, statErr := file.Stat()
	if statErr == nil && (!os.SameFile(info, opened) || !opened.Mode().IsRegular() || opened.Size() != info.Size()) {
		statErr = errors.New("record changed while opening")
	}
	var data []byte
	if statErr == nil {
		data, statErr = io.ReadAll(io.LimitReader(file, maxRunInputEvidenceBytes+1))
		if statErr == nil && len(data) > maxRunInputEvidenceBytes {
			statErr = errors.New("record exceeds the size limit")
		}
	}
	closeErr := file.Close()
	if err := errors.Join(statErr, closeErr); err != nil {
		return nil, err
	}
	return data, nil
}

// canRetainRunDisksForPromotion admits a run disk pair only after a passed
// native-smoke job and an observed guest-initiated, successful QEMU exit.
// Retention remains a candidate artifact; promotion performs its own checks.
func canRetainRunDisksForPromotion(config DaemonConfig, stop StopResult, document *job.JobResultDocument, jobErr error, ready *OSReadyEvidence, native *NativeReadinessEvidence, handoff *guestprobe.BaselineAuthRotationEvidence) bool {
	if config.VMappleDisks == nil || !config.VMappleDisks.RetainForPromotion ||
		config.PromotionBootstrap == nil ||
		config.ValidationReadiness == nil || config.ValidationReadiness.Profile != readiness.NativeSmokeV1ID ||
		config.ValidationReadiness.Version != readiness.NativeSmokeV1Version {
		return false
	}
	if handoff == nil || handoff.Validate() != nil || handoff.RunID != config.RunID ||
		handoff.PreviousBootstrapPublicKeySHA256 != config.PromotionBootstrap.PreviousBootstrapIdentitySHA256 ||
		!handoff.NewBaselinePrivateKeyOutsideRun {
		return false
	}
	if jobErr != nil || document == nil || document.Outcome != job.OutcomePassed || document.GuestJobOutcome != job.GuestJobPassed ||
		document.GuestExitCode == nil || *document.GuestExitCode != 0 {
		return false
	}
	if !stop.ProcessExited || stop.Forced || !stop.GuestShutdown ||
		(stop.Method != "guest-powerdown" && stop.Method != "guest-shutdown") || stop.ExitCode != 0 {
		return false
	}
	if ready == nil || ready.Validate() != nil || native == nil || native.ValidatePassed() != nil {
		return false
	}
	if handoff.GuestHostKeySHA256 != ready.KnownHostsSHA256 {
		return false
	}
	return true
}

func validatePromotionCopyBudget(config DaemonConfig, overlay qcow2overlay.Overlay) error {
	if config.VMappleDisks == nil || !config.VMappleDisks.RetainForPromotion {
		return nil
	}
	if overlay.VirtualBytes <= 0 {
		return fmt.Errorf("%w: retained root virtual size is unavailable", storage.ErrResourceEstimateRequired)
	}
	bound := config.Storage.Budget.BaseImageDataBytes
	wantBytes := uint64(overlay.VirtualBytes) + vmappleAuxDiskBytes
	if !bound.Known || bound.Bytes < wantBytes {
		return fmt.Errorf("%w: retain_for_promotion needs a known full root/AUX copy bound of at least %d bytes", storage.ErrResourceEstimateRequired, wantBytes)
	}
	return nil
}

// verifyRetainedRunDisks syncs and checks the private writable files before
// the supervisor leaves them in the run directory for a later promotion step.
func verifyRetainedRunDisks(config DaemonConfig, overlay qcow2overlay.Overlay) error {
	runDir := filepath.Clean(filepath.Dir(config.QEMU.QMPPath))
	if overlay.NBDURI != "" {
		return errors.New("retained striped QCOW2 overlays require snapshot tooling that reopens the shard descriptor")
	}
	if overlay.Path != filepath.Join(runDir, "root-overlay.qcow2") ||
		overlay.AuxPath != filepath.Join(runDir, "aux.img.trimmed") {
		return errors.New("retained run disks: paths do not match the private QEMU run directory")
	}
	if err := requirePrivateDirectory(runDir); err != nil {
		return fmt.Errorf("retained run disks: %w", err)
	}
	for _, item := range []struct {
		path      string
		wantBytes int64
	}{
		{path: overlay.Path},
		{path: overlay.AuxPath, wantBytes: vmappleAuxDiskBytes},
	} {
		info, err := os.Lstat(item.path)
		if err != nil {
			return fmt.Errorf("retained run disks: inspect %s: %w", filepath.Base(item.path), err)
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 ||
			info.Size() <= 0 || item.wantBytes > 0 && info.Size() != item.wantBytes {
			return fmt.Errorf("retained run disks: %s is not a private regular file with the expected size", filepath.Base(item.path))
		}
		file, err := os.Open(item.path)
		if err != nil {
			return fmt.Errorf("retained run disks: open %s: %w", filepath.Base(item.path), err)
		}
		opened, statErr := file.Stat()
		if statErr == nil && (!opened.Mode().IsRegular() || !os.SameFile(info, opened) || opened.Size() != info.Size()) {
			statErr = errors.New("file changed while opening")
		}
		if statErr == nil {
			statErr = file.Sync()
		}
		closeErr := file.Close()
		if err := errors.Join(statErr, closeErr); err != nil {
			return fmt.Errorf("retained run disks: sync %s: %w", filepath.Base(item.path), err)
		}
	}
	if err := syncDirectory(runDir); err != nil {
		return fmt.Errorf("retained run disks: sync private run directory: %w", err)
	}
	return nil
}

// cleanupVMappleRunDisks removes the writable run disks only after QEMU exit,
// then verifies that the immutable root/AUX tuple still matches its manifest.
func cleanupVMappleRunDisks(ctx context.Context, config DaemonConfig, overlay *qcow2overlay.Overlay, qemuExited bool) (removed bool, baseIntegrityVerified *bool, retErr error) {
	if overlay == nil {
		return false, nil, nil
	}
	if !qemuExited {
		return false, nil, errors.New("run disk cleanup: QEMU exit must be confirmed before removing writable disks")
	}
	removeErr := overlay.RemoveAfterQEMUExit()
	if removeErr == nil {
		removed = true
		for _, path := range overlay.OwnedPaths() {
			if path == "" {
				continue
			}
			if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
				if err == nil {
					removeErr = fmt.Errorf("run disk cleanup: owned disk remains after removal: %s", filepath.Base(path))
				} else {
					removeErr = fmt.Errorf("run disk cleanup: verify owned disk removal: %w", err)
				}
				removed = false
				break
			}
		}
	}
	verifyErr := verifyRunBaseIntegrity(ctx, config, *overlay)
	verified := verifyErr == nil
	baseIntegrityVerified = &verified
	if removeErr != nil {
		removeErr = fmt.Errorf("run disk cleanup: %w", removeErr)
	}
	if verifyErr != nil {
		verifyErr = fmt.Errorf("run base integrity: %w", verifyErr)
	}
	return removed, baseIntegrityVerified, errors.Join(removeErr, verifyErr)
}

func verifyRunBaseIntegrity(ctx context.Context, config DaemonConfig, overlay qcow2overlay.Overlay) error {
	if ctx == nil || ctx.Err() != nil {
		if ctx == nil {
			return errors.New("verification context is required")
		}
		return ctx.Err()
	}
	disks := config.VMappleDisks
	if disks == nil {
		return errors.New("managed VMapple image configuration is unavailable")
	}
	manifest, err := imagemanifest.LoadPrivate(disks.ImageStoreDir, disks.ImageID)
	if err != nil {
		return err
	}
	if manifest.ImageID != overlay.ImageID || manifest.Machine.ECIDDecimal == nil || *manifest.Machine.ECIDDecimal != overlay.ECIDDecimal {
		return errors.New("image identity or ECID no longer matches the prepared run disks")
	}
	imageDir := filepath.Join(disks.ImageStoreDir, disks.ImageID)
	rootPath := filepath.Join(imageDir, filepath.FromSlash(manifest.Root.Path))
	if disks.RangeBackedBaseManifestPath != "" {
		if manifest.Root.SHA256 == nil || overlay.BaseFormat != "raw" || overlay.BaseNBDURI == "" ||
			overlay.BaseSHA256 != *manifest.Root.SHA256 {
			return errors.New("range-backed root identity or pflash mapping differs from the prepared image tuple")
		}
		if err := qcow2overlay.VerifyRangeBackedBaseIdentity(disks.RangeBackedBaseManifestPath, overlay.BaseSHA256, overlay.VirtualBytes); err != nil {
			return fmt.Errorf("verify range-backed root identity: %w", err)
		}
		if disks.RangeBackedBaseStrict {
			if overlay.BasePath != "" {
				return errors.New("strict range-backed run retained an unexpected source-root path")
			}
			verification, err := imagemanifest.VerifyAuxAndRestoreConfig(ctx, imageDir, manifest)
			if err != nil {
				return err
			}
			if verification.AuxBytes != vmappleAuxDiskBytes {
				return errors.New("verified AUX size differs from the prepared base tuple")
			}
			return nil
		}
		if filepath.Clean(rootPath) != filepath.Clean(overlay.BasePath) {
			return errors.New("image root path no longer matches the read-through run")
		}
	} else if filepath.Clean(rootPath) != filepath.Clean(overlay.BasePath) || manifest.Root.Format != overlay.BaseFormat {
		return errors.New("image root path or format no longer matches the prepared run disks")
	}
	root, err := os.OpenRoot(imageDir)
	if err != nil {
		return err
	}
	for _, name := range []string{manifest.Root.Path, manifest.Aux.Path} {
		info, statErr := root.Lstat(filepath.FromSlash(name))
		if statErr != nil {
			_ = root.Close()
			return statErr
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Mode().Perm()&0o222 != 0 {
			_ = root.Close()
			return fmt.Errorf("immutable base file %q is writable or not a regular non-symlink file", name)
		}
	}
	if err := root.Close(); err != nil {
		return err
	}
	verification, err := imagemanifest.VerifyFiles(ctx, imageDir, manifest)
	if err != nil {
		return err
	}
	if verification.RootSHA256 != overlay.BaseSHA256 || verification.RootFormat != manifest.Root.Format || verification.AuxBytes != vmappleAuxDiskBytes {
		return errors.New("verified root/AUX digest, format, or AUX size differs from the prepared base tuple")
	}
	return nil
}
