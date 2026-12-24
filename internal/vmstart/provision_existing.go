package vmstart

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"

	"github.com/zxcv859500/macemu/internal/provisioning"
	"github.com/zxcv859500/macemu/internal/supervisor"
)

// ProvisionExisting completes the streamed native-toolchain stage for an
// already running OS_READY guest. Splitting it from Start lets a slow Cloud
// boot finish before the bounded toolchain, compile, and validation work
// begins, so a client execution limit cannot consume the provisioning window.
// A provisioning error leaves the guest running at OS_READY for a safe retry.
func ProvisionExisting(ctx context.Context, config supervisor.DaemonConfig, manifestPath, resourceRoot string) (*ProvisioningStage, error) {
	if ctx == nil {
		return nil, errors.New("provision existing run: context is required")
	}
	if config.RunID == "" || config.QEMU.QMPPath == "" {
		return nil, errors.New("provision existing run: validated daemon configuration is required")
	}
	manifest, err := readProvisioningManifest(manifestPath)
	if err != nil {
		return nil, err
	}
	if manifest.StreamedToolchainProfile != provisioning.CloudNativeSmokeStreamProfile {
		return nil, errors.New("provision existing run supports only the pinned streamed Cloud native-smoke profile")
	}
	if config.GuestReadiness == nil || config.ValidationReadiness == nil ||
		(config.Network.Mode != supervisor.NetworkModeProvisioning &&
			(config.Network.Mode != supervisor.NetworkModeOfflineValidation || config.VMappleDisks == nil || !config.VMappleDisks.QualificationGuestReadiness)) {
		return nil, errors.New("provision existing run requires restricted guest SSH and native validation configuration")
	}
	runDir := filepath.Dir(config.QEMU.QMPPath)
	recovered, err := supervisor.ReadJournal(filepath.Join(runDir, "journal"), config.RunID)
	if err != nil {
		return nil, fmt.Errorf("read existing run journal: %w", err)
	}
	if recovered.State != supervisor.StateOSReady || recovered.OSReady == nil {
		return nil, fmt.Errorf("provision existing run requires durable OS_READY; run is %s", recovered.State)
	}
	stage, err := stageProvisioningWhileRunReady(ctx, config, func(stageCtx context.Context) (*ProvisioningStage, error) {
		return stageCloudNativeToolchainStream(stageCtx, Inputs{ToolchainResourceRoot: resourceRoot}, config, manifest, *recovered.OSReady)
	})
	if err != nil {
		return stage, fmt.Errorf("provision existing OS_READY run: %w", err)
	}
	if stage == nil || stage.NativeReadiness == nil {
		return stage, errors.New("provision existing run completed without verified native-smoke evidence")
	}
	response, err := supervisor.Control(ctx, config.ControlSocketPath, supervisor.ControlRequest{
		Version: supervisor.ControlProtocolVersion, RunID: config.RunID, Operation: "native_validation_start",
		NativeReadiness: stage.NativeReadiness,
	})
	if err != nil {
		return stage, fmt.Errorf("start independent Cloud native validation: %w", err)
	}
	if response.OperationStatus != "succeeded" {
		return stage, fmt.Errorf("start independent Cloud native validation: %s", response.Error)
	}
	return stage, nil
}
