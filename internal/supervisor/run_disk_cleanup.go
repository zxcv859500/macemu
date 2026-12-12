package supervisor

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/zxcv859500/macemu/internal/imagemanifest"
	"github.com/zxcv859500/macemu/internal/qcow2overlay"
)

const runBaseIntegrityTimeout = 10 * time.Minute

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
		for _, path := range []string{overlay.Path, overlay.AuxPath} {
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
	if err := imagemanifest.CheckUsable(manifest, disks.BackendID); err != nil {
		return err
	}
	if manifest.ImageID != overlay.ImageID || manifest.Machine.ECIDDecimal == nil || *manifest.Machine.ECIDDecimal != overlay.ECIDDecimal {
		return errors.New("image identity or ECID no longer matches the prepared run disks")
	}
	imageDir := filepath.Join(disks.ImageStoreDir, disks.ImageID)
	rootPath := filepath.Join(imageDir, filepath.FromSlash(manifest.Root.Path))
	if filepath.Clean(rootPath) != filepath.Clean(overlay.BasePath) || manifest.Root.Format != overlay.BaseFormat {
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
	if verification.RootSHA256 != overlay.BaseSHA256 || verification.RootFormat != overlay.BaseFormat || verification.AuxBytes != vmappleAuxDiskBytes {
		return errors.New("verified root/AUX digest, format, or AUX size differs from the prepared base tuple")
	}
	return nil
}
