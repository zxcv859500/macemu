package runconfig

import (
	"context"
	"errors"
	"fmt"
	"math"
	"path/filepath"
	"strings"

	"github.com/zxcv859500/macemu/internal/imagemanifest"
	"github.com/zxcv859500/macemu/internal/rangebacked"
	"github.com/zxcv859500/macemu/internal/stripenbd"
)

func verifyImageTuple(ctx context.Context, imageDir string, manifest imagemanifest.Manifest, rangeMapPath string, strict bool) (imagemanifest.FileVerification, error) {
	if !strict {
		return imagemanifest.VerifyFiles(ctx, imageDir, manifest)
	}
	if rangeMapPath == "" || !filepath.IsAbs(rangeMapPath) || filepath.Clean(rangeMapPath) != rangeMapPath {
		return imagemanifest.FileVerification{}, errors.New("strict range-backed image verification requires an absolute clean map path")
	}
	if manifest.Root.SHA256 == nil || manifest.Root.StorageDescriptorPath == nil {
		return imagemanifest.FileVerification{}, errors.New("strict range-backed image verification requires a pinned striped root identity")
	}
	if manifest.Root.Format != "qcow2" {
		return imagemanifest.FileVerification{}, errors.New("strict range-backed image verification requires a QCOW2 striped root")
	}

	descriptorPath := filepath.Join(imageDir, filepath.FromSlash(*manifest.Root.StorageDescriptorPath))
	descriptor, err := stripenbd.ReadDescriptor(descriptorPath)
	if err != nil {
		return imagemanifest.FileVerification{}, fmt.Errorf("read striped root descriptor: %w", err)
	}
	mapManifest, err := rangebacked.InspectManifest(rangeMapPath, rangebacked.Options{})
	if err != nil {
		return imagemanifest.FileVerification{}, fmt.Errorf("inspect strict source map: %w", err)
	}
	if !strings.EqualFold(mapManifest.SourceRootSHA256, *manifest.Root.SHA256) {
		return imagemanifest.FileVerification{}, errors.New("strict source map is not bound to the pinned image root")
	}
	if mapManifest.SizeBytes != descriptor.SizeBytes || mapManifest.SizeBytes == 0 || mapManifest.SizeBytes > math.MaxInt64 {
		return imagemanifest.FileVerification{}, errors.New("strict source map size differs from the striped root descriptor")
	}
	verification, err := imagemanifest.VerifyAuxAndRestoreConfig(ctx, imageDir, manifest)
	if err != nil {
		return imagemanifest.FileVerification{}, err
	}
	verification.RootFormat = manifest.Root.Format
	verification.RootSHA256 = *manifest.Root.SHA256
	verification.RootVirtualBytes = int64(mapManifest.SizeBytes)
	return verification, nil
}
