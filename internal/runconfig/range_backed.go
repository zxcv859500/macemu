package runconfig

import (
	"context"
	"errors"
	"fmt"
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
	mapManifest, err := rangebacked.InspectManifest(rangeMapPath, rangebacked.Options{})
	if err != nil {
		return imagemanifest.FileVerification{}, fmt.Errorf("inspect strict source map: %w", err)
	}
	if manifest.Root.SHA256 == nil {
		return imagemanifest.FileVerification{}, errors.New("strict range-backed image verification requires a pinned root identity")
	}
	if !strings.EqualFold(mapManifest.SourceRootSHA256, *manifest.Root.SHA256) {
		return imagemanifest.FileVerification{}, errors.New("strict source map is not bound to the pinned image root")
	}
	if mapManifest.SizeBytes == 0 || mapManifest.SizeBytes > uint64(^uint64(0)>>1) {
		return imagemanifest.FileVerification{}, errors.New("strict source map has an invalid guest disk size")
	}
	verification, err := imagemanifest.VerifyAuxAndRestoreConfig(ctx, imageDir, manifest)
	if err != nil {
		return imagemanifest.FileVerification{}, err
	}
	if manifest.Root.RangeBackedManifestPath != nil {
		storedPath := filepath.Join(imageDir, filepath.FromSlash(*manifest.Root.RangeBackedManifestPath))
		if filepath.Clean(storedPath) != rangeMapPath {
			return imagemanifest.FileVerification{}, errors.New("strict source map path differs from the map pinned by the image tuple")
		}
		if manifest.Root.Format != "raw" || manifest.Root.StorageDescriptorPath != nil {
			return imagemanifest.FileVerification{}, errors.New("strict source map requires a flat raw root")
		}
	} else if manifest.Root.StorageDescriptorPath != nil {
		if manifest.Root.Format != "qcow2" {
			return imagemanifest.FileVerification{}, errors.New("strict striped source map requires a QCOW2 root")
		}
		descriptorPath := filepath.Join(imageDir, filepath.FromSlash(*manifest.Root.StorageDescriptorPath))
		descriptor, err := stripenbd.ReadDescriptor(descriptorPath)
		if err != nil {
			return imagemanifest.FileVerification{}, fmt.Errorf("read striped root descriptor: %w", err)
		}
		if mapManifest.SizeBytes != descriptor.SizeBytes {
			return imagemanifest.FileVerification{}, errors.New("strict source map size differs from the striped root descriptor")
		}
	} else {
		return imagemanifest.FileVerification{}, errors.New("strict range-backed image verification requires a tuple-pinned or striped root")
	}
	verification.RootFormat = manifest.Root.Format
	verification.RootSHA256 = *manifest.Root.SHA256
	verification.RootVirtualBytes = int64(mapManifest.SizeBytes)
	return verification, nil
}
