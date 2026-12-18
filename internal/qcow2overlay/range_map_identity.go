package qcow2overlay

import (
	"errors"
	"math"
	"strings"

	"github.com/zxcv859500/macemu/internal/rangebacked"
)

// VerifyRangeBackedBaseIdentity validates a local sparse map and binds it to
// the source root recorded in the private image manifest. The map's per-range
// hashes authenticate bytes as they are served; expectedSize binds its guest
// disk geometry to the retained overlay.
func VerifyRangeBackedBaseIdentity(path, expectedRootSHA256 string, expectedSize int64) error {
	size, err := InspectRangeBackedBaseIdentity(path, expectedRootSHA256)
	if err != nil {
		return err
	}
	if size != expectedSize {
		return errors.New("qcow2 overlay: range-backed base map has a different guest disk size")
	}
	return nil
}

// InspectRangeBackedBaseIdentity validates a local sparse map, binds it to the
// source root recorded in the private image manifest, and returns its logical
// guest disk size.
func InspectRangeBackedBaseIdentity(path, expectedRootSHA256 string) (int64, error) {
	if len(expectedRootSHA256) != 64 {
		return 0, errors.New("qcow2 overlay: invalid range-backed source identity")
	}
	manifest, err := rangebacked.InspectManifest(path, rangebacked.Options{CacheBytes: 64 << 20})
	if err != nil {
		return 0, err
	}
	if !strings.EqualFold(manifest.SourceRootSHA256, expectedRootSHA256) {
		return 0, errors.New("qcow2 overlay: range-backed base map belongs to a different source root")
	}
	if manifest.SizeBytes == 0 || manifest.SizeBytes > math.MaxInt64 {
		return 0, errors.New("qcow2 overlay: range-backed base map has an invalid guest disk size")
	}
	return int64(manifest.SizeBytes), nil
}
