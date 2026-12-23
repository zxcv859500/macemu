package imagesnapshot

import (
	"errors"
	"fmt"
	"math"
	"os"

	"github.com/zxcv859500/macemu/internal/storage"
)

const (
	sealMinimumRetainedFreeSpaceBytes = uint64(1) << 30
)

type sealStorageProgress struct {
	monitor     *storage.Monitor
	rootBytes   uint64
	auxBytes    uint64
	linkedBytes uint64
	estimate    storage.Estimate
}

func newSealStorageProgress(directory string, rootBytes, auxBytes int64) (*sealStorageProgress, error) {
	if directory == "" || rootBytes <= 0 || auxBytes <= 0 || uint64(rootBytes) > math.MaxUint64-uint64(auxBytes) {
		return nil, errors.New("image seal: invalid immutable base-image sizes")
	}
	known := func(bytes uint64) storage.Bound { return storage.Bound{Bytes: bytes, Known: true} }
	monitor, estimate, err := storage.NewMonitor(directory, storage.Inputs{
		BaseImageDataBytes:          known(0),
		SourcePageCacheGrowthBytes:  known(0),
		DownloadExtractionPeakBytes: known(0),
		BuildToolchainBytes:         known(0),
		RunRootAuxCopyBytes:         known(0),
		RunWritableGrowthBytes:      known(0),
		JobSourceArchiveBytes:       known(0),
		JobSourceExtractedBytes:     known(0),
		JobArtifactBytes:            known(0),
		RetainedFreeSpaceBytes:      known(sealMinimumRetainedFreeSpaceBytes),
	})
	if err != nil {
		return nil, fmt.Errorf("image seal: reserve metadata and retained-free storage: %w", err)
	}
	return &sealStorageProgress{
		monitor: monitor, rootBytes: uint64(rootBytes), auxBytes: uint64(auxBytes), estimate: estimate,
	}, nil
}

func (p *sealStorageProgress) linkFile(source, destination string, expectedBytes int64, root bool) error {
	if p == nil || p.monitor == nil || expectedBytes <= 0 {
		return fmt.Errorf("image seal: storage progress is not initialized")
	}
	expected := uint64(expectedBytes)
	limit := p.auxBytes
	if root {
		limit = p.rootBytes
		if p.linkedBytes != 0 {
			return fmt.Errorf("image seal: root disk must be linked before AUX")
		}
	} else if p.linkedBytes != p.rootBytes {
		return fmt.Errorf("image seal: AUX disk reuse is out of order")
	}
	if expected != limit || p.linkedBytes > p.rootBytes+p.auxBytes || expected > p.rootBytes+p.auxBytes-p.linkedBytes {
		return fmt.Errorf("image seal: immutable disk does not match its verified size")
	}
	info, err := privateRegularFile(source)
	if err != nil || info.Size() != expectedBytes {
		return errors.New("image seal: immutable source disk is missing or has the wrong size")
	}
	if info.Mode().Perm()&0o222 != 0 {
		return errors.New("image seal: disk reuse requires a read-only source file")
	}
	if err := os.Link(source, destination); err != nil {
		return fmt.Errorf("create same-filesystem immutable disk link: %w", err)
	}
	linked, err := os.Lstat(destination)
	if err != nil || !os.SameFile(info, linked) || linked.Size() != expectedBytes || linked.Mode().Perm()&0o222 != 0 {
		_ = os.Remove(destination)
		return errors.New("image seal: linked disk does not match its verified read-only source")
	}
	// The disk data already exists in this image store. A same-filesystem link
	// adds a directory entry and no root/AUX data allocation.
	p.linkedBytes += expected
	return nil
}

func (p *sealStorageProgress) complete() error {
	if p == nil || p.monitor == nil || p.linkedBytes != p.rootBytes+p.auxBytes {
		return fmt.Errorf("image seal: immutable root/AUX references did not complete")
	}
	estimate, err := p.monitor.CompletePhase(storage.ComponentBaseImageData, 0)
	if err != nil {
		return fmt.Errorf("image seal: complete immutable disk reuse: %w", err)
	}
	p.estimate = estimate
	return nil
}
