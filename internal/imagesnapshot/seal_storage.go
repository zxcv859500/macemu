package imagesnapshot

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"

	"github.com/zxcv859500/macemu/internal/storage"
)

const (
	sealCopyAllocationSlack           = uint64(1024)    // Two regular-file allocation units of 512 bytes.
	sealMinimumRetainedFreeSpaceBytes = uint64(1) << 30 // Match the minimum floor used by storage preflight.
)

type sealStorageProgress struct {
	monitor     *storage.Monitor
	rootPath    string
	auxPath     string
	rootBytes   uint64
	auxBytes    uint64
	copiedBytes uint64
	highWater   uint64
	estimate    storage.Estimate
}

func newSealStorageProgress(directory string, rootBytes, auxBytes int64) (*sealStorageProgress, error) {
	if directory == "" || rootBytes <= 0 || auxBytes <= 0 || uint64(rootBytes) > math.MaxUint64-uint64(auxBytes) {
		return nil, fmt.Errorf("image seal: invalid base-image copy size")
	}
	copyBytes := uint64(rootBytes) + uint64(auxBytes)
	if copyBytes > math.MaxUint64-sealCopyAllocationSlack {
		return nil, fmt.Errorf("image seal: base-image copy size overflows storage budget")
	}
	known := func(bytes uint64) storage.Bound { return storage.Bound{Bytes: bytes, Known: true} }
	monitor, estimate, err := storage.NewMonitor(directory, storage.Inputs{
		BaseImageDataBytes:          known(copyBytes + sealCopyAllocationSlack),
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
		return nil, fmt.Errorf("image seal: reserve base-image copy storage: %w", err)
	}
	return &sealStorageProgress{
		monitor: monitor, rootBytes: uint64(rootBytes), auxBytes: uint64(auxBytes), estimate: estimate,
	}, nil
}

func (p *sealStorageProgress) setTargets(rootPath, auxPath string) {
	p.rootPath, p.auxPath = rootPath, auxPath
}

func (p *sealStorageProgress) copyFile(ctx context.Context, source, destination string, expectedBytes int64, root bool) error {
	if p == nil || p.monitor == nil || expectedBytes <= 0 {
		return fmt.Errorf("image seal: storage progress is not initialized")
	}
	expected := uint64(expectedBytes)
	limit := p.auxBytes
	if root {
		limit = p.rootBytes
		if p.copiedBytes != 0 {
			return fmt.Errorf("image seal: root disk must be copied before AUX")
		}
	} else if p.copiedBytes != p.rootBytes {
		return fmt.Errorf("image seal: AUX disk copy is out of order")
	}
	if expected != limit || p.copiedBytes > p.rootBytes+p.auxBytes || expected > p.rootBytes+p.auxBytes-p.copiedBytes {
		return fmt.Errorf("image seal: base-image copy does not match its reserved size")
	}
	report := func(fileWritten uint64) error {
		if fileWritten > expected || p.copiedBytes > math.MaxUint64-fileWritten {
			return fmt.Errorf("image seal: copied byte count overflowed its reservation")
		}
		written := p.copiedBytes + fileWritten
		allocated, err := p.measureAllocated()
		if err != nil {
			return err
		}
		if allocated < written {
			allocated = written
		}
		if allocated < p.highWater {
			allocated = p.highWater
		}
		estimate, err := p.monitor.ReportAllocated(storage.ComponentBaseImageData, allocated)
		if err != nil {
			return fmt.Errorf("image seal: report base-image copy allocation at %d written and %d allocated bytes: %w", written, allocated, err)
		}
		p.highWater, p.estimate = allocated, estimate
		return nil
	}
	if err := copyPrivateFileWithProgress(ctx, source, destination, expectedBytes, report); err != nil {
		return err
	}
	if err := report(expected); err != nil {
		return err
	}
	p.copiedBytes += expected
	return nil
}

func (p *sealStorageProgress) complete() error {
	if p == nil || p.monitor == nil || p.copiedBytes != p.rootBytes+p.auxBytes {
		return fmt.Errorf("image seal: base-image copies did not complete their reservation")
	}
	allocated, err := p.measureAllocated()
	if err != nil {
		return err
	}
	if allocated < p.copiedBytes {
		allocated = p.copiedBytes
	}
	if allocated < p.highWater {
		allocated = p.highWater
	}
	estimate, err := p.monitor.CompletePhase(storage.ComponentBaseImageData, allocated)
	if err != nil {
		return fmt.Errorf("image seal: complete base-image copy allocation: %w", err)
	}
	p.highWater, p.estimate = allocated, estimate
	return nil
}

func (p *sealStorageProgress) measureAllocated() (uint64, error) {
	var total uint64
	for _, path := range []string{p.rootPath, p.auxPath} {
		if path == "" {
			continue
		}
		if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
			continue
		} else if err != nil {
			return 0, fmt.Errorf("image seal: inspect copied disk allocation: %w", err)
		}
		allocated, err := storage.AllocatedBytes(path)
		if err != nil {
			return 0, fmt.Errorf("image seal: measure copied disk allocation: %w", err)
		}
		if math.MaxUint64-total < allocated {
			return 0, fmt.Errorf("image seal: copied disk allocation overflows")
		}
		total += allocated
	}
	return total, nil
}
