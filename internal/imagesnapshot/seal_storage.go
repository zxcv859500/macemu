package imagesnapshot

import (
	"context"
	"fmt"
	"math"

	"github.com/zxcv859500/macemu/internal/storage"
)

const (
	sealCopyAllocationSlack           = baseImageCopyAllocationSlack
	sealMinimumRetainedFreeSpaceBytes = baseImageMinimumRetainedFreeSpaceBytes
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
	monitor, estimate, rootSize, auxSize, err := newBaseImageStorageMonitor(directory, rootBytes, auxBytes)
	if err != nil {
		return nil, fmt.Errorf("image seal: reserve base-image copy storage: %w", err)
	}
	return &sealStorageProgress{
		monitor: monitor, rootBytes: rootSize, auxBytes: auxSize, estimate: estimate,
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
		allocated, err := measureBaseImageAllocation(p.rootPath, p.auxPath)
		if err != nil {
			return fmt.Errorf("image seal: %w", err)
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
	allocated, err := measureBaseImageAllocation(p.rootPath, p.auxPath)
	if err != nil {
		return fmt.Errorf("image seal: %w", err)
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
