package imagesnapshot

import (
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/zxcv859500/macemu/internal/storage"
)

type snapshotStorageProgress struct {
	monitor       *storage.Monitor
	rootPath      string
	auxPath       string
	mapPath       string
	auxBytes      uint64
	auxBytesWrite uint64
	highWater     uint64
	estimate      storage.Estimate
}

func newRangeBackedSnapshotStorageProgress(directory string, overlayBytes uint64, auxBytes int64) (*snapshotStorageProgress, error) {
	monitor, estimate, _, auxSize, err := newRangeBackedSnapshotStorageMonitor(directory, overlayBytes, auxBytes)
	if err != nil {
		return nil, fmt.Errorf("image snapshot: reserve source-backed output storage: %w", err)
	}
	return &snapshotStorageProgress{monitor: monitor, auxBytes: auxSize, estimate: estimate}, nil
}

func newSnapshotStorageProgress(directory string, rootBytes, auxBytes int64) (*snapshotStorageProgress, error) {
	monitor, estimate, _, auxSize, err := newBaseImageStorageMonitor(directory, rootBytes, auxBytes)
	if err != nil {
		return nil, fmt.Errorf("image snapshot: reserve base-image output storage: %w", err)
	}
	return &snapshotStorageProgress{monitor: monitor, auxBytes: auxSize, estimate: estimate}, nil
}

func (p *snapshotStorageProgress) setTargets(rootPath, auxPath string) {
	p.rootPath, p.auxPath = rootPath, auxPath
}

func (p *snapshotStorageProgress) setMapTarget(path string) { p.mapPath = path }

func (p *snapshotStorageProgress) reportRootAllocation() error {
	return p.report()
}

func (p *snapshotStorageProgress) reportAuxAllocation(written uint64) error {
	if p == nil || p.monitor == nil || written > p.auxBytes || written < p.auxBytesWrite {
		return fmt.Errorf("image snapshot: invalid AUX copy progress")
	}
	previous := p.auxBytesWrite
	p.auxBytesWrite = written
	if err := p.report(); err != nil {
		p.auxBytesWrite = previous
		return err
	}
	return nil
}

func (p *snapshotStorageProgress) report() error {
	if p == nil || p.monitor == nil || p.rootPath == "" || p.auxPath == "" {
		return fmt.Errorf("image snapshot: storage progress is not initialized")
	}
	allocated, err := measureSnapshotOutputAllocation(p.rootPath, p.auxPath, p.mapPath)
	if err != nil {
		return fmt.Errorf("image snapshot: %w", err)
	}
	if allocated < p.auxBytesWrite {
		allocated = p.auxBytesWrite
	}
	if allocated < p.highWater {
		allocated = p.highWater
	}
	estimate, err := p.monitor.ReportAllocated(storage.ComponentBaseImageData, allocated)
	if err != nil {
		return fmt.Errorf("image snapshot: report base-image allocation at %d bytes: %w", allocated, err)
	}
	p.highWater, p.estimate = allocated, estimate
	return nil
}

func (p *snapshotStorageProgress) complete() error {
	if p == nil || p.monitor == nil || p.rootPath == "" || p.auxPath == "" || p.auxBytesWrite != p.auxBytes {
		return fmt.Errorf("image snapshot: base-image output phase is incomplete")
	}
	allocated, err := measureSnapshotOutputAllocation(p.rootPath, p.auxPath, p.mapPath)
	if err != nil {
		return fmt.Errorf("image snapshot: %w", err)
	}
	if allocated < p.auxBytesWrite {
		allocated = p.auxBytesWrite
	}
	if allocated < p.highWater {
		allocated = p.highWater
	}
	estimate, err := p.monitor.CompletePhase(storage.ComponentBaseImageData, allocated)
	if err != nil {
		return fmt.Errorf("image snapshot: complete base-image output allocation: %w", err)
	}
	p.highWater, p.estimate = allocated, estimate
	return nil
}

func measureSnapshotOutputAllocation(paths ...string) (uint64, error) {
	var total uint64
	for _, path := range paths {
		if path == "" {
			continue
		}
		if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
			continue
		} else if err != nil {
			return 0, fmt.Errorf("inspect snapshot output allocation: %w", err)
		}
		allocated, err := storage.AllocatedBytes(path)
		if err != nil {
			return 0, fmt.Errorf("measure snapshot output allocation: %w", err)
		}
		if allocated > ^uint64(0)-total {
			return 0, errors.New("snapshot output allocation overflows")
		}
		total += allocated
	}
	return total, nil
}

func (p *snapshotStorageProgress) copyAux(ctx context.Context, source, destination string, expectedBytes int64) error {
	if p == nil || p.monitor == nil {
		return fmt.Errorf("image snapshot: storage progress is not initialized")
	}
	if expectedBytes <= 0 || uint64(expectedBytes) != p.auxBytes {
		return fmt.Errorf("image snapshot: AUX copy does not match its storage reservation")
	}
	return copyPrivateFileWithProgress(ctx, source, destination, expectedBytes, p.reportAuxAllocation)
}
