package job

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/zxcv859500/macemu/internal/storage"
)

func estimateArchiveSpace(plan ArchiveResult, capacity filesystemCapacity, retained uint64) (SpaceEstimate, error) {
	if capacity.blockSizeBytes == 0 {
		return SpaceEstimate{}, fmt.Errorf("%w: destination filesystem reported a zero block size", ErrResourceEstimateRequired)
	}
	if plan.FileBytes < 0 || plan.Files < 0 || plan.SpaceEstimate.MetadataEntries == 0 {
		return SpaceEstimate{}, fmt.Errorf("%w: archive scan did not produce bounded size fields", ErrResourceEstimateRequired)
	}
	fileBytes := uint64(plan.FileBytes)
	files := uint64(plan.Files)
	blockOverhead, ok := checkedMultiply(files, capacity.blockSizeBytes-1)
	if !ok {
		return SpaceEstimate{}, fmt.Errorf("%w: regular-file allocation estimate overflowed", ErrResourceEstimateRequired)
	}
	metadataBytes, ok := checkedMultiply(plan.SpaceEstimate.MetadataEntries, archiveMetadataAllowancePerEntry)
	if !ok {
		return SpaceEstimate{}, fmt.Errorf("%w: archive metadata estimate overflowed", ErrResourceEstimateRequired)
	}
	required, ok := checkedAdd(fileBytes, blockOverhead)
	if ok {
		required, ok = checkedAdd(required, metadataBytes)
	}
	if ok {
		required, ok = checkedAdd(required, retained)
	}
	if !ok {
		return SpaceEstimate{}, fmt.Errorf("%w: total archive space estimate overflowed", ErrResourceEstimateRequired)
	}
	return SpaceEstimate{
		AvailableBytes:              capacity.availableBytes,
		RequiredBytes:               required,
		FilePayloadBytes:            fileBytes,
		FileAllocationOverheadBytes: blockOverhead,
		MetadataBudgetBytes:         metadataBytes,
		RetainedFreeSpaceBytes:      retained,
		FilesystemBlockSizeBytes:    capacity.blockSizeBytes,
		MetadataEntries:             plan.SpaceEstimate.MetadataEntries,
		RegularFiles:                files,
	}, nil
}

func (g *archiveSpaceGuard) beginFile(size int64, name string) error {
	if size < 0 || g.payloadWritten > g.planned.FilePayloadBytes || g.completedFiles >= g.planned.RegularFiles || uint64(size) > g.planned.FilePayloadBytes-g.payloadWritten {
		return ErrArchiveSourceChanged
	}
	if g.monitor != nil {
		g.currentFilePath = filepath.Join(g.outputDirectory, filepath.FromSlash(name))
	}
	return g.check()
}

func (g *archiveSpaceGuard) fileCompleted() error {
	g.completedFiles++
	if g.monitor == nil {
		return nil
	}
	if g.currentFilePath == "" {
		return fmt.Errorf("%w: current extracted file path is unavailable", ErrResourceEstimateRequired)
	}
	allocated, err := storage.AllocatedBytes(g.currentFilePath)
	if err != nil {
		return err
	}
	combined, ok := checkedAdd(g.completedAllocatedBytes, allocated)
	if !ok {
		return fmt.Errorf("%w: extracted-file allocation overflowed", ErrResourceEstimateRequired)
	}
	g.completedAllocatedBytes = combined
	g.currentFilePath = ""
	return g.reportStorageProgress(false)
}

func (g *archiveSpaceGuard) reportStorageProgress(force bool) error {
	if g.monitor == nil {
		return nil
	}
	if !force && g.payloadWritten-g.lastReportedStoragePayload < archiveSpaceRecheckInterval {
		return nil
	}
	allocated := g.completedAllocatedBytes
	if g.currentFilePath != "" {
		current, err := storage.AllocatedBytes(g.currentFilePath)
		if err != nil {
			return err
		}
		var ok bool
		allocated, ok = checkedAdd(allocated, current)
		if !ok {
			return fmt.Errorf("%w: extracted-file allocation overflowed", ErrResourceEstimateRequired)
		}
	}
	if _, err := g.monitor.ReportAllocated(storage.ComponentJobSourceExtracted, allocated); err != nil {
		return err
	}
	g.lastReportedStoragePayload = g.payloadWritten
	return nil
}

func (g *archiveSpaceGuard) metadataEntryCreated() { g.createdMetadataEntries++ }

func (g *archiveSpaceGuard) beforeMetadataEntry() error {
	if g.createdMetadataEntries >= g.planned.MetadataEntries {
		return ErrArchiveSourceChanged
	}
	return nil
}

func (g *archiveSpaceGuard) check() error {
	capacity, err := g.probe(g.path)
	if err != nil {
		return fmt.Errorf("%w: recheck destination filesystem: %v", ErrResourceEstimateRequired, err)
	}
	if capacity.blockSizeBytes == 0 {
		return fmt.Errorf("%w: destination filesystem reported a zero block size", ErrResourceEstimateRequired)
	}
	if g.payloadWritten > g.planned.FilePayloadBytes || g.completedFiles > g.planned.RegularFiles || g.createdMetadataEntries > g.planned.MetadataEntries {
		return ErrArchiveSourceChanged
	}
	remainingPayload := g.planned.FilePayloadBytes - g.payloadWritten
	remainingFiles := g.planned.RegularFiles - g.completedFiles
	blockSize := max(g.planned.FilesystemBlockSizeBytes, capacity.blockSizeBytes)
	blockOverhead, ok := checkedMultiply(remainingFiles, blockSize-1)
	if !ok {
		return fmt.Errorf("%w: remaining file allocation estimate overflowed", ErrResourceEstimateRequired)
	}
	remainingMetadata := g.planned.MetadataEntries - g.createdMetadataEntries
	metadataBytes, ok := checkedMultiply(remainingMetadata, archiveMetadataAllowancePerEntry)
	if !ok {
		return fmt.Errorf("%w: remaining metadata estimate overflowed", ErrResourceEstimateRequired)
	}
	required, ok := checkedAdd(remainingPayload, blockOverhead)
	if ok {
		required, ok = checkedAdd(required, metadataBytes)
	}
	if ok {
		required, ok = checkedAdd(required, g.planned.RetainedFreeSpaceBytes)
	}
	if !ok {
		return fmt.Errorf("%w: remaining archive space estimate overflowed", ErrResourceEstimateRequired)
	}
	estimate := g.planned
	estimate.AvailableBytes = capacity.availableBytes
	estimate.RequiredBytes = required
	if capacity.availableBytes < required {
		estimate.MissingBytes = required - capacity.availableBytes
		return &SpacePreflightError{Estimate: estimate}
	}
	g.lastCheckedPayload = g.payloadWritten
	return nil
}

type guardedArchiveWriter struct {
	writer io.Writer
	guard  *archiveSpaceGuard
}

func (w guardedArchiveWriter) Write(data []byte) (int, error) {
	if w.guard.payloadWritten-w.guard.lastReportedStoragePayload >= archiveSpaceRecheckInterval {
		if err := w.guard.reportStorageProgress(false); err != nil {
			return 0, err
		}
	}
	if w.guard.payloadWritten-w.guard.lastCheckedPayload >= archiveSpaceRecheckInterval {
		if err := w.guard.check(); err != nil {
			return 0, err
		}
	}
	n, err := w.writer.Write(data)
	w.guard.payloadWritten += uint64(n)
	return n, err
}

func createOutputDirectories(root *os.Root, name string, guard *archiveSpaceGuard) error {
	if name == "." || name == "" {
		return nil
	}
	current := ""
	for _, component := range strings.Split(name, "/") {
		if component == "" || component == "." {
			continue
		}
		current = path.Join(current, component)
		runtimeName := filepath.FromSlash(current)
		if guard != nil {
			if err := guard.check(); err != nil {
				return err
			}
			if err := guard.beforeMetadataEntry(); err != nil {
				return err
			}
		}
		err := root.Mkdir(runtimeName, 0o700)
		if err == nil {
			if guard != nil {
				guard.metadataEntryCreated()
			}
			continue
		}
		if !errors.Is(err, fs.ErrExist) {
			return err
		}
		info, statErr := root.Lstat(runtimeName)
		if statErr != nil {
			return statErr
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("existing path %q is not a real directory", current)
		}
	}
	return nil
}

func archiveMetadataEntryCount(entries map[string]archiveEntryKind) uint64 {
	count := uint64(1) // Extraction root.
	for name := range entries {
		if name == "." {
			continue
		}
		// Count every path component, including repeated parents. This is a safe
		// upper bound for implicit directories without allocating another path map.
		count += uint64(strings.Count(name, "/") + 1)
	}
	return count
}

func checkedAdd(left, right uint64) (uint64, bool) {
	if math.MaxUint64-left < right {
		return 0, false
	}
	return left + right, true
}

func checkedMultiply(left, right uint64) (uint64, bool) {
	if left != 0 && right > math.MaxUint64/left {
		return 0, false
	}
	return left * right, true
}
