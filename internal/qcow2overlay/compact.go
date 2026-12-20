package qcow2overlay

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/zxcv859500/macemu/internal/storage"
	"github.com/zxcv859500/macemu/internal/stripenbd"
)

const (
	compactScratchMarginBytes uint64 = 128 << 20
	compactReportName                = "root-overlay-compaction.json"
	compactTimeoutLimit              = 30 * time.Minute
)

// CompactionReport records whether an exited retained root was compacted into
// compressed QCOW2 clusters without flattening its immutable backing disk.
type CompactionReport struct {
	SchemaVersion             int    `json:"schema_version"`
	Status                    string `json:"status"`
	CompressionType           string `json:"compression_type"`
	OriginalAllocatedBytes    uint64 `json:"original_allocated_bytes"`
	CompactedAllocatedBytes   uint64 `json:"compacted_allocated_bytes"`
	CompressedLogicalBytes    uint64 `json:"compressed_logical_bytes"`
	CompressedClusters        uint64 `json:"compressed_clusters"`
	BytesReclaimed            uint64 `json:"bytes_reclaimed"`
	AvailableBytesAtStart     uint64 `json:"available_bytes_at_start"`
	RequiredScratchBytes      uint64 `json:"required_scratch_bytes"`
	BackingPreserved          bool   `json:"backing_preserved"`
	ComparisonBackingIsolated bool   `json:"comparison_backing_isolated"`
	ContentComparePassed      bool   `json:"content_compare_passed"`
	Qcow2CheckPassed          bool   `json:"qcow2_check_passed"`
	ReportPath                string `json:"report_path"`
	FailureCategory           string `json:"failure_category,omitempty"`
}

type qcow2MapExtent struct {
	Length     uint64 `json:"length"`
	Compressed bool   `json:"compressed"`
}

type qcow2CheckResult struct {
	CheckErrors        uint64 `json:"check-errors"`
	Corruptions        uint64 `json:"corruptions"`
	Leaks              uint64 `json:"leaks"`
	CompressedClusters uint64 `json:"compressed-clusters"`
}

// CompactForRetention writes an offline compressed copy of a cleanly stopped,
// single-file QCOW2 root. The copy keeps the exact immutable backing reference,
// and replaces the old file only after qemu-img compare and check both pass.
// Striped overlays and disposable forks are left untouched.
func (o Overlay) CompactForRetention(ctx context.Context, qemuImg, libraryPath string, timeout time.Duration) (CompactionReport, error) {
	report := CompactionReport{SchemaVersion: 1, Status: "skipped", CompressionType: "zstd"}
	if ctx == nil || o.runDir == "" || o.AuxPath != filepath.Join(o.runDir, "aux.img.trimmed") ||
		!filepath.IsAbs(qemuImg) || filepath.Clean(qemuImg) != qemuImg {
		return report, errors.New("qcow2 overlay: invalid retained compaction inputs")
	}
	if err := validateLibraryPath(libraryPath); err != nil {
		return report, fmt.Errorf("qcow2 overlay: validate compaction library path: %w", err)
	}
	report.ReportPath = filepath.Join(o.runDir, "private", compactReportName)
	operationContext := ctx
	finish := func(status string, cause error) (CompactionReport, error) {
		if cause != nil && operationContext.Err() != nil {
			cause = errors.Join(cause, operationContext.Err())
		}
		report.Status = status
		if cause != nil {
			report.FailureCategory = safeCompactionFailure(cause)
		}
		writeErr := writeCompactionReport(o.runDir, report)
		if cause != nil || writeErr != nil {
			return report, errors.Join(cause, writeErr)
		}
		return report, nil
	}
	if err := ctx.Err(); err != nil {
		return finish("failed", err)
	}
	if o.Path != filepath.Join(o.runDir, "root-overlay.qcow2") || o.NBDURI != "" || o.stripedOverlay != nil ||
		o.forkedChild || o.stripedParent != nil {
		return finish("skipped_unsupported_overlay", nil)
	}
	backing := o.BaseNBDURI
	if backing == "" {
		backing = o.BasePath
	}
	if backing == "" || (o.BaseFormat != "raw" && o.BaseFormat != "qcow2") || o.VirtualBytes <= 0 {
		return finish("failed", errors.New("qcow2 overlay: retained root lacks a verified backing identity"))
	}
	if err := requirePrivateDirectory(o.runDir); err != nil {
		return finish("failed", err)
	}
	if err := syncPrivateRegular(o.AuxPath, auxBytes); err != nil {
		return finish("failed", fmt.Errorf("sync retained AUX disk before compaction: %w", err))
	}
	if err := syncPrivateRegular(o.Path, 0); err != nil {
		return finish("failed", fmt.Errorf("sync retained root before compaction: %w", err))
	}
	if err := syncDirectory(o.runDir); err != nil {
		return finish("failed", fmt.Errorf("sync retained disks before compaction: %w", err))
	}
	rootInfo, err := os.Lstat(o.Path)
	if err != nil || rootInfo.Mode()&os.ModeSymlink != 0 || !rootInfo.Mode().IsRegular() || rootInfo.Mode().Perm()&0o077 != 0 {
		return finish("failed", errors.New("qcow2 overlay: retained root is missing or unsafe for compaction"))
	}
	if err := requireExecutable(qemuImg); err != nil {
		return finish("failed", err)
	}
	originalAllocated, err := storage.AllocatedBytes(o.Path)
	if err != nil {
		return finish("failed", fmt.Errorf("measure retained root allocation: %w", err))
	}
	report.OriginalAllocatedBytes = originalAllocated
	available, err := storage.AvailableBytes(o.runDir)
	if err != nil {
		return finish("failed", fmt.Errorf("measure compaction free space: %w", err))
	}
	report.AvailableBytesAtStart = available
	required := compactScratchMarginBytes
	if originalAllocated > (^uint64(0)-required)/2 {
		return finish("failed", errors.New("qcow2 overlay: compaction scratch estimate overflowed"))
	}
	required += originalAllocated * 2
	report.RequiredScratchBytes = required
	if available < required {
		return finish("skipped_insufficient_space", nil)
	}
	if timeout <= 0 || timeout > compactTimeoutLimit {
		timeout = compactTimeoutLimit
	}
	operation, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	operationContext = operation

	comparisonBacking := backing
	comparisonMirror, err := o.openCompactionComparisonBacking()
	if err != nil {
		return finish("failed", fmt.Errorf("open isolated compaction comparison backing: %w", err))
	}
	if comparisonMirror != nil {
		comparisonBacking = comparisonMirror.uri
		report.ComparisonBackingIsolated = true
		defer comparisonMirror.Close()
	}

	info, err := runQEMUImg(operation, qemuImg, o.runDir, libraryPath, "info", "--output=json", o.Path)
	if err != nil {
		return finish("failed", fmt.Errorf("inspect retained root before compaction: %w", err))
	}
	if err := validateOverlayInfo(info, o.Path, backing, o.BaseFormat, o.VirtualBytes); err != nil {
		return finish("failed", err)
	}

	workDir, err := os.MkdirTemp(o.runDir, ".macemu-overlay-compact-")
	if err != nil {
		return finish("failed", fmt.Errorf("create compaction work directory: %w", err))
	}
	if err := os.Chmod(workDir, 0o700); err != nil {
		_ = os.RemoveAll(workDir)
		return finish("failed", fmt.Errorf("secure compaction work directory: %w", err))
	}
	defer os.RemoveAll(workDir)
	target := filepath.Join(workDir, "root-overlay.qcow2")
	convertArgs := []string{
		"convert", "-f", "qcow2", "-O", "qcow2", "-c",
		"-o", "cluster_size=4096,compression_type=zstd",
		"-b", comparisonBacking, "-F", o.BaseFormat, o.Path, target,
	}
	if _, err := runQEMUImg(operation, qemuImg, o.runDir, libraryPath, convertArgs...); err != nil {
		return finish("failed", fmt.Errorf("compress retained QCOW2 root: %w", err))
	}
	if err := os.Chmod(target, 0o600); err != nil {
		return finish("failed", fmt.Errorf("secure compacted root: %w", err))
	}
	targetInfo, err := runQEMUImg(operation, qemuImg, o.runDir, libraryPath, "info", "--output=json", target)
	if err != nil {
		return finish("failed", fmt.Errorf("inspect compacted root: %w", err))
	}
	if err := validateOverlayInfo(targetInfo, target, comparisonBacking, o.BaseFormat, o.VirtualBytes); err != nil {
		return finish("failed", fmt.Errorf("validate compacted root: %w", err))
	}
	report.BackingPreserved = true
	checkData, err := runQEMUImg(operation, qemuImg, o.runDir, libraryPath, "check", "--output=json", target)
	if err != nil {
		return finish("failed", fmt.Errorf("check compacted root: %w", err))
	}
	var check qcow2CheckResult
	if err := decodeSingleJSON(checkData, &check); err != nil || check.CheckErrors != 0 || check.Corruptions != 0 || check.Leaks != 0 {
		return finish("failed", errors.New("qcow2 overlay: compacted root failed QCOW2 integrity check"))
	}
	report.Qcow2CheckPassed = true
	report.CompressedClusters = check.CompressedClusters
	mapData, err := runQEMUImg(operation, qemuImg, o.runDir, libraryPath, "map", "--output=json", target)
	if err != nil {
		return finish("failed", fmt.Errorf("inspect compressed QCOW2 clusters: %w", err))
	}
	var extents []qcow2MapExtent
	if err := decodeSingleJSON(mapData, &extents); err != nil {
		return finish("failed", fmt.Errorf("decode compressed QCOW2 map: %w", err))
	}
	for _, extent := range extents {
		if extent.Compressed {
			if extent.Length > ^uint64(0)-report.CompressedLogicalBytes {
				return finish("failed", errors.New("qcow2 overlay: compressed extent byte count overflowed"))
			}
			report.CompressedLogicalBytes += extent.Length
		}
	}
	if report.CompressedClusters == 0 || report.CompressedLogicalBytes == 0 {
		return finish("no_compressed_clusters", nil)
	}
	if _, err := runQEMUImg(operation, qemuImg, o.runDir, libraryPath, "compare", o.Path, target); err != nil {
		return finish("failed", fmt.Errorf("compare original and compacted root: %w", err))
	}
	report.ContentComparePassed = true
	if comparisonBacking != backing {
		if _, err := runQEMUImg(operation, qemuImg, o.runDir, libraryPath,
			"rebase", "-u", "-f", "qcow2", "-F", o.BaseFormat, "-b", backing, target); err != nil {
			return finish("failed", fmt.Errorf("restore compacted root backing identity: %w", err))
		}
		if err := comparisonMirror.Close(); err != nil {
			return finish("failed", fmt.Errorf("close isolated compaction comparison backing: %w", err))
		}
		targetInfo, err = runQEMUImg(operation, qemuImg, o.runDir, libraryPath, "info", "--output=json", target)
		if err != nil {
			return finish("failed", fmt.Errorf("inspect compacted root with original backing: %w", err))
		}
		if err := validateOverlayInfo(targetInfo, target, backing, o.BaseFormat, o.VirtualBytes); err != nil {
			return finish("failed", fmt.Errorf("validate restored compacted backing identity: %w", err))
		}
	}
	compactedAllocated, err := storage.AllocatedBytes(target)
	if err != nil {
		return finish("failed", fmt.Errorf("measure compacted root allocation: %w", err))
	}
	report.CompactedAllocatedBytes = compactedAllocated
	if compactedAllocated >= originalAllocated {
		return finish("no_storage_saving", nil)
	}

	backup := filepath.Join(o.runDir, ".root-overlay.qcow2.precompact")
	if _, err := os.Lstat(backup); err == nil {
		return finish("failed", errors.New("qcow2 overlay: stale pre-compaction backup already exists"))
	} else if !errors.Is(err, os.ErrNotExist) {
		return finish("failed", fmt.Errorf("inspect pre-compaction backup path: %w", err))
	}
	if err := os.Link(o.Path, backup); err != nil {
		return finish("failed", fmt.Errorf("preserve root before atomic compaction: %w", err))
	}
	if err := os.Rename(target, o.Path); err != nil {
		_ = os.Remove(backup)
		return finish("failed", fmt.Errorf("replace retained root with compacted copy: %w", err))
	}
	rollback := func(cause error) (CompactionReport, error) {
		_ = os.Rename(backup, o.Path)
		_ = syncDirectory(o.runDir)
		return finish("failed", cause)
	}
	if err := syncDirectory(o.runDir); err != nil {
		return rollback(fmt.Errorf("sync compacted root directory entry: %w", err))
	}
	installedInfo, err := runQEMUImg(operation, qemuImg, o.runDir, libraryPath, "info", "--output=json", o.Path)
	if err != nil {
		return rollback(fmt.Errorf("reinspect installed compacted root: %w", err))
	}
	if err := validateOverlayInfo(installedInfo, o.Path, backing, o.BaseFormat, o.VirtualBytes); err != nil {
		return rollback(fmt.Errorf("validate installed compacted root: %w", err))
	}
	if err := os.Remove(backup); err != nil {
		return finish("compacted_backup_cleanup_pending", fmt.Errorf("remove compacted root backup link: %w", err))
	}
	if err := syncDirectory(o.runDir); err != nil {
		return finish("compacted_directory_sync_failed", err)
	}
	report.BytesReclaimed = originalAllocated - compactedAllocated
	return finish("compacted", nil)
}

type compactionComparisonBacking struct {
	proxy  *stripenbd.NBDProxy
	server *stripenbd.Server
	dir    string
	uri    string
}

func (mirror *compactionComparisonBacking) Close() error {
	if mirror == nil {
		return nil
	}
	var result error
	if mirror.server != nil {
		result = errors.Join(result, mirror.server.Close())
	}
	if mirror.proxy != nil {
		result = errors.Join(result, mirror.proxy.Close())
	}
	if mirror.dir != "" {
		if err := os.Remove(mirror.dir); err != nil && !errors.Is(err, os.ErrNotExist) {
			result = errors.Join(result, err)
		}
	}
	return result
}

// openCompactionComparisonBacking provides a second NBD export for the
// immutable range-backed disk. qemu-img compare opens both QCOW2 roots at once;
// using their identical backing URI can serialize both readers through one
// profiler proxy and stall. The mirror connects to the same raw source export,
// so comparison reads use independent NBD connections without materializing
// the source or changing its identity.
func (o Overlay) openCompactionComparisonBacking() (*compactionComparisonBacking, error) {
	var endpoint *stripedBaseEndpoint
	if o.stripedBackingBase != nil && o.stripedBackingBase.rangeMap != nil {
		endpoint = o.stripedBackingBase
	} else if o.stripedBase != nil && o.stripedBase.rangeMap != nil {
		endpoint = o.stripedBase
	}
	if endpoint == nil {
		return nil, nil
	}
	if endpoint.rangeMap.rawDir == "" || filepath.Clean(endpoint.rangeMap.rawDir) != endpoint.rangeMap.rawDir {
		return nil, errors.New("qcow2 overlay: range-backed base lacks a private raw export")
	}
	rawSocket := filepath.Join(endpoint.rangeMap.rawDir, "b.sock")
	proxy, err := stripenbd.ConnectNBDProxy(rawSocket)
	if err != nil {
		return nil, err
	}
	if proxy.Size() != uint64(o.VirtualBytes) {
		return nil, errors.Join(errors.New("qcow2 overlay: comparison backing size differs from the pinned root"), proxy.Close())
	}
	dir, err := stripenbd.CreatePrivateSocketDir()
	if err != nil {
		return nil, errors.Join(err, proxy.Close())
	}
	socket := filepath.Join(dir, "b.sock")
	server, err := stripenbd.StartReadOnly(socket, proxy)
	if err != nil {
		return nil, errors.Join(err, proxy.Close(), os.Remove(dir))
	}
	uri, err := stripenbd.UnixSocketURI(socket)
	if err != nil {
		return nil, errors.Join(err, server.Close(), proxy.Close(), os.Remove(dir))
	}
	return &compactionComparisonBacking{proxy: proxy, server: server, dir: dir, uri: uri}, nil
}

func decodeSingleJSON(data []byte, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	if err := decoder.Decode(target); err != nil {
		return err
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("trailing JSON value")
		}
		return err
	}
	return nil
}

func writeCompactionReport(runDir string, report CompactionReport) error {
	dir := filepath.Join(runDir, "private")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create private compaction evidence directory: %w", err)
	}
	info, err := os.Lstat(dir)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() || info.Mode().Perm()&0o077 != 0 {
		return errors.New("qcow2 overlay: compaction evidence directory is missing or unsafe")
	}
	data, err := json.Marshal(report)
	if err != nil {
		return err
	}
	data = append(data, '\n')
	temporary, err := os.CreateTemp(dir, ".root-overlay-compaction-*")
	if err != nil {
		return err
	}
	temporaryPath := temporary.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(temporaryPath)
		}
	}()
	if err := temporary.Chmod(0o600); err != nil {
		_ = temporary.Close()
		return err
	}
	if _, err := temporary.Write(data); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	if err := os.Rename(temporaryPath, report.ReportPath); err != nil {
		return err
	}
	cleanup = false
	return syncDirectory(dir)
}

func safeCompactionFailure(err error) string {
	if err == nil {
		return ""
	}
	value := strings.ToLower(err.Error())
	switch {
	case strings.Contains(value, "no space"), strings.Contains(value, "space left on device"):
		return "insufficient_storage"
	case strings.Contains(value, "context deadline exceeded"), strings.Contains(value, "deadline"):
		return "compaction_timeout"
	case strings.Contains(value, "context canceled"):
		return "compaction_cancelled"
	case strings.Contains(value, "signal: killed"):
		return "compaction_command_terminated"
	case strings.Contains(value, "compare"):
		return "content_compare_failed"
	case strings.Contains(value, "check") || strings.Contains(value, "corrupt"):
		return "qcow2_integrity_failed"
	default:
		return "compaction_failed"
	}
}
