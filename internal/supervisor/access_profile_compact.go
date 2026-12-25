package supervisor

import (
	"compress/gzip"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const maxAccessProfileBytes = 128 << 20
const maxAccessProfileCompactionFailures = 32

// AccessProfileCompactionResult reports lossless compression of completed-run
// disk-access telemetry. It never changes guest disks or deletes run records.
type AccessProfileCompactionResult struct {
	RunsVisited               int      `json:"runs_visited"`
	RunsCompacted             int      `json:"runs_compacted"`
	FilesCompacted            int      `json:"files_compacted"`
	OriginalLogicalBytes      uint64   `json:"original_logical_bytes"`
	CompressedLogicalBytes    uint64   `json:"compressed_logical_bytes"`
	AllocatedBytesReclaimed   uint64   `json:"allocated_bytes_reclaimed"`
	Failures                  []string `json:"failures,omitempty"`
	AdditionalFailuresOmitted uint64   `json:"additional_failures_omitted,omitempty"`
}

// CompactFinalizedGuestAccessProfiles compresses reconstructible JSON access
// profiles for finalized runs beneath runRoot. The active-run-root lock
// prevents races with a guest or another maintenance operation.
func CompactFinalizedGuestAccessProfiles(runRoot string) (AccessProfileCompactionResult, error) {
	if !filepath.IsAbs(runRoot) || filepath.Clean(runRoot) != runRoot {
		return AccessProfileCompactionResult{}, errors.New("access-profile compaction: run root must be absolute and clean")
	}
	lock, err := acquireActiveRunRootLock(runRoot)
	if err != nil {
		return AccessProfileCompactionResult{}, fmt.Errorf("access-profile compaction: lock run root: %w", err)
	}
	defer lock.Close()
	return compactFinalizedGuestAccessProfilesLocked(runRoot, "")
}

// compactFinalizedGuestAccessProfilesLocked is called only while the caller
// holds the run-root active lock. currentRunID is excluded because its journal
// may have just been created and its telemetry can still be open.
func compactFinalizedGuestAccessProfilesLocked(runRoot, currentRunID string) (AccessProfileCompactionResult, error) {
	result := AccessProfileCompactionResult{Failures: []string{}}
	if !filepath.IsAbs(runRoot) || filepath.Clean(runRoot) != runRoot {
		return result, errors.New("access-profile compaction: run root must be absolute and clean")
	}
	if err := requirePrivateDirectory(runRoot); err != nil {
		return result, fmt.Errorf("access-profile compaction: validate run root: %w", err)
	}
	entries, err := os.ReadDir(runRoot)
	if err != nil {
		return result, fmt.Errorf("access-profile compaction: list run root: %w", err)
	}
	for _, entry := range entries {
		runID := entry.Name()
		if runID == currentRunID || !validRunID(runID) {
			continue
		}
		info, err := entry.Info()
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o077 != 0 {
			continue
		}
		runDir := filepath.Join(runRoot, runID)
		journal, err := ReadJournal(filepath.Join(runDir, "journal"), runID)
		if err != nil || journal.State != StateFinished || journal.Finalization != "complete" {
			continue
		}
		result.RunsVisited++
		files, err := accessProfileNames(runDir)
		if err != nil {
			appendAccessProfileFailure(&result, runID+": "+err.Error())
			continue
		}
		if len(files) == 0 || journal.Result == nil || journal.Result.Cleanup.QEMUProcessExited == nil || !*journal.Result.Cleanup.QEMUProcessExited {
			continue
		}
		runCompacted := false
		for _, name := range files {
			compressed, err := compactAccessProfile(filepath.Join(runDir, name))
			if err != nil {
				appendAccessProfileFailure(&result, runID+"/"+name+": "+err.Error())
				continue
			}
			if !compressed.changed {
				continue
			}
			runCompacted = true
			result.FilesCompacted++
			result.OriginalLogicalBytes += compressed.originalBytes
			result.CompressedLogicalBytes += compressed.compressedBytes
			result.AllocatedBytesReclaimed += compressed.allocatedBytesReclaimed
		}
		if runCompacted {
			result.RunsCompacted++
		}
	}
	return result, nil
}

type compactedAccessProfile struct {
	changed                 bool
	originalBytes           uint64
	compressedBytes         uint64
	allocatedBytesReclaimed uint64
}

func accessProfileNames(runDir string) ([]string, error) {
	entries, err := os.ReadDir(runDir)
	if err != nil {
		return nil, fmt.Errorf("list run directory: %w", err)
	}
	names := make([]string, 0, 2)
	for _, entry := range entries {
		name := entry.Name()
		if !isAccessProfileName(name) {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			return nil, fmt.Errorf("inspect %q: %w", name, err)
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
			return nil, fmt.Errorf("%q is not a private regular file", name)
		}
		names = append(names, name)
	}
	return names, nil
}

func isAccessProfileName(name string) bool {
	if !strings.HasSuffix(name, ".json") {
		return false
	}
	for _, prefix := range []string{"root-base.access", "root-guest.access"} {
		if name == prefix+".json" {
			return true
		}
		if strings.HasPrefix(name, prefix+"-") {
			suffix := strings.TrimSuffix(strings.TrimPrefix(name, prefix+"-"), ".json")
			if len(suffix) == 3 {
				if _, err := strconv.Atoi(suffix); err == nil {
					return true
				}
			}
		}
	}
	return false
}

func compactAccessProfile(sourcePath string) (compactedAccessProfile, error) {
	var result compactedAccessProfile
	info, err := os.Lstat(sourcePath)
	if errors.Is(err, os.ErrNotExist) {
		return result, nil
	}
	if err != nil {
		return result, fmt.Errorf("inspect source: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return result, errors.New("source is not a private regular file")
	}
	if !isSingleLinkFile(info) {
		return result, errors.New("source has multiple hard links; refusing to duplicate or alter shared data")
	}
	if info.Size() < 0 || info.Size() > maxAccessProfileBytes {
		return result, fmt.Errorf("source size %d exceeds compaction limit %d", info.Size(), maxAccessProfileBytes)
	}
	destinationPath := sourcePath + ".gz"
	if destination, err := os.Lstat(destinationPath); err == nil {
		if destination.Mode()&os.ModeSymlink != 0 || !destination.Mode().IsRegular() || destination.Mode().Perm()&0o077 != 0 {
			return result, errors.New("compressed destination is not a private regular file")
		}
		if !isSingleLinkFile(destination) {
			return result, errors.New("compressed destination has multiple hard links; refusing to alter shared data")
		}
		digest, size, verifyErr := verifyGzipAccessProfile(destinationPath)
		if verifyErr != nil {
			return result, fmt.Errorf("verify existing compressed profile: %w", verifyErr)
		}
		sourceDigest, sourceSize, hashErr := hashPrivateFile(sourcePath, info)
		if hashErr != nil {
			return result, hashErr
		}
		if sourceSize != size || sourceDigest != digest {
			return result, errors.New("existing compressed profile does not match source; both files were preserved")
		}
		if err := removeVerifiedSource(sourcePath, info); err != nil {
			return result, err
		}
		result.changed = true
		result.originalBytes = uint64(info.Size())
		result.compressedBytes = uint64(destination.Size())
		result.allocatedBytesReclaimed = allocatedFileBytes(info) - minUint64(allocatedFileBytes(destination), allocatedFileBytes(info))
		return result, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return result, fmt.Errorf("inspect compressed destination: %w", err)
	}

	source, err := os.OpenFile(sourcePath, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return result, fmt.Errorf("open source without following links: %w", err)
	}
	defer source.Close()
	openedInfo, err := source.Stat()
	if err != nil || !os.SameFile(info, openedInfo) || openedInfo.Size() != info.Size() {
		return result, errors.New("source changed before compression")
	}

	temporary, err := os.CreateTemp(filepath.Dir(sourcePath), ".access-profile-compact-*")
	if err != nil {
		return result, fmt.Errorf("create compressed temporary file: %w", err)
	}
	temporaryPath := temporary.Name()
	cleanupTemporary := func() {
		_ = temporary.Close()
		_ = os.Remove(temporaryPath)
	}
	if err := temporary.Chmod(0o600); err != nil {
		cleanupTemporary()
		return result, fmt.Errorf("secure compressed temporary file: %w", err)
	}
	compressed, err := gzip.NewWriterLevel(temporary, gzip.BestSpeed)
	if err != nil {
		cleanupTemporary()
		return result, fmt.Errorf("create gzip writer: %w", err)
	}
	compressed.Header.ModTime = time.Unix(0, 0)
	compressed.Header.Name = ""
	compressed.Header.Comment = ""
	originalHash := sha256.New()
	copyBytes, copyErr := io.Copy(io.MultiWriter(compressed, originalHash), source)
	closeErr := compressed.Close()
	if copyErr != nil || closeErr != nil {
		cleanupTemporary()
		return result, fmt.Errorf("compress profile after %d bytes: %w", copyBytes, errors.Join(copyErr, closeErr))
	}
	if uint64(copyBytes) != uint64(info.Size()) {
		cleanupTemporary()
		return result, fmt.Errorf("source size changed during compression: copied %d bytes, stat reported %d", copyBytes, info.Size())
	}
	if err := temporary.Sync(); err != nil {
		cleanupTemporary()
		return result, fmt.Errorf("sync compressed temporary file: %w", err)
	}
	if err := temporary.Close(); err != nil {
		_ = os.Remove(temporaryPath)
		return result, fmt.Errorf("close compressed temporary file: %w", err)
	}

	temporaryInfo, err := os.Lstat(temporaryPath)
	if err != nil || temporaryInfo.Mode()&os.ModeSymlink != 0 || !temporaryInfo.Mode().IsRegular() || temporaryInfo.Mode().Perm()&0o077 != 0 {
		_ = os.Remove(temporaryPath)
		return result, errors.New("compressed temporary file changed before verification")
	}
	compressedDigest, compressedSize, err := verifyGzipAccessProfile(temporaryPath)
	if err != nil {
		_ = os.Remove(temporaryPath)
		return result, fmt.Errorf("verify compressed temporary file: %w", err)
	}
	if compressedSize != uint64(copyBytes) || compressedDigest != fmt.Sprintf("%x", originalHash.Sum(nil)) {
		_ = os.Remove(temporaryPath)
		return result, errors.New("compressed profile does not match source digest")
	}
	finalInfo, err := source.Stat()
	if err != nil || !os.SameFile(info, finalInfo) || finalInfo.Size() != info.Size() || !finalInfo.ModTime().Equal(info.ModTime()) {
		_ = os.Remove(temporaryPath)
		return result, errors.New("source changed during compression; source was preserved")
	}
	if err := os.Link(temporaryPath, destinationPath); err != nil {
		_ = os.Remove(temporaryPath)
		return result, fmt.Errorf("publish compressed profile without replacing existing data: %w", err)
	}
	if err := os.Remove(temporaryPath); err != nil {
		return result, fmt.Errorf("remove temporary compressed profile: %w", err)
	}
	if err := syncDirectory(filepath.Dir(sourcePath)); err != nil {
		return result, fmt.Errorf("sync compressed profile directory: %w", err)
	}
	if err := removeVerifiedSource(sourcePath, info); err != nil {
		return result, err
	}
	destination, err := os.Lstat(destinationPath)
	if err != nil {
		return result, fmt.Errorf("inspect published compressed profile: %w", err)
	}
	result.changed = true
	result.originalBytes = uint64(info.Size())
	result.compressedBytes = uint64(destination.Size())
	result.allocatedBytesReclaimed = allocatedFileBytes(info) - minUint64(allocatedFileBytes(destination), allocatedFileBytes(info))
	return result, nil
}

func hashPrivateFile(path string, expected os.FileInfo) (string, uint64, error) {
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return "", 0, fmt.Errorf("open source for existing gzip comparison: %w", err)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !os.SameFile(expected, info) || info.Size() != expected.Size() {
		return "", 0, errors.New("source changed before existing gzip comparison")
	}
	h := sha256.New()
	n, err := io.Copy(h, file)
	if err != nil {
		return "", 0, fmt.Errorf("hash source for existing gzip comparison: %w", err)
	}
	return fmt.Sprintf("%x", h.Sum(nil)), uint64(n), nil
}

func verifyGzipAccessProfile(path string) (string, uint64, error) {
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return "", 0, fmt.Errorf("open gzip profile: %w", err)
	}
	defer file.Close()
	reader, err := gzip.NewReader(file)
	if err != nil {
		return "", 0, fmt.Errorf("open gzip stream: %w", err)
	}
	h := sha256.New()
	n, copyErr := io.Copy(h, io.LimitReader(reader, maxAccessProfileBytes+1))
	closeErr := reader.Close()
	if copyErr != nil || closeErr != nil {
		return "", 0, errors.Join(fmt.Errorf("read gzip profile: %w", copyErr), closeErr)
	}
	if n > maxAccessProfileBytes {
		return "", 0, fmt.Errorf("decompressed profile exceeds %d bytes", maxAccessProfileBytes)
	}
	return fmt.Sprintf("%x", h.Sum(nil)), uint64(n), nil
}

func removeVerifiedSource(path string, expected os.FileInfo) error {
	current, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("recheck source before removal: %w", err)
	}
	if current.Mode()&os.ModeSymlink != 0 || !current.Mode().IsRegular() || !os.SameFile(expected, current) || current.Size() != expected.Size() || !current.ModTime().Equal(expected.ModTime()) {
		return errors.New("source changed before removal; original file was preserved")
	}
	if err := os.Remove(path); err != nil {
		return fmt.Errorf("remove verified original profile: %w", err)
	}
	if err := syncDirectory(filepath.Dir(path)); err != nil {
		return fmt.Errorf("sync directory after removing original profile: %w", err)
	}
	return nil
}

func allocatedFileBytes(info os.FileInfo) uint64 {
	if stat, ok := info.Sys().(*syscall.Stat_t); ok && stat.Blocks > 0 {
		return uint64(stat.Blocks) * 512
	}
	if info.Size() > 0 {
		return uint64(info.Size())
	}
	return 0
}

func isSingleLinkFile(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Nlink == 1
}

func minUint64(a, b uint64) uint64 {
	if a < b {
		return a
	}
	return b
}

func appendAccessProfileFailure(result *AccessProfileCompactionResult, failure string) {
	if len(result.Failures) < maxAccessProfileCompactionFailures {
		result.Failures = append(result.Failures, failure)
		return
	}
	result.AdditionalFailuresOmitted++
}
