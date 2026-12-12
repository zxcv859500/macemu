package job

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/zxcv859500/macemu/internal/storage"
)

// StageSourceArchive copies a caller-owned source archive into the private run
// root under a request-scoped name. Matching retries reuse the verified copy.
func StageSourceArchive(ctx context.Context, sourcePath, runDir, requestID, expectedSHA256 string) (string, error) {
	return stageSourceArchive(ctx, sourcePath, runDir, requestID, expectedSHA256, nil)
}

// StageSourceArchiveWithMonitor copies and verifies a source archive while
// reporting its allocated filesystem blocks against the run's storage budget.
// The archive remains an active component until the caller removes it and
// completes the phase.
func StageSourceArchiveWithMonitor(ctx context.Context, sourcePath, runDir, requestID, expectedSHA256 string, monitor *storage.Monitor) (string, error) {
	return stageSourceArchive(ctx, sourcePath, runDir, requestID, expectedSHA256, monitor)
}

func stageSourceArchive(ctx context.Context, sourcePath, runDir, requestID, expectedSHA256 string, monitor *storage.Monitor) (string, error) {
	if ctx == nil || ctx.Err() != nil {
		return "", errors.New("job source staging: context is unavailable")
	}
	if !validIdentifier(requestID, maxRequestIDBytes) {
		return "", errors.New("job source staging: request ID is not path-safe")
	}
	if !validSHA256(expectedSHA256) {
		return "", errors.New("job source staging: expected SHA-256 is invalid")
	}

	runRoot, err := openPrivateDirectory(runDir)
	if err != nil {
		return "", fmt.Errorf("job source staging: open private run root: %w", err)
	}
	defer runRoot.Close()
	destination, err := StagedSourceArchivePath(runDir, requestID)
	if err != nil {
		return "", err
	}
	if monitor != nil {
		if err := storage.ValidateSameFilesystem(filepath.Clean(monitor.Directory()), runDir); err != nil {
			return "", fmt.Errorf("job source staging: storage monitor does not cover the private run root: %w", err)
		}
	}
	name := filepath.Base(destination)
	if info, statErr := runRoot.Lstat(name); statErr == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
			return "", errors.New("job source staging: existing staged archive is not a private regular file")
		}
		staged, err := runRoot.Open(name)
		if err != nil {
			return "", fmt.Errorf("job source staging: open existing staged archive: %w", err)
		}
		size, digest, hashErr := hashBounded(ctx, staged, DefaultPolicy().MaxArchiveBytes)
		closeErr := staged.Close()
		if err := errors.Join(hashErr, closeErr); err != nil {
			return "", fmt.Errorf("job source staging: verify existing staged archive: %w", err)
		}
		if err := ValidateArchiveSize(size, DefaultPolicy()); err != nil {
			return "", err
		}
		if !strings.EqualFold(digest, expectedSHA256) {
			return "", errors.New("job source staging: existing staged archive does not match the requested source")
		}
		if monitor != nil {
			allocated, err := storage.AllocatedBytes(destination)
			if err != nil {
				return "", err
			}
			if err := initializeSourceArchiveProgress(monitor, allocated); err != nil {
				return "", err
			}
		}
		return destination, nil
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return "", fmt.Errorf("job source staging: inspect destination: %w", statErr)
	}
	if !filepath.IsAbs(sourcePath) || filepath.Clean(sourcePath) != sourcePath {
		return "", errors.New("job source staging: source path must be absolute and clean")
	}
	sourceInfo, err := os.Lstat(sourcePath)
	if err != nil {
		return "", fmt.Errorf("job source staging: inspect source: %w", err)
	}
	if sourceInfo.Mode()&os.ModeSymlink != 0 || !sourceInfo.Mode().IsRegular() {
		return "", errors.New("job source staging: source must be a regular non-symlink file")
	}
	if err := ValidateArchiveSize(sourceInfo.Size(), DefaultPolicy()); err != nil {
		return "", err
	}
	source, err := os.Open(sourcePath)
	if err != nil {
		return "", fmt.Errorf("job source staging: open source: %w", err)
	}
	defer source.Close()
	openedInfo, err := source.Stat()
	if err != nil || !os.SameFile(sourceInfo, openedInfo) || openedInfo.Size() != sourceInfo.Size() {
		if err != nil {
			return "", fmt.Errorf("job source staging: inspect opened source: %w", err)
		}
		return "", errors.New("job source staging: source changed while opening")
	}
	if monitor != nil {
		if err := initializeSourceArchiveProgress(monitor, 0); err != nil {
			return "", err
		}
	}

	staged, err := runRoot.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		if monitor != nil {
			_, resetErr := monitor.ResetPhaseAfterCleanup(storage.ComponentJobSourceArchive, 0)
			return "", errors.Join(fmt.Errorf("job source staging: create destination: %w", err), resetErr)
		}
		return "", fmt.Errorf("job source staging: create destination: %w", err)
	}
	copyHash := sha256.New()
	writer := &sourceArchiveWriter{destination: staged, digest: copyHash, monitor: monitor, path: destination}
	written, copyErr := io.Copy(writer, io.LimitReader(contextReader{ctx: ctx, reader: source}, DefaultPolicy().MaxArchiveBytes+1))
	if copyErr == nil && written != sourceInfo.Size() {
		copyErr = errors.New("source size changed while staging")
	}
	actualSHA := hex.EncodeToString(copyHash.Sum(nil))
	if copyErr == nil && !strings.EqualFold(actualSHA, expectedSHA256) {
		copyErr = ErrArchiveDigestMismatch
	}
	if copyErr == nil {
		copyErr = staged.Sync()
	}
	closeErr := staged.Close()
	if copyErr == nil && closeErr == nil && monitor != nil {
		copyErr = reportSourceArchiveAllocation(monitor, destination)
	}
	if copyErr == nil && closeErr == nil {
		copyErr = syncPrivateDirectory(runDir)
	}
	if copyErr != nil || closeErr != nil {
		removeErr := runRoot.Remove(name)
		var resetErr error
		if monitor != nil && removeErr == nil {
			_, resetErr = monitor.ResetPhaseAfterCleanup(storage.ComponentJobSourceArchive, 0)
		}
		return "", errors.Join(errors.New("job source staging: copy and verify source failed"), copyErr, closeErr, removeErr, resetErr)
	}
	return destination, nil
}

const sourceArchiveMonitorInterval = 1 << 20

type sourceArchiveWriter struct {
	destination io.Writer
	digest      hash.Hash
	monitor     *storage.Monitor
	path        string
	pending     uint64
}

func (w *sourceArchiveWriter) Write(data []byte) (int, error) {
	combined := io.MultiWriter(w.destination, w.digest)
	if w.monitor == nil {
		return combined.Write(data)
	}

	written := 0
	for len(data) > 0 {
		chunkBytes := len(data)
		remaining := sourceArchiveMonitorInterval - w.pending
		if uint64(chunkBytes) > remaining {
			chunkBytes = int(remaining)
		}
		chunk := data[:chunkBytes]
		n, err := combined.Write(chunk)
		written += n
		data = data[n:]
		w.pending += uint64(n)
		if w.pending >= sourceArchiveMonitorInterval {
			if reportErr := reportSourceArchiveAllocation(w.monitor, w.path); reportErr != nil {
				return written, reportErr
			}
			w.pending = 0
		}
		if err != nil {
			return written, err
		}
		if n != len(chunk) {
			return written, io.ErrShortWrite
		}
	}
	return written, nil
}

func initializeSourceArchiveProgress(monitor *storage.Monitor, allocated uint64) error {
	_, err := monitor.InitializeProgress(storage.PhaseProgressUpdate{
		Component: storage.ComponentJobSourceArchive, AllocatedBytes: allocated,
	})
	if errors.Is(err, storage.ErrInvalidProgress) {
		_, err = monitor.ReportAllocated(storage.ComponentJobSourceArchive, allocated)
	}
	return err
}

func reportSourceArchiveAllocation(monitor *storage.Monitor, path string) error {
	allocated, err := storage.AllocatedBytes(path)
	if err != nil {
		return err
	}
	_, err = monitor.ReportAllocated(storage.ComponentJobSourceArchive, allocated)
	return err
}

// StagedSourceArchivePath returns the deterministic private run-root path used
// for one request ID. It does not create or inspect the path.
func StagedSourceArchivePath(runDir, requestID string) (string, error) {
	if !filepath.IsAbs(runDir) || filepath.Clean(runDir) != runDir {
		return "", errors.New("job source staging: run root must be absolute and clean")
	}
	if !validIdentifier(requestID, maxRequestIDBytes) {
		return "", errors.New("job source staging: request ID is not path-safe")
	}
	return filepath.Join(runDir, ".macemu-source-"+requestID+".archive"), nil
}

// RemoveStagedSourceArchive removes one request's private staged input. A
// missing file is an idempotent success; symlinks and non-private files fail.
func RemoveStagedSourceArchive(runDir, requestID string) error {
	destination, err := StagedSourceArchivePath(runDir, requestID)
	if err != nil {
		return err
	}
	root, err := openPrivateDirectory(runDir)
	if err != nil {
		return fmt.Errorf("job source staging: open private run root: %w", err)
	}
	defer root.Close()
	name := filepath.Base(destination)
	info, err := root.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("job source staging: inspect staged archive for cleanup: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
		return errors.New("job source staging: staged archive cleanup refused a non-private regular file")
	}
	if err := root.Remove(name); err != nil {
		return fmt.Errorf("job source staging: remove staged archive: %w", err)
	}
	return syncPrivateDirectory(runDir)
}

func hashBounded(ctx context.Context, reader io.Reader, limit int64) (int64, string, error) {
	var digest hash.Hash = sha256.New()
	count, err := io.Copy(digest, io.LimitReader(contextReader{ctx: ctx, reader: reader}, limit+1))
	if err != nil {
		return count, "", err
	}
	if count > limit {
		return count, "", ErrArchiveSizeLimit
	}
	return count, hex.EncodeToString(digest.Sum(nil)), nil
}

func syncPrivateDirectory(path string) error {
	directory, err := os.Open(path)
	if err != nil {
		return err
	}
	defer directory.Close()
	return directory.Sync()
}
