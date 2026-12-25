package supervisor

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

const maxFailedEACSArchiveInputBytes = 64 << 20

var failedEACSArchiveFiles = []string{
	"aux.img.trimmed",
	"build-manifest.json",
	"daemon.json",
	"eacs-resumed-to.json",
	"host-preflight.json",
	"journal/%s/events.jsonl",
	"journal/%s/result.json",
	"qemu.stderr",
	"qemu.stdout",
	"qmp.jsonl",
	"range-backed-stats.json",
	"range-map-unmapped.jsonl",
	"runtime-resolved.json",
	"serial.log",
}

func archiveFailedEACSRun(runDir, runID, archivePath string) (GarbageCollectionArchive, error) {
	archive := GarbageCollectionArchive{Path: archivePath, Files: []string{}, OmittedFiles: []string{"root-overlay.qcow2"}}
	if !filepath.IsAbs(archivePath) || filepath.Clean(archivePath) != archivePath || strings.ContainsAny(archivePath, "\r\n") {
		return archive, errors.New("archive path must be absolute, clean, and contain no newlines")
	}
	rel, err := filepath.Rel(runDir, archivePath)
	if err != nil || rel == "." || (!filepath.IsAbs(rel) && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))) {
		return archive, errors.New("archive path must be outside the run directory")
	}
	parent := filepath.Dir(archivePath)
	if err := rejectSymlinkPathComponents(parent); err != nil {
		return archive, fmt.Errorf("validate evidence archive path: %w", err)
	}
	parentInfo, err := os.Lstat(parent)
	if err != nil || parentInfo.Mode()&os.ModeSymlink != 0 || !parentInfo.IsDir() || parentInfo.Mode().Perm()&0o077 != 0 {
		if err != nil {
			return archive, fmt.Errorf("inspect private archive directory: %w", err)
		}
		return archive, errors.New("archive parent must be a private real directory")
	}
	if _, err := os.Lstat(archivePath); !errors.Is(err, fs.ErrNotExist) {
		if err == nil {
			return archive, errors.New("archive destination already exists")
		}
		return archive, fmt.Errorf("inspect archive destination: %w", err)
	}

	runRoot, err := os.OpenRoot(runDir)
	if err != nil {
		return archive, fmt.Errorf("open failed run directory: %w", err)
	}
	defer runRoot.Close()

	files := make([]string, 0, len(failedEACSArchiveFiles))
	var inputBytes int64
	for _, pattern := range failedEACSArchiveFiles {
		name := pattern
		if strings.Contains(name, "%s") {
			name = fmt.Sprintf(name, runID)
		}
		info, err := runRoot.Lstat(name)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return archive, fmt.Errorf("inspect evidence file %q: %w", name, err)
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
			return archive, fmt.Errorf("evidence file %q is not a private regular file", name)
		}
		inputBytes += info.Size()
		if inputBytes > maxFailedEACSArchiveInputBytes {
			return archive, fmt.Errorf("diagnostic evidence exceeds %d-byte archive limit", maxFailedEACSArchiveInputBytes)
		}
		files = append(files, name)
	}
	if err := requirePrivateDirectory(runDir); err != nil {
		return archive, fmt.Errorf("validate access-profile evidence directory: %w", err)
	}
	profileEntries, err := os.ReadDir(runDir)
	if err != nil {
		return archive, fmt.Errorf("list access-profile evidence: %w", err)
	}
	for _, entry := range profileEntries {
		name := entry.Name()
		profileName := strings.TrimSuffix(name, ".gz")
		if !isAccessProfileName(profileName) {
			continue
		}
		info, err := runRoot.Lstat(name)
		if err != nil {
			return archive, fmt.Errorf("inspect access-profile evidence %q: %w", name, err)
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
			return archive, fmt.Errorf("access-profile evidence %q is not a private regular file", name)
		}
		inputBytes += info.Size()
		if inputBytes > maxFailedEACSArchiveInputBytes {
			return archive, fmt.Errorf("diagnostic evidence exceeds %d-byte archive limit", maxFailedEACSArchiveInputBytes)
		}
		files = append(files, name)
	}
	if !containsGCArchiveFile(files, "daemon.json") ||
		!containsGCArchiveFile(files, filepath.ToSlash(filepath.Join("journal", runID, "events.jsonl"))) ||
		!containsGCArchiveFile(files, filepath.ToSlash(filepath.Join("journal", runID, "result.json"))) {
		return archive, errors.New("archive requires daemon.json and finalized journal events/result")
	}

	output, err := os.OpenFile(archivePath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return archive, fmt.Errorf("create evidence archive: %w", err)
	}
	archiveCreated := true
	defer func() {
		if archiveCreated {
			_ = os.Remove(archivePath)
		}
	}()
	if err := output.Chmod(0o600); err != nil {
		_ = output.Close()
		return archive, fmt.Errorf("secure evidence archive: %w", err)
	}
	gz, err := gzip.NewWriterLevel(output, gzip.BestSpeed)
	if err != nil {
		_ = output.Close()
		return archive, fmt.Errorf("create gzip stream: %w", err)
	}
	tw := tar.NewWriter(gz)
	for _, name := range files {
		info, err := runRoot.Lstat(name)
		if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
			if err != nil {
				_ = tw.Close()
				_ = gz.Close()
				_ = output.Close()
				return archive, fmt.Errorf("recheck evidence file %q: %w", name, err)
			}
			_ = tw.Close()
			_ = gz.Close()
			_ = output.Close()
			return archive, fmt.Errorf("evidence file %q changed during archive", name)
		}
		input, err := runRoot.Open(name)
		if err != nil {
			_ = tw.Close()
			_ = gz.Close()
			_ = output.Close()
			return archive, fmt.Errorf("open evidence file %q: %w", name, err)
		}
		openedInfo, err := input.Stat()
		if err != nil || !os.SameFile(info, openedInfo) || openedInfo.Size() != info.Size() {
			_ = input.Close()
			_ = tw.Close()
			_ = gz.Close()
			_ = output.Close()
			return archive, fmt.Errorf("evidence file %q changed while opening", name)
		}
		header := &tar.Header{Name: filepath.ToSlash(name), Mode: 0o600, Size: info.Size(), Typeflag: tar.TypeReg, ModTime: info.ModTime().UTC()}
		if err := tw.WriteHeader(header); err != nil {
			_ = input.Close()
			_ = tw.Close()
			_ = gz.Close()
			_ = output.Close()
			return archive, fmt.Errorf("write archive header for %q: %w", name, err)
		}
		if _, err := io.CopyN(tw, input, info.Size()); err != nil {
			_ = input.Close()
			_ = tw.Close()
			_ = gz.Close()
			_ = output.Close()
			return archive, fmt.Errorf("archive evidence file %q: %w", name, err)
		}
		after, err := input.Stat()
		closeErr := input.Close()
		if err != nil || closeErr != nil || !os.SameFile(info, after) || after.Size() != info.Size() || after.ModTime() != info.ModTime() {
			_ = tw.Close()
			_ = gz.Close()
			_ = output.Close()
			return archive, fmt.Errorf("evidence file %q changed during archive", name)
		}
	}
	if err := tw.Close(); err != nil {
		_ = gz.Close()
		_ = output.Close()
		return archive, fmt.Errorf("close tar archive: %w", err)
	}
	if err := gz.Close(); err != nil {
		_ = output.Close()
		return archive, fmt.Errorf("close gzip archive: %w", err)
	}
	if err := output.Sync(); err != nil {
		_ = output.Close()
		return archive, fmt.Errorf("sync evidence archive: %w", err)
	}
	if err := output.Close(); err != nil {
		return archive, fmt.Errorf("close evidence archive: %w", err)
	}
	if err := syncDirectory(parent); err != nil {
		return archive, fmt.Errorf("sync evidence archive directory: %w", err)
	}
	info, err := os.Lstat(archivePath)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		if err != nil {
			return archive, fmt.Errorf("verify evidence archive: %w", err)
		}
		return archive, errors.New("evidence archive changed after writing")
	}
	file, err := os.Open(archivePath)
	if err != nil {
		return archive, fmt.Errorf("read back evidence archive: %w", err)
	}
	hash := sha256.New()
	_, copyErr := io.Copy(hash, file)
	closeErr := file.Close()
	if copyErr != nil || closeErr != nil {
		return archive, fmt.Errorf("hash evidence archive: %w", errors.Join(copyErr, closeErr))
	}
	archive.SHA256 = hex.EncodeToString(hash.Sum(nil))
	archive.Bytes = info.Size()
	archive.Files = files
	archiveCreated = false
	return archive, nil
}

func containsGCArchiveFile(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}
