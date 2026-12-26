package supervisor

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
)

// BuildCacheGarbageCollectionResult records automatic cleanup of only known,
// regenerable MacEmu build caches. It never includes image, run, or evidence
// paths.
type BuildCacheGarbageCollectionResult struct {
	BytesRemoved uint64   `json:"bytes_removed,omitempty"`
	PathsRemoved []string `json:"paths_removed,omitempty"`
	Skipped      string   `json:"skipped,omitempty"`
	Failures     []string `json:"failures,omitempty"`
}

var regenerableBuildCachePaths = [][]string{
	{"build-cache", "go"},
	{"build-cache", "go-build"},
	{"build-cache", "go-mod-agent"},
	{"build-cache", "golang-modcache"},
	{"build-cache", "reims-vgpu-cargo", "registry"},
	{"build-cache", "reims-vgpu-cargo", "git"},
	{"build", "reims-restore", "target"},
	{"build", "reims-restore", "cargo-home", "registry"},
	{"build", "reims-restore", "cargo-home", "git"},
}

func storageDirectoriesForGC(defaultDirectory string, vmappleDirectories []string) []string {
	if len(vmappleDirectories) != 0 {
		return append([]string(nil), vmappleDirectories...)
	}
	if defaultDirectory == "" {
		return nil
	}
	return []string{defaultDirectory}
}

// ReclaimRegenerableBuildCaches removes exact allowlisted build-cache paths
// only when they share a filesystem with the impending run's storage budget.
// An empty root disables this optional cleanup. Caller must invoke it only
// after storage admission failed and before starting QEMU.
func ReclaimRegenerableBuildCaches(root string, storageDirectories []string) (BuildCacheGarbageCollectionResult, error) {
	return reclaimRegenerableBuildCaches(root, storageDirectories, activeBuildTools)
}

func reclaimRegenerableBuildCaches(root string, storageDirectories []string, inspectProcesses func() ([]string, error)) (BuildCacheGarbageCollectionResult, error) {
	result := BuildCacheGarbageCollectionResult{}
	if root == "" {
		result.Skipped = "build cache root is not configured"
		return result, nil
	}
	if runtime.GOOS != "linux" {
		result.Skipped = "active build-process inspection requires Linux /proc"
		return result, nil
	}
	if !filepath.IsAbs(root) || filepath.Clean(root) != root || root == string(filepath.Separator) {
		return result, errors.New("build cache GC: root must be an absolute clean private path")
	}
	rootInfo, err := os.Lstat(root)
	if err != nil {
		return result, fmt.Errorf("build cache GC: inspect root: %w", err)
	}
	if rootInfo.Mode()&os.ModeSymlink != 0 || !rootInfo.IsDir() || rootInfo.Mode().Perm()&0o077 != 0 {
		return result, errors.New("build cache GC: root must be a private real directory")
	}
	root, err = filepath.EvalSymlinks(root)
	if err != nil {
		return result, fmt.Errorf("build cache GC: resolve root: %w", err)
	}

	rootDev, ok := statDevice(rootInfo)
	if !ok {
		return result, errors.New("build cache GC: root filesystem identity is unavailable")
	}
	monitored := make(map[uint64]struct{}, len(storageDirectories))
	for _, directory := range storageDirectories {
		info, statErr := os.Stat(directory)
		if statErr != nil {
			return result, fmt.Errorf("build cache GC: inspect monitored storage directory: %w", statErr)
		}
		device, deviceOK := statDevice(info)
		if !deviceOK {
			return result, errors.New("build cache GC: monitored filesystem identity is unavailable")
		}
		monitored[device] = struct{}{}
	}
	if _, ok := monitored[rootDev]; !ok {
		result.Skipped = "build cache root is outside the monitored storage filesystems"
		return result, nil
	}

	lockPath := filepath.Join(root, ".macemu-build-cache-gc.lock")
	lock, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return result, fmt.Errorf("build cache GC: open lock: %w", err)
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			result.Skipped = "another build cache GC holds the lock"
			return result, nil
		}
		return result, fmt.Errorf("build cache GC: lock cache root: %w", err)
	}
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)

	active, err := inspectProcesses()
	if err != nil {
		result.Skipped = "active build-process inspection failed: " + err.Error()
		return result, nil
	}
	if len(active) != 0 {
		result.Skipped = "build or compiler processes are active: " + strings.Join(active, ", ")
		return result, nil
	}

	for _, parts := range regenerableBuildCachePaths {
		candidate := root
		missing := false
		for _, part := range parts {
			candidate = filepath.Join(candidate, part)
			info, statErr := os.Lstat(candidate)
			if errors.Is(statErr, os.ErrNotExist) {
				missing = true
				break
			}
			if statErr != nil {
				result.Failures = append(result.Failures, fmt.Sprintf("%s: inspect: %v", strings.Join(parts, "/"), statErr))
				missing = true
				break
			}
			if info.Mode()&os.ModeSymlink != 0 || (candidate != filepath.Join(root, filepath.Join(parts...)) && !info.IsDir()) {
				result.Failures = append(result.Failures, fmt.Sprintf("%s: path component is not a real directory", strings.Join(parts, "/")))
				missing = true
				break
			}
		}
		if missing {
			continue
		}
		info, err := os.Lstat(candidate)
		if err != nil {
			result.Failures = append(result.Failures, fmt.Sprintf("%s: inspect candidate: %v", strings.Join(parts, "/"), err))
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			result.Failures = append(result.Failures, fmt.Sprintf("%s: candidate is not a real directory", strings.Join(parts, "/")))
			continue
		}
		device, deviceOK := statDevice(info)
		if !deviceOK || device != rootDev {
			result.Failures = append(result.Failures, fmt.Sprintf("%s: candidate moved to an unmonitored filesystem", strings.Join(parts, "/")))
			continue
		}
		allocated, err := allocatedTreeBytes(candidate, device)
		if err != nil {
			result.Failures = append(result.Failures, fmt.Sprintf("%s: measure: %v", strings.Join(parts, "/"), err))
			continue
		}
		if err := makeOwnedCacheDirectoriesWritable(candidate, device); err != nil {
			result.Failures = append(result.Failures, fmt.Sprintf("%s: prepare read-only cache directories: %v", strings.Join(parts, "/"), err))
			continue
		}
		removeErr := os.RemoveAll(candidate)
		remaining := uint64(0)
		if _, statErr := os.Lstat(candidate); statErr == nil {
			remaining, err = allocatedTreeBytes(candidate, device)
			if err != nil {
				result.Failures = append(result.Failures, fmt.Sprintf("%s: could not measure partial cleanup: %v", strings.Join(parts, "/"), err))
				continue
			}
		} else if !errors.Is(statErr, os.ErrNotExist) {
			result.Failures = append(result.Failures, fmt.Sprintf("%s: inspect after cleanup: %v", strings.Join(parts, "/"), statErr))
			continue
		}
		if remaining <= allocated {
			result.BytesRemoved += allocated - remaining
		}
		if removeErr != nil {
			result.Failures = append(result.Failures, fmt.Sprintf("%s: %v", strings.Join(parts, "/"), removeErr))
			continue
		}
		if err := syncCacheParentDirectory(filepath.Dir(candidate)); err != nil {
			result.Failures = append(result.Failures, fmt.Sprintf("%s: sync parent: %v", strings.Join(parts, "/"), err))
			continue
		}
		result.PathsRemoved = append(result.PathsRemoved, strings.Join(parts, "/"))
	}
	return result, nil
}

// makeOwnedCacheDirectoriesWritable prepares Go module-cache trees, which
// intentionally mark extracted module directories read-only. It changes only
// real directories on the measured filesystem that belong to the current
// process; the caller has already rejected symlinks, nested mounts, and hard
// links before using this helper.
func makeOwnedCacheDirectoriesWritable(root string, expectedDevice uint64) error {
	type directoryMode struct {
		path string
		mode fs.FileMode
	}
	var directories []directoryMode
	if err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("symlink inside cache candidate: %s", path)
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || uint64(stat.Dev) != expectedDevice {
			return fmt.Errorf("cache directory filesystem identity is unavailable or changed: %s", path)
		}
		if info.IsDir() {
			if int(stat.Uid) != os.Geteuid() {
				return fmt.Errorf("cache directory is not owned by the current user: %s", path)
			}
			directories = append(directories, directoryMode{path: path, mode: info.Mode().Perm()})
		}
		return nil
	}); err != nil {
		return err
	}
	for _, directory := range directories {
		if directory.mode&0o700 == 0o700 {
			continue
		}
		if err := os.Chmod(directory.path, directory.mode|0o700); err != nil {
			return fmt.Errorf("make owned cache directory writable %s: %w", directory.path, err)
		}
	}
	return nil
}

func activeBuildTools() ([]string, error) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	currentPID := os.Getpid()
	var active []string
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid == currentPID {
			continue
		}
		comm, err := os.ReadFile(filepath.Join("/proc", entry.Name(), "comm"))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("read process %d name: %w", pid, err)
		}
		stat, err := os.ReadFile(filepath.Join("/proc", entry.Name(), "stat"))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("read process %d state: %w", pid, err)
		}
		closeParen := strings.LastIndexByte(string(stat), ')')
		if closeParen < 0 || closeParen+2 >= len(stat) {
			return nil, fmt.Errorf("read process %d state: malformed proc stat", pid)
		}
		state := stat[closeParen+2]
		if state == 'Z' || state == 'X' {
			continue
		}
		name := strings.TrimSpace(string(comm))
		if isBuildToolProcess(name) {
			active = append(active, fmt.Sprintf("%s(pid=%d)", name, pid))
		}
	}
	return active, nil
}

func isBuildToolProcess(name string) bool {
	switch name {
	case "go", "gopls", "cargo", "rustc", "rust-analyzer", "compile", "link", "asm", "cgo", "clippy-driver":
		return true
	default:
		return false
	}
}

func statDevice(info fs.FileInfo) (uint64, bool) {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return uint64(stat.Dev), true
}

func allocatedTreeBytes(root string, expectedDevice uint64) (uint64, error) {
	var total uint64
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("symlink inside cache candidate: %s", path)
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || stat.Blocks < 0 {
			return fmt.Errorf("allocated block count is unavailable: %s", path)
		}
		if uint64(stat.Dev) != expectedDevice {
			return fmt.Errorf("mounted filesystem inside cache candidate: %s", path)
		}
		if info.Mode().IsRegular() && stat.Nlink > 1 {
			return fmt.Errorf("hard-linked file inside cache candidate: %s", path)
		}
		blocks := uint64(stat.Blocks)
		if blocks > (^uint64(0)-total)/512 {
			return errors.New("allocated cache size overflows uint64")
		}
		total += blocks * 512
		return nil
	})
	return total, err
}

func syncCacheParentDirectory(path string) error {
	directory, err := os.Open(path)
	if err != nil {
		return err
	}
	defer directory.Close()
	return directory.Sync()
}
