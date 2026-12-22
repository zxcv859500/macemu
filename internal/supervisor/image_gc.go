package supervisor

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"

	"github.com/zxcv859500/macemu/internal/imagemanifest"
)

// ImageGarbageCollectionResult describes an explicit inspection or deletion of
// one immutable image tuple. ReclaimableBytes accounts for hard links which
// will remain outside the selected image directory.
type ImageGarbageCollectionResult struct {
	DryRun           bool     `json:"dry_run"`
	ImageID          string   `json:"image_id"`
	Status           string   `json:"status"`
	AllocatedBytes   uint64   `json:"allocated_bytes"`
	ReclaimableBytes uint64   `json:"reclaimable_bytes"`
	References       []string `json:"references"`
	Reasons          []string `json:"reasons"`
	Deleted          bool     `json:"deleted"`
}

// GarbageCollectImage inspects one image beneath <privateRoot>/images. It
// deletes only when deleteImage is true, the private run-root lock is
// available, no known runtime/evidence reference exists, no process has a file
// open beneath the image, and the manifest remains unverified.
func GarbageCollectImage(privateRoot, imageID string, deleteImage bool, extraReferenceRoots []string) (ImageGarbageCollectionResult, error) {
	result := ImageGarbageCollectionResult{
		DryRun: !deleteImage, ImageID: imageID, Status: "protected",
		References: []string{}, Reasons: []string{},
	}
	if !filepath.IsAbs(privateRoot) || filepath.Clean(privateRoot) != privateRoot {
		return result, errors.New("image gc: private root must be absolute and clean")
	}
	if !validGCImageID(imageID) {
		return result, errors.New("image gc: image ID is not a safe path component")
	}
	if runtime.GOOS != "linux" {
		return result, errors.New("image gc: safe image cleanup currently requires Linux process-file inspection")
	}
	privateInfo, err := os.Lstat(privateRoot)
	if err != nil || privateInfo.Mode()&os.ModeSymlink != 0 || !privateInfo.IsDir() || privateInfo.Mode().Perm()&0o077 != 0 {
		if err != nil {
			return result, fmt.Errorf("image gc: inspect private root: %w", err)
		}
		return result, errors.New("image gc: private root must be a private real directory")
	}
	runRoot := filepath.Join(privateRoot, "runs")
	lock, err := acquireActiveRunRootLock(runRoot)
	if err != nil {
		return result, fmt.Errorf("image gc: run root is active or cannot be locked: %w", err)
	}
	defer lock.Close()

	imageStore := filepath.Join(privateRoot, "images")
	storeInfo, err := os.Lstat(imageStore)
	if err != nil || storeInfo.Mode()&os.ModeSymlink != 0 || !storeInfo.IsDir() || storeInfo.Mode().Perm()&0o077 != 0 {
		if err != nil {
			return result, fmt.Errorf("image gc: inspect image store: %w", err)
		}
		return result, errors.New("image gc: image store must be a private real directory")
	}
	imagePath := filepath.Join(imageStore, imageID)
	imageInfo, err := os.Lstat(imagePath)
	if err != nil || imageInfo.Mode()&os.ModeSymlink != 0 || !imageInfo.IsDir() || imageInfo.Mode().Perm()&0o077 != 0 {
		if err != nil {
			return result, fmt.Errorf("image gc: inspect image tuple: %w", err)
		}
		return result, errors.New("image gc: image tuple must be a private real directory")
	}
	manifest, manifestErr := imagemanifest.LoadPrivate(imageStore, imageID)
	manifestPresent := manifestErr == nil
	if manifestErr != nil && !errors.Is(manifestErr, os.ErrNotExist) {
		return result, fmt.Errorf("image gc: validate image manifest: %w", manifestErr)
	}
	if manifestPresent && (manifest.Status != "unverified" || manifest.Qualification != nil) {
		result.Reasons = append(result.Reasons, "image manifest is not an unverified, unqualified candidate")
	}

	allocated, reclaimable, err := measureImageTree(imagePath, imageInfo)
	if err != nil {
		return result, fmt.Errorf("image gc: measure image tuple: %w", err)
	}
	result.AllocatedBytes = allocated
	result.ReclaimableBytes = reclaimable

	referenceRoots := []string{
		runRoot,
		filepath.Join(privateRoot, "runtime-configs"),
		filepath.Join(privateRoot, "evidence"),
		filepath.Join(privateRoot, "job-inputs"),
		filepath.Join(privateRoot, "provisioning"),
		imageStore,
	}
	referenceRoots = append(referenceRoots, extraReferenceRoots...)
	rootEntries, err := os.ReadDir(privateRoot)
	if err != nil {
		return result, fmt.Errorf("image gc: inspect private-root references: %w", err)
	}
	for _, entry := range rootEntries {
		if entry.IsDir() {
			continue
		}
		path := filepath.Join(privateRoot, entry.Name())
		found, scanErr := findImageIDReferences(path, imagePath, imageID)
		if scanErr != nil {
			if errors.Is(scanErr, fs.ErrPermission) {
				result.Reasons = append(result.Reasons, "private-root reference could not be inspected: "+path)
				continue
			}
			return result, fmt.Errorf("image gc: scan private-root file %s: %w", path, scanErr)
		}
		result.References = append(result.References, found...)
	}
	seenRoots := make(map[string]struct{}, len(referenceRoots))
	for _, referenceRoot := range referenceRoots {
		if !filepath.IsAbs(referenceRoot) || filepath.Clean(referenceRoot) != referenceRoot {
			return result, errors.New("image gc: reference roots must be absolute and clean")
		}
		if _, seen := seenRoots[referenceRoot]; seen {
			continue
		}
		seenRoots[referenceRoot] = struct{}{}
		references, scanErr := findImageIDReferences(referenceRoot, imagePath, imageID)
		if scanErr != nil {
			if errors.Is(scanErr, fs.ErrPermission) {
				result.Reasons = append(result.Reasons, "reference root contains an unreadable file: "+referenceRoot)
				continue
			}
			return result, fmt.Errorf("image gc: scan reference root %s: %w", referenceRoot, scanErr)
		}
		result.References = append(result.References, references...)
	}
	if len(result.References) != 0 {
		result.Reasons = append(result.Reasons, "image ID is referenced by runtime, evidence, or another image-store file")
	}
	openPaths, err := openImagePaths(imagePath)
	if err != nil {
		return result, fmt.Errorf("image gc: inspect open image files: %w", err)
	}
	if len(openPaths) != 0 {
		result.Reasons = append(result.Reasons, "a process has files open beneath the image tuple: "+strings.Join(openPaths, ", "))
	}
	if len(result.Reasons) != 0 {
		return result, nil
	}
	result.Status = "eligible"
	if !deleteImage {
		return result, nil
	}

	currentInfo, err := os.Lstat(imagePath)
	if err != nil || !os.SameFile(imageInfo, currentInfo) {
		if err != nil {
			return result, fmt.Errorf("image gc: image tuple changed before deletion: %w", err)
		}
		return result, errors.New("image gc: image tuple changed before deletion")
	}
	_, manifestErr = imagemanifest.LoadPrivate(imageStore, imageID)
	if manifestPresent && manifestErr != nil {
		return result, fmt.Errorf("image gc: revalidate image tuple before deletion: %w", manifestErr)
	}
	if !manifestPresent && !errors.Is(manifestErr, os.ErrNotExist) {
		return result, errors.New("image gc: orphaned image-store item acquired or changed its manifest before deletion")
	}
	storeRoot, err := os.OpenRoot(imageStore)
	if err != nil {
		return result, fmt.Errorf("image gc: open image store: %w", err)
	}
	defer storeRoot.Close()
	openedStoreInfo, err := storeRoot.Stat(".")
	if err != nil || !os.SameFile(storeInfo, openedStoreInfo) {
		if err != nil {
			return result, fmt.Errorf("image gc: verify opened image store: %w", err)
		}
		return result, errors.New("image gc: image store changed while opening")
	}
	if err := storeRoot.RemoveAll(imageID); err != nil {
		return result, fmt.Errorf("image gc: remove selected image tuple: %w", err)
	}
	if err := syncImageStoreDirectory(imageStore); err != nil {
		return result, fmt.Errorf("image gc: sync image store after deletion: %w", err)
	}
	result.Status = "deleted"
	result.Deleted = true
	return result, nil
}

func syncImageStoreDirectory(path string) error {
	directory, err := os.Open(path)
	if err != nil {
		return err
	}
	defer directory.Close()
	return directory.Sync()
}

func validGCImageID(imageID string) bool {
	if imageID == "" || imageID == "." || imageID == ".." || len(imageID) > 128 || strings.TrimSpace(imageID) != imageID {
		return false
	}
	for _, character := range imageID {
		if (character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z') ||
			(character >= '0' && character <= '9') || character == '-' || character == '_' || character == '.' {
			continue
		}
		return false
	}
	return true
}

type imageInode struct {
	device uint64
	inode  uint64
}

type imageInodeLinks struct {
	blocks uint64
	links  uint64
	inside uint64
}

func measureImageTree(root string, rootInfo fs.FileInfo) (uint64, uint64, error) {
	rootDevice, ok := statDevice(rootInfo)
	if !ok {
		return 0, 0, errors.New("image filesystem identity is unavailable")
	}
	var directoryBytes uint64
	files := make(map[imageInode]imageInodeLinks)
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("symlink inside image tuple: %s", path)
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || stat.Blocks < 0 {
			return fmt.Errorf("allocated block count unavailable: %s", path)
		}
		if uint64(stat.Dev) != rootDevice {
			return fmt.Errorf("mounted filesystem inside image tuple: %s", path)
		}
		blocks := uint64(stat.Blocks)
		if info.IsDir() {
			if blocks > (^uint64(0)-directoryBytes)/512 {
				return errors.New("image directory allocation overflows uint64")
			}
			directoryBytes += blocks * 512
			return nil
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("special file inside image tuple: %s", path)
		}
		key := imageInode{device: uint64(stat.Dev), inode: stat.Ino}
		entryLinks := files[key]
		entryLinks.blocks = blocks * 512
		entryLinks.links = uint64(stat.Nlink)
		entryLinks.inside++
		files[key] = entryLinks
		return nil
	})
	if err != nil {
		return 0, 0, err
	}
	allocated := directoryBytes
	reclaimable := directoryBytes
	for _, file := range files {
		if file.blocks > ^uint64(0)-allocated {
			return 0, 0, errors.New("image allocation overflows uint64")
		}
		allocated += file.blocks
		if file.inside == file.links {
			if file.blocks > ^uint64(0)-reclaimable {
				return 0, 0, errors.New("reclaimable image allocation overflows uint64")
			}
			reclaimable += file.blocks
		}
	}
	return allocated, reclaimable, nil
}

func findImageIDReferences(root, excludedImagePath, imageID string) ([]string, error) {
	info, err := os.Lstat(root)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("reference root is a symlink")
	}
	if info.Mode().IsRegular() {
		found, err := fileContainsImageID(root, imageID)
		if err != nil || !found {
			return nil, err
		}
		return []string{root}, nil
	}
	if !info.IsDir() {
		return nil, errors.New("reference root is not a regular file or directory")
	}
	var references []string
	err = filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if path == excludedImagePath {
			return filepath.SkipDir
		}
		if entry.Type()&os.ModeSymlink != 0 {
			linkTarget, err := os.Readlink(path)
			if err != nil {
				return err
			}
			resolved, err := filepath.EvalSymlinks(path)
			if err != nil {
				if errors.Is(err, os.ErrNotExist) {
					if strings.Contains(linkTarget, imageID) {
						references = append(references, path)
					}
					return nil
				}
				return fmt.Errorf("resolve reference symlink %s: %w", path, err)
			}
			if strings.Contains(linkTarget, imageID) || resolved == excludedImagePath || strings.HasPrefix(resolved, excludedImagePath+string(filepath.Separator)) {
				references = append(references, path)
				return nil
			}
			resolvedInfo, err := os.Stat(resolved)
			if err != nil {
				return err
			}
			if resolvedInfo.IsDir() {
				if !isPathWithin(root, resolved) {
					return fmt.Errorf("reference symlink points outside scanned root: %s", path)
				}
				return nil
			}
			if resolvedInfo.Mode().IsRegular() && !isImageBinaryFile(resolved) {
				found, err := fileContainsImageID(resolved, imageID)
				if err != nil {
					return err
				}
				if found {
					references = append(references, path)
				}
			}
			return nil
		}
		if entry.IsDir() {
			return nil
		}
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() || isImageBinaryFile(path) {
			return nil
		}
		found, err := fileContainsImageID(path, imageID)
		if err != nil {
			return err
		}
		if found {
			references = append(references, path)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return references, nil
}

func isImageBinaryFile(path string) bool {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".raw", ".qcow2", ".zst", ".bin", ".dmg", ".img", ".cpio", ".zip", ".ipsw", ".gz", ".tgz", ".tar", ".iso", ".a", ".o", ".so", ".dylib", ".elf", ".sqlite", ".db", ".shard", ".page", ".pack", ".idx", ".blob", ".cache", ".trimmed", ".part", ".png", ".jpg", ".jpeg", ".webp", ".gif", ".pdf", ".mp4", ".mov", ".woff", ".ttf", ".otf":
		return true
	default:
		return false
	}
}

func isPathWithin(root, path string) bool {
	relative, err := filepath.Rel(root, path)
	return err == nil && relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator)) && !filepath.IsAbs(relative)
}

func fileContainsImageID(path, imageID string) (bool, error) {
	if isImageBinaryFile(path) {
		return false, nil
	}
	file, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer file.Close()
	openedInfo, err := file.Stat()
	if err != nil {
		return false, err
	}
	linkInfo, err := os.Lstat(path)
	if err != nil || !os.SameFile(openedInfo, linkInfo) {
		if err != nil {
			return false, err
		}
		return false, errors.New("reference file changed while opening")
	}
	if openedInfo.Size() > 16<<20 && !isImageTextFile(path) {
		prefix := make([]byte, 4096)
		n, readErr := file.Read(prefix)
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return false, readErr
		}
		if bytes.IndexByte(prefix[:n], 0) >= 0 {
			return false, nil
		}
		return false, fmt.Errorf("large unclassified reference file requires an explicit binary or text type: %s", path)
	}
	needle := []byte(imageID)
	reader := bufio.NewReaderSize(file, 64*1024)
	var tail []byte
	buffer := make([]byte, 64*1024)
	for {
		n, readErr := reader.Read(buffer)
		if n > 0 {
			chunk := append(tail[:0], tail...)
			chunk = append(chunk, buffer[:n]...)
			if bytes.Contains(chunk, needle) {
				return true, nil
			}
			keep := len(needle) - 1
			if keep > len(chunk) {
				keep = len(chunk)
			}
			tail = append(tail[:0], chunk[len(chunk)-keep:]...)
		}
		if errors.Is(readErr, io.EOF) {
			return false, nil
		}
		if readErr != nil {
			return false, readErr
		}
	}
}

func isImageTextFile(path string) bool {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".json", ".jsonl", ".md", ".txt", ".log", ".yaml", ".yml", ".toml", ".conf", ".csv", ".xml", ".plist", ".sh", ".go", ".rs", ".py", ".c", ".h", ".swift", ".ini", ".out", ".err", ".report":
		return true
	default:
		return false
	}
}

func openImagePaths(imagePath string) ([]string, error) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, err
	}
	var paths []string
processLoop:
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || !entry.IsDir() {
			continue
		}
		processState, owner, err := inspectImageProcess(entry.Name())
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("inspect process %d: %w", pid, err)
		}
		if processState == 'Z' || processState == 'X' || (os.Geteuid() != 0 && owner != uint32(os.Geteuid())) {
			continue
		}
		fdRoot := filepath.Join("/proc", entry.Name(), "fd")
		fds, err := os.ReadDir(fdRoot)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if errors.Is(err, fs.ErrPermission) && imageProcessHasExited(entry.Name()) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("inspect process %d file descriptors: %w", pid, err)
		}
		for _, fd := range fds {
			path, err := os.Readlink(filepath.Join(fdRoot, fd.Name()))
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if errors.Is(err, fs.ErrPermission) && imageProcessHasExited(entry.Name()) {
				continue processLoop
			}
			if err != nil {
				return nil, fmt.Errorf("inspect process %d file descriptor %s: %w", pid, fd.Name(), err)
			}
			path = strings.TrimSuffix(path, " (deleted)")
			if path == imagePath || strings.HasPrefix(path, imagePath+string(filepath.Separator)) {
				paths = append(paths, fmt.Sprintf("pid=%d:%s", pid, path))
			}
		}
	}
	return paths, nil
}

func imageProcessHasExited(pid string) bool {
	state, _, err := inspectImageProcess(pid)
	return errors.Is(err, os.ErrNotExist) || (err == nil && (state == 'Z' || state == 'X'))
}

func inspectImageProcess(pid string) (byte, uint32, error) {
	statData, err := os.ReadFile(filepath.Join("/proc", pid, "stat"))
	if err != nil {
		return 0, 0, err
	}
	closeParen := strings.LastIndexByte(string(statData), ')')
	if closeParen < 0 || closeParen+2 >= len(statData) {
		return 0, 0, errors.New("malformed process stat")
	}
	processInfo, err := os.Stat(filepath.Join("/proc", pid))
	if err != nil {
		return 0, 0, err
	}
	stat, ok := processInfo.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, errors.New("process owner is unavailable")
	}
	return statData[closeParen+2], stat.Uid, nil
}
