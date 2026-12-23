package rangebacked

import (
	"container/list"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	sourcePageCacheMagic       = "MACRP001"
	sourcePageCacheHeaderBytes = 56
	maxSourcePageCacheBytes    = 16 << 30
)

// DefaultPersistentSourcePageCacheBytes is the default on-disk cache limit for
// compressed source ranges used by qualification runs. Keep the default small
// enough for the Cloud image and restore working set; callers can explicitly
// raise it when measured storage capacity allows.
const DefaultPersistentSourcePageCacheBytes = uint64(8 << 20)

// MaxPersistentSourcePageCacheBytes is the largest supported persistent range
// cache limit. Storage preflight uses the same bound as the cache itself.
const MaxPersistentSourcePageCacheBytes = uint64(maxSourcePageCacheBytes)

type sourcePageCacheIdentity struct {
	SourceID  string `json:"source_id"`
	URL       string `json:"url"`
	ETag      string `json:"etag"`
	SizeBytes uint64 `json:"size_bytes"`
	PageBytes uint64 `json:"page_bytes"`
	PageIndex uint64 `json:"page_index"`
}

type sourcePageCacheEntry struct {
	key  string
	size uint64
}

type sourcePageCacheStats struct {
	Hits        uint64
	Misses      uint64
	Writes      uint64
	Evictions   uint64
	Corruptions uint64
	WriteErrors uint64
	Bytes       uint64
	MaxBytes    uint64
}

// SourcePageCacheReclamation reports reconstructable cache data removed under
// storage pressure. BytesRemoved is the logical file size; callers must
// re-probe filesystem capacity to measure actual reclaimed allocation.
type SourcePageCacheReclamation struct {
	FilesRemoved int    `json:"files_removed"`
	BytesRemoved uint64 `json:"bytes_removed"`
}

// persistentSourcePageCache keeps only fully validated compressed-source
// ranges. Its files are content-identity keyed, digest checked on every load,
// private to the host, and bounded by one LRU shared across source readers.
type persistentSourcePageCache struct {
	dir      string
	maxBytes uint64
	mu       sync.Mutex
	entries  map[string]*list.Element
	lru      *list.List
	used     uint64
	stats    sourcePageCacheStats
}

var persistentSourcePageCacheRegistry = struct {
	sync.Mutex
	caches map[string]*persistentSourcePageCache
}{caches: make(map[string]*persistentSourcePageCache)}

func sourcePageCacheKey(source Source, pageBytes, pageIndex uint64) string {
	identity, _ := json.Marshal(sourcePageCacheIdentity{
		SourceID: source.ID, URL: source.URL, ETag: source.ETag,
		SizeBytes: source.SizeBytes, PageBytes: pageBytes, PageIndex: pageIndex,
	})
	digest := sha256.Sum256(identity)
	return hex.EncodeToString(digest[:])
}

func openPersistentSourcePageCache(dir string, maxBytes uint64) (*persistentSourcePageCache, error) {
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || maxBytes == 0 || maxBytes > maxSourcePageCacheBytes {
		return nil, errors.New("range-backed disk: invalid persistent source page-cache configuration")
	}
	persistentSourcePageCacheRegistry.Lock()
	defer persistentSourcePageCacheRegistry.Unlock()
	if existing := persistentSourcePageCacheRegistry.caches[dir]; existing != nil {
		if existing.maxBytes != maxBytes {
			return nil, errors.New("range-backed disk: persistent source page-cache directory already has a different bound")
		}
		return existing, nil
	}
	parent := filepath.Dir(dir)
	parentInfo, err := os.Lstat(parent)
	if err != nil || !parentInfo.IsDir() || parentInfo.Mode()&os.ModeSymlink != 0 || parentInfo.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("range-backed disk: persistent source page-cache parent must be a private non-symlink directory")
	}
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, fmt.Errorf("range-backed disk: create persistent source page-cache directory: %w", err)
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o077 != 0 || info.Mode().Perm()&0o200 == 0 {
		return nil, errors.New("range-backed disk: persistent source page-cache directory must be private and not a symlink")
	}
	cache := &persistentSourcePageCache{
		dir: dir, maxBytes: maxBytes, entries: make(map[string]*list.Element), lru: list.New(),
		stats: sourcePageCacheStats{MaxBytes: maxBytes},
	}
	if err := cache.loadEntries(); err != nil {
		return nil, err
	}
	persistentSourcePageCacheRegistry.caches[dir] = cache
	return cache, nil
}

// ReclaimPersistentSourcePageCache removes the least-recently-used validated
// source pages until at least bytesNeeded logical bytes have been removed or
// no validated pages remain. It touches only private, correctly named .mcrange
// files whose header and payload digest verify. The caller must hold the
// serialized run-admission lock and ensure no VM run is active; every removed
// page is reconstructable from its pinned source range.
func ReclaimPersistentSourcePageCache(dir string, bytesNeeded uint64) (SourcePageCacheReclamation, error) {
	var result SourcePageCacheReclamation
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return result, errors.New("range-backed disk: source page-cache path must be absolute and clean")
	}
	if bytesNeeded == 0 {
		return result, nil
	}
	parentInfo, err := os.Lstat(filepath.Dir(dir))
	if err != nil || parentInfo.Mode()&os.ModeSymlink != 0 || !parentInfo.IsDir() || parentInfo.Mode().Perm()&0o077 != 0 {
		return result, errors.New("range-backed disk: source page-cache parent must be a private real directory")
	}
	dirInfo, err := os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) {
		return result, nil
	}
	if err != nil {
		return result, fmt.Errorf("range-backed disk: inspect source page-cache directory: %w", err)
	}
	if dirInfo.Mode()&os.ModeSymlink != 0 || !dirInfo.IsDir() || dirInfo.Mode().Perm()&0o077 != 0 || dirInfo.Mode().Perm()&0o200 == 0 {
		return result, errors.New("range-backed disk: source page-cache directory must be private and not a symlink")
	}

	// The registry lock prevents a cache instance from being opened while the
	// disk-only path scans it. The run-admission lock held by the caller excludes
	// a separate supervisor from reading or writing the same shared cache.
	persistentSourcePageCacheRegistry.Lock()
	defer persistentSourcePageCacheRegistry.Unlock()
	if cache := persistentSourcePageCacheRegistry.caches[dir]; cache != nil {
		cache.mu.Lock()
		defer cache.mu.Unlock()
		reclaimed, reclaimErr := cache.reclaimOldestLocked(bytesNeeded)
		if reclaimed.FilesRemoved > 0 {
			reclaimErr = errors.Join(reclaimErr, syncDirectory(dir))
		}
		return reclaimed, reclaimErr
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		return result, fmt.Errorf("range-backed disk: read source page-cache directory: %w", err)
	}
	type candidate struct {
		key     string
		info    os.FileInfo
		modTime time.Time
	}
	candidates := make([]candidate, 0, len(entries))
	for _, entry := range entries {
		key, ok := sourcePageCacheFilenameKey(entry.Name())
		if !ok {
			continue
		}
		path := filepath.Join(dir, entry.Name())
		info, valid, validateErr := validatePersistentSourcePage(path, key)
		if validateErr != nil {
			return result, fmt.Errorf("range-backed disk: validate source page %q: %w", entry.Name(), validateErr)
		}
		if valid {
			candidates = append(candidates, candidate{key: key, info: info, modTime: info.ModTime()})
		}
	}
	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].modTime.Equal(candidates[j].modTime) {
			return candidates[i].key < candidates[j].key
		}
		return candidates[i].modTime.Before(candidates[j].modTime)
	})
	for _, item := range candidates {
		if result.BytesRemoved >= bytesNeeded {
			break
		}
		name := item.key + ".mcrange"
		path := filepath.Join(dir, name)
		current, valid, validateErr := validatePersistentSourcePage(path, item.key)
		if validateErr != nil {
			return result, fmt.Errorf("range-backed disk: revalidate source page %q: %w", name, validateErr)
		}
		if !valid || !os.SameFile(item.info, current) {
			continue
		}
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return result, fmt.Errorf("range-backed disk: remove source page %q: %w", name, err)
		}
		result.FilesRemoved++
		result.BytesRemoved += uint64(current.Size())
	}
	if result.FilesRemoved > 0 {
		if err := syncDirectory(dir); err != nil {
			return result, fmt.Errorf("range-backed disk: sync source page-cache directory after reclamation: %w", err)
		}
	}
	return result, nil
}

func (cache *persistentSourcePageCache) reclaimOldestLocked(bytesNeeded uint64) (SourcePageCacheReclamation, error) {
	var result SourcePageCacheReclamation
	for item := cache.lru.Back(); item != nil && result.BytesRemoved < bytesNeeded; {
		previous := item.Prev()
		entry := item.Value.(*sourcePageCacheEntry)
		path := filepath.Join(cache.dir, entry.key+".mcrange")
		info, valid, err := validatePersistentSourcePage(path, entry.key)
		if err != nil {
			return result, fmt.Errorf("validate source page %q: %w", filepath.Base(path), err)
		}
		if valid && info.Size() >= 0 && uint64(info.Size()) == entry.size {
			if err := cache.removeLocked(item); err != nil {
				return result, fmt.Errorf("remove source page %q: %w", filepath.Base(path), err)
			}
			cache.stats.Evictions++
			result.FilesRemoved++
			result.BytesRemoved += uint64(info.Size())
		}
		item = previous
	}
	cache.stats.Bytes = cache.used
	return result, nil
}

func validatePersistentSourcePage(path, key string) (os.FileInfo, bool, error) {
	if _, valid := sourcePageCacheFilenameKey(key + ".mcrange"); !valid {
		return nil, false, nil
	}
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 ||
		info.Size() < sourcePageCacheHeaderBytes+1 || uint64(info.Size()) > sourcePageCacheHeaderBytes+maxExtentBytes {
		return info, false, nil
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, false, err
	}
	openedInfo, statErr := file.Stat()
	if statErr != nil || !os.SameFile(info, openedInfo) {
		_ = file.Close()
		if statErr != nil {
			return nil, false, statErr
		}
		return info, false, nil
	}
	header := make([]byte, sourcePageCacheHeaderBytes)
	if _, err := io.ReadFull(file, header); err != nil {
		_ = file.Close()
		return info, false, nil
	}
	dataBytes := binary.LittleEndian.Uint64(header[16:24])
	if string(header[:8]) != sourcePageCacheMagic || dataBytes == 0 || int64(dataBytes) != info.Size()-sourcePageCacheHeaderBytes {
		_ = file.Close()
		return info, false, nil
	}
	digest := sha256.New()
	readBytes, copyErr := io.CopyN(digest, file, int64(dataBytes))
	closeErr := file.Close()
	if copyErr != nil || closeErr != nil || readBytes != int64(dataBytes) || string(header[24:56]) != string(digest.Sum(nil)) {
		return info, false, nil
	}
	return info, true, nil
}

func (cache *persistentSourcePageCache) loadEntries() error {
	entries, err := os.ReadDir(cache.dir)
	if err != nil {
		return fmt.Errorf("range-backed disk: read persistent source page-cache directory: %w", err)
	}
	type fileEntry struct {
		key     string
		size    uint64
		modTime time.Time
	}
	files := make([]fileEntry, 0, len(entries))
	for _, entry := range entries {
		name := entry.Name()
		path := filepath.Join(cache.dir, name)
		if strings.HasPrefix(name, ".macemu-range-tmp-") {
			if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("range-backed disk: remove abandoned range-cache temporary: %w", err)
			}
			continue
		}
		key, ok := sourcePageCacheFilenameKey(name)
		if !ok {
			continue
		}
		info, err := os.Lstat(path)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return fmt.Errorf("range-backed disk: inspect persistent source page: %w", err)
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 || info.Size() < sourcePageCacheHeaderBytes {
			if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("range-backed disk: remove invalid persistent source page: %w", err)
			}
			continue
		}
		files = append(files, fileEntry{key: key, size: uint64(info.Size()), modTime: info.ModTime()})
	}
	sort.Slice(files, func(i, j int) bool { return files[i].modTime.Before(files[j].modTime) })
	for _, file := range files {
		item := cache.lru.PushFront(&sourcePageCacheEntry{key: file.key, size: file.size})
		cache.entries[file.key] = item
		cache.used += file.size
	}
	cache.mu.Lock()
	defer cache.mu.Unlock()
	return cache.trimLocked()
}

func sourcePageCacheFilenameKey(name string) (string, bool) {
	const suffix = ".mcrange"
	if len(name) != hex.EncodedLen(sha256.Size)+len(suffix) || !strings.HasSuffix(name, suffix) {
		return "", false
	}
	key := strings.TrimSuffix(name, suffix)
	decoded, err := hex.DecodeString(key)
	return key, key == strings.ToLower(key) && err == nil && len(decoded) == sha256.Size
}

func (cache *persistentSourcePageCache) read(key string, pageIndex uint64, expectedBytes uint64) ([]byte, bool) {
	if cache == nil {
		return nil, false
	}
	cache.mu.Lock()
	defer cache.mu.Unlock()
	item := cache.entries[key]
	if item == nil {
		cache.stats.Misses++
		return nil, false
	}
	path := filepath.Join(cache.dir, key+".mcrange")
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 || info.Size() != int64(sourcePageCacheHeaderBytes+expectedBytes) {
		cache.discardLocked(key)
		cache.stats.Misses++
		cache.stats.Corruptions++
		return nil, false
	}
	file, err := os.Open(path)
	if err != nil {
		cache.discardLocked(key)
		cache.stats.Misses++
		cache.stats.Corruptions++
		return nil, false
	}
	header := make([]byte, sourcePageCacheHeaderBytes)
	_, headerErr := io.ReadFull(file, header)
	data := make([]byte, expectedBytes)
	_, dataErr := io.ReadFull(file, data)
	closeErr := file.Close()
	digest := sha256.Sum256(data)
	valid := headerErr == nil && dataErr == nil && closeErr == nil &&
		string(header[:8]) == sourcePageCacheMagic && binary.LittleEndian.Uint64(header[8:16]) == pageIndex &&
		binary.LittleEndian.Uint64(header[16:24]) == expectedBytes && string(header[24:56]) == string(digest[:])
	if !valid {
		cache.discardLocked(key)
		cache.stats.Misses++
		cache.stats.Corruptions++
		return nil, false
	}
	cache.lru.MoveToFront(item)
	cache.stats.Hits++
	now := time.Now()
	_ = os.Chtimes(path, now, now)
	return data, true
}

func (cache *persistentSourcePageCache) write(key string, pageIndex uint64, data []byte) error {
	if cache == nil || uint64(sourcePageCacheHeaderBytes+len(data)) > cache.maxBytes {
		return nil
	}
	if _, ok := sourcePageCacheFilenameKey(key + ".mcrange"); !ok {
		cache.mu.Lock()
		cache.stats.WriteErrors++
		cache.mu.Unlock()
		return errors.New("range-backed disk: invalid persistent source page-cache key")
	}
	cache.mu.Lock()
	defer cache.mu.Unlock()
	temp, err := os.CreateTemp(cache.dir, ".macemu-range-tmp-")
	if err != nil {
		cache.stats.WriteErrors++
		return err
	}
	tempName := temp.Name()
	cleanup := func() {
		_ = temp.Close()
		_ = os.Remove(tempName)
	}
	if err := temp.Chmod(0o600); err != nil {
		cleanup()
		cache.stats.WriteErrors++
		return err
	}
	header := make([]byte, sourcePageCacheHeaderBytes)
	copy(header[:8], sourcePageCacheMagic)
	binary.LittleEndian.PutUint64(header[8:16], pageIndex)
	binary.LittleEndian.PutUint64(header[16:24], uint64(len(data)))
	digest := sha256.Sum256(data)
	copy(header[24:56], digest[:])
	if _, err := temp.Write(header); err != nil {
		cleanup()
		cache.stats.WriteErrors++
		return err
	}
	if _, err := temp.Write(data); err != nil {
		cleanup()
		cache.stats.WriteErrors++
		return err
	}
	if err := temp.Sync(); err != nil {
		cleanup()
		cache.stats.WriteErrors++
		return err
	}
	if err := temp.Close(); err != nil {
		_ = os.Remove(tempName)
		cache.stats.WriteErrors++
		return err
	}
	path := filepath.Join(cache.dir, key+".mcrange")
	if old := cache.entries[key]; old != nil {
		if err := cache.removeLocked(old); err != nil {
			_ = os.Remove(tempName)
			cache.stats.WriteErrors++
			return err
		}
	}
	if err := os.Rename(tempName, path); err != nil {
		_ = os.Remove(tempName)
		cache.stats.WriteErrors++
		return err
	}
	if err := syncDirectory(cache.dir); err != nil {
		_ = os.Remove(path)
		_ = syncDirectory(cache.dir)
		cache.stats.WriteErrors++
		return err
	}
	info, err := os.Lstat(path)
	if err != nil {
		_ = os.Remove(path)
		cache.stats.WriteErrors++
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		_ = os.Remove(path)
		cache.stats.WriteErrors++
		return errors.New("range-backed disk: unsafe persistent source page after write")
	}
	item := cache.lru.PushFront(&sourcePageCacheEntry{key: key, size: uint64(info.Size())})
	cache.entries[key] = item
	cache.used += uint64(info.Size())
	if err := cache.trimLocked(); err != nil {
		_ = cache.removeLocked(item)
		cache.stats.Bytes = cache.used
		cache.stats.WriteErrors++
		return err
	}
	cache.stats.Writes++
	return nil
}

func (cache *persistentSourcePageCache) trimLocked() error {
	for cache.used > cache.maxBytes {
		oldest := cache.lru.Back()
		if oldest == nil {
			return errors.New("range-backed disk: source page-cache accounting is inconsistent")
		}
		if err := cache.removeLocked(oldest); err != nil {
			return err
		}
		cache.stats.Evictions++
	}
	cache.stats.Bytes = cache.used
	return nil
}

func (cache *persistentSourcePageCache) removeLocked(item *list.Element) error {
	entry := item.Value.(*sourcePageCacheEntry)
	if err := os.Remove(filepath.Join(cache.dir, entry.key+".mcrange")); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	delete(cache.entries, entry.key)
	cache.used -= entry.size
	cache.lru.Remove(item)
	return nil
}

func (cache *persistentSourcePageCache) discardLocked(key string) {
	if item := cache.entries[key]; item != nil {
		_ = cache.removeLocked(item)
	} else {
		_ = os.Remove(filepath.Join(cache.dir, key+".mcrange"))
	}
	cache.stats.Bytes = cache.used
}

func (cache *persistentSourcePageCache) snapshot() sourcePageCacheStats {
	if cache == nil {
		return sourcePageCacheStats{}
	}
	cache.mu.Lock()
	defer cache.mu.Unlock()
	stats := cache.stats
	stats.Bytes = cache.used
	return stats
}

func (stats sourcePageCacheStats) since(base sourcePageCacheStats) sourcePageCacheStats {
	stats.Hits -= base.Hits
	stats.Misses -= base.Misses
	stats.Writes -= base.Writes
	stats.Evictions -= base.Evictions
	stats.Corruptions -= base.Corruptions
	stats.WriteErrors -= base.WriteErrors
	return stats
}

func syncDirectory(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	return errors.Join(dir.Sync(), dir.Close())
}
