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
