package stripenbd

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	accessProfileSchemaVersion = 2
	accessProfileBlockBytes    = uint64(4096)
	accessProfileFlushInterval = 60 * time.Second
	maxAccessProfileBitmap     = 32 << 20
)

// AccessProfileSnapshot describes 4 KiB ranges observed by one NBD device.
// AddressSpace identifies whether offsets refer to the backing-file export or
// the decoded guest disk. The maps are base64-encoded bitsets; bit zero is the
// least significant bit.
type AccessProfileSnapshot struct {
	SchemaVersion    int       `json:"schema_version"`
	AddressSpace     string    `json:"address_space"`
	StartedAtUTC     time.Time `json:"started_at_utc"`
	UpdatedAtUTC     time.Time `json:"updated_at_utc"`
	LogicalSizeBytes uint64    `json:"logical_size_bytes"`
	BlockSizeBytes   uint64    `json:"block_size_bytes"`
	ReadRequests     uint64    `json:"read_requests"`
	ReadBytes        uint64    `json:"read_bytes"`
	ReadBlocks4K     []byte    `json:"read_blocks_4k"`
	WriteRequests    uint64    `json:"write_requests"`
	WriteBytes       uint64    `json:"write_bytes"`
	WriteBlocks4K    []byte    `json:"write_blocks_4k"`
	TrimRequests     uint64    `json:"trim_requests"`
	TrimBytes        uint64    `json:"trim_bytes"`
}

type accessProfile struct {
	path       string
	address    string
	started    time.Time
	size       uint64
	readBytes  atomic.Uint64
	readReqs   atomic.Uint64
	writeBytes atomic.Uint64
	writeReqs  atomic.Uint64
	trimBytes  atomic.Uint64
	trimReqs   atomic.Uint64
	readMap    []atomic.Uint64
	writeMap   []atomic.Uint64
	stop       chan struct{}
	done       chan struct{}
	once       sync.Once
	mu         sync.Mutex
	lastErr    error
}

// EnableAccessProfile records logical reads, writes, and trims for this store.
// The profile file is private, periodically replaced atomically, and finalized
// when the store closes. It must be enabled before serving NBD clients.
func (s *Store) EnableAccessProfile(path string) error {
	if s == nil || !filepath.IsAbs(path) || filepath.Clean(path) != path || strings.TrimSpace(filepath.Base(path)) == "" {
		return ErrInvalidStore
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return ErrClosed
	}
	if s.access != nil {
		return errors.New("striped NBD: access profile is already enabled")
	}
	profile, err := newAccessProfile(path, s.size, "striped_file_export_bytes")
	if err != nil {
		return err
	}
	s.access = profile
	go profile.run()
	return nil
}

func newAccessProfile(path string, size uint64, addressSpace string) (*accessProfile, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || strings.TrimSpace(filepath.Base(path)) == "" ||
		size == 0 || addressSpace == "" {
		return nil, ErrInvalidStore
	}
	if err := requirePrivateDirectory(filepath.Dir(path)); err != nil {
		return nil, err
	}
	if _, err := os.Lstat(path); err == nil {
		return nil, fmt.Errorf("striped NBD: access profile path already exists")
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("striped NBD: inspect access profile path: %w", err)
	}
	blocks := (size + accessProfileBlockBytes - 1) / accessProfileBlockBytes
	wordCount := (blocks + 63) / 64
	if wordCount > uint64(maxAccessProfileBitmap/8) || wordCount > uint64(math.MaxInt) {
		return nil, errors.New("striped NBD: logical disk is too large for bounded access profiling")
	}
	return &accessProfile{
		path: path, address: addressSpace, started: time.Now().UTC(), size: size,
		readMap: make([]atomic.Uint64, int(wordCount)), writeMap: make([]atomic.Uint64, int(wordCount)),
		stop: make(chan struct{}), done: make(chan struct{}),
	}, nil
}

func (profile *accessProfile) run() {
	ticker := time.NewTicker(accessProfileFlushInterval)
	defer ticker.Stop()
	defer close(profile.done)
	for {
		select {
		case <-ticker.C:
			profile.mu.Lock()
			err := profile.persistLocked()
			profile.lastErr = err
			profile.mu.Unlock()
		case <-profile.stop:
			profile.mu.Lock()
			profile.lastErr = errors.Join(profile.lastErr, profile.persistLocked())
			profile.mu.Unlock()
			return
		}
	}
}

func (profile *accessProfile) record(offset uint64, length uint64, operation accessOperation) {
	if length == 0 || offset >= profile.size || length > profile.size-offset {
		return
	}
	var bitmap []atomic.Uint64
	switch operation {
	case accessRead:
		profile.readReqs.Add(1)
		profile.readBytes.Add(length)
		bitmap = profile.readMap
	case accessWrite:
		profile.writeReqs.Add(1)
		profile.writeBytes.Add(length)
		bitmap = profile.writeMap
	case accessTrim:
		profile.trimReqs.Add(1)
		profile.trimBytes.Add(length)
		bitmap = profile.writeMap
	default:
		return
	}
	setAccessRange(bitmap, offset, length)
}

type accessOperation uint8

const (
	accessRead accessOperation = iota + 1
	accessWrite
	accessTrim
)

func setAccessRange(bitmap []atomic.Uint64, offset, length uint64) {
	first := offset / accessProfileBlockBytes
	last := (offset + length - 1) / accessProfileBlockBytes
	for word := first / 64; word <= last/64; word++ {
		low := uint32(0)
		if word == first/64 {
			low = uint32(first % 64)
		}
		high := uint32(64)
		if word == last/64 {
			high = uint32(last%64) + 1
		}
		mask := ^uint64(0) << low
		if high < 64 {
			mask &= (uint64(1) << high) - 1
		}
		bitmap[word].Or(mask)
	}
}

func (profile *accessProfile) snapshot() AccessProfileSnapshot {
	readMap := make([]byte, len(profile.readMap)*8)
	writeMap := make([]byte, len(profile.writeMap)*8)
	for i := range profile.readMap {
		binary.LittleEndian.PutUint64(readMap[i*8:], profile.readMap[i].Load())
		binary.LittleEndian.PutUint64(writeMap[i*8:], profile.writeMap[i].Load())
	}
	blockCount := (profile.size + accessProfileBlockBytes - 1) / accessProfileBlockBytes
	bitmapBytes := (blockCount + 7) / 8
	readMap = readMap[:bitmapBytes]
	writeMap = writeMap[:bitmapBytes]
	return AccessProfileSnapshot{
		SchemaVersion: accessProfileSchemaVersion, AddressSpace: profile.address,
		StartedAtUTC: profile.started, UpdatedAtUTC: time.Now().UTC(),
		LogicalSizeBytes: profile.size, BlockSizeBytes: accessProfileBlockBytes,
		ReadRequests: profile.readReqs.Load(), ReadBytes: profile.readBytes.Load(), ReadBlocks4K: readMap,
		WriteRequests: profile.writeReqs.Load(), WriteBytes: profile.writeBytes.Load(), WriteBlocks4K: writeMap,
		TrimRequests: profile.trimReqs.Load(), TrimBytes: profile.trimBytes.Load(),
	}
}

func (profile *accessProfile) persistLocked() error {
	snapshot := profile.snapshot()
	data, err := json.Marshal(snapshot)
	if err != nil {
		return fmt.Errorf("striped NBD: encode access profile: %w", err)
	}
	directory := filepath.Dir(profile.path)
	file, err := os.CreateTemp(directory, ".macemu-access-profile-*")
	if err != nil {
		return fmt.Errorf("striped NBD: create access profile temporary file: %w", err)
	}
	temporary := file.Name()
	defer os.Remove(temporary)
	if err := file.Chmod(0o600); err != nil {
		_ = file.Close()
		return fmt.Errorf("striped NBD: secure access profile: %w", err)
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		return fmt.Errorf("striped NBD: write access profile: %w", err)
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return fmt.Errorf("striped NBD: sync access profile: %w", err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("striped NBD: close access profile: %w", err)
	}
	if err := os.Rename(temporary, profile.path); err != nil {
		return fmt.Errorf("striped NBD: publish access profile: %w", err)
	}
	dir, err := os.Open(directory)
	if err != nil {
		return fmt.Errorf("striped NBD: open access profile directory: %w", err)
	}
	if err := dir.Sync(); err != nil {
		_ = dir.Close()
		return fmt.Errorf("striped NBD: sync access profile directory: %w", err)
	}
	if err := dir.Close(); err != nil {
		return fmt.Errorf("striped NBD: close access profile directory: %w", err)
	}
	return nil
}

func (profile *accessProfile) close() error {
	profile.once.Do(func() { close(profile.stop) })
	<-profile.done
	profile.mu.Lock()
	defer profile.mu.Unlock()
	return profile.lastErr
}
