// Package stripenbd exposes fixed-size striped files as a local userspace NBD disk.
package stripenbd

import (
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

var (
	ErrInvalidStore    = errors.New("striped NBD: invalid store configuration")
	ErrOutOfBounds     = errors.New("striped NBD: request exceeds logical disk")
	ErrClosed          = errors.New("striped NBD: store is closed")
	ErrCapacityReserve = errors.New("striped NBD: write would consume the retained filesystem reserve")
)

const (
	maxStripeWeight      = uint32(256)
	maxTotalStripeWeight = uint64(256)
)

// Shard describes one private backing file. MinFreeBytes is checked before each
// write so the store stops before consuming the planner's retained reserve.
type Shard struct {
	Path         string
	SizeBytes    uint64
	MinFreeBytes uint64
	// StripeWeight selects the shard for this many consecutive stripes per
	// weighted cycle. Zero on every shard keeps the version-2 equal-stripe map.
	StripeWeight uint32
}

type tailSegment struct {
	logicalStart uint64
	length       uint64
	shard        int
	shardOffset  uint64
}

// Store maps complete equal-width stripe rounds across shards, then appends
// each shard's unstriped remainder in order. This permits uneven shard sizes.
type Store struct {
	mu           sync.RWMutex
	files        []*os.File
	paths        []string
	shardSizes   []uint64
	minFree      []uint64
	stripeWeight []uint32
	weightPrefix []uint64
	cycleBytes   uint64
	weighted     bool
	size         uint64
	stripedSize  uint64
	stripeSize   uint64
	tailSegments []tailSegment
	closed       bool
	access       *accessProfile
}

// Create makes private, sparse, equally sized shard files.
func Create(paths []string, size, stripeSize uint64) (*Store, error) {
	shards, err := equalShards(paths, size, stripeSize)
	if err != nil {
		return nil, err
	}
	return CreateShards(shards, stripeSize)
}

// Open reopens equally sized shard files created with the same configuration.
func Open(paths []string, size, stripeSize uint64) (*Store, error) {
	shards, err := equalShards(paths, size, stripeSize)
	if err != nil {
		return nil, err
	}
	return OpenShards(shards, stripeSize)
}

// CreateShards creates sparse shard files with independently sized capacity.
func CreateShards(shards []Shard, stripeSize uint64) (*Store, error) {
	return openShards(shards, stripeSize, true)
}

// OpenShards reopens existing uneven shard files with their original sizes.
func OpenShards(shards []Shard, stripeSize uint64) (*Store, error) {
	return openShards(shards, stripeSize, false)
}

func equalShards(paths []string, size, stripeSize uint64) ([]Shard, error) {
	if len(paths) < 1 || len(paths) > 16 || size == 0 || stripeSize == 0 || uint64(len(paths)) > math.MaxUint64/stripeSize ||
		size%(stripeSize*uint64(len(paths))) != 0 {
		return nil, ErrInvalidStore
	}
	shardSize := size / uint64(len(paths))
	shards := make([]Shard, len(paths))
	for i, path := range paths {
		shards[i] = Shard{Path: path, SizeBytes: shardSize}
	}
	return shards, nil
}

func openShards(shards []Shard, stripeSize uint64, create bool) (*Store, error) {
	if len(shards) < 1 || len(shards) > 16 || stripeSize < 4096 || stripeSize > 64<<20 || stripeSize&(stripeSize-1) != 0 {
		return nil, ErrInvalidStore
	}
	clean := make([]Shard, len(shards))
	seen := make(map[string]struct{}, len(shards))
	var total uint64
	minShard := uint64(math.MaxUint64)
	for i, shard := range shards {
		if !filepath.IsAbs(shard.Path) || strings.TrimSpace(shard.Path) == "" || shard.SizeBytes < stripeSize || shard.SizeBytes%512 != 0 ||
			shard.SizeBytes > math.MaxInt64-total {
			return nil, ErrInvalidStore
		}
		path := filepath.Clean(shard.Path)
		if _, exists := seen[path]; exists {
			return nil, ErrInvalidStore
		}
		seen[path] = struct{}{}
		parent := filepath.Dir(path)
		info, err := os.Lstat(parent)
		if err != nil {
			return nil, fmt.Errorf("striped NBD: inspect shard directory: %w", err)
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o077 != 0 {
			return nil, fmt.Errorf("striped NBD: shard directory must be a private, non-symlink directory")
		}
		shard.Path = path
		clean[i] = shard
		total += shard.SizeBytes
		if shard.SizeBytes < minShard {
			minShard = shard.SizeBytes
		}
	}
	if total == 0 || total%512 != 0 {
		return nil, ErrInvalidStore
	}

	store := &Store{
		paths:        make([]string, len(clean)),
		shardSizes:   make([]uint64, len(clean)),
		minFree:      make([]uint64, len(clean)),
		stripeWeight: make([]uint32, len(clean)),
		weightPrefix: make([]uint64, len(clean)),
		size:         total,
		stripeSize:   stripeSize,
	}
	weighted := false
	legacy := false
	var totalWeight uint64
	for i, shard := range clean {
		if shard.StripeWeight == 0 {
			legacy = true
			store.stripeWeight[i] = 1
		} else {
			weighted = true
			if shard.StripeWeight > maxStripeWeight || totalWeight > maxTotalStripeWeight-uint64(shard.StripeWeight) {
				return nil, ErrInvalidStore
			}
			store.stripeWeight[i] = shard.StripeWeight
		}
	}
	if weighted && legacy {
		return nil, ErrInvalidStore
	}
	store.weighted = weighted
	for i, weight := range store.stripeWeight {
		store.weightPrefix[i] = totalWeight
		totalWeight += uint64(weight)
	}
	if totalWeight == 0 || totalWeight > maxTotalStripeWeight || totalWeight > math.MaxUint64/stripeSize {
		return nil, ErrInvalidStore
	}
	store.cycleBytes = totalWeight * stripeSize
	commonRounds := uint64(math.MaxUint64)
	for i, shard := range clean {
		bytesPerCycle := uint64(store.stripeWeight[i]) * stripeSize
		if rounds := shard.SizeBytes / bytesPerCycle; rounds < commonRounds {
			commonRounds = rounds
		}
	}
	if commonRounds > math.MaxUint64/store.cycleBytes {
		return nil, ErrInvalidStore
	}
	store.stripedSize = commonRounds * store.cycleBytes
	logicalTail := store.stripedSize
	for i, shard := range clean {
		store.paths[i] = shard.Path
		store.shardSizes[i] = shard.SizeBytes
		store.minFree[i] = shard.MinFreeBytes
		remaining := shard.SizeBytes - commonRounds*uint64(store.stripeWeight[i])*stripeSize
		if remaining != 0 {
			store.tailSegments = append(store.tailSegments, tailSegment{
				logicalStart: logicalTail,
				length:       remaining,
				shard:        i,
				shardOffset:  commonRounds * uint64(store.stripeWeight[i]) * stripeSize,
			})
			logicalTail += remaining
		}
	}
	if logicalTail != total {
		return nil, ErrInvalidStore
	}

	created := make([]string, 0, len(clean))
	for _, shard := range clean {
		var file *os.File
		var err error
		if create {
			file, err = os.OpenFile(shard.Path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
			if err == nil {
				created = append(created, shard.Path)
				if err = file.Truncate(int64(shard.SizeBytes)); err != nil {
					_ = file.Close()
					store.closeFiles()
					removeFiles(created)
					return nil, fmt.Errorf("striped NBD: size shard: %w", err)
				}
			}
		} else {
			info, statErr := os.Lstat(shard.Path)
			if statErr != nil {
				err = statErr
			} else if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() < int64(shard.SizeBytes) {
				err = ErrInvalidStore
			} else {
				file, err = os.OpenFile(shard.Path, os.O_RDWR, 0)
			}
		}
		if err != nil {
			store.closeFiles()
			removeFiles(created)
			return nil, fmt.Errorf("striped NBD: open shard: %w", err)
		}
		store.files = append(store.files, file)
	}
	return store, nil
}

func removeFiles(paths []string) {
	for _, path := range paths {
		_ = os.Remove(path)
	}
}

func (s *Store) closeFiles() {
	for _, file := range s.files {
		_ = file.Close()
	}
	s.files = nil
}

// Size returns the logical NBD export size.
func (s *Store) Size() uint64 { return s.size }

// StripeSize returns the logical bytes in one shard stripe.
func (s *Store) StripeSize() uint64 { return s.stripeSize }

// Paths returns the ordered backing shard paths.
func (s *Store) Paths() []string { return append([]string(nil), s.paths...) }

// ReadAt reads the logical stream. Short requests past the logical end return io.EOF.
func (s *Store) ReadAt(p []byte, offset int64) (int, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return 0, ErrClosed
	}
	n, err := s.transfer(p, offset, false)
	if s.access != nil && offset >= 0 && n > 0 {
		s.access.record(uint64(offset), uint64(n), accessRead)
	}
	return n, err
}

// WriteAt writes the logical stream without growing a shard or consuming its reserve.
func (s *Store) WriteAt(p []byte, offset int64) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return 0, ErrClosed
	}
	n, err := s.transfer(p, offset, true)
	if s.access != nil && offset >= 0 && n > 0 {
		s.access.record(uint64(offset), uint64(n), accessWrite)
	}
	return n, err
}

func (s *Store) transfer(buffer []byte, offset int64, write bool) (int, error) {
	if offset < 0 {
		return 0, os.ErrInvalid
	}
	if len(buffer) == 0 {
		return 0, nil
	}
	start := uint64(offset)
	if start >= s.size {
		return 0, io.EOF
	}
	want := min(uint64(len(buffer)), s.size-start)
	var transferred uint64
	for transferred < want {
		position := start + transferred
		shardIndex, shardOffset, count, err := s.mapSegment(position, want-transferred)
		if err != nil {
			return int(transferred), err
		}
		if write && s.minFree[shardIndex] != 0 {
			free, err := availableBytes(filepath.Dir(s.paths[shardIndex]))
			if err != nil {
				return int(transferred), fmt.Errorf("striped NBD: check shard reserve: %w", err)
			}
			if free < s.minFree[shardIndex] || free-s.minFree[shardIndex] < count {
				return int(transferred), fmt.Errorf(
					"%w: path=%q available_bytes=%d reserve_bytes=%d write_bytes=%d",
					ErrCapacityReserve, filepath.Dir(s.paths[shardIndex]), free, s.minFree[shardIndex], count,
				)
			}
		}
		var n int
		if write {
			n, err = s.files[shardIndex].WriteAt(buffer[transferred:transferred+count], int64(shardOffset))
		} else {
			n, err = s.files[shardIndex].ReadAt(buffer[transferred:transferred+count], int64(shardOffset))
		}
		transferred += uint64(n)
		if err != nil {
			return int(transferred), err
		}
		if uint64(n) != count {
			return int(transferred), io.ErrShortWrite
		}
	}
	if transferred != uint64(len(buffer)) {
		return int(transferred), io.EOF
	}
	return int(transferred), nil
}

func (s *Store) mapSegment(position, remaining uint64) (int, uint64, uint64, error) {
	if position >= s.size || remaining == 0 {
		return 0, 0, 0, ErrOutOfBounds
	}
	if position < s.stripedSize {
		cycleNumber := position / s.cycleBytes
		cycleOffset := position % s.cycleBytes
		for i, weight := range s.stripeWeight {
			cycleStart := s.weightPrefix[i] * s.stripeSize
			cycleEnd := cycleStart + uint64(weight)*s.stripeSize
			if cycleOffset >= cycleStart && cycleOffset < cycleEnd {
				withinShardCycle := cycleOffset - cycleStart
				shardOffset := cycleNumber*uint64(weight)*s.stripeSize + withinShardCycle
				withinStripe := withinShardCycle % s.stripeSize
				count := min(remaining, s.stripeSize-withinStripe, s.stripedSize-position)
				return i, shardOffset, count, nil
			}
		}
		return 0, 0, 0, ErrOutOfBounds
	}
	for _, segment := range s.tailSegments {
		if position >= segment.logicalStart && position-segment.logicalStart < segment.length {
			withinSegment := position - segment.logicalStart
			return segment.shard, segment.shardOffset + withinSegment,
				min(remaining, segment.length-withinSegment), nil
		}
	}
	return 0, 0, 0, ErrOutOfBounds
}

// TrimAt returns whole backing-file blocks to the filesystem when hole punching
// is supported. Unsupported filesystems retain the previous zero-write behavior.
func (s *Store) TrimAt(offset, length uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return ErrClosed
	}
	if length == 0 {
		return nil
	}
	if offset > s.size || length > s.size-offset || length > math.MaxInt64 {
		return ErrOutOfBounds
	}
	for length != 0 {
		shardIndex, shardOffset, count, err := s.mapSegment(offset, length)
		if err != nil {
			return err
		}
		if _, err := trimShardRange(s.files[shardIndex], int64(shardOffset), int64(count)); err != nil {
			return fmt.Errorf("striped NBD: trim shard %d: %w", shardIndex, err)
		}
		if s.access != nil {
			s.access.record(offset, count, accessTrim)
		}
		offset += count
		length -= count
	}
	return nil
}

func zeroShardRange(file *os.File, offset, length int64) error {
	zero := make([]byte, min(length, 1<<20))
	for length > 0 {
		count := min(length, int64(len(zero)))
		written, err := file.WriteAt(zero[:count], offset)
		if err != nil {
			return err
		}
		if int64(written) != count {
			return io.ErrShortWrite
		}
		offset += count
		length -= count
	}
	return nil
}

// Sync flushes every shard to its filesystem.
func (s *Store) Sync() error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return ErrClosed
	}
	for _, file := range s.files {
		if err := file.Sync(); err != nil {
			return err
		}
	}
	return nil
}

// DiscardReadCache asks Linux to release clean pages read from the shard files.
// This matters when a large sparse disk is verified inside a memory-limited
// container: hashing it should not leave its contents resident beside QEMU's
// guest RAM. File data and its sparse layout are unchanged.
func (s *Store) DiscardReadCache() error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return ErrClosed
	}
	var errs []error
	for index, file := range s.files {
		if err := discardShardReadCache(file, s.shardSizes[index]); err != nil {
			errs = append(errs, fmt.Errorf("shard %d: %w", index, err))
		}
	}
	return errors.Join(errs...)
}

// Close flushes and closes all shard files, preserving them for later reopen.
func (s *Store) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	profile := s.access
	s.access = nil
	var errs []error
	for _, file := range s.files {
		if err := file.Sync(); err != nil {
			errs = append(errs, err)
		}
		if err := file.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	s.files = nil
	s.mu.Unlock()
	if profile != nil {
		errs = append(errs, profile.close())
	}
	return errors.Join(errs...)
}
