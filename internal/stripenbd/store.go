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
	ErrInvalidStore = errors.New("striped NBD: invalid store configuration")
	ErrOutOfBounds  = errors.New("striped NBD: request exceeds logical disk")
	ErrClosed       = errors.New("striped NBD: store is closed")
)

// Store maps a logical byte stream across equally sized sparse files.
// Each complete stripe is placed on the next shard in round-robin order.
type Store struct {
	mu         sync.RWMutex
	files      []*os.File
	paths      []string
	size       uint64
	stripeSize uint64
	closed     bool
}

// Create makes private, sparse shard files. size must be divisible by stripeSize*len(paths).
func Create(paths []string, size, stripeSize uint64) (*Store, error) {
	return openStore(paths, size, stripeSize, true)
}

// Open reopens existing shard files created with the same size and stripe configuration.
func Open(paths []string, size, stripeSize uint64) (*Store, error) {
	return openStore(paths, size, stripeSize, false)
}

func openStore(paths []string, size, stripeSize uint64, create bool) (*Store, error) {
	if len(paths) < 2 || len(paths) > 16 || size == 0 || size > math.MaxInt64 ||
		stripeSize < 4096 || stripeSize > 64<<20 || stripeSize&(stripeSize-1) != 0 ||
		uint64(len(paths)) > math.MaxUint64/stripeSize || size%(stripeSize*uint64(len(paths))) != 0 {
		return nil, ErrInvalidStore
	}
	shardSize := size / uint64(len(paths))
	cleanPaths := make([]string, len(paths))
	seen := make(map[string]struct{}, len(paths))
	for i, path := range paths {
		if !filepath.IsAbs(path) || strings.TrimSpace(path) == "" {
			return nil, ErrInvalidStore
		}
		clean := filepath.Clean(path)
		if _, exists := seen[clean]; exists {
			return nil, ErrInvalidStore
		}
		seen[clean] = struct{}{}
		parent := filepath.Dir(clean)
		info, err := os.Lstat(parent)
		if err != nil {
			return nil, fmt.Errorf("striped NBD: inspect shard directory: %w", err)
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o077 != 0 {
			return nil, fmt.Errorf("striped NBD: shard directory must be a private, non-symlink directory")
		}
		cleanPaths[i] = clean
	}

	store := &Store{paths: cleanPaths, size: size, stripeSize: stripeSize}
	created := make([]string, 0, len(paths))
	for _, path := range cleanPaths {
		var file *os.File
		var err error
		if create {
			file, err = os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
			if err == nil {
				created = append(created, path)
				if err = file.Truncate(int64(shardSize)); err != nil {
					_ = file.Close()
					store.closeFiles()
					removeFiles(created)
					return nil, fmt.Errorf("striped NBD: size shard: %w", err)
				}
			}
		} else {
			info, statErr := os.Lstat(path)
			if statErr != nil {
				err = statErr
			} else if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() != int64(shardSize) {
				err = ErrInvalidStore
			} else {
				file, err = os.OpenFile(path, os.O_RDWR, 0)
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
	return s.transfer(p, offset, false)
}

// WriteAt writes the logical stream and never grows a shard beyond its configured size.
func (s *Store) WriteAt(p []byte, offset int64) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return 0, ErrClosed
	}
	return s.transfer(p, offset, true)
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
	want := uint64(len(buffer))
	if want > s.size-start {
		want = s.size - start
	}
	var transferred uint64
	shardCount := uint64(len(s.files))
	for transferred < want {
		position := start + transferred
		stripeNumber := position / s.stripeSize
		shardIndex := stripeNumber % shardCount
		shardStripe := stripeNumber / shardCount
		withinStripe := position % s.stripeSize
		count := min(want-transferred, s.stripeSize-withinStripe)
		shardOffset := shardStripe*s.stripeSize + withinStripe
		var n int
		var err error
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

// TrimAt zeroes a logical range. Zeroing is used instead of host-specific hole punching.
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
	zero := make([]byte, min(length, 1<<20))
	for length != 0 {
		count := min(length, uint64(len(zero)))
		if _, err := s.transfer(zero[:count], int64(offset), true); err != nil {
			return err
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

// Close flushes and closes all shard files, preserving the files for later reopen.
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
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
	return errors.Join(errs...)
}
