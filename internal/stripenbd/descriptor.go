package stripenbd

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"
)

const (
	DescriptorVersion       = 3
	legacyDescriptorVersion = 2
	maxDescriptorSize       = 64 << 10
)

// Descriptor is the durable, versioned mapping from one logical disk to its
// private shard files. Paths are host-local absolute paths by design.
type Descriptor struct {
	Version         int               `json:"version"`
	SizeBytes       uint64            `json:"size_bytes"`
	StripeSizeBytes uint64            `json:"stripe_size_bytes"`
	Shards          []DescriptorShard `json:"shards"`
}

// DescriptorShard identifies one ordered backing file and its exact size.
type DescriptorShard struct {
	Path         string `json:"path"`
	SizeBytes    uint64 `json:"size_bytes"`
	MinFreeBytes uint64 `json:"min_free_bytes,omitempty"`
	StripeWeight uint32 `json:"stripe_weight,omitempty"`
}

// Descriptor returns the store's durable layout without free-space policy.
func (s *Store) Descriptor() Descriptor {
	version := legacyDescriptorVersion
	if s.weighted {
		version = DescriptorVersion
	}
	descriptor := Descriptor{
		Version: version, SizeBytes: s.size,
		StripeSizeBytes: s.stripeSize, Shards: make([]DescriptorShard, len(s.paths)),
	}
	for i, path := range s.paths {
		descriptor.Shards[i] = DescriptorShard{Path: path, SizeBytes: s.shardSizes[i], MinFreeBytes: s.minFree[i]}
		if s.weighted {
			descriptor.Shards[i].StripeWeight = s.stripeWeight[i]
		}
	}
	return descriptor
}

// WriteDescriptor writes an exclusive private descriptor and syncs its parent.
func WriteDescriptor(path string, descriptor Descriptor) error {
	if err := validateDescriptorPath(path); err != nil {
		return err
	}
	if err := validateDescriptor(descriptor); err != nil {
		return err
	}
	data, err := json.MarshalIndent(descriptor, "", "  ")
	if err != nil {
		return fmt.Errorf("striped NBD: encode descriptor: %w", err)
	}
	data = append(data, '\n')
	if len(data) > maxDescriptorSize {
		return ErrInvalidStore
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("striped NBD: create descriptor: %w", err)
	}
	writeErr := writeDescriptorFile(file, data)
	closeErr := file.Close()
	if writeErr != nil || closeErr != nil {
		_ = os.Remove(path)
		return errors.Join(writeErr, closeErr)
	}
	if err := syncDirectory(filepath.Dir(path)); err != nil {
		_ = os.Remove(path)
		return fmt.Errorf("striped NBD: sync descriptor directory: %w", err)
	}
	return nil
}

// ExtendLastShard grows a descriptor-backed disk without moving or rewriting
// any existing bytes. The new capacity is appended after the current logical
// end by extending the last shard's unstriped tail. The descriptor is replaced
// atomically only after the backing file has been extended and synced, so an
// interrupted update leaves the old logical mapping usable.
func ExtendLastShard(path string, minimumSizeBytes uint64) error {
	descriptor, err := ReadDescriptor(path)
	if err != nil {
		return err
	}
	if minimumSizeBytes <= descriptor.SizeBytes {
		return nil
	}
	if minimumSizeBytes%512 != 0 || minimumSizeBytes < descriptor.SizeBytes || len(descriptor.Shards) == 0 {
		return ErrInvalidStore
	}

	shards := make([]Shard, len(descriptor.Shards))
	for index, shard := range descriptor.Shards {
		shards[index] = Shard{Path: shard.Path, SizeBytes: shard.SizeBytes, MinFreeBytes: shard.MinFreeBytes, StripeWeight: shard.StripeWeight}
	}
	store, err := OpenShards(shards, descriptor.StripeSizeBytes)
	if err != nil {
		return fmt.Errorf("striped NBD: validate disk before extension: %w", err)
	}
	if err := store.Close(); err != nil {
		return fmt.Errorf("striped NBD: close disk before extension: %w", err)
	}

	last := &descriptor.Shards[len(descriptor.Shards)-1]
	oldShardSize := last.SizeBytes
	if oldShardSize > math.MaxUint64-(minimumSizeBytes-descriptor.SizeBytes) {
		return ErrInvalidStore
	}
	delta := minimumSizeBytes - descriptor.SizeBytes
	newShardSize := oldShardSize + delta
	before, err := os.Lstat(last.Path)
	if err != nil {
		return fmt.Errorf("striped NBD: inspect final shard before extension: %w", err)
	}
	if !before.Mode().IsRegular() || before.Mode()&os.ModeSymlink != 0 || before.Mode().Perm()&0o077 != 0 || before.Size() < 0 || uint64(before.Size()) < oldShardSize {
		return ErrInvalidStore
	}
	file, err := os.OpenFile(last.Path, os.O_RDWR, 0)
	if err != nil {
		return fmt.Errorf("striped NBD: open final shard for extension: %w", err)
	}
	after, statErr := file.Stat()
	if statErr != nil || !os.SameFile(before, after) || uint64(after.Size()) < oldShardSize {
		_ = file.Close()
		return errors.Join(errors.New("striped NBD: final shard changed while opening"), statErr)
	}
	// If a prior process extended the file and stopped before replacing the
	// descriptor, adopt that already-created tail instead of truncating it.
	if uint64(after.Size()) > newShardSize {
		newShardSize = uint64(after.Size())
	}
	if newShardSize%512 != 0 || newShardSize-oldShardSize > math.MaxUint64-descriptor.SizeBytes {
		_ = file.Close()
		return ErrInvalidStore
	}
	newSize := descriptor.SizeBytes + newShardSize - oldShardSize
	if err := file.Truncate(int64(newShardSize)); err != nil {
		_ = file.Close()
		return fmt.Errorf("striped NBD: extend final shard: %w", err)
	}
	syncErr := file.Sync()
	closeErr := file.Close()
	if err := errors.Join(syncErr, closeErr); err != nil {
		return fmt.Errorf("striped NBD: persist final shard extension: %w", err)
	}
	last.SizeBytes = newShardSize
	descriptor.SizeBytes = newSize
	if err := replaceDescriptor(path, descriptor); err != nil {
		return err
	}
	return nil
}

func replaceDescriptor(path string, descriptor Descriptor) error {
	if err := validateDescriptorPath(path); err != nil {
		return err
	}
	if err := validateDescriptor(descriptor); err != nil {
		return err
	}
	data, err := json.MarshalIndent(descriptor, "", "  ")
	if err != nil {
		return fmt.Errorf("striped NBD: encode replacement descriptor: %w", err)
	}
	data = append(data, '\n')
	if len(data) > maxDescriptorSize {
		return ErrInvalidStore
	}
	temporary, err := os.CreateTemp(filepath.Dir(path), ".descriptor-*")
	if err != nil {
		return fmt.Errorf("striped NBD: create replacement descriptor: %w", err)
	}
	temporaryPath := temporary.Name()
	defer os.Remove(temporaryPath)
	if err := temporary.Chmod(0o600); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("striped NBD: secure replacement descriptor: %w", err)
	}
	writeErr := writeDescriptorFile(temporary, data)
	closeErr := temporary.Close()
	if err := errors.Join(writeErr, closeErr); err != nil {
		return fmt.Errorf("striped NBD: persist replacement descriptor: %w", err)
	}
	if err := os.Rename(temporaryPath, path); err != nil {
		return fmt.Errorf("striped NBD: replace descriptor: %w", err)
	}
	if err := syncDirectory(filepath.Dir(path)); err != nil {
		return fmt.Errorf("striped NBD: sync replacement descriptor directory: %w", err)
	}
	return nil
}

// ReadDescriptor reads and validates a private, bounded descriptor.
func ReadDescriptor(path string) (Descriptor, error) {
	return readDescriptor(path, false)
}

// ReadDescriptorForGarbageCollection validates a descriptor's encoding and
// structure while allowing shard parent directories that have already been
// removed. Runtime opens must continue to use ReadDescriptor, which requires
// every shard parent to exist and be private.
func ReadDescriptorForGarbageCollection(path string) (Descriptor, error) {
	return readDescriptor(path, true)
}

func readDescriptor(path string, allowMissingShardParents bool) (Descriptor, error) {
	if err := validateDescriptorPath(path); err != nil {
		return Descriptor{}, err
	}
	before, err := os.Lstat(path)
	if err != nil {
		return Descriptor{}, fmt.Errorf("striped NBD: inspect descriptor: %w", err)
	}
	if before.Mode()&os.ModeSymlink != 0 || !before.Mode().IsRegular() || before.Mode().Perm()&0o077 != 0 || before.Size() <= 0 || before.Size() > maxDescriptorSize {
		return Descriptor{}, errors.New("striped NBD: descriptor must be a bounded private regular file")
	}
	file, err := os.Open(path)
	if err != nil {
		return Descriptor{}, fmt.Errorf("striped NBD: open descriptor: %w", err)
	}
	defer file.Close()
	after, err := file.Stat()
	if err != nil || !os.SameFile(before, after) || after.Size() != before.Size() {
		return Descriptor{}, errors.New("striped NBD: descriptor changed while opening")
	}
	data, err := io.ReadAll(io.LimitReader(file, maxDescriptorSize+1))
	if err != nil {
		return Descriptor{}, fmt.Errorf("striped NBD: read descriptor: %w", err)
	}
	if len(data) > maxDescriptorSize {
		return Descriptor{}, errors.New("striped NBD: descriptor exceeds size limit")
	}
	if err := rejectDuplicateDescriptorKeys(data); err != nil {
		return Descriptor{}, fmt.Errorf("striped NBD: %w", err)
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var descriptor Descriptor
	if err := decoder.Decode(&descriptor); err != nil {
		return Descriptor{}, fmt.Errorf("striped NBD: decode descriptor: %w", err)
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return Descriptor{}, errors.New("striped NBD: descriptor contains trailing data")
	}
	if err := validateDescriptorWithMissingShardParents(descriptor, allowMissingShardParents); err != nil {
		return Descriptor{}, err
	}
	return descriptor, nil
}

// OpenDescriptor reopens the exact shard layout recorded by path.
func OpenDescriptor(path string) (*Store, error) {
	descriptor, err := ReadDescriptor(path)
	if err != nil {
		return nil, err
	}
	shards := make([]Shard, len(descriptor.Shards))
	for i, shard := range descriptor.Shards {
		shards[i] = Shard{Path: shard.Path, SizeBytes: shard.SizeBytes, MinFreeBytes: shard.MinFreeBytes, StripeWeight: shard.StripeWeight}
	}
	store, err := OpenShards(shards, descriptor.StripeSizeBytes)
	if err != nil {
		return nil, err
	}
	if store.Size() != descriptor.SizeBytes {
		_ = store.Close()
		return nil, ErrInvalidStore
	}
	return store, nil
}

func validateDescriptorPath(path string) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || strings.TrimSpace(path) == "" {
		return ErrInvalidStore
	}
	if err := requirePrivateDirectory(filepath.Dir(path)); err != nil {
		return fmt.Errorf("striped NBD: descriptor parent: %w", err)
	}
	return nil
}

func validateDescriptor(descriptor Descriptor) error {
	return validateDescriptorWithMissingShardParents(descriptor, false)
}

func validateDescriptorWithMissingShardParents(descriptor Descriptor, allowMissingShardParents bool) error {
	if descriptor.Version != DescriptorVersion && descriptor.Version != legacyDescriptorVersion || len(descriptor.Shards) < 1 || len(descriptor.Shards) > 16 ||
		descriptor.StripeSizeBytes < 4096 || descriptor.StripeSizeBytes > 64<<20 ||
		descriptor.StripeSizeBytes&(descriptor.StripeSizeBytes-1) != 0 || descriptor.SizeBytes == 0 || descriptor.SizeBytes > math.MaxInt64 {
		return ErrInvalidStore
	}
	seen := make(map[string]struct{}, len(descriptor.Shards))
	var total uint64
	var totalWeight uint64
	for _, shard := range descriptor.Shards {
		if descriptor.Version == legacyDescriptorVersion && shard.StripeWeight != 0 ||
			descriptor.Version == DescriptorVersion && (shard.StripeWeight == 0 || shard.StripeWeight > maxStripeWeight || totalWeight > maxTotalStripeWeight-uint64(shard.StripeWeight)) {
			return ErrInvalidStore
		}
		if descriptor.Version == DescriptorVersion {
			totalWeight += uint64(shard.StripeWeight)
		}
		if !filepath.IsAbs(shard.Path) || filepath.Clean(shard.Path) != shard.Path || shard.SizeBytes < descriptor.StripeSizeBytes ||
			shard.SizeBytes%512 != 0 || shard.SizeBytes > math.MaxInt64-total {
			return ErrInvalidStore
		}
		if _, exists := seen[shard.Path]; exists {
			return ErrInvalidStore
		}
		seen[shard.Path] = struct{}{}
		parent, err := os.Lstat(filepath.Dir(shard.Path))
		if allowMissingShardParents && errors.Is(err, os.ErrNotExist) {
			total += shard.SizeBytes
			continue
		}
		if err != nil || !parent.IsDir() || parent.Mode()&os.ModeSymlink != 0 || parent.Mode().Perm()&0o077 != 0 {
			return fmt.Errorf("striped NBD: descriptor shard parent must be a private, non-symlink directory")
		}
		total += shard.SizeBytes
	}
	if descriptor.Version == DescriptorVersion && (totalWeight == 0 || totalWeight > maxTotalStripeWeight) {
		return ErrInvalidStore
	}
	if total != descriptor.SizeBytes || total%512 != 0 {
		return ErrInvalidStore
	}
	return nil
}

func rejectDuplicateDescriptorKeys(data []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	if err := consumeDescriptorJSONValue(decoder); err != nil {
		return fmt.Errorf("descriptor JSON is invalid: %w", err)
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return errors.New("descriptor JSON contains trailing data")
	}
	return nil
}

func consumeDescriptorJSONValue(decoder *json.Decoder) error {
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delim, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := make(map[string]struct{})
		for decoder.More() {
			keyToken, err := decoder.Token()
			if err != nil {
				return err
			}
			key, ok := keyToken.(string)
			if !ok {
				return errors.New("object key is not a string")
			}
			if _, exists := seen[key]; exists {
				return fmt.Errorf("duplicate object key %q", key)
			}
			seen[key] = struct{}{}
			if err := consumeDescriptorJSONValue(decoder); err != nil {
				return err
			}
		}
		_, err = decoder.Token()
		return err
	case '[':
		for decoder.More() {
			if err := consumeDescriptorJSONValue(decoder); err != nil {
				return err
			}
		}
		_, err = decoder.Token()
		return err
	default:
		return errors.New("unexpected JSON delimiter")
	}
}

func writeDescriptorFile(file *os.File, data []byte) error {
	for len(data) != 0 {
		n, err := file.Write(data)
		if err != nil {
			return fmt.Errorf("striped NBD: write descriptor: %w", err)
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	if err := file.Sync(); err != nil {
		return fmt.Errorf("striped NBD: sync descriptor: %w", err)
	}
	return nil
}

func syncDirectory(path string) error {
	directory, err := os.Open(path)
	if err != nil {
		return err
	}
	defer directory.Close()
	return directory.Sync()
}
