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

// ReadDescriptor reads and validates a private, bounded descriptor.
func ReadDescriptor(path string) (Descriptor, error) {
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
	if err := validateDescriptor(descriptor); err != nil {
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
