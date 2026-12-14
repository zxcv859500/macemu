package stripenbd

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

var (
	ErrInvalidCapacityRoots = errors.New("striped NBD: invalid capacity roots")
	ErrInsufficientCapacity = errors.New("striped NBD: insufficient aggregate free capacity")
)

// CapacityPlan describes usable shard sizes while retaining at least the
// requested aggregate free-space floor across distinct filesystems.
type CapacityPlan struct {
	Shards         []Shard
	AvailableBytes []uint64
	CapacityBytes  uint64
	RetainedBytes  uint64
}

// PlanCapacity allocates available bytes fairly across private directories on
// distinct filesystems. It does not create shard files or reserve blocks; the
// store enforces each shard's minimum-free target while accepting writes.
func PlanCapacity(roots []string, stripeSize, minimumCapacity, retainedFloor uint64) (CapacityPlan, error) {
	if len(roots) < 2 || len(roots) > 16 || stripeSize < 4096 || stripeSize > 64<<20 || stripeSize&(stripeSize-1) != 0 ||
		minimumCapacity == 0 || minimumCapacity%512 != 0 {
		return CapacityPlan{}, ErrInvalidCapacityRoots
	}
	plan := CapacityPlan{Shards: make([]Shard, len(roots)), AvailableBytes: make([]uint64, len(roots))}
	seenPaths := make(map[string]struct{}, len(roots))
	seenDevices := make(map[uint64]string, len(roots))
	var availableTotal uint64
	for i, root := range roots {
		if !filepath.IsAbs(root) {
			return CapacityPlan{}, ErrInvalidCapacityRoots
		}
		root = filepath.Clean(root)
		if _, duplicate := seenPaths[root]; duplicate {
			return CapacityPlan{}, ErrInvalidCapacityRoots
		}
		seenPaths[root] = struct{}{}
		info, err := os.Lstat(root)
		if err != nil {
			return CapacityPlan{}, fmt.Errorf("striped NBD: inspect capacity root %q: %w", root, err)
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o077 != 0 {
			return CapacityPlan{}, fmt.Errorf("%w: root %q must be a private, non-symlink directory", ErrInvalidCapacityRoots, root)
		}
		device, err := filesystemDevice(root)
		if err != nil {
			return CapacityPlan{}, fmt.Errorf("striped NBD: identify capacity filesystem %q: %w", root, err)
		}
		if previous, duplicate := seenDevices[device]; duplicate {
			return CapacityPlan{}, fmt.Errorf("%w: %q and %q share one filesystem", ErrInvalidCapacityRoots, previous, root)
		}
		seenDevices[device] = root
		free, err := availableBytes(root)
		if err != nil {
			return CapacityPlan{}, fmt.Errorf("striped NBD: inspect free space in %q: %w", root, err)
		}
		free = alignDown(free, 512)
		if free > ^uint64(0)-availableTotal {
			return CapacityPlan{}, ErrInvalidCapacityRoots
		}
		availableTotal += free
		plan.AvailableBytes[i] = free
		path := filepath.Join(root, fmt.Sprintf("macemu-disk-%02d.shard", i))
		if _, err := os.Lstat(path); err == nil {
			return CapacityPlan{}, fmt.Errorf("%w: planned shard path already exists: %q", ErrInvalidCapacityRoots, path)
		} else if !os.IsNotExist(err) {
			return CapacityPlan{}, fmt.Errorf("striped NBD: inspect planned shard path: %w", err)
		}
		plan.Shards[i].Path = path
	}
	if availableTotal < retainedFloor {
		return CapacityPlan{}, fmt.Errorf("%w: %d free bytes, %d-byte reserve requested", ErrInsufficientCapacity, availableTotal, retainedFloor)
	}
	usable := alignDown(availableTotal-retainedFloor, 512)
	if usable < minimumCapacity {
		return CapacityPlan{}, fmt.Errorf("%w: %d usable bytes after the %d-byte reserve, %d required", ErrInsufficientCapacity, usable, retainedFloor, minimumCapacity)
	}
	sizes, err := allocateFairly(plan.AvailableBytes, usable)
	if err != nil {
		return CapacityPlan{}, err
	}
	for i, size := range sizes {
		if size < stripeSize {
			return CapacityPlan{}, fmt.Errorf("%w: filesystem %q only supports a %d-byte shard", ErrInsufficientCapacity, roots[i], size)
		}
		plan.Shards[i].SizeBytes = size
		plan.Shards[i].MinFreeBytes = plan.AvailableBytes[i] - size
		plan.CapacityBytes += size
		plan.RetainedBytes += plan.Shards[i].MinFreeBytes
	}
	if plan.RetainedBytes < retainedFloor || plan.CapacityBytes < minimumCapacity {
		return CapacityPlan{}, ErrInsufficientCapacity
	}
	return plan, nil
}

// PlanSparseCapacity plans a logical disk independently of the space currently
// available on its backing filesystems. The shard files remain sparse; writes
// are still bounded by each filesystem's persisted MinFreeBytes floor. This
// allows a guest disk to advertise its required virtual size without
// preallocating that size on the Cloud host.
func PlanSparseCapacity(roots []string, stripeSize, logicalCapacity, retainedFloor uint64) (CapacityPlan, error) {
	if len(roots) < 2 || len(roots) > 16 || stripeSize < 4096 || stripeSize > 64<<20 || stripeSize&(stripeSize-1) != 0 ||
		logicalCapacity == 0 || logicalCapacity%512 != 0 || uint64(len(roots)) > ^uint64(0)/stripeSize ||
		logicalCapacity < stripeSize*uint64(len(roots)) {
		return CapacityPlan{}, ErrInvalidCapacityRoots
	}
	plan := CapacityPlan{Shards: make([]Shard, len(roots)), AvailableBytes: make([]uint64, len(roots))}
	seenPaths := make(map[string]struct{}, len(roots))
	seenDevices := make(map[uint64]string, len(roots))
	writeableFree := make([]uint64, len(roots))
	for i, root := range roots {
		if !filepath.IsAbs(root) {
			return CapacityPlan{}, ErrInvalidCapacityRoots
		}
		root = filepath.Clean(root)
		if _, duplicate := seenPaths[root]; duplicate {
			return CapacityPlan{}, ErrInvalidCapacityRoots
		}
		seenPaths[root] = struct{}{}
		info, err := os.Lstat(root)
		if err != nil {
			return CapacityPlan{}, fmt.Errorf("striped NBD: inspect capacity root %q: %w", root, err)
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o077 != 0 {
			return CapacityPlan{}, fmt.Errorf("%w: root %q must be a private, non-symlink directory", ErrInvalidCapacityRoots, root)
		}
		device, err := filesystemDevice(root)
		if err != nil {
			return CapacityPlan{}, fmt.Errorf("striped NBD: identify capacity filesystem %q: %w", root, err)
		}
		if previous, duplicate := seenDevices[device]; duplicate {
			return CapacityPlan{}, fmt.Errorf("%w: %q and %q share one filesystem", ErrInvalidCapacityRoots, previous, root)
		}
		seenDevices[device] = root
		free, err := availableBytes(root)
		if err != nil {
			return CapacityPlan{}, fmt.Errorf("striped NBD: inspect free space in %q: %w", root, err)
		}
		free = alignDown(free, 512)
		plan.AvailableBytes[i] = free
		if free <= stripeSize {
			return CapacityPlan{}, fmt.Errorf("%w: filesystem %q needs at least one stripe beyond its retained floor", ErrInsufficientCapacity, root)
		}
		writeableFree[i] = free - stripeSize
		path := filepath.Join(root, fmt.Sprintf("macemu-disk-%02d.shard", i))
		if _, err := os.Lstat(path); err == nil {
			return CapacityPlan{}, fmt.Errorf("%w: planned shard path already exists: %q", ErrInvalidCapacityRoots, path)
		} else if !os.IsNotExist(err) {
			return CapacityPlan{}, fmt.Errorf("striped NBD: inspect planned shard path: %w", err)
		}
		plan.Shards[i].Path = path
	}

	reserves, err := allocateFairly(writeableFree, retainedFloor)
	if err != nil {
		return CapacityPlan{}, fmt.Errorf("%w: retained floor cannot fit while leaving one writable stripe per filesystem", ErrInsufficientCapacity)
	}
	remainingBlocks := logicalCapacity / 512
	baseBlocks := remainingBlocks / uint64(len(roots))
	extraBlocks := remainingBlocks % uint64(len(roots))
	for i := range plan.Shards {
		blocks := baseBlocks
		if uint64(i) < extraBlocks {
			blocks++
		}
		logicalBytes := blocks * 512
		if logicalBytes < stripeSize {
			return CapacityPlan{}, ErrInvalidCapacityRoots
		}
		plan.Shards[i].SizeBytes = logicalBytes
		plan.Shards[i].MinFreeBytes = reserves[i]
		plan.CapacityBytes += logicalBytes
		plan.RetainedBytes += reserves[i]
	}
	if plan.CapacityBytes != logicalCapacity || plan.RetainedBytes != retainedFloor {
		return CapacityPlan{}, ErrInvalidCapacityRoots
	}
	return plan, nil
}

func allocateFairly(available []uint64, target uint64) ([]uint64, error) {
	const block = uint64(512)
	sizes := make([]uint64, len(available))
	active := make([]bool, len(available))
	activeCount := len(available)
	for i := range active {
		active[i] = true
	}
	remainingBlocks := target / block
	for activeCount != 0 {
		level := remainingBlocks / uint64(activeCount)
		capped := false
		for i, isActive := range active {
			if isActive && available[i]/block <= level {
				sizes[i] = available[i] / block * block
				remainingBlocks -= sizes[i] / block
				active[i] = false
				activeCount--
				capped = true
			}
		}
		if capped {
			continue
		}
		for i, isActive := range active {
			if isActive {
				sizes[i] = level * block
			}
		}
		remainingBlocks -= level * uint64(activeCount)
		for i, isActive := range active {
			if remainingBlocks == 0 {
				break
			}
			if isActive && sizes[i]+block <= available[i] {
				sizes[i] += block
				remainingBlocks--
			}
		}
		if remainingBlocks != 0 {
			return nil, ErrInsufficientCapacity
		}
		break
	}
	if remainingBlocks != 0 {
		return nil, ErrInsufficientCapacity
	}
	return sizes, nil
}

func alignDown(value, alignment uint64) uint64 { return value / alignment * alignment }
