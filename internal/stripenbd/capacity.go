package stripenbd

import (
	"errors"
	"fmt"
	"math/bits"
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

// FilesystemReserve adds a required minimum free-space floor for another
// workload sharing one of the shard filesystems, such as imported image data.
type FilesystemReserve struct {
	Path  string
	Bytes uint64
}

// ShardReserve sets the minimum free space retained on one shard filesystem.
// It is useful when the roots have different practical reserve needs, such as
// a small runtime tmpfs alongside larger durable and shared-memory filesystems.
type ShardReserve struct {
	Path  string
	Bytes uint64
}

// UniqueFilesystemPaths returns the first clean absolute path for each distinct
// filesystem, preserving input order. It is useful when a run directory and an
// immutable shard directory share a filesystem.
func UniqueFilesystemPaths(paths []string) ([]string, error) {
	if len(paths) == 0 || len(paths) > 32 {
		return nil, ErrInvalidCapacityRoots
	}
	seen := make(map[uint64]string, len(paths))
	result := make([]string, 0, len(paths))
	for _, path := range paths {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path {
			return nil, ErrInvalidCapacityRoots
		}
		info, err := os.Lstat(path)
		if err != nil {
			return nil, fmt.Errorf("striped NBD: inspect filesystem path %q: %w", path, err)
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o077 != 0 {
			return nil, fmt.Errorf("%w: filesystem path %q must be a private, non-symlink directory", ErrInvalidCapacityRoots, path)
		}
		device, err := filesystemDevice(path)
		if err != nil {
			return nil, fmt.Errorf("striped NBD: identify filesystem path %q: %w", path, err)
		}
		if _, duplicate := seen[device]; duplicate {
			continue
		}
		seen[device] = path
		result = append(result, path)
	}
	return result, nil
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
// available on its backing filesystems. A single root keeps the full disk on
// one durable filesystem; multiple roots must be on distinct filesystems. The
// shard files remain sparse and writes are bounded by each persisted reserve.
func PlanSparseCapacity(roots []string, stripeSize, logicalCapacity, retainedFloor uint64, extraReserves ...FilesystemReserve) (CapacityPlan, error) {
	return planSparseCapacity(roots, stripeSize, logicalCapacity, retainedFloor, nil, extraReserves...)
}

// PlanSparseCapacityWithShardReserves plans the same logical disk while using
// an explicit minimum-free-space floor for every shard filesystem. The sum of
// those floors (after any larger shared-filesystem reserve is applied) must
// meet retainedFloor. Unlike the default fair allocation, this lets a small
// tmpfs reserve a smaller bounded amount without lowering larger-root floors.
func PlanSparseCapacityWithShardReserves(roots []string, stripeSize, logicalCapacity, retainedFloor uint64, shardReserves []ShardReserve, extraReserves ...FilesystemReserve) (CapacityPlan, error) {
	if len(shardReserves) == 0 {
		return CapacityPlan{}, ErrInvalidCapacityRoots
	}
	return planSparseCapacity(roots, stripeSize, logicalCapacity, retainedFloor, shardReserves, extraReserves...)
}

func planSparseCapacity(roots []string, stripeSize, logicalCapacity, retainedFloor uint64, shardReserves []ShardReserve, extraReserves ...FilesystemReserve) (CapacityPlan, error) {
	if len(roots) < 1 || len(roots) > 16 || stripeSize < 4096 || stripeSize > 64<<20 || stripeSize&(stripeSize-1) != 0 ||
		logicalCapacity == 0 || logicalCapacity%512 != 0 || uint64(len(roots)) > ^uint64(0)/stripeSize ||
		logicalCapacity < stripeSize*uint64(len(roots)) {
		return CapacityPlan{}, ErrInvalidCapacityRoots
	}
	plan := CapacityPlan{Shards: make([]Shard, len(roots)), AvailableBytes: make([]uint64, len(roots))}
	seenPaths := make(map[string]struct{}, len(roots))
	seenDevices := make(map[uint64]string, len(roots))
	rootDevices := make([]uint64, len(roots))
	reserveByDevice := make(map[uint64]uint64)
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
		rootDevices[i] = device
		free, err := availableBytes(root)
		if err != nil {
			return CapacityPlan{}, fmt.Errorf("striped NBD: inspect free space in %q: %w", root, err)
		}
		free = alignDown(free, 512)
		plan.AvailableBytes[i] = free
		path := filepath.Join(root, fmt.Sprintf("macemu-disk-%02d.shard", i))
		if _, err := os.Lstat(path); err == nil {
			return CapacityPlan{}, fmt.Errorf("%w: planned shard path already exists: %q", ErrInvalidCapacityRoots, path)
		} else if !os.IsNotExist(err) {
			return CapacityPlan{}, fmt.Errorf("striped NBD: inspect planned shard path: %w", err)
		}
		plan.Shards[i].Path = path
	}
	for _, reserve := range extraReserves {
		if reserve.Bytes == 0 || reserve.Path == "" || !filepath.IsAbs(reserve.Path) || filepath.Clean(reserve.Path) != reserve.Path {
			return CapacityPlan{}, ErrInvalidCapacityRoots
		}
		info, err := os.Lstat(reserve.Path)
		if err != nil {
			return CapacityPlan{}, fmt.Errorf("striped NBD: inspect reserved filesystem path %q: %w", reserve.Path, err)
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o077 != 0 {
			return CapacityPlan{}, fmt.Errorf("%w: reserved path %q must be a private, non-symlink directory", ErrInvalidCapacityRoots, reserve.Path)
		}
		device, err := filesystemDevice(reserve.Path)
		if err != nil {
			return CapacityPlan{}, fmt.Errorf("striped NBD: identify reserved filesystem %q: %w", reserve.Path, err)
		}
		if reserveByDevice[device] > ^uint64(0)-reserve.Bytes {
			return CapacityPlan{}, ErrInvalidCapacityRoots
		}
		reserveByDevice[device] += reserve.Bytes
	}
	extraByRoot := make([]uint64, len(roots))
	for i, device := range rootDevices {
		extraByRoot[i] = reserveByDevice[device]
		free := plan.AvailableBytes[i]
		if free <= extraByRoot[i] || free-extraByRoot[i] <= stripeSize {
			return CapacityPlan{}, fmt.Errorf("%w: filesystem %q needs one writable stripe beyond its additional reserve", ErrInsufficientCapacity, roots[i])
		}
		writeableFree[i] = free - extraByRoot[i] - stripeSize
	}

	var (
		reserves []uint64
		err      error
	)
	if len(shardReserves) == 0 {
		reserves, err = allocateFairly(writeableFree, retainedFloor)
		if err != nil {
			return CapacityPlan{}, fmt.Errorf("%w: retained floor cannot fit while leaving one writable stripe per filesystem", ErrInsufficientCapacity)
		}
	} else {
		if len(shardReserves) != len(roots) {
			return CapacityPlan{}, fmt.Errorf("%w: explicit shard reserves must name every capacity root", ErrInvalidCapacityRoots)
		}
		floorByRoot := make(map[string]uint64, len(shardReserves))
		for _, reserve := range shardReserves {
			if reserve.Path == "" || !filepath.IsAbs(reserve.Path) || filepath.Clean(reserve.Path) != reserve.Path || reserve.Bytes == 0 {
				return CapacityPlan{}, ErrInvalidCapacityRoots
			}
			if _, duplicate := floorByRoot[reserve.Path]; duplicate {
				return CapacityPlan{}, fmt.Errorf("%w: duplicate explicit shard reserve for %q", ErrInvalidCapacityRoots, reserve.Path)
			}
			floorByRoot[reserve.Path] = reserve.Bytes
		}
		reserves = make([]uint64, len(roots))
		var retained uint64
		for i, root := range roots {
			root = filepath.Clean(root)
			floor, ok := floorByRoot[root]
			if !ok {
				return CapacityPlan{}, fmt.Errorf("%w: missing explicit shard reserve for %q", ErrInvalidCapacityRoots, root)
			}
			reserve := max(floor, extraByRoot[i])
			if plan.AvailableBytes[i] <= reserve || plan.AvailableBytes[i]-reserve < stripeSize {
				return CapacityPlan{}, fmt.Errorf("%w: filesystem %q cannot retain its explicit floor and one writable stripe", ErrInsufficientCapacity, root)
			}
			if retained > ^uint64(0)-reserve {
				return CapacityPlan{}, ErrInvalidCapacityRoots
			}
			retained += reserve
			reserves[i] = reserve
		}
		if retained < retainedFloor {
			return CapacityPlan{}, fmt.Errorf("%w: explicit shard reserves retain %d bytes, %d requested", ErrInsufficientCapacity, retained, retainedFloor)
		}
	}
	usable := make([]uint64, len(roots))
	for i := range plan.Shards {
		reserve := max(reserves[i], extraByRoot[i])
		if plan.AvailableBytes[i] <= reserve || plan.AvailableBytes[i]-reserve < stripeSize {
			return CapacityPlan{}, fmt.Errorf("%w: filesystem %q cannot retain its configured floor and one writable stripe", ErrInsufficientCapacity, roots[i])
		}
		plan.Shards[i].MinFreeBytes = reserve
		usable[i] = plan.AvailableBytes[i] - reserve
		plan.RetainedBytes += reserve
	}
	if len(roots) == 1 {
		plan.Shards[0].SizeBytes = logicalCapacity
	} else {
		weightTotal := uint32(min(uint64(maxTotalStripeWeight), max(uint64(len(roots)), logicalCapacity/stripeSize)))
		weights, err := stripeWeights(usable, weightTotal)
		if err != nil {
			return CapacityPlan{}, err
		}
		cycleBytes := uint64(weightTotal) * stripeSize
		cycles, remainder := logicalCapacity/cycleBytes, logicalCapacity%cycleBytes
		for i, weight := range weights {
			plan.Shards[i].StripeWeight = weight
			plan.Shards[i].SizeBytes = cycles * uint64(weight) * stripeSize
		}
		plan.Shards[0].SizeBytes += remainder
	}
	for i := range plan.Shards {
		if plan.Shards[i].SizeBytes < stripeSize {
			return CapacityPlan{}, ErrInvalidCapacityRoots
		}
		plan.CapacityBytes += plan.Shards[i].SizeBytes
	}
	if plan.CapacityBytes != logicalCapacity || plan.RetainedBytes < retainedFloor {
		return CapacityPlan{}, ErrInvalidCapacityRoots
	}
	return plan, nil
}

// ReplanSparseDescriptor keeps an existing descriptor's logical-to-shard map
// while recalculating each shard's retained-free floor from current capacity.
// It is intended for an explicit whole-restore restart after a partial write.
func ReplanSparseDescriptor(descriptor Descriptor, retainedFloor uint64, extraReserves ...FilesystemReserve) (CapacityPlan, error) {
	if err := validateDescriptor(descriptor); err != nil {
		return CapacityPlan{}, err
	}
	if retainedFloor == 0 {
		return CapacityPlan{}, ErrInsufficientCapacity
	}

	plan := CapacityPlan{
		Shards:         make([]Shard, len(descriptor.Shards)),
		AvailableBytes: make([]uint64, len(descriptor.Shards)),
		CapacityBytes:  descriptor.SizeBytes,
	}
	devices := make([]uint64, len(descriptor.Shards))
	seenDevices := make(map[uint64]string, len(descriptor.Shards))
	reserveByDevice := make(map[uint64]uint64)
	for i, shard := range descriptor.Shards {
		root := filepath.Dir(shard.Path)
		info, err := os.Lstat(root)
		if err != nil {
			return CapacityPlan{}, fmt.Errorf("striped NBD: inspect resume root %q: %w", root, err)
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o077 != 0 {
			return CapacityPlan{}, fmt.Errorf("%w: resume root %q must be a private, non-symlink directory", ErrInvalidCapacityRoots, root)
		}
		device, err := filesystemDevice(root)
		if err != nil {
			return CapacityPlan{}, fmt.Errorf("striped NBD: identify resume root %q: %w", root, err)
		}
		if previous, duplicate := seenDevices[device]; duplicate {
			return CapacityPlan{}, fmt.Errorf("%w: %q and %q share one filesystem", ErrInvalidCapacityRoots, previous, root)
		}
		seenDevices[device] = root
		devices[i] = device
		free, err := availableBytes(root)
		if err != nil {
			return CapacityPlan{}, fmt.Errorf("striped NBD: inspect resume capacity in %q: %w", root, err)
		}
		plan.AvailableBytes[i] = alignDown(free, 512)
		plan.Shards[i] = Shard{
			Path: shard.Path, SizeBytes: shard.SizeBytes, StripeWeight: shard.StripeWeight,
		}
	}

	for _, reserve := range extraReserves {
		if reserve.Bytes == 0 || reserve.Path == "" || !filepath.IsAbs(reserve.Path) || filepath.Clean(reserve.Path) != reserve.Path {
			return CapacityPlan{}, ErrInvalidCapacityRoots
		}
		info, err := os.Lstat(reserve.Path)
		if err != nil {
			return CapacityPlan{}, fmt.Errorf("striped NBD: inspect reserved filesystem path %q: %w", reserve.Path, err)
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o077 != 0 {
			return CapacityPlan{}, fmt.Errorf("%w: reserved path %q must be a private, non-symlink directory", ErrInvalidCapacityRoots, reserve.Path)
		}
		device, err := filesystemDevice(reserve.Path)
		if err != nil {
			return CapacityPlan{}, fmt.Errorf("striped NBD: identify reserved filesystem %q: %w", reserve.Path, err)
		}
		if reserveByDevice[device] > ^uint64(0)-reserve.Bytes {
			return CapacityPlan{}, ErrInvalidCapacityRoots
		}
		reserveByDevice[device] += reserve.Bytes
	}

	writeableFree := make([]uint64, len(descriptor.Shards))
	for i, device := range devices {
		extra := reserveByDevice[device]
		free := plan.AvailableBytes[i]
		if free <= extra || free-extra <= descriptor.StripeSizeBytes {
			return CapacityPlan{}, fmt.Errorf("%w: filesystem for %q needs one writable stripe beyond its additional reserve", ErrInsufficientCapacity, descriptor.Shards[i].Path)
		}
		writeableFree[i] = free - extra - descriptor.StripeSizeBytes
	}
	reserves, err := allocateFairly(writeableFree, retainedFloor)
	if err != nil {
		return CapacityPlan{}, fmt.Errorf("%w: retained floor cannot fit across resume roots", ErrInsufficientCapacity)
	}
	for i, device := range devices {
		reserve := max(reserves[i], reserveByDevice[device])
		if plan.AvailableBytes[i] <= reserve || plan.AvailableBytes[i]-reserve < descriptor.StripeSizeBytes {
			return CapacityPlan{}, fmt.Errorf("%w: filesystem for %q cannot retain its floor and one writable stripe", ErrInsufficientCapacity, descriptor.Shards[i].Path)
		}
		plan.Shards[i].MinFreeBytes = reserve
		if reserve > ^uint64(0)-plan.RetainedBytes {
			return CapacityPlan{}, ErrInvalidCapacityRoots
		}
		plan.RetainedBytes += reserve
	}
	if plan.RetainedBytes < retainedFloor {
		return CapacityPlan{}, ErrInsufficientCapacity
	}
	return plan, nil
}

func stripeWeights(capacities []uint64, total uint32) ([]uint32, error) {
	if len(capacities) < 2 || len(capacities) > 16 || uint64(total) < uint64(len(capacities)) || uint64(total) > maxTotalStripeWeight {
		return nil, ErrInvalidCapacityRoots
	}
	weights := make([]uint32, len(capacities))
	var sum uint64
	for _, capacity := range capacities {
		if capacity == 0 || sum > ^uint64(0)-capacity {
			return nil, ErrInvalidCapacityRoots
		}
		sum += capacity
	}
	shares := make([]uint64, len(capacities))
	for i := range shares {
		shares[i] = 1
	}
	for remaining := uint64(total) - uint64(len(shares)); remaining > 0; remaining-- {
		best := 0
		for i := 1; i < len(shares); i++ {
			if ratioGreater(capacities[i], shares[i]+1, capacities[best], shares[best]+1) {
				best = i
			}
		}
		shares[best]++
	}
	for i, share := range shares {
		weights[i] = uint32(share)
	}
	return weights, nil
}

// ratioGreater compares leftCapacity/leftWeight with rightCapacity/rightWeight
// without overflowing when either capacity is close to MaxUint64.
func ratioGreater(leftCapacity, leftWeight, rightCapacity, rightWeight uint64) bool {
	leftHi, leftLo := bits.Mul64(leftCapacity, rightWeight)
	rightHi, rightLo := bits.Mul64(rightCapacity, leftWeight)
	return leftHi > rightHi || leftHi == rightHi && leftLo > rightLo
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
