package storage

import (
	"errors"
	"fmt"
	"math"
	"path/filepath"
	"sync"
)

var (
	ErrInvalidProgress        = errors.New("storage: invalid phase progress")
	ErrComponentLimitExceeded = errors.New("storage: component limit exceeded")
)

// ComponentLimitExceededError identifies the component whose measured allocation exceeded its
// configured bound. It also matches ErrResourceEstimateRequired and ErrComponentLimitExceeded.
type ComponentLimitExceededError struct {
	Component      Component
	LimitBytes     uint64
	AllocatedBytes uint64
}

func (e *ComponentLimitExceededError) Error() string {
	return fmt.Sprintf("storage: component %q exceeded its %d-byte bound with %d bytes allocated", e.Component, e.LimitBytes, e.AllocatedBytes)
}

func (e *ComponentLimitExceededError) Unwrap() []error {
	return []error{ErrResourceEstimateRequired, ErrComponentLimitExceeded}
}

// Component identifies one bounded phase whose allocated growth can be monitored.
type Component string

const (
	ComponentBaseImageData          Component = "base_image_data"
	ComponentDownloadExtractionPeak Component = "download_extraction_peak"
	ComponentBuildToolchain         Component = "build_toolchain"
	ComponentRunRootAuxCopy         Component = "run_root_aux_copy"
	ComponentRunWritableGrowth      Component = "run_writable_growth"
	ComponentSourcePageCacheGrowth  Component = "source_page_cache_growth"
	ComponentJobSourceArchive       Component = "job_source_archive"
	ComponentJobSourceExtracted     Component = "job_source_extracted"
	ComponentJobArtifacts           Component = "job_artifacts"
)

type phaseProgress struct {
	limit     uint64
	allocated uint64
	started   bool
	complete  bool
}

// PhaseProgressUpdate initializes one unstarted component from an already measured allocation.
// Limit may be nil to retain the component's existing bound.
type PhaseProgressUpdate struct {
	Component      Component
	Limit          *uint64
	AllocatedBytes uint64
	Complete       bool
}

// Monitor reserves the remaining upper bounds and retained margin while storage grows. Reported
// bytes normally represent cumulative phase progress. Writable overlays may instead report their
// current allocated footprint because guest TRIM can release previously allocated blocks.
type Monitor struct {
	mu          sync.Mutex
	directory   string
	directories []string
	probe       func(string) (filesystemCapacity, error)
	base        Estimate
	phases      map[Component]*phaseProgress
}

// NewMonitor measures the destination filesystem and refuses to start unless it can hold the
// complete planned peak and retained margin.
func NewMonitor(directory string, input Inputs) (*Monitor, Estimate, error) {
	return newMonitor(directory, input, filesystemSpace)
}

// NewMonitorOnFilesystems measures and sums free capacity across distinct
// filesystems. It is intended for private NBD-backed disks whose shards span
// multiple filesystems; the writable store still enforces each shard's own
// retained floor.
func NewMonitorOnFilesystems(directories []string, input Inputs) (*Monitor, Estimate, error) {
	return newMonitorOnFilesystems(directories, input, filesystemSpace)
}

// Directory returns the filesystem path whose available capacity this monitor checks.
func (m *Monitor) Directory() string {
	if m == nil {
		return ""
	}
	return m.directory
}

func newMonitor(directory string, input Inputs, probe func(string) (filesystemCapacity, error)) (*Monitor, Estimate, error) {
	if directory == "" || probe == nil {
		return nil, Estimate{}, fmt.Errorf("%w: destination path and filesystem probe are required", ErrResourceEstimateRequired)
	}
	return newMonitorWithDirectories([]string{directory}, input, probe, false)
}

func newMonitorOnFilesystems(directories []string, input Inputs, probe func(string) (filesystemCapacity, error)) (*Monitor, Estimate, error) {
	return newMonitorWithDirectories(directories, input, probe, true)
}

func newMonitorWithDirectories(directories []string, input Inputs, probe func(string) (filesystemCapacity, error), requireDistinct bool) (*Monitor, Estimate, error) {
	if len(directories) == 0 || len(directories) > 32 || probe == nil {
		return nil, Estimate{}, fmt.Errorf("%w: one to 32 filesystem directories and a probe are required", ErrResourceEstimateRequired)
	}
	paths := append([]string(nil), directories...)
	if requireDistinct {
		seen := make(map[uint64]string, len(paths))
		for _, path := range paths {
			if path == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path {
				return nil, Estimate{}, fmt.Errorf("%w: filesystem paths must be absolute and clean", ErrResourceEstimateRequired)
			}
			device, err := filesystemIdentity(path)
			if err != nil {
				return nil, Estimate{}, fmt.Errorf("%w: identify filesystem at %q: %v", ErrResourceEstimateRequired, path, err)
			}
			if previous, duplicate := seen[device]; duplicate {
				return nil, Estimate{}, fmt.Errorf("%w: filesystem paths %q and %q are not distinct", ErrResourceEstimateRequired, previous, path)
			}
			seen[device] = path
		}
	}
	base, err := Calculate(input)
	if err != nil {
		return nil, Estimate{}, err
	}
	capacity, err := sumFilesystemCapacity(paths, probe)
	if err != nil {
		return nil, Estimate{}, fmt.Errorf("%w: inspect filesystem capacity: %v", ErrResourceEstimateRequired, err)
	}
	base.AvailableFreeBytes = capacity.availableBytes
	if capacity.availableBytes < base.RequiredFreeBytes {
		base.MissingFreeBytes = base.RequiredFreeBytes - capacity.availableBytes
		return nil, base, &InsufficientSpaceError{Estimate: base}
	}
	phases := make(map[Component]*phaseProgress, 9)
	for component, bound := range componentBounds(input) {
		phases[component] = &phaseProgress{limit: bound}
	}
	return &Monitor{directory: paths[0], directories: paths, probe: probe, base: base, phases: phases}, base, nil
}

// AvailableBytes returns the sum of currently available bytes on the monitor's
// filesystems. Paths are deduplicated by NewMonitorOnFilesystems.
func (m *Monitor) AvailableBytes() (uint64, error) {
	if m == nil {
		return 0, fmt.Errorf("%w: monitor is nil", ErrResourceEstimateRequired)
	}
	capacity, err := sumFilesystemCapacity(m.directories, m.probe)
	if err != nil {
		return 0, fmt.Errorf("%w: recheck filesystem capacity: %v", ErrResourceEstimateRequired, err)
	}
	return capacity.availableBytes, nil
}

func sumFilesystemCapacity(paths []string, probe func(string) (filesystemCapacity, error)) (filesystemCapacity, error) {
	var total uint64
	for _, path := range paths {
		capacity, err := probe(path)
		if err != nil {
			return filesystemCapacity{}, fmt.Errorf("inspect filesystem at %q: %w", path, err)
		}
		if capacity.availableBytes > ^uint64(0)-total {
			return filesystemCapacity{}, errors.New("aggregate filesystem capacity overflows uint64")
		}
		total += capacity.availableBytes
	}
	return filesystemCapacity{availableBytes: total}, nil
}

func componentBounds(input Inputs) map[Component]uint64 {
	return map[Component]uint64{
		ComponentBaseImageData:          input.BaseImageDataBytes.Bytes,
		ComponentDownloadExtractionPeak: input.DownloadExtractionPeakBytes.Bytes,
		ComponentBuildToolchain:         input.BuildToolchainBytes.Bytes,
		ComponentRunRootAuxCopy:         input.RunRootAuxCopyBytes.Bytes,
		ComponentRunWritableGrowth:      input.RunWritableGrowthBytes.Bytes,
		ComponentSourcePageCacheGrowth:  input.SourcePageCacheGrowthBytes.Bytes,
		ComponentJobSourceArchive:       input.JobSourceArchiveBytes.Bytes,
		ComponentJobSourceExtracted:     input.JobSourceExtractedBytes.Bytes,
		ComponentJobArtifacts:           input.JobArtifactBytes.Bytes,
	}
}

// ReportAllocated records the active phase's cumulative high-water physical allocation and
// rechecks the remaining budget against current free space. It rejects regressions and growth
// above the bound.
func (m *Monitor) ReportAllocated(component Component, allocatedBytes uint64) (Estimate, error) {
	return m.update(component, allocatedBytes, false, false)
}

// ReportCurrentAllocated records the current physical allocation for a component whose storage
// can shrink while it is active, such as a guest-writable disk after TRIM. The monitor still
// enforces the configured upper bound and checks the remaining reservation against free space.
func (m *Monitor) ReportCurrentAllocated(component Component, allocatedBytes uint64) (Estimate, error) {
	return m.update(component, allocatedBytes, false, true)
}

// CompletePhase records final physical allocation and releases the unused portion of that
// phase's reservation. A completed phase cannot be updated again.
func (m *Monitor) CompletePhase(component Component, finalAllocatedBytes uint64) (Estimate, error) {
	return m.update(component, finalAllocatedBytes, true, true)
}

// SetUnstartedLimit adjusts a derived component bound before that phase reports
// any allocation. It is used when a verified image reveals a larger concrete
// disk size than the generic run configuration could know in advance.
func (m *Monitor) SetUnstartedLimit(component Component, limit uint64) (Estimate, error) {
	if m == nil {
		return Estimate{}, fmt.Errorf("%w: monitor is nil", ErrResourceEstimateRequired)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	phase, ok := m.phases[component]
	if !ok || phase.started || phase.complete {
		return Estimate{}, fmt.Errorf("%w: component %q has already started or is unknown", ErrInvalidProgress, component)
	}
	phase.limit = limit
	return m.currentEstimate()
}

// InitializeProgress atomically installs limits and initial allocated high-water values for
// unstarted components, then checks remaining capacity once. It supports phases whose files have
// already been staged before their measured initial allocations can be reported individually.
func (m *Monitor) InitializeProgress(updates ...PhaseProgressUpdate) (Estimate, error) {
	if m == nil || len(updates) == 0 {
		return Estimate{}, fmt.Errorf("%w: monitor and at least one initial progress update are required", ErrResourceEstimateRequired)
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	type preparedUpdate struct {
		phase  *phaseProgress
		update PhaseProgressUpdate
		limit  uint64
	}
	prepared := make([]preparedUpdate, 0, len(updates))
	seen := make(map[Component]struct{}, len(updates))
	for _, update := range updates {
		if _, duplicate := seen[update.Component]; duplicate {
			return Estimate{}, fmt.Errorf("%w: duplicate component %q in initial progress", ErrInvalidProgress, update.Component)
		}
		seen[update.Component] = struct{}{}
		phase, ok := m.phases[update.Component]
		if !ok || phase.started || phase.complete {
			return Estimate{}, fmt.Errorf("%w: component %q has already started or is unknown", ErrInvalidProgress, update.Component)
		}
		limit := phase.limit
		if update.Limit != nil {
			limit = *update.Limit
		}
		if update.AllocatedBytes > limit {
			return Estimate{}, &ComponentLimitExceededError{Component: update.Component, LimitBytes: limit, AllocatedBytes: update.AllocatedBytes}
		}
		prepared = append(prepared, preparedUpdate{phase: phase, update: update, limit: limit})
	}
	for _, update := range prepared {
		update.phase.limit = update.limit
		update.phase.allocated = update.update.AllocatedBytes
		update.phase.started = true
		update.phase.complete = update.update.Complete
	}
	return m.currentEstimate()
}

// ResetPhaseAfterCleanup updates a phase after its temporary output was removed or reduced. The
// caller must measure the bytes that remain; this operation can reopen a completed phase for a
// retry after successful cleanup.
func (m *Monitor) ResetPhaseAfterCleanup(component Component, remainingAllocatedBytes uint64) (Estimate, error) {
	if m == nil {
		return Estimate{}, fmt.Errorf("%w: monitor is nil", ErrResourceEstimateRequired)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	phase, ok := m.phases[component]
	if !ok {
		return Estimate{}, fmt.Errorf("%w: unknown storage component %q", ErrInvalidProgress, component)
	}
	if remainingAllocatedBytes > phase.limit {
		return Estimate{}, fmt.Errorf("%w: component %q retained %d bytes above its %d-byte bound", ErrResourceEstimateRequired, component, remainingAllocatedBytes, phase.limit)
	}
	phase.allocated = remainingAllocatedBytes
	phase.complete = false
	return m.currentEstimate()
}

func (m *Monitor) update(component Component, allocatedBytes uint64, complete bool, allowDecrease bool) (Estimate, error) {
	if m == nil {
		return Estimate{}, fmt.Errorf("%w: monitor is nil", ErrResourceEstimateRequired)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	phase, ok := m.phases[component]
	if !ok {
		return Estimate{}, fmt.Errorf("%w: unknown storage component %q", ErrInvalidProgress, component)
	}
	if phase.complete {
		return Estimate{}, fmt.Errorf("%w: component %q is already complete", ErrInvalidProgress, component)
	}
	if allocatedBytes < phase.allocated && !complete && !allowDecrease {
		return Estimate{}, fmt.Errorf("%w: component %q allocation regressed from %d to %d", ErrInvalidProgress, component, phase.allocated, allocatedBytes)
	}
	if allocatedBytes > phase.limit {
		return Estimate{}, &ComponentLimitExceededError{Component: component, LimitBytes: phase.limit, AllocatedBytes: allocatedBytes}
	}
	phase.allocated = allocatedBytes
	phase.started = true
	phase.complete = complete

	return m.currentEstimate()
}

func (m *Monitor) currentEstimate() (Estimate, error) {
	capacity, err := sumFilesystemCapacity(m.directories, m.probe)
	if err != nil {
		return Estimate{}, fmt.Errorf("%w: recheck filesystem capacity: %v", ErrResourceEstimateRequired, err)
	}
	estimate := m.base
	estimate.SparseFiles = append([]SparseFileObservation(nil), m.base.SparseFiles...)
	estimate.BaseImageDataBytes = m.phases[ComponentBaseImageData].limit
	estimate.DownloadExtractionPeakBytes = m.phases[ComponentDownloadExtractionPeak].limit
	estimate.BuildToolchainBytes = m.phases[ComponentBuildToolchain].limit
	estimate.RunRootAuxCopyBytes = m.phases[ComponentRunRootAuxCopy].limit
	estimate.RunWritableGrowthBytes = m.phases[ComponentRunWritableGrowth].limit
	estimate.SourcePageCacheGrowthBytes = m.phases[ComponentSourcePageCacheGrowth].limit
	estimate.JobSourceArchiveBytes = m.phases[ComponentJobSourceArchive].limit
	estimate.JobSourceExtractedBytes = m.phases[ComponentJobSourceExtracted].limit
	estimate.JobArtifactBytes = m.phases[ComponentJobArtifacts].limit
	planned, err := plannedPeak(m.phases, m.base.RetainedFreeSpaceBytes)
	if err != nil {
		return Estimate{}, err
	}
	estimate.PlannedPeakBytes = planned
	estimate.AvailableFreeBytes = capacity.availableBytes
	estimate.RequiredFreeBytes = estimateRemaining(m.phases, m.base.RetainedFreeSpaceBytes)
	estimate.MissingFreeBytes = 0
	if capacity.availableBytes < estimate.RequiredFreeBytes {
		estimate.MissingFreeBytes = estimate.RequiredFreeBytes - capacity.availableBytes
		return estimate, &InsufficientSpaceError{Estimate: estimate}
	}
	return estimate, nil
}

func plannedPeak(phases map[Component]*phaseProgress, retained uint64) (uint64, error) {
	total := retained
	for _, phase := range phases {
		if math.MaxUint64-total < phase.limit {
			return 0, fmt.Errorf("%w: adjusted storage requirement overflowed", ErrResourceEstimateRequired)
		}
		total += phase.limit
	}
	return total, nil
}

func estimateRemaining(phases map[Component]*phaseProgress, retained uint64) uint64 {
	remaining := retained
	for _, phase := range phases {
		if phase.complete {
			continue
		}
		componentRemaining := phase.limit - phase.allocated
		if math.MaxUint64-remaining < componentRemaining {
			return math.MaxUint64 // The original checked total cannot overflow; this is defensive.
		}
		remaining += componentRemaining
	}
	return remaining
}
