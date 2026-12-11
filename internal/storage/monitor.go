package storage

import (
	"errors"
	"fmt"
	"math"
	"sync"
)

var ErrInvalidProgress = errors.New("storage: invalid phase progress")

// Component identifies one bounded phase whose allocated growth can be monitored.
type Component string

const (
	ComponentBaseImageData          Component = "base_image_data"
	ComponentDownloadExtractionPeak Component = "download_extraction_peak"
	ComponentBuildToolchain         Component = "build_toolchain"
	ComponentRunRootAuxCopy         Component = "run_root_aux_copy"
	ComponentRunWritableGrowth      Component = "run_writable_growth"
	ComponentJobSourceArchive       Component = "job_source_archive"
	ComponentJobSourceExtracted     Component = "job_source_extracted"
	ComponentJobArtifacts           Component = "job_artifacts"
)

type phaseProgress struct {
	limit     uint64
	allocated uint64
	complete  bool
}

// Monitor reserves the remaining upper bounds and retained margin while storage grows. Active
// reports are cumulative high-water allocated bytes for a component, not logical bytes written.
type Monitor struct {
	mu        sync.Mutex
	directory string
	probe     func(string) (filesystemCapacity, error)
	base      Estimate
	phases    map[Component]*phaseProgress
}

// NewMonitor measures the destination filesystem and refuses to start unless it can hold the
// complete planned peak and retained margin.
func NewMonitor(directory string, input Inputs) (*Monitor, Estimate, error) {
	return newMonitor(directory, input, filesystemSpace)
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
	base, err := Calculate(input)
	if err != nil {
		return nil, Estimate{}, err
	}
	capacity, err := probe(directory)
	if err != nil {
		return nil, Estimate{}, fmt.Errorf("%w: inspect filesystem at %q: %v", ErrResourceEstimateRequired, directory, err)
	}
	base.AvailableFreeBytes = capacity.availableBytes
	if capacity.availableBytes < base.RequiredFreeBytes {
		base.MissingFreeBytes = base.RequiredFreeBytes - capacity.availableBytes
		return nil, base, &InsufficientSpaceError{Estimate: base}
	}
	phases := make(map[Component]*phaseProgress, 8)
	for component, bound := range componentBounds(input) {
		phases[component] = &phaseProgress{limit: bound}
	}
	return &Monitor{directory: directory, probe: probe, base: base, phases: phases}, base, nil
}

func componentBounds(input Inputs) map[Component]uint64 {
	return map[Component]uint64{
		ComponentBaseImageData:          input.BaseImageDataBytes.Bytes,
		ComponentDownloadExtractionPeak: input.DownloadExtractionPeakBytes.Bytes,
		ComponentBuildToolchain:         input.BuildToolchainBytes.Bytes,
		ComponentRunRootAuxCopy:         input.RunRootAuxCopyBytes.Bytes,
		ComponentRunWritableGrowth:      input.RunWritableGrowthBytes.Bytes,
		ComponentJobSourceArchive:       input.JobSourceArchiveBytes.Bytes,
		ComponentJobSourceExtracted:     input.JobSourceExtractedBytes.Bytes,
		ComponentJobArtifacts:           input.JobArtifactBytes.Bytes,
	}
}

// ReportAllocated records the active phase's cumulative high-water physical allocation and
// rechecks the remaining budget against current free space. It rejects regressions and growth
// above the bound.
func (m *Monitor) ReportAllocated(component Component, allocatedBytes uint64) (Estimate, error) {
	return m.update(component, allocatedBytes, false)
}

// CompletePhase records final physical allocation and releases the unused portion of that
// phase's reservation. A completed phase cannot be updated again.
func (m *Monitor) CompletePhase(component Component, finalAllocatedBytes uint64) (Estimate, error) {
	return m.update(component, finalAllocatedBytes, true)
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

func (m *Monitor) update(component Component, allocatedBytes uint64, complete bool) (Estimate, error) {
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
	if allocatedBytes < phase.allocated && !complete {
		return Estimate{}, fmt.Errorf("%w: component %q allocation regressed from %d to %d", ErrInvalidProgress, component, phase.allocated, allocatedBytes)
	}
	if allocatedBytes > phase.limit {
		return Estimate{}, fmt.Errorf("%w: component %q exceeded its %d-byte bound", ErrResourceEstimateRequired, component, phase.limit)
	}
	phase.allocated = allocatedBytes
	phase.complete = complete

	return m.currentEstimate()
}

func (m *Monitor) currentEstimate() (Estimate, error) {
	capacity, err := m.probe(m.directory)
	if err != nil {
		return Estimate{}, fmt.Errorf("%w: recheck filesystem at %q: %v", ErrResourceEstimateRequired, m.directory, err)
	}
	estimate := m.base
	estimate.SparseFiles = append([]SparseFileObservation(nil), m.base.SparseFiles...)
	estimate.AvailableFreeBytes = capacity.availableBytes
	estimate.RequiredFreeBytes = estimateRemaining(m.phases, m.base.RetainedFreeSpaceBytes)
	estimate.MissingFreeBytes = 0
	if capacity.availableBytes < estimate.RequiredFreeBytes {
		estimate.MissingFreeBytes = estimate.RequiredFreeBytes - capacity.availableBytes
		return estimate, &InsufficientSpaceError{Estimate: estimate}
	}
	return estimate, nil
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
