// Package storage calculates conservative workspace requirements for restore and VM jobs.
package storage

import (
	"errors"
	"fmt"
	"math"
)

var (
	ErrResourceEstimateRequired = errors.New("RESOURCE_ESTIMATE_REQUIRED")
	ErrInsufficientSpace        = errors.New("INSUFFICIENT_SPACE")
)

// Bound distinguishes a measured zero-byte requirement from a requirement whose upper bound is
// unknown. Unknown bounds fail closed.
type Bound struct {
	Bytes uint64 `json:"bytes"`
	Known bool   `json:"known"`
}

// SparseFileObservation retains both file sizes. Allocated bytes are not inferred from logical
// size because a sparse file's physical footprint depends on its contents and filesystem.
type SparseFileObservation struct {
	Path           string `json:"path"`
	LogicalBytes   uint64 `json:"logical_bytes"`
	AllocatedBytes uint64 `json:"allocated_bytes"`
}

// Inputs are explicit upper bounds for each simultaneously live storage component in SPEC §5.3.
// BaseImageDataBytes counts new stored data; BuildToolchainBytes counts only bytes not already
// present; DownloadExtractionPeakBytes already represents the peak overlap of those stages; and
// the job archive and extraction are separate because both can be live together. Run copies must
// budget full root/aux copies until an overlay or reflink path is qualified.
type Inputs struct {
	BaseImageDataBytes          Bound                   `json:"base_image_data_bytes"`
	DownloadExtractionPeakBytes Bound                   `json:"download_extraction_peak_bytes"`
	BuildToolchainBytes         Bound                   `json:"build_toolchain_bytes"`
	RunRootAuxCopyBytes         Bound                   `json:"run_root_aux_copy_bytes"`
	RunWritableGrowthBytes      Bound                   `json:"run_writable_growth_bytes"`
	SourcePageCacheGrowthBytes  Bound                   `json:"source_page_cache_growth_bytes"`
	JobSourceArchiveBytes       Bound                   `json:"job_source_archive_bytes"`
	JobSourceExtractedBytes     Bound                   `json:"job_source_extracted_bytes"`
	JobArtifactBytes            Bound                   `json:"job_artifact_bytes"`
	RetainedFreeSpaceBytes      Bound                   `json:"retained_free_space_bytes"`
	SparseFiles                 []SparseFileObservation `json:"sparse_files,omitempty"`
}

// Estimate is the conservative required-free-space calculation and its component breakdown.
type Estimate struct {
	BaseImageDataBytes          uint64                  `json:"base_image_data_bytes"`
	DownloadExtractionPeakBytes uint64                  `json:"download_extraction_peak_bytes"`
	BuildToolchainBytes         uint64                  `json:"build_toolchain_bytes"`
	RunRootAuxCopyBytes         uint64                  `json:"run_root_aux_copy_bytes"`
	RunWritableGrowthBytes      uint64                  `json:"run_writable_growth_bytes"`
	SourcePageCacheGrowthBytes  uint64                  `json:"source_page_cache_growth_bytes"`
	JobSourceArchiveBytes       uint64                  `json:"job_source_archive_bytes"`
	JobSourceExtractedBytes     uint64                  `json:"job_source_extracted_bytes"`
	JobArtifactBytes            uint64                  `json:"job_artifact_bytes"`
	RetainedFreeSpaceBytes      uint64                  `json:"retained_free_space_bytes"`
	PlannedPeakBytes            uint64                  `json:"planned_peak_bytes"`
	RequiredFreeBytes           uint64                  `json:"required_free_bytes"`
	AvailableFreeBytes          uint64                  `json:"available_free_bytes"`
	MissingFreeBytes            uint64                  `json:"missing_free_bytes"`
	SparseFiles                 []SparseFileObservation `json:"sparse_files,omitempty"`
}

// InsufficientSpaceError carries the complete calculation used to refuse a phase before it
// writes data.
type InsufficientSpaceError struct {
	Estimate Estimate
}

func (e *InsufficientSpaceError) Error() string {
	if e == nil {
		return ErrInsufficientSpace.Error()
	}
	return fmt.Sprintf("%v: need %d bytes, have %d bytes, short by %d bytes",
		ErrInsufficientSpace, e.Estimate.RequiredFreeBytes, e.Estimate.AvailableFreeBytes, e.Estimate.MissingFreeBytes)
}

func (e *InsufficientSpaceError) Unwrap() error { return ErrInsufficientSpace }

// Calculate sums every required upper bound and retained margin. A Known zero is valid; an
// unknown component or arithmetic overflow returns RESOURCE_ESTIMATE_REQUIRED.
func Calculate(input Inputs) (Estimate, error) {
	components := []struct {
		name  string
		bound Bound
	}{
		{"base image data", input.BaseImageDataBytes},
		{"download/extraction peak", input.DownloadExtractionPeakBytes},
		{"build/toolchain", input.BuildToolchainBytes},
		{"run root/aux copies", input.RunRootAuxCopyBytes},
		{"run writable growth", input.RunWritableGrowthBytes},
		{"source page-cache growth", input.SourcePageCacheGrowthBytes},
		{"job source archive", input.JobSourceArchiveBytes},
		{"job source extraction", input.JobSourceExtractedBytes},
		{"job artifacts", input.JobArtifactBytes},
		{"retained free-space margin", input.RetainedFreeSpaceBytes},
	}
	estimate := Estimate{SparseFiles: append([]SparseFileObservation(nil), input.SparseFiles...)}
	values := []*uint64{
		&estimate.BaseImageDataBytes,
		&estimate.DownloadExtractionPeakBytes,
		&estimate.BuildToolchainBytes,
		&estimate.RunRootAuxCopyBytes,
		&estimate.RunWritableGrowthBytes,
		&estimate.SourcePageCacheGrowthBytes,
		&estimate.JobSourceArchiveBytes,
		&estimate.JobSourceExtractedBytes,
		&estimate.JobArtifactBytes,
		&estimate.RetainedFreeSpaceBytes,
	}
	var total uint64
	for i := range components {
		if !components[i].bound.Known {
			return Estimate{}, fmt.Errorf("%w: upper bound for %s is unknown", ErrResourceEstimateRequired, components[i].name)
		}
		*values[i] = components[i].bound.Bytes
		if math.MaxUint64-total < components[i].bound.Bytes {
			return Estimate{}, fmt.Errorf("%w: total storage requirement overflowed at %s", ErrResourceEstimateRequired, components[i].name)
		}
		total += components[i].bound.Bytes
	}
	for i, file := range estimate.SparseFiles {
		if file.Path == "" {
			return Estimate{}, fmt.Errorf("%w: sparse file observation %d has no path", ErrResourceEstimateRequired, i)
		}
	}
	estimate.PlannedPeakBytes = total
	estimate.RequiredFreeBytes = total
	return estimate, nil
}

// Validate checks that every required storage upper bound is known and that their sum does not
// overflow. It does not measure free space.
func Validate(input Inputs) error {
	_, err := Calculate(input)
	return err
}

// CheckAvailable evaluates known inputs against a measured available-byte count.
func CheckAvailable(available uint64, input Inputs) (Estimate, error) {
	estimate, err := Calculate(input)
	if err != nil {
		return Estimate{}, err
	}
	estimate.AvailableFreeBytes = available
	if available < estimate.RequiredFreeBytes {
		estimate.MissingFreeBytes = estimate.RequiredFreeBytes - available
		return estimate, &InsufficientSpaceError{Estimate: estimate}
	}
	return estimate, nil
}

// CheckRetainedMargin ensures the filesystem still has the configured emergency reserve. It is
// suitable for a runtime watchdog when phase-specific allocation reports are unavailable.
func CheckRetainedMargin(available uint64, input Inputs) (Estimate, error) {
	estimate, err := Calculate(input)
	if err != nil {
		return Estimate{}, err
	}
	estimate.AvailableFreeBytes = available
	estimate.RequiredFreeBytes = estimate.RetainedFreeSpaceBytes
	if available < estimate.RequiredFreeBytes {
		estimate.MissingFreeBytes = estimate.RequiredFreeBytes - available
		return estimate, &InsufficientSpaceError{Estimate: estimate}
	}
	return estimate, nil
}

// Preflight measures free bytes on the filesystem containing dir and checks the complete budget.
func Preflight(dir string, input Inputs) (Estimate, error) {
	capacity, err := filesystemSpace(dir)
	if err != nil {
		return Estimate{}, fmt.Errorf("%w: inspect filesystem at %q: %v", ErrResourceEstimateRequired, dir, err)
	}
	return CheckAvailable(capacity.availableBytes, input)
}
