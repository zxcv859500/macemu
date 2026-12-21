package storage

import (
	"errors"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func known(bytes uint64) Bound { return Bound{Bytes: bytes, Known: true} }

func completeInputs() Inputs {
	return Inputs{
		BaseImageDataBytes:          known(100),
		DownloadExtractionPeakBytes: known(200),
		BuildToolchainBytes:         known(300),
		RunRootAuxCopyBytes:         known(400),
		RunWritableGrowthBytes:      known(500),
		SourcePageCacheGrowthBytes:  known(250),
		JobSourceArchiveBytes:       known(600),
		JobSourceExtractedBytes:     known(700),
		JobArtifactBytes:            known(800),
		RetainedFreeSpaceBytes:      known(900),
		SparseFiles: []SparseFileObservation{{
			Path: "images/root.img", LogicalBytes: 32 << 30, AllocatedBytes: 10 << 30,
		}},
	}
}

func TestCalculateIncludesEverySPEC53ComponentAndSparseObservations(t *testing.T) {
	input := completeInputs()
	estimate, err := Calculate(input)
	if err != nil {
		t.Fatal(err)
	}
	if estimate.RequiredFreeBytes != 4750 {
		t.Fatalf("required free bytes = %d, want 4750", estimate.RequiredFreeBytes)
	}
	if estimate.BaseImageDataBytes != 100 || estimate.DownloadExtractionPeakBytes != 200 || estimate.BuildToolchainBytes != 300 || estimate.RunRootAuxCopyBytes != 400 || estimate.RunWritableGrowthBytes != 500 || estimate.SourcePageCacheGrowthBytes != 250 || estimate.JobSourceArchiveBytes != 600 || estimate.JobSourceExtractedBytes != 700 || estimate.JobArtifactBytes != 800 || estimate.RetainedFreeSpaceBytes != 900 {
		t.Fatalf("component breakdown lost or changed an input: %+v", estimate)
	}
	if len(estimate.SparseFiles) != 1 || estimate.SparseFiles[0].LogicalBytes != 32<<30 || estimate.SparseFiles[0].AllocatedBytes != 10<<30 {
		t.Fatalf("sparse logical and allocated sizes were not retained: %+v", estimate.SparseFiles)
	}
	input.SparseFiles[0].AllocatedBytes++
	if estimate.SparseFiles[0].AllocatedBytes != 10<<30 {
		t.Fatal("estimate shares mutable sparse-file observations with its input")
	}
}

func TestCalculateRejectsEveryUnknownComponent(t *testing.T) {
	for _, field := range []struct {
		name string
		set  func(*Inputs)
	}{
		{"base image", func(i *Inputs) { i.BaseImageDataBytes = Bound{} }},
		{"download/extraction", func(i *Inputs) { i.DownloadExtractionPeakBytes = Bound{} }},
		{"build/toolchain", func(i *Inputs) { i.BuildToolchainBytes = Bound{} }},
		{"run root/aux copies", func(i *Inputs) { i.RunRootAuxCopyBytes = Bound{} }},
		{"writable growth", func(i *Inputs) { i.RunWritableGrowthBytes = Bound{} }},
		{"source page-cache growth", func(i *Inputs) { i.SourcePageCacheGrowthBytes = Bound{} }},
		{"source archive", func(i *Inputs) { i.JobSourceArchiveBytes = Bound{} }},
		{"source extraction", func(i *Inputs) { i.JobSourceExtractedBytes = Bound{} }},
		{"artifacts", func(i *Inputs) { i.JobArtifactBytes = Bound{} }},
		{"retained free-space margin", func(i *Inputs) { i.RetainedFreeSpaceBytes = Bound{} }},
	} {
		t.Run(field.name, func(t *testing.T) {
			input := completeInputs()
			field.set(&input)
			_, err := Calculate(input)
			if !errors.Is(err, ErrResourceEstimateRequired) || !strings.Contains(err.Error(), field.name) {
				t.Fatalf("Calculate error = %v, want unknown %s", err, field.name)
			}
		})
	}
}

func TestCheckAvailableReturnsStructuredShortfall(t *testing.T) {
	estimate, err := CheckAvailable(4749, completeInputs())
	if !errors.Is(err, ErrInsufficientSpace) {
		t.Fatalf("CheckAvailable error = %v, want insufficient space", err)
	}
	var shortfall *InsufficientSpaceError
	if !errors.As(err, &shortfall) {
		t.Fatalf("CheckAvailable error type = %T, want *InsufficientSpaceError", err)
	}
	if estimate.RequiredFreeBytes != 4750 || estimate.AvailableFreeBytes != 4749 || estimate.MissingFreeBytes != 1 || shortfall.Estimate.MissingFreeBytes != 1 {
		t.Fatalf("bad structured shortfall: estimate=%+v error=%+v", estimate, shortfall)
	}
	if _, err := CheckAvailable(4750, completeInputs()); err != nil {
		t.Fatalf("exact capacity should pass: %v", err)
	}
}

func TestCheckRetainedMarginUsesOnlyEmergencyReserve(t *testing.T) {
	input := completeInputs()
	estimate, err := CheckRetainedMargin(899, input)
	if !errors.Is(err, ErrInsufficientSpace) {
		t.Fatalf("CheckRetainedMargin error = %v, want insufficient space", err)
	}
	var shortfall *InsufficientSpaceError
	if !errors.As(err, &shortfall) {
		t.Fatalf("CheckRetainedMargin error type = %T, want *InsufficientSpaceError", err)
	}
	if estimate.PlannedPeakBytes != 4750 || estimate.RequiredFreeBytes != 900 || estimate.AvailableFreeBytes != 899 || estimate.MissingFreeBytes != 1 {
		t.Fatalf("bad reserve shortfall: estimate=%+v", estimate)
	}
	if _, err := CheckRetainedMargin(900, input); err != nil {
		t.Fatalf("exact retained margin should pass: %v", err)
	}
}

func TestCalculateFailsClosedOnOverflowAndInvalidObservation(t *testing.T) {
	input := completeInputs()
	input.BaseImageDataBytes = known(math.MaxUint64)
	input.DownloadExtractionPeakBytes = known(1)
	if _, err := Calculate(input); !errors.Is(err, ErrResourceEstimateRequired) {
		t.Fatalf("overflow error = %v, want resource estimate required", err)
	}
	input = completeInputs()
	input.SparseFiles[0].Path = ""
	if _, err := Calculate(input); !errors.Is(err, ErrResourceEstimateRequired) {
		t.Fatalf("empty sparse path error = %v, want resource estimate required", err)
	}
}

func TestPreflightMeasuresFilesystemContainingDestination(t *testing.T) {
	estimate, err := Preflight(t.TempDir(), Inputs{
		BaseImageDataBytes:          known(0),
		DownloadExtractionPeakBytes: known(0),
		BuildToolchainBytes:         known(0),
		RunRootAuxCopyBytes:         known(0),
		RunWritableGrowthBytes:      known(0),
		SourcePageCacheGrowthBytes:  known(0),
		JobSourceArchiveBytes:       known(0),
		JobSourceExtractedBytes:     known(0),
		JobArtifactBytes:            known(0),
		RetainedFreeSpaceBytes:      known(0),
	})
	if err != nil {
		t.Fatal(err)
	}
	if estimate.AvailableFreeBytes == 0 || estimate.RequiredFreeBytes != 0 {
		t.Fatalf("unexpected filesystem preflight: %+v", estimate)
	}
}

func TestAvailableBytesMeasuresFilesystemContainingPath(t *testing.T) {
	available, err := AvailableBytes(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if available == 0 {
		t.Fatalf("AvailableBytes() = 0, want positive filesystem availability")
	}
	if _, err := AvailableBytes(""); !errors.Is(err, ErrResourceEstimateRequired) {
		t.Fatalf("empty path error = %v, want resource estimate required", err)
	}
}

func TestAllocatedBytesMeasuresRegularFileBlocks(t *testing.T) {
	path := filepath.Join(t.TempDir(), "allocated.bin")
	if err := os.WriteFile(path, []byte("one allocated byte"), 0o600); err != nil {
		t.Fatal(err)
	}
	allocated, err := AllocatedBytes(path)
	if err != nil {
		t.Fatal(err)
	}
	if allocated == 0 {
		t.Fatalf("AllocatedBytes() = 0, want allocated blocks")
	}
	link := filepath.Join(filepath.Dir(path), "allocated-link")
	if err := os.Symlink(path, link); err == nil {
		if _, err := AllocatedBytes(link); !errors.Is(err, ErrResourceEstimateRequired) {
			t.Fatalf("symlink allocation error = %v, want resource estimate required", err)
		}
	}
}

func TestAllocatedBytesPreservesMissingFileError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "removed-cache-page")
	_, err := AllocatedBytes(path)
	if !errors.Is(err, ErrResourceEstimateRequired) || !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing-file allocation error = %v, want resource-estimate and not-exist sentinels", err)
	}
}
