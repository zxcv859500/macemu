package storage

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func monitorInputs() Inputs {
	return Inputs{
		BaseImageDataBytes:          known(100),
		DownloadExtractionPeakBytes: known(0),
		BuildToolchainBytes:         known(50),
		RunRootAuxCopyBytes:         known(0),
		RunWritableGrowthBytes:      known(0),
		SourcePageCacheGrowthBytes:  known(0),
		JobSourceArchiveBytes:       known(0),
		JobSourceExtractedBytes:     known(0),
		JobArtifactBytes:            known(0),
		RetainedFreeSpaceBytes:      known(20),
	}
}

func TestMonitorReservesRemainingUpperBoundsAndReleasesCompletedPhase(t *testing.T) {
	available := uint64(170)
	probe := func(string) (filesystemCapacity, error) {
		return filesystemCapacity{availableBytes: available}, nil
	}
	monitor, initial, err := newMonitor("run", monitorInputs(), probe)
	if err != nil {
		t.Fatal(err)
	}
	if monitor.Directory() != "run" || (*Monitor)(nil).Directory() != "" {
		t.Fatalf("monitor directories = %q / %q, want run / empty", monitor.Directory(), (*Monitor)(nil).Directory())
	}
	if initial.PlannedPeakBytes != 170 || initial.RequiredFreeBytes != 170 {
		t.Fatalf("initial estimate = %+v, want planned and required 170", initial)
	}
	available = 130
	updated, err := monitor.ReportAllocated(ComponentBaseImageData, 40)
	if err != nil {
		t.Fatal(err)
	}
	if updated.PlannedPeakBytes != 170 || updated.RequiredFreeBytes != 130 || updated.AvailableFreeBytes != 130 {
		t.Fatalf("reported progress estimate = %+v, want remaining requirement 130", updated)
	}
	available = 160 // The temporary phase output was cleaned up, leaving only 10 bytes allocated.
	updated, err = monitor.CompletePhase(ComponentBaseImageData, 10)
	if err != nil {
		t.Fatal(err)
	}
	if updated.RequiredFreeBytes != 70 || updated.AvailableFreeBytes != 160 {
		t.Fatalf("completed phase estimate = %+v, want 70 bytes remaining", updated)
	}
	available = 130
	updated, err = monitor.CompletePhase(ComponentBuildToolchain, 30)
	if err != nil {
		t.Fatal(err)
	}
	if updated.RequiredFreeBytes != 20 || updated.AvailableFreeBytes != 130 {
		t.Fatalf("final estimate = %+v, want retained margin only", updated)
	}
	if _, err := monitor.ReportAllocated(ComponentBuildToolchain, 30); !errors.Is(err, ErrInvalidProgress) {
		t.Fatalf("report after completion error = %v, want invalid progress", err)
	}
}

func TestMonitorKeepsPersistentSourceCacheGrowthReservedForEntireRun(t *testing.T) {
	input := monitorInputs()
	input.SourcePageCacheGrowthBytes = known(50)
	available := uint64(220)
	probe := func(string) (filesystemCapacity, error) {
		return filesystemCapacity{availableBytes: available}, nil
	}
	monitor, initial, err := newMonitor("run", input, probe)
	if err != nil {
		t.Fatal(err)
	}
	if initial.SourcePageCacheGrowthBytes != 50 || initial.RequiredFreeBytes != 220 {
		t.Fatalf("initial cache reservation=%+v, want 50 bytes included in 220-byte requirement", initial)
	}
	available = 120
	updated, err := monitor.ReportAllocated(ComponentBaseImageData, 100)
	if err != nil {
		t.Fatal(err)
	}
	if updated.SourcePageCacheGrowthBytes != 50 || updated.RequiredFreeBytes != 120 {
		t.Fatalf("active cache reservation=%+v, want cache growth to remain reserved until run ends", updated)
	}
	available = 110
	updated, err = monitor.ReportCurrentAllocated(ComponentSourcePageCacheGrowth, 10)
	if err != nil {
		t.Fatal(err)
	}
	if updated.SourcePageCacheGrowthBytes != 50 || updated.RequiredFreeBytes != 110 {
		t.Fatalf("measured cache progress=%+v, want 10 allocated bytes to release exactly 10 reserved bytes", updated)
	}
}

func TestMonitorAggregatesDistinctFilesystemCapacity(t *testing.T) {
	available := map[string]uint64{"workspace": 100, "shm": 90}
	probe := func(path string) (filesystemCapacity, error) {
		return filesystemCapacity{availableBytes: available[path]}, nil
	}
	monitor, initial, err := newMonitorWithDirectories([]string{"workspace", "shm"}, monitorInputs(), probe, false)
	if err != nil {
		t.Fatal(err)
	}
	if initial.AvailableFreeBytes != 190 || initial.RequiredFreeBytes != 170 {
		t.Fatalf("aggregate initial estimate=%+v, want 190 available and 170 required", initial)
	}
	available["shm"] = 40
	updated, err := monitor.ReportAllocated(ComponentBaseImageData, 40)
	if err != nil || updated.AvailableFreeBytes != 140 || updated.RequiredFreeBytes != 130 {
		t.Fatalf("aggregate progress estimate=%+v err=%v, want 140 available and 130 required", updated, err)
	}
	got, err := monitor.AvailableBytes()
	if err != nil || got != 140 {
		t.Fatalf("current aggregate availability=%d err=%v, want 140", got, err)
	}
}

func TestMonitorOnFilesystemsRejectsDuplicateFilesystem(t *testing.T) {
	path := filepath.Clean(t.TempDir())
	if err := os.Chmod(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, _, err := NewMonitorOnFilesystems([]string{path, path}, monitorInputs()); err == nil {
		t.Fatal("duplicate filesystem paths unexpectedly accepted")
	}
}

func TestMonitorStopsWhenFreeSpaceFallsBelowRemainingReservation(t *testing.T) {
	available := uint64(170)
	probe := func(string) (filesystemCapacity, error) {
		return filesystemCapacity{availableBytes: available}, nil
	}
	monitor, _, err := newMonitor("run", monitorInputs(), probe)
	if err != nil {
		t.Fatal(err)
	}
	available = 109 // 40 bytes written; an external 21-byte change exceeds the remaining reserve.
	estimate, err := monitor.ReportAllocated(ComponentBaseImageData, 40)
	if !errors.Is(err, ErrInsufficientSpace) {
		t.Fatalf("progress error = %v, want insufficient space", err)
	}
	if estimate.RequiredFreeBytes != 130 || estimate.AvailableFreeBytes != 109 || estimate.MissingFreeBytes != 21 {
		t.Fatalf("shortfall estimate = %+v", estimate)
	}
}

func TestMonitorSetUnstartedLimitReservesDerivedComponentBound(t *testing.T) {
	available := uint64(210)
	probe := func(string) (filesystemCapacity, error) {
		return filesystemCapacity{availableBytes: available}, nil
	}
	monitor, _, err := newMonitor("run", monitorInputs(), probe)
	if err != nil {
		t.Fatal(err)
	}
	estimate, err := monitor.SetUnstartedLimit(ComponentRunWritableGrowth, 40)
	if err != nil || estimate.RequiredFreeBytes != 210 || estimate.AvailableFreeBytes != 210 ||
		estimate.PlannedPeakBytes != 210 || estimate.RunWritableGrowthBytes != 40 {
		t.Fatalf("derived run-growth limit estimate=%+v err=%v, want a 210-byte plan and 40-byte component", estimate, err)
	}
	if _, err := monitor.ReportAllocated(ComponentRunWritableGrowth, 0); err != nil {
		t.Fatalf("zero-byte initial report failed: %v", err)
	}
	if _, err := monitor.SetUnstartedLimit(ComponentRunWritableGrowth, 50); !errors.Is(err, ErrInvalidProgress) {
		t.Fatalf("changing a reported component limit error=%v, want invalid progress", err)
	}
	available = 200
	if _, err := monitor.ReportAllocated(ComponentRunWritableGrowth, 10); err != nil {
		t.Fatalf("report after zero-byte start failed: %v", err)
	}
}

func TestMonitorRejectsDerivedBoundThatExceedsAvailableCapacity(t *testing.T) {
	probe := func(string) (filesystemCapacity, error) {
		return filesystemCapacity{availableBytes: 209}, nil
	}
	monitor, _, err := newMonitor("run", monitorInputs(), probe)
	if err != nil {
		t.Fatal(err)
	}
	estimate, err := monitor.SetUnstartedLimit(ComponentRunWritableGrowth, 40)
	if !errors.Is(err, ErrInsufficientSpace) || estimate.PlannedPeakBytes != 210 || estimate.RequiredFreeBytes != 210 || estimate.MissingFreeBytes != 1 {
		t.Fatalf("derived bound estimate=%+v error=%v, want one-byte admission shortfall", estimate, err)
	}
}

func TestMonitorInitializesStagedComponentsWithoutDoubleReservingAllocatedBytes(t *testing.T) {
	available := uint64(110)
	probe := func(string) (filesystemCapacity, error) {
		return filesystemCapacity{availableBytes: available}, nil
	}
	input := Inputs{
		BaseImageDataBytes:          known(0),
		DownloadExtractionPeakBytes: known(0),
		BuildToolchainBytes:         known(0),
		RunRootAuxCopyBytes:         known(50),
		RunWritableGrowthBytes:      known(0),
		SourcePageCacheGrowthBytes:  known(0),
		JobSourceArchiveBytes:       known(0),
		JobSourceExtractedBytes:     known(0),
		JobArtifactBytes:            known(0),
		RetainedFreeSpaceBytes:      known(10),
	}
	monitor, _, err := newMonitor("run", input, probe)
	if err != nil {
		t.Fatal(err)
	}
	// Staging has already consumed 50 bytes: 40 for AUX and 10 for the root overlay.
	available = 60
	rootLimit := uint64(50)
	estimate, err := monitor.InitializeProgress(
		PhaseProgressUpdate{Component: ComponentRunRootAuxCopy, AllocatedBytes: 40, Complete: true},
		PhaseProgressUpdate{Component: ComponentRunWritableGrowth, Limit: &rootLimit, AllocatedBytes: 10},
	)
	if err != nil {
		t.Fatalf("initialize staged disk accounting: %v", err)
	}
	if estimate.PlannedPeakBytes != 110 || estimate.RequiredFreeBytes != 50 || estimate.AvailableFreeBytes != 60 ||
		estimate.RunRootAuxCopyBytes != 50 || estimate.RunWritableGrowthBytes != 50 {
		t.Fatalf("staged disk estimate=%+v, want planned=110 and remaining=50 with 60 available", estimate)
	}
	if _, err := monitor.SetUnstartedLimit(ComponentRunWritableGrowth, 60); !errors.Is(err, ErrInvalidProgress) {
		t.Fatalf("changing initialized component limit error=%v, want invalid progress", err)
	}
}

func TestMonitorResetsProgressAfterOutputCleanupForRetry(t *testing.T) {
	available := uint64(170)
	probe := func(string) (filesystemCapacity, error) {
		return filesystemCapacity{availableBytes: available}, nil
	}
	monitor, _, err := newMonitor("run", monitorInputs(), probe)
	if err != nil {
		t.Fatal(err)
	}
	available = 130
	if _, err := monitor.ReportAllocated(ComponentBaseImageData, 40); err != nil {
		t.Fatal(err)
	}
	available = 170 // Failed import output was removed.
	estimate, err := monitor.ResetPhaseAfterCleanup(ComponentBaseImageData, 0)
	if err != nil {
		t.Fatal(err)
	}
	if estimate.RequiredFreeBytes != 170 || estimate.AvailableFreeBytes != 170 {
		t.Fatalf("reset estimate = %+v, want full phase reservation after cleanup", estimate)
	}
	available = 120
	if _, err := monitor.ReportAllocated(ComponentBaseImageData, 50); err != nil {
		t.Fatalf("retry progress after cleanup failed: %v", err)
	}
	if _, err := monitor.ResetPhaseAfterCleanup(Component("unknown"), 0); !errors.Is(err, ErrInvalidProgress) {
		t.Fatalf("reset unknown component error=%v, want invalid progress", err)
	}
}

func TestMonitorRejectsRegressingUnknownOrOverBoundProgress(t *testing.T) {
	available := uint64(1000)
	probe := func(string) (filesystemCapacity, error) {
		return filesystemCapacity{availableBytes: available}, nil
	}
	monitor, _, err := newMonitor("run", monitorInputs(), probe)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := monitor.ReportAllocated(Component("not-a-component"), 0); !errors.Is(err, ErrInvalidProgress) {
		t.Fatalf("unknown component error = %v", err)
	}
	if _, err := monitor.ReportAllocated(ComponentBaseImageData, 101); !errors.Is(err, ErrResourceEstimateRequired) || !errors.Is(err, ErrComponentLimitExceeded) {
		t.Fatalf("over-bound progress error = %v", err)
	} else {
		var limitErr *ComponentLimitExceededError
		if !errors.As(err, &limitErr) || limitErr.Component != ComponentBaseImageData || limitErr.LimitBytes != 100 || limitErr.AllocatedBytes != 101 {
			t.Fatalf("over-bound error component details = %+v, want base image 101/100", limitErr)
		}
	}
	if _, err := monitor.ReportAllocated(ComponentBaseImageData, 60); err != nil {
		t.Fatal(err)
	}
	if _, err := monitor.ReportAllocated(ComponentBaseImageData, 59); !errors.Is(err, ErrInvalidProgress) {
		t.Fatalf("regressing progress error = %v", err)
	}
}

func TestMonitorAllowsCurrentAllocationToShrinkWithinActivePhase(t *testing.T) {
	available := uint64(120)
	probe := func(string) (filesystemCapacity, error) {
		return filesystemCapacity{availableBytes: available}, nil
	}
	input := monitorInputs()
	input.BaseImageDataBytes = known(0)
	input.BuildToolchainBytes = known(0)
	input.RunWritableGrowthBytes = known(100)
	monitor, _, err := newMonitor("run", input, probe)
	if err != nil {
		t.Fatal(err)
	}
	available = 90
	if _, err := monitor.ReportAllocated(ComponentRunWritableGrowth, 30); err != nil {
		t.Fatalf("report initial active allocation: %v", err)
	}
	available = 100 // A guest TRIM freed 10 bytes from the backing overlay.
	updated, err := monitor.ReportCurrentAllocated(ComponentRunWritableGrowth, 20)
	if err != nil {
		t.Fatalf("report smaller current allocation: %v", err)
	}
	if updated.RequiredFreeBytes != 100 || updated.AvailableFreeBytes != 100 || updated.MissingFreeBytes != 0 {
		t.Fatalf("estimate after guest TRIM = %+v, want 100 required and 100 available", updated)
	}
	if _, err := monitor.ReportCurrentAllocated(ComponentRunWritableGrowth, 101); !errors.Is(err, ErrComponentLimitExceeded) {
		t.Fatalf("over-bound current allocation error=%v, want component limit exceeded", err)
	}
}

func TestNewMonitorRejectsInsufficientInitialCapacity(t *testing.T) {
	probe := func(string) (filesystemCapacity, error) {
		return filesystemCapacity{availableBytes: 169}, nil
	}
	monitor, estimate, err := newMonitor("run", monitorInputs(), probe)
	if monitor != nil || !errors.Is(err, ErrInsufficientSpace) {
		t.Fatalf("newMonitor = (%v, %v), want no monitor and insufficient space", monitor, err)
	}
	if estimate.RequiredFreeBytes != 170 || estimate.MissingFreeBytes != 1 {
		t.Fatalf("initial shortfall = %+v", estimate)
	}
}
