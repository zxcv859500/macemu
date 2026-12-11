package storage

import (
	"errors"
	"testing"
)

func monitorInputs() Inputs {
	return Inputs{
		BaseImageDataBytes:          known(100),
		DownloadExtractionPeakBytes: known(0),
		BuildToolchainBytes:         known(50),
		RunRootAuxCopyBytes:         known(0),
		RunWritableGrowthBytes:      known(0),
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
	if _, err := monitor.ReportAllocated(ComponentBaseImageData, 101); !errors.Is(err, ErrResourceEstimateRequired) {
		t.Fatalf("over-bound progress error = %v", err)
	}
	if _, err := monitor.ReportAllocated(ComponentBaseImageData, 60); err != nil {
		t.Fatal(err)
	}
	if _, err := monitor.ReportAllocated(ComponentBaseImageData, 59); !errors.Is(err, ErrInvalidProgress) {
		t.Fatalf("regressing progress error = %v", err)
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
