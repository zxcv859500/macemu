package supervisor

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/zxcv859500/macemu/internal/stripenbd"
)

// GarbageCollectionRun describes one managed run found beneath the selected root.
type GarbageCollectionRun struct {
	RunID  string `json:"run_id"`
	Status string `json:"status"`
	Reason string `json:"reason,omitempty"`
}

// GarbageCollectionResult lists eligible and protected runs. DryRun is true
// unless the caller explicitly selected one finalized run for deletion.
type GarbageCollectionResult struct {
	DryRun  bool                      `json:"dry_run"`
	Runs    []GarbageCollectionRun    `json:"runs"`
	Deleted []string                  `json:"deleted"`
	Archive *GarbageCollectionArchive `json:"archive,omitempty"`
}

// GarbageCollectionArchive identifies compact failure metadata preserved before
// explicitly discarding an unreferenced failed EACS run. Large writable root
// overlays are intentionally excluded.
type GarbageCollectionArchive struct {
	Path         string   `json:"path"`
	SHA256       string   `json:"sha256"`
	Bytes        int64    `json:"bytes"`
	Files        []string `json:"files"`
	OmittedFiles []string `json:"omitted_files"`
}

type gcRunState struct {
	id                string
	directory         string
	info              os.FileInfo
	encoded           []byte
	resumeReference   []byte
	overlayShardPaths []string
	status            string
	reason            string
	failedEACS        bool
	referenced        bool
}

const maxGarbageCollectionConfigBytes = 1 << 20

func discardableFailedEACS(journal RecoveredRun) bool {
	if journal.Result == nil || !journal.Result.Cleanup.EACSOverlayRetained ||
		journal.OSReady != nil || journal.ValidationReady != nil {
		return false
	}
	switch journal.Outcome {
	case OutcomeBlocked, OutcomeCancelled, OutcomeFailed, OutcomeInfrastructureError:
		return true
	default:
		return false
	}
}

// GarbageCollect performs a reference-checked run-root scan. An empty
// deleteRunID is always a dry run. Deletion is limited to one explicitly named,
// finalized run; immutable image and backend stores are never candidates.
func GarbageCollect(runRoot, deleteRunID string) (GarbageCollectionResult, error) {
	return garbageCollect(runRoot, deleteRunID, true, false, "")
}

// GarbageCollectFailedEACS removes one explicitly selected, finalized EACS run
// only when it never reached OS_READY or VALIDATION_READY, did not pass, and
// no other run refers to it. Before deletion, it archives bounded run metadata
// and diagnostic logs at archivePath. The mutable root overlay is not archived.
func GarbageCollectFailedEACS(runRoot, deleteRunID, archivePath string) (GarbageCollectionResult, error) {
	if deleteRunID == "" || archivePath == "" {
		return GarbageCollectionResult{}, errors.New("gc: failed-EACS deletion requires one run ID and an evidence archive path")
	}
	return garbageCollect(runRoot, deleteRunID, true, true, archivePath)
}

// InspectFailedEACSCollection reports which finalized failed EACS runs pass the
// current no-boot and managed-reference checks. It never archives or deletes.
func InspectFailedEACSCollection(runRoot string) (GarbageCollectionResult, error) {
	return garbageCollect(runRoot, "", true, true, "")
}

// garbageCollectOldestEligibleRunLocked removes one old, finalized failed run
// while its caller holds the run-root active lock. Three newest eligible runs
// are retained for recent failure diagnostics.
func garbageCollectOldestEligibleRunLocked(runRoot string, keepNewest int) (GarbageCollectionResult, error) {
	result, err := garbageCollect(runRoot, "", false, false, "")
	if err != nil {
		return result, err
	}
	if keepNewest < 0 {
		return result, errors.New("gc: recent-run retention count cannot be negative")
	}
	eligible := make([]GarbageCollectionRun, 0, len(result.Runs))
	for _, run := range result.Runs {
		if run.Status == "eligible" {
			eligible = append(eligible, run)
		}
	}
	if len(eligible) <= keepNewest {
		return result, nil
	}
	type candidate struct {
		run     GarbageCollectionRun
		modTime time.Time
	}
	candidates := make([]candidate, 0, len(eligible))
	for _, run := range eligible {
		info, statErr := os.Lstat(filepath.Join(runRoot, run.RunID))
		if statErr != nil {
			return result, fmt.Errorf("gc: inspect eligible run %q for automatic cleanup: %w", run.RunID, statErr)
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() || info.Mode().Perm()&0o077 != 0 {
			return result, fmt.Errorf("gc: eligible run %q changed during automatic cleanup", run.RunID)
		}
		candidates = append(candidates, candidate{run: run, modTime: info.ModTime()})
	}
	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].modTime.Equal(candidates[j].modTime) {
			return candidates[i].run.RunID < candidates[j].run.RunID
		}
		return candidates[i].modTime.Before(candidates[j].modTime)
	})
	deleted, err := garbageCollect(runRoot, candidates[0].run.RunID, false, false, "")
	if err != nil {
		return result, err
	}
	return deleted, nil
}

// garbageCollectOldestFailedEACSRunLocked archives and removes one old,
// finalized failed EACS run when more than keepNewest unreferenced candidates
// remain. The caller must hold the run-root active lock. The archive is stored
// under the private root's evidence directory before the mutable overlay is
// removed.
func garbageCollectOldestFailedEACSRunLocked(runRoot string, keepNewest int) (GarbageCollectionResult, error) {
	result, err := garbageCollect(runRoot, "", false, true, "")
	if err != nil {
		return result, err
	}
	if keepNewest < 0 {
		return result, errors.New("gc: recent failed-EACS retention count cannot be negative")
	}
	type candidate struct {
		run     GarbageCollectionRun
		modTime time.Time
	}
	candidates := make([]candidate, 0)
	for _, run := range result.Runs {
		if run.Status != "discardable_failed_eacs" {
			continue
		}
		info, statErr := os.Lstat(filepath.Join(runRoot, run.RunID))
		if statErr != nil {
			return result, fmt.Errorf("gc: inspect failed-EACS run %q for automatic cleanup: %w", run.RunID, statErr)
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() || info.Mode().Perm()&0o077 != 0 {
			return result, fmt.Errorf("gc: failed-EACS run %q changed during automatic cleanup", run.RunID)
		}
		candidates = append(candidates, candidate{run: run, modTime: info.ModTime()})
	}
	if len(candidates) <= keepNewest {
		return result, nil
	}
	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].modTime.Equal(candidates[j].modTime) {
			return candidates[i].run.RunID < candidates[j].run.RunID
		}
		return candidates[i].modTime.Before(candidates[j].modTime)
	})

	archivePath, err := automaticFailedEACSArchivePath(runRoot, candidates[0].run.RunID)
	if err != nil {
		return result, err
	}
	deleted, err := garbageCollect(runRoot, candidates[0].run.RunID, false, true, archivePath)
	if err != nil {
		return result, err
	}
	return deleted, nil
}

func automaticFailedEACSArchivePath(runRoot, runID string) (string, error) {
	if !validRunID(runID) || !filepath.IsAbs(runRoot) || filepath.Clean(runRoot) != runRoot {
		return "", errors.New("gc: automatic failed-EACS archive requires a clean run root and valid run ID")
	}
	privateRoot := filepath.Dir(runRoot)
	if err := rejectSymlinkPathComponents(privateRoot); err != nil {
		return "", fmt.Errorf("gc: validate private root for failed-EACS archive: %w", err)
	}
	privateInfo, err := os.Lstat(privateRoot)
	if err != nil {
		return "", fmt.Errorf("gc: inspect private root for failed-EACS archive: %w", err)
	}
	if privateInfo.Mode()&os.ModeSymlink != 0 || !privateInfo.IsDir() || privateInfo.Mode().Perm()&0o077 != 0 {
		return "", errors.New("gc: automatic failed-EACS archive requires a private real root")
	}
	evidenceRoot := filepath.Join(privateRoot, "evidence")
	if err := ensurePrivateGCSubdirectory(privateRoot, evidenceRoot); err != nil {
		return "", fmt.Errorf("gc: prepare private evidence root for failed-EACS archive: %w", err)
	}
	archiveRoot := filepath.Join(evidenceRoot, "automatic-failed-eacs")
	if err := ensurePrivateGCSubdirectory(evidenceRoot, archiveRoot); err != nil {
		return "", fmt.Errorf("gc: prepare automatic failed-EACS archive directory: %w", err)
	}
	name := fmt.Sprintf("%s-%d.tar.gz", runID, time.Now().UTC().UnixNano())
	return filepath.Join(archiveRoot, name), nil
}

func ensurePrivateGCSubdirectory(parent, path string) error {
	if filepath.Dir(path) != parent {
		return errors.New("directory is not a direct child of its private parent")
	}
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		if err := os.Mkdir(path, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
			return fmt.Errorf("create private directory: %w", err)
		}
		info, err = os.Lstat(path)
	}
	if err != nil {
		return fmt.Errorf("inspect private directory: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() || info.Mode().Perm()&0o077 != 0 {
		return errors.New("directory is not a private real directory")
	}
	if err := rejectSymlinkPathComponents(path); err != nil {
		return err
	}
	return syncDirectory(parent)
}

func garbageCollect(runRoot, deleteRunID string, acquireLock, discardFailedEACS bool, archivePath string) (GarbageCollectionResult, error) {
	result := GarbageCollectionResult{DryRun: deleteRunID == "", Runs: []GarbageCollectionRun{}, Deleted: []string{}}
	if !filepath.IsAbs(runRoot) || filepath.Clean(runRoot) != runRoot {
		return result, errors.New("gc: run root must be absolute and clean")
	}
	rootInfo, err := os.Lstat(runRoot)
	if err != nil {
		return result, fmt.Errorf("gc: inspect run root: %w", err)
	}
	if rootInfo.Mode()&os.ModeSymlink != 0 || !rootInfo.IsDir() || rootInfo.Mode().Perm()&0o077 != 0 {
		return result, errors.New("gc: run root must be a private real directory")
	}
	root, err := os.OpenRoot(runRoot)
	if err != nil {
		return result, fmt.Errorf("gc: open run root: %w", err)
	}
	defer root.Close()
	openedRootInfo, err := root.Stat(".")
	if err != nil || !openedRootInfo.IsDir() || openedRootInfo.Mode().Perm()&0o077 != 0 || !os.SameFile(rootInfo, openedRootInfo) {
		if err != nil {
			return result, fmt.Errorf("gc: verify opened run root: %w", err)
		}
		return result, errors.New("gc: run root changed while opening")
	}
	if acquireLock {
		lock, err := acquireActiveRunRootLock(runRoot)
		if err != nil {
			return result, fmt.Errorf("gc: run root is active or cannot be locked: %w", err)
		}
		defer lock.Close()
	}

	rootDirectory, err := root.Open(".")
	if err != nil {
		return result, fmt.Errorf("gc: open run root directory: %w", err)
	}
	entries, err := rootDirectory.ReadDir(-1)
	closeErr := rootDirectory.Close()
	if err != nil {
		return result, fmt.Errorf("gc: read run root: %w", err)
	}
	if closeErr != nil {
		return result, fmt.Errorf("gc: close run root directory: %w", closeErr)
	}
	runs := make([]gcRunState, 0, len(entries))
	for _, entry := range entries {
		if !entry.IsDir() || !validRunID(entry.Name()) {
			continue
		}
		info, err := root.Lstat(entry.Name())
		if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() || info.Mode().Perm()&0o077 != 0 {
			if err != nil {
				return result, fmt.Errorf("gc: inspect run directory %q: %w", entry.Name(), err)
			}
			return result, fmt.Errorf("gc: run directory %q is not a private real directory", entry.Name())
		}
		configName := filepath.Join(entry.Name(), "daemon.json")
		var encoded []byte
		if _, err := root.Lstat(configName); err == nil {
			encoded, err = readGarbageCollectionRunConfig(root, configName, entry.Name())
			if err != nil {
				return result, fmt.Errorf("gc: validate run config %q: %w", entry.Name(), err)
			}
		} else if !errors.Is(err, fs.ErrNotExist) {
			return result, fmt.Errorf("gc: inspect run config %q: %w", entry.Name(), err)
		}
		resumeReference, err := readGarbageCollectionResumeReference(root, entry.Name())
		if err != nil {
			return result, fmt.Errorf("gc: inspect run resume reference %q: %w", entry.Name(), err)
		}
		state := gcRunState{
			id: entry.Name(), directory: filepath.Join(runRoot, entry.Name()), info: info,
			encoded: encoded, resumeReference: resumeReference,
			status: "not_finalized", reason: "journal is absent, incomplete, invalid, or not finalized",
		}
		state.overlayShardPaths, err = readRunOverlayShardPaths(state.directory)
		if err != nil {
			return result, fmt.Errorf("gc: inspect run overlay %q: %w", entry.Name(), err)
		}
		journal, err := ReadJournal(filepath.Join(runRoot, entry.Name(), "journal"), entry.Name())
		if err == nil && journal.State == StateFinished && journal.Finalization == "complete" {
			if journal.Result != nil && journal.Result.Cleanup.EACSOverlayRetained {
				state.status = "protected_eacs_retention"
				state.reason = "finalized run records a retained EACS root/AUX overlay for resumption"
				state.failedEACS = discardableFailedEACS(journal)
				if state.failedEACS {
					state.reason = "failed EACS run with no OS_READY or VALIDATION_READY evidence; discard requires explicit archive and delete"
				}
			} else if journal.OSReady != nil || journal.ValidationReady != nil || journal.Outcome == OutcomePassed {
				state.status = "protected_evidence"
				state.reason = "retained verified OS_READY or VALIDATION_READY evidence"
			} else {
				state.status = "eligible"
				state.reason = "finalized run with no observed reference"
			}
		}
		runs = append(runs, state)
	}

	for index := range runs {
		if runs[index].status != "eligible" && !(discardFailedEACS && runs[index].failedEACS) {
			continue
		}
		target := filepath.Clean(runs[index].directory)
		managedRunIDs := make(map[string]struct{}, len(runs))
		for _, run := range runs {
			managedRunIDs[run.id] = struct{}{}
		}
		if resumeMarkerReferencesManagedTarget(runs[index].resumeReference, runs[index].id, managedRunIDs) {
			runs[index].referenced = true
			if runs[index].status == "eligible" {
				runs[index].status = "referenced"
				runs[index].reason = "EACS resume marker points to another managed run"
			} else if runs[index].failedEACS {
				runs[index].reason = "failed EACS run with no OS_READY or VALIDATION_READY evidence; resume marker points to another managed run"
			}
		}
		for otherIndex := range runs {
			if index == otherIndex {
				continue
			}
			if strings.Contains(string(runs[otherIndex].encoded), target) ||
				jsonContainsExactString(runs[otherIndex].resumeReference, runs[index].id) ||
				jsonContainsExactString(runs[otherIndex].resumeReference, target) {
				runs[index].referenced = true
				if runs[index].status == "eligible" {
					runs[index].status = "referenced"
					runs[index].reason = "another managed run config contains a path beneath this run"
				} else if runs[index].failedEACS {
					runs[index].reason = "failed EACS run with no OS_READY or VALIDATION_READY evidence; another managed run references it"
				}
				break
			}
		}
	}
	if discardFailedEACS {
		for index := range runs {
			if !runs[index].failedEACS {
				continue
			}
			if runs[index].referenced {
				runs[index].status = "protected_eacs_reference"
				runs[index].reason = "failed EACS run is referenced by a managed config or EACS resume marker"
			} else {
				runs[index].status = "discardable_failed_eacs"
				runs[index].reason = "no boot evidence or managed reference found; deletion still requires explicit archive and delete"
			}
		}
	}

	for _, run := range runs {
		result.Runs = append(result.Runs, GarbageCollectionRun{RunID: run.id, Status: run.status, Reason: run.reason})
	}
	sort.Slice(result.Runs, func(i, j int) bool { return result.Runs[i].RunID < result.Runs[j].RunID })
	if deleteRunID == "" {
		return result, nil
	}
	if !validRunID(deleteRunID) {
		return result, errors.New("gc: delete target must be a path-safe run ID")
	}
	selected := -1
	for index := range runs {
		if runs[index].id == deleteRunID {
			selected = index
			break
		}
	}
	if selected < 0 {
		return result, errors.New("gc: delete target is not a managed run")
	}
	if discardFailedEACS {
		if !runs[selected].failedEACS {
			return result, fmt.Errorf("gc: refusing failed-EACS discard for %q: run is not an unreferenced failed retained EACS run with no boot evidence", deleteRunID)
		}
		if runs[selected].referenced {
			return result, fmt.Errorf("gc: refusing failed-EACS discard for %q: another managed run references it", deleteRunID)
		}
		if pathIsWithin(runRoot, archivePath) {
			return result, errors.New("gc: failed-EACS evidence archive must be outside the run root")
		}
		archive, err := archiveFailedEACSRun(runs[selected].directory, deleteRunID, archivePath)
		if err != nil {
			return result, fmt.Errorf("gc: archive failed EACS evidence for %q: %w", deleteRunID, err)
		}
		result.Archive = &archive
	} else if runs[selected].status != "eligible" {
		return result, fmt.Errorf("gc: refusing to delete %q: %s", deleteRunID, runs[selected].reason)
	}
	for index := range runs {
		if index == selected {
			continue
		}
		for _, targetPath := range runs[selected].overlayShardPaths {
			for _, otherPath := range runs[index].overlayShardPaths {
				if targetPath == otherPath {
					return result, fmt.Errorf("gc: refusing to delete %q: writable overlay shard is also referenced by %q", deleteRunID, runs[index].id)
				}
			}
		}
	}
	current, err := root.Lstat(deleteRunID)
	if err != nil || current.Mode()&os.ModeSymlink != 0 || !current.IsDir() || current.Mode().Perm()&0o077 != 0 || !os.SameFile(runs[selected].info, current) {
		if err != nil {
			return result, fmt.Errorf("gc: recheck delete target %q: %w", deleteRunID, err)
		}
		return result, fmt.Errorf("gc: delete target %q changed during validation", deleteRunID)
	}
	if err := removeRunOverlayShardDirectories(runs[selected].overlayShardPaths); err != nil {
		return result, fmt.Errorf("gc: clean writable overlay for finalized run %q: %w", deleteRunID, err)
	}
	if err := root.RemoveAll(deleteRunID); err != nil {
		return result, fmt.Errorf("gc: remove finalized run %q after overlay cleanup: %w", deleteRunID, err)
	}
	if _, err := root.Lstat(deleteRunID); !errors.Is(err, fs.ErrNotExist) {
		if err == nil {
			err = errors.New("run directory still exists")
		}
		return result, fmt.Errorf("gc: verify removed run %q: %w", deleteRunID, err)
	}
	if err := syncDirectory(runRoot); err != nil {
		return result, fmt.Errorf("gc: sync run root after deleting %q: %w", deleteRunID, err)
	}
	result.DryRun = false
	result.Deleted = append(result.Deleted, deleteRunID)
	for index := range result.Runs {
		if result.Runs[index].RunID == deleteRunID {
			result.Runs[index].Status = "deleted"
			result.Runs[index].Reason = "explicitly selected finalized run removed"
			break
		}
	}
	return result, nil
}

func resumeMarkerReferencesManagedTarget(data []byte, sourceRunID string, managedRunIDs map[string]struct{}) bool {
	if len(data) == 0 || sourceRunID == "" {
		return false
	}
	var marker struct {
		SourceRunID string `json:"source_run_id"`
		TargetRunID string `json:"target_run_id"`
	}
	if err := json.Unmarshal(data, &marker); err != nil || marker.SourceRunID != sourceRunID || !validRunID(marker.TargetRunID) || marker.TargetRunID == sourceRunID {
		return false
	}
	_, exists := managedRunIDs[marker.TargetRunID]
	return exists
}

func jsonContainsExactString(data []byte, target string) bool {
	if len(data) == 0 || target == "" {
		return false
	}
	var value any
	if err := json.Unmarshal(data, &value); err != nil {
		return false
	}
	var contains func(any) bool
	contains = func(current any) bool {
		switch typed := current.(type) {
		case string:
			return typed == target
		case []any:
			for _, item := range typed {
				if contains(item) {
					return true
				}
			}
		case map[string]any:
			for _, item := range typed {
				if contains(item) {
					return true
				}
			}
		}
		return false
	}
	return contains(value)
}

// readGarbageCollectionRunConfig validates the run identity and keeps the
// original JSON for path-reference scanning. GC does not need to decode the
// current daemon schema, because old finalized runs may have been written by
// an earlier config version and still contain references that must be honored.
func readGarbageCollectionRunConfig(root *os.Root, name, expectedRunID string) ([]byte, error) {
	info, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("run config must be a private regular file")
	}
	file, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	openedInfo, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !openedInfo.Mode().IsRegular() || openedInfo.Mode().Perm()&0o077 != 0 || !os.SameFile(info, openedInfo) {
		return nil, errors.New("run config changed while opening")
	}
	if openedInfo.Size() > maxGarbageCollectionConfigBytes {
		return nil, errors.New("run config exceeds size limit")
	}
	data, err := io.ReadAll(io.LimitReader(file, maxGarbageCollectionConfigBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxGarbageCollectionConfigBytes || !json.Valid(data) {
		return nil, errors.New("run config is oversized or invalid JSON")
	}
	var identity struct {
		RunID string `json:"run_id"`
	}
	if err := json.Unmarshal(data, &identity); err != nil {
		return nil, err
	}
	if identity.RunID != expectedRunID {
		return nil, fmt.Errorf("run directory contains config for %q", identity.RunID)
	}
	return data, nil
}

func readGarbageCollectionResumeReference(root *os.Root, runID string) ([]byte, error) {
	name := filepath.Join(runID, "eacs-resumed-to.json")
	info, err := root.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 || info.Size() > maxGarbageCollectionConfigBytes {
		return nil, errors.New("EACS resume reference must be a bounded private regular file")
	}
	file, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	openedInfo, err := file.Stat()
	if err != nil || !openedInfo.Mode().IsRegular() || openedInfo.Mode().Perm()&0o077 != 0 || !os.SameFile(info, openedInfo) {
		return nil, errors.New("EACS resume reference changed while opening")
	}
	data, err := io.ReadAll(io.LimitReader(file, maxGarbageCollectionConfigBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxGarbageCollectionConfigBytes || !json.Valid(data) {
		return nil, errors.New("EACS resume reference is oversized or invalid JSON")
	}
	return data, nil
}

func readRunOverlayShardPaths(runDir string) ([]string, error) {
	descriptorPath := filepath.Join(runDir, "root-overlay.shards.json")
	info, err := os.Lstat(descriptorPath)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("inspect striped root descriptor: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("striped root descriptor is not a private regular file")
	}
	descriptor, err := stripenbd.ReadDescriptorForGarbageCollection(descriptorPath)
	if err != nil {
		return nil, fmt.Errorf("validate striped root descriptor: %w", err)
	}
	paths := make([]string, 0, len(descriptor.Shards))
	seen := make(map[string]struct{}, len(descriptor.Shards))
	for _, shard := range descriptor.Shards {
		if _, duplicate := seen[shard.Path]; duplicate {
			return nil, errors.New("striped root descriptor repeats a shard path")
		}
		seen[shard.Path] = struct{}{}
		paths = append(paths, shard.Path)
	}
	return paths, nil
}

// removeRunOverlayShardDirectories removes only run-private striped overlay
// directories named by the selected run's descriptor. Base image shards do
// not use the .macemu-overlay-* directory namespace and are never candidates.
func removeRunOverlayShardDirectories(paths []string) error {
	directories := make(map[string]map[string]struct{})
	for _, path := range paths {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path {
			return errors.New("overlay shard path is not absolute and clean")
		}
		parent := filepath.Dir(path)
		if !isPrivateOverlayDirectory(filepath.Base(parent)) || !isOverlayShardFile(filepath.Base(path)) {
			continue
		}
		if directories[parent] == nil {
			directories[parent] = make(map[string]struct{})
		}
		directories[parent][filepath.Base(path)] = struct{}{}
	}

	parents := make([]string, 0, len(directories))
	for parent := range directories {
		parents = append(parents, parent)
	}
	sort.Strings(parents)
	for _, parent := range parents {
		parentInfo, err := os.Lstat(parent)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("inspect overlay directory %q: %w", parent, err)
		}
		if parentInfo.Mode()&os.ModeSymlink != 0 || !parentInfo.IsDir() || parentInfo.Mode().Perm() != 0o700 {
			return fmt.Errorf("overlay directory %q is not a private real directory", parent)
		}
		storeRoot := filepath.Dir(parent)
		if err := rejectSymlinkPathComponents(storeRoot); err != nil {
			return fmt.Errorf("validate overlay store root %q: %w", storeRoot, err)
		}
		storeInfo, err := os.Lstat(storeRoot)
		if err != nil {
			return fmt.Errorf("inspect overlay store root %q: %w", storeRoot, err)
		}
		if storeInfo.Mode()&os.ModeSymlink != 0 || !storeInfo.IsDir() || storeInfo.Mode().Perm() != 0o700 {
			return fmt.Errorf("overlay store root %q is not a private real directory", storeRoot)
		}
		opened, err := os.OpenRoot(parent)
		if err != nil {
			return fmt.Errorf("open overlay directory %q: %w", parent, err)
		}
		openedInfo, statErr := opened.Stat(".")
		if statErr != nil || !os.SameFile(parentInfo, openedInfo) {
			_ = opened.Close()
			if statErr != nil {
				return fmt.Errorf("inspect overlay directory %q after opening: %w", parent, statErr)
			}
			return fmt.Errorf("overlay directory %q changed while opening", parent)
		}
		directory, err := opened.Open(".")
		if err != nil {
			_ = opened.Close()
			return fmt.Errorf("read overlay directory %q: %w", parent, err)
		}
		entries, readErr := directory.ReadDir(-1)
		closeDirErr := directory.Close()
		if readErr != nil || closeDirErr != nil {
			_ = opened.Close()
			var failures []error
			if readErr != nil {
				failures = append(failures, fmt.Errorf("read overlay directory %q: %w", parent, readErr))
			}
			if closeDirErr != nil {
				failures = append(failures, fmt.Errorf("close overlay directory %q: %w", parent, closeDirErr))
			}
			return errors.Join(failures...)
		}
		for _, entry := range entries {
			if _, listed := directories[parent][entry.Name()]; !listed || entry.IsDir() {
				_ = opened.Close()
				return fmt.Errorf("overlay directory %q contains an unlisted entry", parent)
			}
			before, err := opened.Lstat(entry.Name())
			if err != nil {
				_ = opened.Close()
				return fmt.Errorf("inspect overlay shard %q: %w", filepath.Join(parent, entry.Name()), err)
			}
			if before.Mode()&os.ModeSymlink != 0 || !before.Mode().IsRegular() || before.Mode().Perm()&0o077 != 0 {
				_ = opened.Close()
				return fmt.Errorf("overlay shard %q is not a private regular file", filepath.Join(parent, entry.Name()))
			}
		}
		// Missing listed shards are allowed so a GC interrupted between
		// unlinking shards can be retried safely.
		for _, entry := range entries {
			if err := opened.Remove(entry.Name()); err != nil {
				_ = opened.Close()
				return fmt.Errorf("remove overlay shard %q: %w", filepath.Join(parent, entry.Name()), err)
			}
		}
		if err := opened.Close(); err != nil {
			return fmt.Errorf("close overlay directory %q: %w", parent, err)
		}
		if err := os.Remove(parent); err != nil {
			return fmt.Errorf("remove empty overlay directory %q: %w", parent, err)
		}
		if err := syncDirectory(filepath.Dir(parent)); err != nil {
			return fmt.Errorf("sync overlay parent after removing %q: %w", parent, err)
		}
	}
	return nil
}

func rejectSymlinkPathComponents(path string) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return errors.New("path must be absolute and clean")
	}
	current := string(os.PathSeparator)
	remainder := strings.TrimPrefix(path, current)
	for _, component := range strings.Split(remainder, current) {
		if component == "" {
			continue
		}
		current = filepath.Join(current, component)
		info, err := os.Lstat(current)
		if err != nil {
			return fmt.Errorf("inspect path component %q: %w", current, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("path component %q is a symlink", current)
		}
	}
	return nil
}

func isPrivateOverlayDirectory(name string) bool {
	const prefix = ".macemu-overlay-"
	if !strings.HasPrefix(name, prefix) || len(name) == len(prefix) {
		return false
	}
	for _, char := range name[len(prefix):] {
		if (char < 'a' || char > 'z') && (char < 'A' || char > 'Z') && (char < '0' || char > '9') {
			return false
		}
	}
	return true
}

func isOverlayShardFile(name string) bool {
	const prefix, suffix = "macemu-disk-", ".shard"
	if !strings.HasPrefix(name, prefix) || !strings.HasSuffix(name, suffix) {
		return false
	}
	index := name[len(prefix) : len(name)-len(suffix)]
	if len(index) != 2 || index[0] < '0' || index[0] > '9' || index[1] < '0' || index[1] > '9' {
		return false
	}
	return true
}
