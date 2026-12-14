package supervisor

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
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
	DryRun  bool                   `json:"dry_run"`
	Runs    []GarbageCollectionRun `json:"runs"`
	Deleted []string               `json:"deleted"`
}

type gcRunState struct {
	id        string
	directory string
	info      os.FileInfo
	encoded   []byte
	status    string
	reason    string
}

// GarbageCollect performs a reference-checked run-root scan. An empty
// deleteRunID is always a dry run. Deletion is limited to one explicitly named,
// finalized run; immutable image and backend stores are never candidates.
func GarbageCollect(runRoot, deleteRunID string) (GarbageCollectionResult, error) {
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
	lock, err := acquireActiveRunRootLock(runRoot)
	if err != nil {
		return result, fmt.Errorf("gc: run root is active or cannot be locked: %w", err)
	}
	defer lock.Close()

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
			config, err := ReadDaemonConfig(filepath.Join(runRoot, configName))
			if err != nil {
				return result, fmt.Errorf("gc: validate run config %q: %w", entry.Name(), err)
			}
			if config.RunID != entry.Name() {
				return result, fmt.Errorf("gc: run directory %q contains config for %q", entry.Name(), config.RunID)
			}
			encoded, err = json.Marshal(config)
			if err != nil {
				return result, fmt.Errorf("gc: encode run config %q: %w", entry.Name(), err)
			}
		} else if !errors.Is(err, fs.ErrNotExist) {
			return result, fmt.Errorf("gc: inspect run config %q: %w", entry.Name(), err)
		}
		state := gcRunState{
			id: entry.Name(), directory: filepath.Join(runRoot, entry.Name()), info: info,
			encoded: encoded, status: "not_finalized", reason: "journal is absent, incomplete, invalid, or not finalized",
		}
		journal, err := ReadJournal(filepath.Join(runRoot, entry.Name(), "journal"), entry.Name())
		if err == nil && journal.State == StateFinished && journal.Finalization == "complete" {
			state.status = "eligible"
			state.reason = "finalized run with no observed reference"
		}
		runs = append(runs, state)
	}

	for index := range runs {
		if runs[index].status != "eligible" {
			continue
		}
		target := filepath.Clean(runs[index].directory)
		for otherIndex := range runs {
			if index == otherIndex {
				continue
			}
			if strings.Contains(string(runs[otherIndex].encoded), target) {
				runs[index].status = "referenced"
				runs[index].reason = "another managed run config contains a path beneath this run"
				break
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
	if runs[selected].status != "eligible" {
		return result, fmt.Errorf("gc: refusing to delete %q: %s", deleteRunID, runs[selected].reason)
	}
	current, err := root.Lstat(deleteRunID)
	if err != nil || current.Mode()&os.ModeSymlink != 0 || !current.IsDir() || current.Mode().Perm()&0o077 != 0 || !os.SameFile(runs[selected].info, current) {
		if err != nil {
			return result, fmt.Errorf("gc: recheck delete target %q: %w", deleteRunID, err)
		}
		return result, fmt.Errorf("gc: delete target %q changed during validation", deleteRunID)
	}
	if err := root.RemoveAll(deleteRunID); err != nil {
		return result, fmt.Errorf("gc: remove finalized run %q: %w", deleteRunID, err)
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
