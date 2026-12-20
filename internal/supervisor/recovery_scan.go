package supervisor

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// RecoverEACSRunForResume safely finalizes one explicitly selected retained
// EACS run before a caller validates it as a resume source. It holds the
// run-root lock and recovers only after verifying recorded QEMU identity.
func RecoverEACSRunForResume(ctx context.Context, root, runID string) (recovered RecoveredRun, retErr error) {
	if ctx == nil || !filepath.IsAbs(root) || filepath.Clean(root) != root || !validRunID(runID) {
		return RecoveredRun{}, errors.New("supervisor recovery: invalid retained EACS recovery inputs")
	}
	lock, err := acquireActiveRunRootLock(root)
	if err != nil {
		return RecoveredRun{}, fmt.Errorf("supervisor recovery: lock retained EACS run root: %w", err)
	}
	defer func() { retErr = errors.Join(retErr, lock.Close()) }()

	runDir := filepath.Join(root, runID)
	if err := requirePrivateDirectory(runDir); err != nil {
		return RecoveredRun{}, fmt.Errorf("supervisor recovery: retained EACS run directory: %w", err)
	}
	config, err := ReadRetainedEACSConfig(filepath.Join(runDir, "daemon.json"))
	if err != nil {
		return RecoveredRun{}, fmt.Errorf("supervisor recovery: read retained EACS config: %w", err)
	}
	if config.RunID != runID || filepath.Dir(config.QEMU.QMPPath) != runDir || config.VMappleDisks == nil ||
		!config.VMappleDisks.Qualification || !config.VMappleDisks.RetainForEACS {
		return RecoveredRun{}, errors.New("supervisor recovery: selected run is not a retained EACS qualification run")
	}
	snapshot, err := ReadJournal(filepath.Join(runDir, "journal"), runID)
	if err != nil {
		return RecoveredRun{}, fmt.Errorf("supervisor recovery: read retained EACS journal: %w", err)
	}
	if snapshot.Finalization == "complete" {
		return snapshot, nil
	}
	if snapshot.Finalization != "in_progress" && snapshot.Finalization != "uncommitted_result" {
		return RecoveredRun{}, fmt.Errorf("supervisor recovery: retained EACS finalization is %q", snapshot.Finalization)
	}
	recovered, err = recoverExistingRun(ctx, config)
	if err != nil {
		return RecoveredRun{}, fmt.Errorf("supervisor recovery: finalize selected retained EACS run: %w", err)
	}
	return recovered, nil
}

type startupRunRecovery struct {
	run          RecoveredRun
	wasFinalized bool
}

// recoverRunRoot finalizes unfinished runs beneath one configured run root
// before a new VM is admitted. The caller must hold the active run-root lock.
func recoverRunRoot(ctx context.Context, root, currentRunID string) (*startupRunRecovery, error) {
	if ctx == nil || !filepath.IsAbs(root) || filepath.Clean(root) != root || !validRunID(currentRunID) {
		return nil, errors.New("supervisor recovery: invalid run-root scan inputs")
	}
	if err := requirePrivateDirectory(root); err != nil {
		return nil, fmt.Errorf("supervisor recovery: run root: %w", err)
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, fmt.Errorf("supervisor recovery: list run root: %w", err)
	}
	var current *startupRunRecovery
	for _, entry := range entries {
		if entry.Type()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("supervisor recovery: run root contains a symlink: %s", entry.Name())
		}
		if !entry.IsDir() {
			continue
		}
		runDir := filepath.Join(root, entry.Name())
		if err := requirePrivateDirectory(runDir); err != nil {
			return nil, fmt.Errorf("supervisor recovery: run directory %q: %w", entry.Name(), err)
		}
		journalRoot := filepath.Join(runDir, "journal")
		journalInfo, err := os.Lstat(journalRoot)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("supervisor recovery: inspect journal root %q: %w", entry.Name(), err)
		}
		if !journalInfo.IsDir() || journalInfo.Mode()&os.ModeSymlink != 0 || journalInfo.Mode().Perm()&0o077 != 0 {
			return nil, fmt.Errorf("supervisor recovery: journal root for %q is not a private directory", entry.Name())
		}
		journals, err := os.ReadDir(journalRoot)
		if err != nil {
			return nil, fmt.Errorf("supervisor recovery: list journals for %q: %w", entry.Name(), err)
		}
		for _, journalEntry := range journals {
			if journalEntry.Type()&os.ModeSymlink != 0 || !journalEntry.IsDir() || !validRunID(journalEntry.Name()) {
				return nil, fmt.Errorf("supervisor recovery: invalid journal entry %q under %q", journalEntry.Name(), entry.Name())
			}
			runID := journalEntry.Name()
			if entry.Name() != runID {
				return nil, fmt.Errorf("supervisor recovery: run directory %q contains journal for different ID %q", entry.Name(), runID)
			}
			snapshot, err := ReadJournal(journalRoot, runID)
			if err != nil {
				return nil, fmt.Errorf("supervisor recovery: read run %q journal: %w", runID, err)
			}
			if snapshot.Finalization == "complete" {
				if runID == currentRunID {
					if current != nil {
						return nil, errors.New("supervisor recovery: current run ID appears more than once")
					}
					current = &startupRunRecovery{run: snapshot, wasFinalized: true}
				}
				continue
			}
			if snapshot.Finalization != "in_progress" && snapshot.Finalization != "uncommitted_result" {
				return nil, fmt.Errorf("supervisor recovery: run %q has finalization state %q", runID, snapshot.Finalization)
			}
			configPath := filepath.Join(runDir, "daemon.json")
			priorConfig, err := ReadDaemonConfig(configPath)
			if errors.Is(err, os.ErrNotExist) {
				qmpPath, identityErr := recordedQEMUProcessIdentityQMPPath(runDir)
				if identityErr != nil {
					return nil, fmt.Errorf("supervisor recovery: read process identity for unfinished run %q without daemon config: %w", runID, identityErr)
				}
				// Reconstruct only the inputs bound to the persisted QEMU identity.
				// The absent control-socket path is deliberately left unknown so
				// recovery cannot remove an unrecorded path.
				priorConfig = DaemonConfig{RunID: runID, QEMU: Config{QMPPath: qmpPath}}
			} else if err != nil {
				return nil, fmt.Errorf("supervisor recovery: read config for unfinished run %q: %w", runID, err)
			}
			if priorConfig.RunID != runID || filepath.Dir(priorConfig.QEMU.QMPPath) != runDir {
				return nil, fmt.Errorf("supervisor recovery: run %q config does not bind to its private directory", runID)
			}
			recovered, err := recoverExistingRun(ctx, priorConfig)
			if err != nil {
				return nil, fmt.Errorf("supervisor recovery: recover run %q: %w", runID, err)
			}
			if runID == currentRunID {
				if current != nil {
					return nil, errors.New("supervisor recovery: current run ID appears more than once")
				}
				current = &startupRunRecovery{run: recovered}
			}
		}
	}
	return current, nil
}
