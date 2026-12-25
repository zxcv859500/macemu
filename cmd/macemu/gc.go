package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/zxcv859500/macemu/internal/supervisor"
)

type garbageCollectionArgs struct {
	runID             string
	delete            bool
	dryRunGiven       bool
	discardFailedEACS bool
	archivePath       string
	compactProfiles   bool
}

func runGarbageCollectionCLI(args []string, stdout io.Writer) int {
	response := cliResponse{SchemaVersion: cliSchemaVersion, Operation: "gc", OperationStatus: "failed"}
	parsed, err := parseGarbageCollectionArgs(args)
	if err != nil {
		response.Error = err.Error()
		return encodeResponse(stdout, response, 2)
	}
	response.RunID = parsed.runID
	root := os.Getenv("MACEMU_RUN_ROOT")
	if err := validateRunRoot(root); err != nil {
		response.Error = err.Error()
		response.ErrorCode = runLookupErrorCode(err)
		return encodeResponse(stdout, response, 3)
	}
	if parsed.compactProfiles {
		compacted, compactErr := supervisor.CompactFinalizedGuestAccessProfiles(root)
		response.AccessProfileCompaction = &compacted
		if compactErr != nil {
			response.ErrorCode = "ACCESS_PROFILE_COMPACTION_FAILED"
			response.Error = compactErr.Error()
			return encodeResponse(stdout, response, 4)
		}
	}
	deleteID := ""
	if parsed.delete {
		deleteID = parsed.runID
	}
	var result supervisor.GarbageCollectionResult
	if parsed.discardFailedEACS {
		if parsed.delete {
			result, err = supervisor.GarbageCollectFailedEACS(root, parsed.runID, parsed.archivePath)
		} else {
			result, err = supervisor.InspectFailedEACSCollection(root)
		}
	} else {
		result, err = supervisor.GarbageCollect(root, deleteID)
	}
	response.GarbageCollection = &result
	if err != nil {
		if rootErr := validateRunRoot(root); rootErr != nil {
			response.ErrorCode = runLookupErrorCode(rootErr)
		} else {
			response.ErrorCode = "GARBAGE_COLLECTION_FAILED"
		}
		response.Error = err.Error()
		return encodeResponse(stdout, response, 4)
	}
	if parsed.runID != "" && !parsed.delete {
		filtered := make([]supervisor.GarbageCollectionRun, 0, 1)
		for _, run := range result.Runs {
			if run.RunID == parsed.runID {
				filtered = append(filtered, run)
			}
		}
		if len(filtered) == 0 {
			response.ErrorCode = "RUN_NOT_MANAGED"
			response.Error = "requested run is not a managed run under MACEMU_RUN_ROOT"
			return encodeResponse(stdout, response, 3)
		}
		result.Runs = filtered
	}
	response.GarbageCollection = &result
	response.OperationStatus = "succeeded"
	return encodeResponse(stdout, response, 0)
}

func parseGarbageCollectionArgs(args []string) (garbageCollectionArgs, error) {
	parsed := garbageCollectionArgs{}
	if len(args) == 0 || args[0] != "gc" {
		return parsed, errors.New("usage: macemu gc [--compact-access-profiles] --json | macemu gc [--dry-run [--discard-failed-eacs]] [--run RUN_ID] [--delete [--discard-failed-eacs --archive PRIVATE_PATH]] --json")
	}
	jsonRequested := false
	for index := 1; index < len(args); index++ {
		switch args[index] {
		case "--compact-access-profiles":
			if parsed.compactProfiles {
				return parsed, errors.New("--compact-access-profiles may be provided only once")
			}
			parsed.compactProfiles = true
		case "--run":
			if parsed.runID != "" || index+1 >= len(args) || args[index+1] == "" {
				return parsed, errors.New("--run must be provided at most once with a run ID")
			}
			index++
			parsed.runID = args[index]
		case "--delete":
			if parsed.delete {
				return parsed, errors.New("--delete may be provided only once")
			}
			parsed.delete = true
		case "--dry-run":
			if parsed.dryRunGiven {
				return parsed, errors.New("--dry-run may be provided only once")
			}
			parsed.dryRunGiven = true
		case "--discard-failed-eacs":
			if parsed.discardFailedEACS {
				return parsed, errors.New("--discard-failed-eacs may be provided only once")
			}
			parsed.discardFailedEACS = true
		case "--archive":
			if parsed.archivePath != "" || index+1 >= len(args) || args[index+1] == "" {
				return parsed, errors.New("--archive must be provided exactly once with a private path")
			}
			index++
			parsed.archivePath = args[index]
		case "--json":
			if jsonRequested {
				return parsed, errors.New("--json may be provided only once")
			}
			jsonRequested = true
		default:
			return parsed, fmt.Errorf("unsupported argument %q", args[index])
		}
	}
	if !jsonRequested {
		return parsed, errors.New("--json is required")
	}
	if parsed.compactProfiles && (parsed.runID != "" || parsed.delete || parsed.dryRunGiven || parsed.discardFailedEACS || parsed.archivePath != "") {
		return parsed, errors.New("--compact-access-profiles must be used alone with --json")
	}
	if parsed.runID != "" && !validRunID(parsed.runID) {
		return parsed, errors.New("--run must be a path-safe run ID")
	}
	if parsed.delete && parsed.runID == "" {
		return parsed, errors.New("--delete requires exactly one --run target")
	}
	if parsed.delete && parsed.dryRunGiven {
		return parsed, errors.New("--delete cannot be combined with --dry-run")
	}
	if parsed.discardFailedEACS {
		inspect := parsed.dryRunGiven && !parsed.delete && parsed.archivePath == ""
		delete := parsed.delete && !parsed.dryRunGiven && parsed.runID != "" && parsed.archivePath != ""
		if !inspect && !delete {
			return parsed, errors.New("--discard-failed-eacs requires either --dry-run or --run, --delete, and --archive")
		}
	}
	if parsed.archivePath != "" && (!parsed.discardFailedEACS || !parsed.delete || !filepath.IsAbs(parsed.archivePath) || filepath.Clean(parsed.archivePath) != parsed.archivePath) {
		return parsed, errors.New("--archive requires --discard-failed-eacs and an absolute clean path")
	}
	return parsed, nil
}
