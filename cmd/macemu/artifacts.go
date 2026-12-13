package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/zxcv859500/macemu/internal/artifactsexport"
	"github.com/zxcv859500/macemu/internal/supervisor"
)

type artifactsCLIArgs struct {
	runID  string
	output string
}

func runArtifactsCLI(args []string, stdout io.Writer) int {
	response := cliResponse{SchemaVersion: cliSchemaVersion, Operation: "artifacts_export", OperationStatus: "failed"}
	parsed, err := parseArtifactsCLIArgs(args)
	if err != nil {
		response.Error = err.Error()
		return encodeResponse(stdout, response, 2)
	}
	response.RunID = parsed.runID
	configPath, err := configPathForRun(parsed.runID, os.Getenv("MACEMU_RUN_ROOT"))
	if err != nil {
		response.Error = err.Error()
		response.ErrorCode = runLookupErrorCode(err)
		return encodeResponse(stdout, response, 3)
	}
	runDir := filepath.Dir(configPath)
	config, err := supervisor.ReadDaemonConfig(configPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			response.ErrorCode = "RUN_CONFIG_MISSING"
			recovered, journalErr := supervisor.ReadJournal(filepath.Join(runDir, "journal"), parsed.runID)
			if journalErr == nil {
				applyRecoveredRun(&response, recovered)
				if recovered.State == supervisor.StateFinished && recovered.Finalization == "complete" && recovered.Result != nil {
					response.ProcessRunning = boolPointer(false)
					return writeArtifactExport(&response, runDir, parsed, stdout)
				}
			}
			response.Error = "RUN_CONFIG_MISSING: daemon config is absent; a finalized journal may still support artifact export"
			return encodeResponse(stdout, response, 3)
		}
		response.Error = fmt.Sprintf("read run configuration: %v", err)
		return encodeResponse(stdout, response, 3)
	}
	if config.RunID != parsed.runID {
		response.Error = "resolved daemon config run_id does not match --run"
		return encodeResponse(stdout, response, 2)
	}
	recovered, err := readRecoveredRun(config)
	if err != nil {
		response.Error = fmt.Sprintf("read run journal: %v", err)
		return encodeResponse(stdout, response, 4)
	}
	applyRecoveredRun(&response, recovered)
	if recovered.State != supervisor.StateFinished || recovered.Finalization != "complete" || recovered.Result == nil {
		response.Error = "artifact export requires a finalized run result"
		return encodeResponse(stdout, response, 3)
	}
	return writeArtifactExport(&response, filepath.Dir(config.QEMU.QMPPath), parsed, stdout)
}

func writeArtifactExport(response *cliResponse, runDir string, parsed artifactsCLIArgs, stdout io.Writer) int {
	result, err := artifactsexport.Write(runDir, parsed.runID, parsed.output)
	if err != nil {
		response.ErrorCode = "ARTIFACT_EXPORT_FAILED"
		response.Error = err.Error()
		return encodeResponse(stdout, *response, 4)
	}
	response.OperationStatus = "succeeded"
	response.Error = ""
	response.ErrorCode = ""
	response.ArtifactExport = &result
	return encodeResponse(stdout, *response, 0)
}

func parseArtifactsCLIArgs(args []string) (artifactsCLIArgs, error) {
	parsed := artifactsCLIArgs{}
	if len(args) < 2 || args[0] != "artifacts" || args[1] != "export" {
		return parsed, errors.New("usage: macemu artifacts export --run RUN_ID --output ARCHIVE.tar --json")
	}
	jsonRequested := false
	for index := 2; index < len(args); index++ {
		switch args[index] {
		case "--run":
			if parsed.runID != "" || index+1 >= len(args) {
				return parsed, errors.New("--run must be provided exactly once with a run ID")
			}
			index++
			parsed.runID = args[index]
		case "--output":
			if parsed.output != "" || index+1 >= len(args) {
				return parsed, errors.New("--output must be provided exactly once with a path")
			}
			index++
			parsed.output = args[index]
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
	if !validRunID(parsed.runID) {
		return parsed, errors.New("--run must be a path-safe run ID")
	}
	if parsed.output == "" {
		return parsed, errors.New("--output is required")
	}
	return parsed, nil
}
