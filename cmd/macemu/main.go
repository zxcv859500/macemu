package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/zxcv859500/macemu/internal/supervisor"
)

const cliSchemaVersion = 1

type cliResponse struct {
	SchemaVersion   int                        `json:"schema_version"`
	Operation       string                     `json:"operation"`
	OperationStatus string                     `json:"operation_status"`
	RunID           string                     `json:"run_id,omitempty"`
	ProcessRunning  *bool                      `json:"process_running,omitempty"`
	QEMUStatus      *supervisor.Status         `json:"qemu_status,omitempty"`
	StopResult      *supervisor.StopResult     `json:"stop_result,omitempty"`
	RunState        *supervisor.LifecycleState `json:"run_state,omitempty"`
	RunOutcome      *supervisor.RunOutcome     `json:"run_outcome,omitempty"`
	Finalization    string                     `json:"finalization,omitempty"`
	Result          *supervisor.FinalRunResult `json:"result,omitempty"`
	Error           string                     `json:"error,omitempty"`
}

type controlArgs struct {
	operation string
	config    string
}

func main() {
	os.Exit(mainWithSignals())
}

func mainWithSignals() int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return run(ctx, os.Args[1:], os.Stdout)
}

// run emits exactly one versioned JSON object to stdout for every invocation.
func run(ctx context.Context, args []string, stdout io.Writer) int {
	parsed, err := parseArgs(args)
	response := cliResponse{SchemaVersion: cliSchemaVersion, OperationStatus: "failed"}
	if parsed.operation != "" {
		response.Operation = parsed.operation
	}
	if err != nil {
		response.Error = err.Error()
		return encodeResponse(stdout, response, 2)
	}

	config, err := supervisor.ReadDaemonConfig(parsed.config)
	if err != nil {
		response.Error = err.Error()
		return encodeResponse(stdout, response, 2)
	}
	response.Operation = parsed.operation
	response.RunID = config.RunID

	control, controlErr := supervisor.Control(ctx, config.ControlSocketPath, supervisor.ControlRequest{
		Version: supervisor.ControlProtocolVersion, RunID: config.RunID, Operation: parsed.operation,
	})
	if controlErr != nil {
		if recovered, journalErr := readRecoveredRun(config); journalErr == nil &&
			recovered.State == supervisor.StateFinished && recovered.Finalization == "complete" &&
			(parsed.operation == "status" || parsed.operation == "stop") {
			response.OperationStatus = "succeeded"
			response.ProcessRunning = boolPointer(false)
			applyRecoveredRun(&response, recovered)
			return encodeResponse(stdout, response, 0)
		}
		response.Error = controlErr.Error()
		return encodeResponse(stdout, response, operationErrorCode(ctx, controlErr))
	}
	response.OperationStatus = control.OperationStatus
	response.ProcessRunning = boolPointer(control.ProcessRunning)
	response.QEMUStatus = control.QEMUStatus
	response.StopResult = control.StopResult
	if control.OperationStatus != "succeeded" {
		response.Error = control.Error
		if recovered, journalErr := readRecoveredRun(config); journalErr == nil {
			applyRecoveredRun(&response, recovered)
		}
		return encodeResponse(stdout, response, 4)
	}

	recovered, err := readRecoveredRun(config)
	if err != nil {
		response.OperationStatus = "failed"
		response.Error = fmt.Sprintf("read run journal: %v", err)
		return encodeResponse(stdout, response, 4)
	}
	if parsed.operation == "stop" && (recovered.State != supervisor.StateFinished || recovered.Finalization != "complete") {
		response.OperationStatus = "failed"
		response.Error = "supervisor reported stop success without a complete final run journal"
		applyRecoveredRun(&response, recovered)
		return encodeResponse(stdout, response, 4)
	}
	applyRecoveredRun(&response, recovered)
	return encodeResponse(stdout, response, 0)
}

func parseArgs(args []string) (controlArgs, error) {
	parsed := controlArgs{}
	if len(args) < 2 || args[0] != "vm" {
		return parsed, errors.New("usage: macemu vm {status|resume|stop} --config /private/run/daemon.json --json")
	}
	parsed.operation = args[1]
	switch parsed.operation {
	case "status", "resume", "stop":
	default:
		return parsed, fmt.Errorf("unsupported VM operation %q", parsed.operation)
	}
	jsonRequested := false
	for i := 2; i < len(args); i++ {
		switch args[i] {
		case "--config":
			if parsed.config != "" || i+1 >= len(args) {
				return parsed, errors.New("--config must be provided exactly once with a path")
			}
			i++
			parsed.config = args[i]
		case "--json":
			if jsonRequested {
				return parsed, errors.New("--json may be provided only once")
			}
			jsonRequested = true
		default:
			return parsed, fmt.Errorf("unsupported argument %q", args[i])
		}
	}
	if !jsonRequested {
		return parsed, errors.New("--json is required")
	}
	if parsed.config == "" || !filepath.IsAbs(parsed.config) {
		return parsed, errors.New("--config must name an absolute private daemon config path")
	}
	return parsed, nil
}

func readRecoveredRun(config supervisor.DaemonConfig) (supervisor.RecoveredRun, error) {
	journalRoot := filepath.Join(filepath.Dir(config.QEMU.QMPPath), "journal")
	return supervisor.ReadJournal(journalRoot, config.RunID)
}

func applyRecoveredRun(response *cliResponse, recovered supervisor.RecoveredRun) {
	response.RunID = recovered.RunID
	response.RunState = lifecycleStatePointer(recovered.State)
	if recovered.Outcome != "" {
		response.RunOutcome = runOutcomePointer(recovered.Outcome)
	}
	response.Finalization = recovered.Finalization
	response.Result = recovered.Result
}

func encodeResponse(stdout io.Writer, response cliResponse, exitCode int) int {
	if err := json.NewEncoder(stdout).Encode(response); err != nil {
		return 4
	}
	return exitCode
}

func operationErrorCode(ctx context.Context, err error) int {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return 6
	}
	if errors.Is(err, context.Canceled) || errors.Is(ctx.Err(), context.Canceled) {
		return 7
	}
	return 4
}

func boolPointer(value bool) *bool { return &value }

func lifecycleStatePointer(value supervisor.LifecycleState) *supervisor.LifecycleState {
	return &value
}

func runOutcomePointer(value supervisor.RunOutcome) *supervisor.RunOutcome { return &value }
