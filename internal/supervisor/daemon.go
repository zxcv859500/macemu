package supervisor

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const daemonShutdownMargin = 10 * time.Second

// RunDaemon owns one QEMU process for the lifetime of a standalone supervisor.
// Context cancellation initiates bounded shutdown. Returning successfully only
// means that the owned QEMU process exited; it does not mean that a guest booted.
func RunDaemon(ctx context.Context, configPath string) (retErr error) {
	if ctx == nil {
		return errors.New("supervisor daemon: nil context")
	}
	config, err := ReadDaemonConfig(configPath)
	if err != nil {
		return err
	}
	journalRoot := filepath.Join(filepath.Dir(config.QEMU.QMPPath), "journal")
	journal, err := NewJournal(journalRoot, config.RunID)
	if err != nil {
		return fmt.Errorf("supervisor daemon: create lifecycle journal: %w", err)
	}
	defer func() {
		if err := journal.Close(); err != nil {
			retErr = errors.Join(retErr, fmt.Errorf("supervisor daemon: close lifecycle journal: %w", err))
		}
	}()
	if err := journal.Transition(StatePreflight, "private daemon configuration and bounded QEMU phase settings validated"); err != nil {
		return fmt.Errorf("supervisor daemon: journal preflight: %w", err)
	}
	if err := journal.Transition(StatePreparing, "establishing QEMU process and capture resources"); err != nil {
		return fmt.Errorf("supervisor daemon: journal preparation: %w", err)
	}
	process, err := Start(ctx, config.QEMU)
	if err != nil {
		startErr := fmt.Errorf("supervisor daemon: start QEMU: %w", err)
		if ctx.Err() != nil {
			startErr = errors.Join(startErr, ctx.Err())
		}
		outcome := OutcomeInfrastructureError
		switch ctx.Err() {
		case context.Canceled:
			outcome = OutcomeCancelled
		case context.DeadlineExceeded:
			outcome = OutcomeTimedOut
		}
		journalErr := finishDaemonJournal(journal, outcome, startErr.Error())
		return errors.Join(startErr, journalErr)
	}
	if err := journal.Transition(StateBooting, "owned QEMU process and QMP control channel established"); err != nil {
		result := process.Stop(context.Background())
		if !result.ProcessExited {
			<-process.done
			result = process.Stop(context.Background())
		}
		return errors.Join(fmt.Errorf("supervisor daemon: journal booting: %w", err), stopResultError(result))
	}
	journalFinished := make(chan struct{})
	var stopMu sync.Mutex
	stopHandler := func() (StopResult, error) {
		stopMu.Lock()
		defer stopMu.Unlock()
		if journal.State() == StateFinished {
			return process.Stop(context.Background()), nil
		}
		if journal.State() != StateStopping {
			if err := journal.Transition(StateStopping, "control stop requested"); err != nil {
				return StopResult{}, fmt.Errorf("journal STOPPING: %w", err)
			}
		}
		result := process.Stop(context.Background())
		if !result.ProcessExited {
			return result, errors.New("owned QEMU process exit was not confirmed")
		}
		reason := describeStop("control stop requested", result)
		if err := journal.Finish(OutcomeCancelled, reason); err != nil {
			return result, fmt.Errorf("finalize stopped run journal: %w", err)
		}
		close(journalFinished)
		return result, nil
	}
	server, err := NewControlServerWithStopHandler(ctx, config.RunID, config.ControlSocketPath, process, stopHandler)
	if err != nil {
		result := process.Stop(context.Background())
		if !result.ProcessExited {
			fmt.Fprintf(os.Stderr, "supervisor daemon: control server creation failed and QEMU exit is unconfirmed; retaining process ownership: %s\n", result.Reason)
			<-process.done
			result = process.Stop(context.Background())
		}
		startErr := fmt.Errorf("supervisor daemon: create control server: %w", err)
		journalErr := finishDaemonJournal(journal, OutcomeInfrastructureError, describeStop(startErr.Error(), result))
		return errors.Join(startErr, stopResultError(result), journalErr)
	}

	select {
	case <-ctx.Done():
	case <-server.Done():
	case <-journalFinished:
		select {
		case <-ctx.Done():
		case <-server.Done():
		}
	}

	outcome := OutcomeCancelled
	terminationReason := "supervisor cancellation requested"
	if ctx.Err() == nil {
		outcome = OutcomeInfrastructureError
		terminationReason = "control server ended unexpectedly"
	}
	stopMu.Lock()
	if journal.State() != StateStopping && journal.State() != StateFinished {
		if err := journal.Transition(StateStopping, terminationReason); err != nil {
			fmt.Fprintf(os.Stderr, "supervisor daemon: could not journal STOPPING; continuing bounded cleanup: %v\n", err)
			outcome = OutcomeInfrastructureError
		}
	}
	stopMu.Unlock()

	shutdownCtx, cancel := context.WithTimeout(context.Background(), qemuStopBound(config.QEMU))
	defer cancel()
	shutdownErr := server.Close(shutdownCtx)
	if shutdownErr != nil {
		fmt.Fprintf(os.Stderr, "supervisor daemon: shutdown cleanup is unconfirmed; retaining process ownership: %v\n", shutdownErr)
		<-server.Done()
		if !process.exited() {
			<-process.done
		}
	}
	result := process.Stop(context.Background())
	if !result.ProcessExited {
		<-process.done
		result = process.Stop(context.Background())
	}
	stopMu.Lock()
	finishedByControlStop := journal.State() == StateFinished
	if !finishedByControlStop {
		if shutdownErr != nil || !result.ProcessExited {
			outcome = OutcomeInfrastructureError
		}
		if shutdownErr != nil {
			terminationReason = describeStop("shutdown failed: "+shutdownErr.Error(), result)
		} else {
			terminationReason = describeStop(terminationReason, result)
		}
		if err := journal.Finish(outcome, terminationReason); err != nil {
			stopMu.Unlock()
			return errors.Join(fmt.Errorf("supervisor daemon: finalize lifecycle journal: %w", err), shutdownErr, stopResultError(result))
		}
	}
	stopMu.Unlock()
	if finishedByControlStop {
		if shutdownErr != nil {
			return fmt.Errorf("supervisor daemon: shutdown: %w", shutdownErr)
		}
		if !result.ProcessExited {
			return fmt.Errorf("supervisor daemon: owned process exit is unconfirmed: %s", result.Reason)
		}
		return nil
	}
	if shutdownErr != nil {
		return fmt.Errorf("supervisor daemon: shutdown: %w", shutdownErr)
	}
	if !result.ProcessExited {
		return fmt.Errorf("supervisor daemon: owned process exit is unconfirmed: %s", result.Reason)
	}
	return nil
}

func finishDaemonJournal(journal *Journal, outcome RunOutcome, reason string) error {
	if err := journal.Transition(StateStopping, reason); err != nil {
		return fmt.Errorf("journal STOPPING: %w", err)
	}
	if err := journal.Finish(outcome, reason); err != nil {
		return fmt.Errorf("journal final result: %w", err)
	}
	return nil
}

func describeStop(reason string, result StopResult) string {
	return fmt.Sprintf("%s; stop method=%s forced=%t process_exited=%t guest_shutdown=%t",
		reason, result.Method, result.Forced, result.ProcessExited, result.GuestShutdown)
}

func stopResultError(result StopResult) error {
	if result.ProcessExited {
		return nil
	}
	return fmt.Errorf("supervisor daemon: QEMU exit is unconfirmed: %s", result.Reason)
}

func qemuStopBound(config Config) time.Duration {
	config = defaults(config)
	return 3*config.CommandTimeout + config.GracefulStopTimeout + config.QMPQuitTimeout +
		config.TERMTimeout + config.KILLTimeout + daemonShutdownMargin
}
