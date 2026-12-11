package supervisor

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"
)

const daemonShutdownMargin = 10 * time.Second

// RunDaemon owns one QEMU process for the lifetime of a standalone supervisor.
// Context cancellation initiates bounded shutdown. Returning successfully only
// means that the owned QEMU process exited; it does not mean that a guest booted.
func RunDaemon(ctx context.Context, configPath string) error {
	if ctx == nil {
		return errors.New("supervisor daemon: nil context")
	}
	config, err := ReadDaemonConfig(configPath)
	if err != nil {
		return err
	}
	process, err := Start(ctx, config.QEMU)
	if err != nil {
		return fmt.Errorf("supervisor daemon: start QEMU: %w", err)
	}
	server, err := NewControlServer(ctx, config.RunID, config.ControlSocketPath, process)
	if err != nil {
		result := process.Stop(context.Background())
		if !result.ProcessExited {
			fmt.Fprintf(os.Stderr, "supervisor daemon: control server creation failed and QEMU exit is unconfirmed; retaining process ownership: %s\n", result.Reason)
			<-process.done
			_ = process.Stop(context.Background())
		}
		return fmt.Errorf("supervisor daemon: create control server: %w", err)
	}

	select {
	case <-ctx.Done():
	case <-server.Done():
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), qemuStopBound(config.QEMU))
	defer cancel()
	if err := server.Close(shutdownCtx); err != nil {
		fmt.Fprintf(os.Stderr, "supervisor daemon: shutdown cleanup is unconfirmed; retaining process ownership: %v\n", err)
		<-server.Done()
		if !process.exited() {
			<-process.done
		}
		_ = process.Stop(context.Background())
		return fmt.Errorf("supervisor daemon: shutdown: %w", err)
	}
	return nil
}

func qemuStopBound(config Config) time.Duration {
	config = defaults(config)
	return 3*config.CommandTimeout + config.GracefulStopTimeout + config.QMPQuitTimeout +
		config.TERMTimeout + config.KILLTimeout + daemonShutdownMargin
}
