// macemu-guest-runner is the pinned Darwin/arm64 helper copied into a private
// run directory and invoked by the host over authenticated SSH.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/zxcv859500/macemu/internal/guestprotocol"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) == 2 && args[0] == "--handshake" {
		if err := guestprotocol.Handshake(os.Stdout, args[1]); err != nil {
			fmt.Fprintln(os.Stderr, "guest runner handshake failed")
			return 2
		}
		return 0
	}
	if len(args) != 2 || args[0] != "--run" || args[1] == "" {
		fmt.Fprintln(os.Stderr, "usage: macemu-guest-runner --handshake NONCE | --run JOB_ROOT")
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := guestprotocol.Serve(ctx, args[1], os.Stdin, os.Stdout); err != nil {
		if !errors.Is(err, context.Canceled) {
			fmt.Fprintln(os.Stderr, "guest runner protocol failed")
		}
		return 4
	}
	return 0
}
