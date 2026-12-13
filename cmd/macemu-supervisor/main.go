package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/zxcv859500/macemu/internal/supervisor"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "macemu-supervisor: %v\n", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	if len(args) != 2 || args[0] != "--config" {
		return errors.New("usage: macemu-supervisor --config /absolute/private/run/daemon.json")
	}
	if err := supervisor.EnableChildSubreaper(); err != nil {
		return fmt.Errorf("enable process recovery: %w", err)
	}
	return supervisor.RunDaemon(ctx, args[1])
}
