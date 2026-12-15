//go:build !linux && !darwin

package restoreorchestrator

import (
	"context"
	"errors"
)

func runRestoreProcess(_ context.Context, _ string, _ []string, _ uint64, _ *os.File, _ *os.File) error {
	return errors.New("restore orchestrator: process-group containment is unsupported on this platform")
}
