//go:build !linux && !darwin

package supervisor

import (
	"context"
	"errors"
)

func recoverExistingRun(context.Context, DaemonConfig) (RecoveredRun, error) {
	return RecoveredRun{}, errors.New("supervisor recovery: orphan inspection requires Linux /proc")
}
