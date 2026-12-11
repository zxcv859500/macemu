package runtimeconfig

import (
	"errors"
	"fmt"
	"math"
)

const minimumRuntimeHeadroomBytes = uint64(4 * 1024 * 1024 * 1024)

// HostLimits reports host-visible capacity available to this runner, not total
// hardware installed in the machine.
type HostLimits struct {
	EffectiveVCPUs       int
	AvailableMemoryBytes uint64
	Source               string
}

// ReadHostLimits queries the platform's effective CPU and available-memory
// limits. Unsupported or unmeasurable limits fail closed.
func ReadHostLimits() (HostLimits, error) {
	return readHostLimits()
}

// ValidateHost checks requested guest resources against measured host capacity
// and keeps the SPEC's initial 4 GiB runtime headroom available.
func (config Runtime) ValidateHost(limits HostLimits) error {
	if err := config.Validate(); err != nil {
		return err
	}
	if limits.EffectiveVCPUs < 1 || limits.AvailableMemoryBytes == 0 || limits.Source == "" {
		return errors.New("runtime config: host resource limits are incomplete")
	}
	if config.Resources.VCPUs > limits.EffectiveVCPUs {
		return fmt.Errorf("runtime config: requested %d vCPUs exceed effective host quota %d", config.Resources.VCPUs, limits.EffectiveVCPUs)
	}
	if uint64(config.Resources.GuestMemoryMiB) > math.MaxUint64/(1024*1024) {
		return errors.New("runtime config: guest memory conversion overflows")
	}
	requested := uint64(config.Resources.GuestMemoryMiB) * 1024 * 1024
	if math.MaxUint64-requested < minimumRuntimeHeadroomBytes {
		return errors.New("runtime config: guest memory plus runtime headroom overflows")
	}
	required := requested + minimumRuntimeHeadroomBytes
	if limits.AvailableMemoryBytes < required {
		return fmt.Errorf("runtime config: guest memory and 4 GiB runtime headroom need %d bytes, host currently has %d bytes available", required, limits.AvailableMemoryBytes)
	}
	return nil
}
