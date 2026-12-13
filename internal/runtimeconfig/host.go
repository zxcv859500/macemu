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
	return ValidateHostResources(config.Resources, limits)
}

// ValidateResources checks a request against the V1 resource policy without
// needing the rest of a runtime document.
func ValidateResources(resources Resources) error {
	if resources.VCPUs < 1 || resources.VCPUs > maxVCPUs {
		return fmt.Errorf("runtime config: vcpus must be between 1 and %d", maxVCPUs)
	}
	if resources.GuestMemoryMiB < 1 || resources.GuestMemoryMiB > maxGuestMemoryMiB {
		return fmt.Errorf("runtime config: guest_memory_mib must be between 1 and %d", maxGuestMemoryMiB)
	}
	return nil
}

// RequiredHostMemoryBytes returns guest RAM plus the SPEC's required 4 GiB host headroom.
func RequiredHostMemoryBytes(resources Resources) (uint64, error) {
	if err := ValidateResources(resources); err != nil {
		return 0, err
	}
	return requiredHostMemoryBytes(resources)
}

// ValidateHostResources checks requested guest resources against measured host
// capacity and keeps the SPEC's 4 GiB runtime headroom available.
func ValidateHostResources(resources Resources, limits HostLimits) error {
	if err := ValidateResources(resources); err != nil {
		return err
	}
	if limits.EffectiveVCPUs < 1 || limits.AvailableMemoryBytes == 0 || limits.Source == "" {
		return errors.New("runtime config: host resource limits are incomplete")
	}
	if resources.VCPUs > limits.EffectiveVCPUs {
		return fmt.Errorf("runtime config: requested %d vCPUs exceed effective host quota %d", resources.VCPUs, limits.EffectiveVCPUs)
	}
	required, err := requiredHostMemoryBytes(resources)
	if err != nil {
		return err
	}
	if limits.AvailableMemoryBytes < required {
		shortfall := required - limits.AvailableMemoryBytes
		unit := "bytes"
		if shortfall == 1 {
			unit = "byte"
		}
		return fmt.Errorf(
			"runtime config: guest memory and 4 GiB runtime headroom need %d bytes; host has %d bytes available, short by %d %s",
			required,
			limits.AvailableMemoryBytes,
			shortfall,
			unit,
		)
	}
	return nil
}

func requiredHostMemoryBytes(resources Resources) (uint64, error) {
	if uint64(resources.GuestMemoryMiB) > math.MaxUint64/(1024*1024) {
		return 0, errors.New("runtime config: guest memory conversion overflows")
	}
	requested := uint64(resources.GuestMemoryMiB) * 1024 * 1024
	if math.MaxUint64-requested < minimumRuntimeHeadroomBytes {
		return 0, errors.New("runtime config: guest memory plus runtime headroom overflows")
	}
	return requested + minimumRuntimeHeadroomBytes, nil
}
