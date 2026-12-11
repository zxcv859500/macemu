package vmapple

import (
	"errors"
	"fmt"
	"strings"

	"github.com/zxcv859500/macemu/internal/imagemanifest"
)

// BindMachineECID inserts the manifest ECID as the vmapple machine UUID. A
// caller-provided UUID is accepted only when it exactly matches the tuple.
func BindMachineECID(args []string, ecidDecimal string) ([]string, error) {
	if err := imagemanifest.ValidateECID(ecidDecimal); err != nil {
		return nil, fmt.Errorf("vmapple machine: invalid manifest ECID: %w", err)
	}
	result := append([]string(nil), args...)
	machineIndex := -1
	machineOption := ""
	machineValue := ""
	for i := 0; i < len(result); i++ {
		arg := result[i]
		if arg == "-machine" || arg == "-M" {
			if i+1 >= len(result) {
				return nil, fmt.Errorf("vmapple machine: %s requires a value", arg)
			}
			if machineIndex >= 0 {
				return nil, errors.New("vmapple machine: exactly one machine option is required")
			}
			machineIndex, machineOption, machineValue = i+1, arg, result[i+1]
			i++
			continue
		}
		if value, ok := strings.CutPrefix(arg, "-machine="); ok {
			if machineIndex >= 0 {
				return nil, errors.New("vmapple machine: exactly one machine option is required")
			}
			machineIndex, machineOption, machineValue = i, "-machine=", value
			continue
		}
		if value, ok := strings.CutPrefix(arg, "-M="); ok {
			if machineIndex >= 0 {
				return nil, errors.New("vmapple machine: exactly one machine option is required")
			}
			machineIndex, machineOption, machineValue = i, "-M=", value
		}
	}
	if machineIndex < 0 {
		return nil, errors.New("vmapple machine: exactly one machine option is required")
	}
	bound, err := bindMachineValue(machineValue, ecidDecimal)
	if err != nil {
		return nil, err
	}
	switch machineOption {
	case "-machine=", "-M=":
		result[machineIndex] = machineOption + bound
	default:
		result[machineIndex] = bound
	}
	return result, nil
}

func bindMachineValue(machineValue, ecidDecimal string) (string, error) {
	parts := strings.Split(machineValue, ",")
	if parts[0] != "vmapple" {
		return "", fmt.Errorf("vmapple machine: expected machine type vmapple, got %q", parts[0])
	}
	uuidCount := 0
	for _, option := range parts[1:] {
		key, value, ok := strings.Cut(option, "=")
		if key != "uuid" {
			continue
		}
		if !ok {
			return "", errors.New("vmapple machine: uuid property requires a value")
		}
		uuidCount++
		if uuidCount > 1 {
			return "", errors.New("vmapple machine: duplicate uuid property")
		}
		if value != ecidDecimal {
			return "", fmt.Errorf("vmapple machine: configured uuid %q does not match image ECID %q", value, ecidDecimal)
		}
	}
	if uuidCount == 0 {
		parts = append(parts, "uuid="+ecidDecimal)
	}
	return strings.Join(parts, ","), nil
}
