package supervisor

import (
	"errors"
	"fmt"
	"strings"
)

const (
	NetworkModeDisabled          = "disabled"
	NetworkModeOfflineValidation = "offline-validation"
	managedUserNetworkID         = "macemu-net0"
	minimumUnprivilegedHostPort  = 1024
)

// NetworkConfig selects one supervisor-owned QEMU network policy.
type NetworkConfig struct {
	Mode        string `json:"mode"`
	SSHHostPort int    `json:"ssh_host_port,omitempty"`
}

func validateNetworkConfig(config NetworkConfig) error {
	switch config.Mode {
	case NetworkModeDisabled:
		if config.SSHHostPort != 0 {
			return errors.New("supervisor network: disabled mode does not accept an SSH host port")
		}
	case NetworkModeOfflineValidation:
		if config.SSHHostPort < minimumUnprivilegedHostPort || config.SSHHostPort > 65535 {
			return fmt.Errorf("supervisor network: offline-validation requires an SSH host port from %d through 65535", minimumUnprivilegedHostPort)
		}
	default:
		return fmt.Errorf("supervisor network: unsupported mode %q", config.Mode)
	}
	return nil
}

// networkQEMUArgs derives all NIC and backend arguments from the selected
// policy. Offline validation permits only loopback SSH forwarding and blocks
// guest-originated outbound connections through QEMU user networking.
func networkQEMUArgs(config NetworkConfig) ([]string, error) {
	if err := validateNetworkConfig(config); err != nil {
		return nil, err
	}
	switch config.Mode {
	case NetworkModeDisabled:
		return []string{"-nic", "none"}, nil
	case NetworkModeOfflineValidation:
		backend := fmt.Sprintf("user,id=%s,restrict=on,ipv6=off,hostfwd=tcp:127.0.0.1:%d-:22", managedUserNetworkID, config.SSHHostPort)
		device := fmt.Sprintf("virtio-net-pci,netdev=%s,romfile=", managedUserNetworkID)
		return []string{"-netdev", backend, "-device", device}, nil
	default:
		return nil, fmt.Errorf("supervisor network: unsupported mode %q", config.Mode)
	}
}

func validateNoQEMUUserNetwork(args []string) error {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch arg {
		case "-net", "-netdev", "-nic":
			return fmt.Errorf("supervisor network: QEMU network option %q is managed by the network profile", arg)
		case "-readconfig":
			return errors.New("supervisor network: QEMU -readconfig is unsupported because it can add unmanaged network devices")
		}
		if strings.HasPrefix(arg, "-readconfig=") {
			return errors.New("supervisor network: QEMU -readconfig is unsupported because it can add unmanaged network devices")
		}
		for _, prefix := range []string{"-net=", "-netdev=", "-nic="} {
			if strings.HasPrefix(arg, prefix) {
				return fmt.Errorf("supervisor network: QEMU network option %q is managed by the network profile", strings.TrimSuffix(prefix, "="))
			}
		}
		if arg == "-device" {
			if i+1 < len(args) && isQEMUNetworkDevice(args[i+1]) {
				return fmt.Errorf("supervisor network: QEMU network device %q is managed by the network profile", args[i+1])
			}
			i++
			continue
		}
		if value, ok := strings.CutPrefix(arg, "-device="); ok && isQEMUNetworkDevice(value) {
			return fmt.Errorf("supervisor network: QEMU network device %q is managed by the network profile", value)
		}
	}
	return nil
}

func isQEMUNetworkDevice(value string) bool {
	device, _, _ := strings.Cut(value, ",")
	switch device {
	case "i82801", "igb", "ne2k_pci", "pcnet", "rocker", "rtl8139", "sungem", "spapr-vlan", "tulip", "usb-net", "vmxnet3":
		return true
	}
	for _, prefix := range []string{
		"virtio-net", "e1000", "ne2k", "i825",
		"cadence_gem", "xlnx-zynqmp-eth",
	} {
		if strings.HasPrefix(device, prefix) {
			return true
		}
	}
	return false
}
