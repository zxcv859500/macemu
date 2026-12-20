package supervisor

import (
	"errors"
	"fmt"
	"strings"

	"github.com/zxcv859500/macemu/internal/provisionproxy"
)

const (
	NetworkModeDisabled          = "disabled"
	NetworkModeOfflineValidation = "offline-validation"
	NetworkModeProvisioning      = "provisioning"
	managedUserNetworkID         = "macemu-net0"
	minimumUnprivilegedHostPort  = 1024
	provisionProxyGuestAddress   = "10.0.2.100"
	provisionProxyGuestPort      = 39801
)

// NetworkConfig selects one supervisor-owned QEMU network policy.
type NetworkConfig struct {
	Mode              string   `json:"mode"`
	SSHHostPort       int      `json:"ssh_host_port,omitempty"`
	ProvisioningHosts []string `json:"provisioning_hosts,omitempty"`
}

// JobNetworkIsIsolated reports whether a job can run without guest internet
// access. Provisioning runs qualify only after the supervisor has stopped the
// bounded egress proxy and durably recorded that fact with native readiness.
func JobNetworkIsIsolated(network NetworkConfig, evidence *NativeReadinessEvidence) bool {
	if network.Mode == NetworkModeOfflineValidation {
		return true
	}
	return network.Mode == NetworkModeProvisioning && evidence != nil && evidence.GuestEgressDisabled
}

func validateNetworkConfig(config NetworkConfig) error {
	switch config.Mode {
	case NetworkModeDisabled:
		if config.SSHHostPort != 0 {
			return errors.New("supervisor network: disabled mode does not accept an SSH host port")
		}
		if len(config.ProvisioningHosts) != 0 {
			return errors.New("supervisor network: disabled mode does not accept provisioning hosts")
		}
	case NetworkModeOfflineValidation:
		if err := validateSSHHostPort(config); err != nil {
			return err
		}
		if len(config.ProvisioningHosts) != 0 {
			return errors.New("supervisor network: offline-validation does not accept provisioning hosts")
		}
	case NetworkModeProvisioning:
		if err := validateSSHHostPort(config); err != nil {
			return err
		}
		if _, err := provisionproxy.New(config.ProvisioningHosts); err != nil {
			return fmt.Errorf("supervisor network: provisioning sources: %w", err)
		}
	default:
		return fmt.Errorf("supervisor network: unsupported mode %q", config.Mode)
	}
	return nil
}

func validateSSHHostPort(config NetworkConfig) error {
	if config.SSHHostPort < minimumUnprivilegedHostPort || config.SSHHostPort > 65535 {
		return fmt.Errorf("supervisor network: %s requires an SSH host port from %d through 65535", config.Mode, minimumUnprivilegedHostPort)
	}
	return nil
}

func networkAllowsGuestSSH(mode string) bool {
	return mode == NetworkModeOfflineValidation || mode == NetworkModeProvisioning
}

// networkQEMUArgs derives managed NIC and backend arguments from the selected
// policy. Provisioning requires networkQEMUArgsWithProxyPort after the
// supervisor has bound its loopback listener.
func networkQEMUArgs(config NetworkConfig) ([]string, error) {
	return networkQEMUArgsWithProxyPort(config, 0)
}

// networkQEMUArgsWithProxyPort derives managed NIC arguments. Provisioning
// requires a bound loopback proxy listener so QEMU cannot pick an arbitrary
// host destination.
func networkQEMUArgsWithProxyPort(config NetworkConfig, proxyPort int) ([]string, error) {
	if err := validateNetworkConfig(config); err != nil {
		return nil, err
	}
	switch config.Mode {
	case NetworkModeDisabled:
		if proxyPort != 0 {
			return nil, errors.New("supervisor network: disabled mode does not accept a provisioning proxy port")
		}
		return []string{"-nic", "none"}, nil
	case NetworkModeOfflineValidation:
		if proxyPort != 0 {
			return nil, errors.New("supervisor network: offline-validation does not accept a provisioning proxy port")
		}
		backend := fmt.Sprintf("user,id=%s,restrict=on,ipv6=off,hostfwd=tcp:127.0.0.1:%d-:22", managedUserNetworkID, config.SSHHostPort)
		device := fmt.Sprintf("virtio-net-pci,netdev=%s,romfile=", managedUserNetworkID)
		return []string{"-netdev", backend, "-device", device}, nil
	case NetworkModeProvisioning:
		if proxyPort < minimumUnprivilegedHostPort || proxyPort > 65535 {
			return nil, fmt.Errorf("supervisor network: provisioning requires a bound loopback proxy port from %d through 65535", minimumUnprivilegedHostPort)
		}
		backend := fmt.Sprintf("user,id=%s,restrict=on,ipv6=off,hostfwd=tcp:127.0.0.1:%d-:22,guestfwd=tcp:%s:%d-tcp:127.0.0.1:%d", managedUserNetworkID, config.SSHHostPort, provisionProxyGuestAddress, provisionProxyGuestPort, proxyPort)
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
