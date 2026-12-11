package supervisor

import (
	"reflect"
	"strings"
	"testing"
)

func TestNetworkQEMUArgs(t *testing.T) {
	cases := []struct {
		name   string
		config NetworkConfig
		want   []string
	}{
		{
			name:   "disabled",
			config: NetworkConfig{Mode: NetworkModeDisabled},
			want:   []string{"-nic", "none"},
		},
		{
			name:   "offline validation loopback SSH",
			config: NetworkConfig{Mode: NetworkModeOfflineValidation, SSHHostPort: 10022},
			want: []string{
				"-netdev", "user,id=macemu-net0,restrict=on,ipv6=off,hostfwd=tcp:127.0.0.1:10022-:22",
				"-device", "virtio-net-pci,netdev=macemu-net0,romfile=",
			},
		},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			got, err := networkQEMUArgs(test.config)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, test.want) {
				t.Fatalf("networkQEMUArgs(%+v)=%q, want %q", test.config, got, test.want)
			}
		})
	}
}

func TestNetworkConfigRejectsInvalidPolicy(t *testing.T) {
	cases := []struct {
		name   string
		config NetworkConfig
		want   string
	}{
		{name: "missing mode", config: NetworkConfig{}, want: "unsupported mode"},
		{name: "provisioning not implemented", config: NetworkConfig{Mode: "provisioning"}, want: "unsupported mode"},
		{name: "disabled with port", config: NetworkConfig{Mode: NetworkModeDisabled, SSHHostPort: 10022}, want: "does not accept"},
		{name: "missing host port", config: NetworkConfig{Mode: NetworkModeOfflineValidation}, want: "requires an SSH host port"},
		{name: "privileged host port", config: NetworkConfig{Mode: NetworkModeOfflineValidation, SSHHostPort: 1023}, want: "requires an SSH host port"},
		{name: "host port exceeds range", config: NetworkConfig{Mode: NetworkModeOfflineValidation, SSHHostPort: 65536}, want: "requires an SSH host port"},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			_, err := networkQEMUArgs(test.config)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("networkQEMUArgs(%+v) error=%v, want %q", test.config, err, test.want)
			}
		})
	}
}

func TestValidateNoQEMUUserNetwork(t *testing.T) {
	cases := []struct {
		name string
		args []string
		want string
	}{
		{name: "nic", args: []string{"-nic", "user"}, want: "network option"},
		{name: "nic equals", args: []string{"-nic=none"}, want: "network option"},
		{name: "legacy net", args: []string{"-net", "user"}, want: "network option"},
		{name: "netdev", args: []string{"-netdev", "user,id=outside"}, want: "network option"},
		{name: "netdev equals", args: []string{"-netdev=user,id=outside"}, want: "network option"},
		{name: "virtio NIC", args: []string{"-device", "virtio-net-pci,netdev=outside"}, want: "network device"},
		{name: "e1000 NIC", args: []string{"-device=e1000,netdev=outside"}, want: "network device"},
		{name: "i825 NIC", args: []string{"-device", "i82550"}, want: "network device"},
		{name: "USB NIC", args: []string{"-device=usb-net"}, want: "network device"},
		{name: "QEMU config file", args: []string{"-readconfig", "qemu.conf"}, want: "-readconfig"},
		{name: "QEMU config file equals", args: []string{"-readconfig=qemu.conf"}, want: "-readconfig"},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			err := validateNoQEMUUserNetwork(test.args)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("validateNoQEMUUserNetwork(%q) error=%v, want %q", test.args, err, test.want)
			}
		})
	}
	if err := validateNoQEMUUserNetwork([]string{"-device", "virtio-blk-pci", "-S"}); err != nil {
		t.Fatalf("non-network device and pause option rejected: %v", err)
	}
}
