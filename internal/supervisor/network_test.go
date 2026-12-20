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
		{
			name: "provisioning restricted to loopback proxy and SSH",
			config: NetworkConfig{
				Mode: NetworkModeProvisioning, SSHHostPort: 10022,
				ProvisioningHosts: []string{"packages.example", "updates.example"},
			},
			want: []string{
				"-netdev", "user,id=macemu-net0,restrict=on,ipv6=off,hostfwd=tcp:127.0.0.1:10022-:22,guestfwd=tcp:10.0.2.100:39801-tcp:127.0.0.1:43210",
				"-device", "virtio-net-pci,netdev=macemu-net0,romfile=",
			},
		},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			var got []string
			var err error
			if test.config.Mode == NetworkModeProvisioning {
				got, err = networkQEMUArgsWithProxyPort(test.config, 43210)
			} else {
				got, err = networkQEMUArgs(test.config)
			}
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, test.want) {
				t.Fatalf("networkQEMUArgs(%+v)=%q, want %q", test.config, got, test.want)
			}
		})
	}
}

func TestJobNetworkIsIsolated(t *testing.T) {
	passed := validTestNativeReadinessEvidence()
	passed.GuestEgressDisabled = true
	cases := []struct {
		name     string
		network  NetworkConfig
		evidence *NativeReadinessEvidence
		want     bool
	}{
		{name: "offline validation", network: NetworkConfig{Mode: NetworkModeOfflineValidation}, want: true},
		{name: "provisioning remains blocked", network: NetworkConfig{Mode: NetworkModeProvisioning}, want: false},
		{name: "provisioning requires evidence", network: NetworkConfig{Mode: NetworkModeProvisioning}, evidence: &passed, want: true},
		{name: "provisioning evidence without isolation", network: NetworkConfig{Mode: NetworkModeProvisioning}, evidence: func() *NativeReadinessEvidence { e := validTestNativeReadinessEvidence(); return &e }(), want: false},
		{name: "disabled network is not a job SSH network", network: NetworkConfig{Mode: NetworkModeDisabled}, evidence: &passed, want: false},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			if got := JobNetworkIsIsolated(test.network, test.evidence); got != test.want {
				t.Fatalf("JobNetworkIsIsolated(%+v, %+v)=%t, want %t", test.network, test.evidence, got, test.want)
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
		{name: "provisioning requires SSH port and sources", config: NetworkConfig{Mode: NetworkModeProvisioning}, want: "requires an SSH host port"},
		{name: "disabled with port", config: NetworkConfig{Mode: NetworkModeDisabled, SSHHostPort: 10022}, want: "does not accept"},
		{name: "disabled with provisioning sources", config: NetworkConfig{Mode: NetworkModeDisabled, ProvisioningHosts: []string{"packages.example"}}, want: "does not accept provisioning hosts"},
		{name: "missing host port", config: NetworkConfig{Mode: NetworkModeOfflineValidation}, want: "requires an SSH host port"},
		{name: "privileged host port", config: NetworkConfig{Mode: NetworkModeOfflineValidation, SSHHostPort: 1023}, want: "requires an SSH host port"},
		{name: "host port exceeds range", config: NetworkConfig{Mode: NetworkModeOfflineValidation, SSHHostPort: 65536}, want: "requires an SSH host port"},
		{name: "offline validation with sources", config: NetworkConfig{Mode: NetworkModeOfflineValidation, SSHHostPort: 10022, ProvisioningHosts: []string{"packages.example"}}, want: "does not accept provisioning hosts"},
		{name: "provisioning without sources", config: NetworkConfig{Mode: NetworkModeProvisioning, SSHHostPort: 10022}, want: "allowed host count"},
		{name: "provisioning wildcard source", config: NetworkConfig{Mode: NetworkModeProvisioning, SSHHostPort: 10022, ProvisioningHosts: []string{"*.example"}}, want: "invalid allowed host"},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			_, err := networkQEMUArgs(test.config)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("networkQEMUArgs(%+v) error=%v, want %q", test.config, err, test.want)
			}
		})
	}
	if _, err := networkQEMUArgs(NetworkConfig{Mode: NetworkModeProvisioning, SSHHostPort: 10022, ProvisioningHosts: []string{"packages.example"}}); err == nil || !strings.Contains(err.Error(), "bound loopback proxy port") {
		t.Fatalf("provisioning without bound listener error=%v, want proxy-port requirement", err)
	}
	for _, port := range []int{1, 1023, 65536} {
		if _, err := networkQEMUArgsWithProxyPort(NetworkConfig{Mode: NetworkModeProvisioning, SSHHostPort: 10022, ProvisioningHosts: []string{"packages.example"}}, port); err == nil || !strings.Contains(err.Error(), "bound loopback proxy port") {
			t.Fatalf("provisioning proxy port %d error=%v, want proxy-port validation", port, err)
		}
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
		{name: "rocker switch", args: []string{"-device", "rocker"}, want: "network device"},
		{name: "tulip NIC", args: []string{"-device", "tulip"}, want: "network device"},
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
	if err := validateNoQEMUUserNetwork([]string{"-device", "i82801b11-bridge"}); err != nil {
		t.Fatalf("QEMU bridge device was rejected as a NIC: %v", err)
	}
}

func TestIsQEMUNetworkDeviceCoversPinnedQEMUModels(t *testing.T) {
	models := []string{
		"e1000", "e1000-82540em", "e1000-82544gc", "e1000-82545em", "e1000e",
		"i82550", "i82551", "i82557a", "i82557b", "i82557c", "i82558a", "i82558b",
		"i82559a", "i82559b", "i82559c", "i82559er", "i82562", "i82801", "igb",
		"ne2k_pci", "pcnet", "rocker", "rtl8139", "tulip", "usb-net",
		"virtio-net", "virtio-net-device", "virtio-net-pci", "virtio-net-pci-non-transitional",
		"virtio-net-pci-transitional", "vmxnet3",
	}
	for _, model := range models {
		t.Run(model, func(t *testing.T) {
			if !isQEMUNetworkDevice(model) {
				t.Errorf("pinned QEMU network model %q was not classified as a NIC", model)
			}
			if err := validateNoQEMUUserNetwork([]string{"-device", model}); err == nil || !strings.Contains(err.Error(), "network device") {
				t.Errorf("pinned QEMU network model %q was not rejected: %v", model, err)
			}
		})
	}
}
