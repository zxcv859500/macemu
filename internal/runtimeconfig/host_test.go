package runtimeconfig

import (
	"strings"
	"testing"
)

func TestValidateHostReportsExactMemoryShortfall(t *testing.T) {
	err := ValidateHostResources(
		Resources{VCPUs: 1, GuestMemoryMiB: 2048},
		HostLimits{EffectiveVCPUs: 4, AvailableMemoryBytes: (6 << 30) - 1, Source: "fixture"},
	)
	if err == nil {
		t.Fatal("ValidateHostResources accepted a one-byte memory shortfall")
	}
	for _, want := range []string{
		"need 6442450944 bytes",
		"host has 6442450943 bytes available, short by 1 byte",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("ValidateHostResources error=%q, want it to contain %q", err, want)
		}
	}
}

func TestValidateHostResources(t *testing.T) {
	validLimits := HostLimits{EffectiveVCPUs: 4, AvailableMemoryBytes: 12 << 30, Source: "fixture"}
	if err := ValidateHostResources(Resources{VCPUs: 4, GuestMemoryMiB: 8192}, validLimits); err != nil {
		t.Fatalf("ValidateHostResources valid boundary: %v", err)
	}
	for _, test := range []struct {
		name      string
		resources Resources
		limits    HostLimits
	}{
		{
			name:      "too many vcpus",
			resources: Resources{VCPUs: 2, GuestMemoryMiB: 1024},
			limits:    HostLimits{EffectiveVCPUs: 1, AvailableMemoryBytes: 8 << 30, Source: "fixture"},
		},
		{
			name:      "insufficient memory headroom",
			resources: Resources{VCPUs: 1, GuestMemoryMiB: 2048},
			limits:    HostLimits{EffectiveVCPUs: 4, AvailableMemoryBytes: (6 << 30) - 1, Source: "fixture"},
		},
		{
			name:      "unavailable host limits",
			resources: Resources{VCPUs: 1, GuestMemoryMiB: 1024},
			limits:    HostLimits{},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := ValidateHostResources(test.resources, test.limits); err == nil {
				t.Fatal("ValidateHostResources accepted a failed admission")
			}
		})
	}
}
