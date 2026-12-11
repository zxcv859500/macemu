//go:build linux

package runtimeconfig

import (
	"os"
	"path/filepath"
	"testing"
)

func TestProbeLinuxCgroupV2Limits(t *testing.T) {
	root := t.TempDir()
	writeFixture(t, filepath.Join(root, "cpu.max"), "400000 100000\n")
	writeFixture(t, filepath.Join(root, "cpuset.cpus.effective"), "0-4\n")
	writeFixture(t, filepath.Join(root, "memory.max"), "17179869184\n")
	writeFixture(t, filepath.Join(root, "memory.current"), "2147483648\n")
	meminfo := filepath.Join(root, "meminfo")
	writeFixture(t, meminfo, "MemAvailable: 999 kB\n")

	limits, err := probeLinuxLimits(root, meminfo)
	if err != nil {
		t.Fatal(err)
	}
	if limits.EffectiveVCPUs != 4 || limits.AvailableMemoryBytes != 17179869184-2147483648 || limits.Source != "cgroup v2 CPU quota; cgroup v2 memory" {
		t.Fatalf("limits=%+v, want quota-limited CPU and cgroup memory", limits)
	}
	if err := validRuntime().ValidateHost(limits); err != nil {
		t.Fatalf("ValidateHost: %v", err)
	}
}

func TestProbeLinuxCgroupV1LimitsAndMeminfoFallback(t *testing.T) {
	root := t.TempDir()
	writeFixture(t, filepath.Join(root, "cpuset", "cpuset.cpus"), "1-2\n")
	writeFixture(t, filepath.Join(root, "cpu", "cpu.cfs_quota_us"), "-1\n")
	writeFixture(t, filepath.Join(root, "cpu", "cpu.cfs_period_us"), "100000\n")
	writeFixture(t, filepath.Join(root, "memory", "memory.limit_in_bytes"), "9223372036854771712\n")
	meminfo := filepath.Join(root, "meminfo")
	writeFixture(t, meminfo, "MemTotal: 16384 kB\nMemAvailable: 12288 kB\n")

	limits, err := probeLinuxLimits(root, meminfo)
	if err != nil {
		t.Fatal(err)
	}
	if limits.EffectiveVCPUs != 2 || limits.AvailableMemoryBytes != 12288*1024 || limits.Source != "cgroup v1 cpuset; MemAvailable" {
		t.Fatalf("limits=%+v, want cpuset and MemAvailable fallback", limits)
	}
}

func TestProbeLinuxCgroupV1MemoryAccounting(t *testing.T) {
	root := t.TempDir()
	writeFixture(t, filepath.Join(root, "cpu.max"), "max 100000\n")
	writeFixture(t, filepath.Join(root, "cpuset.cpus.effective"), "0-3\n")
	writeFixture(t, filepath.Join(root, "memory", "memory.limit_in_bytes"), "17179869184\n")
	writeFixture(t, filepath.Join(root, "memory", "memory.usage_in_bytes"), "2147483648\n")
	meminfo := filepath.Join(root, "meminfo")
	writeFixture(t, meminfo, "MemAvailable: 1 kB\n")

	limits, err := probeLinuxLimits(root, meminfo)
	if err != nil {
		t.Fatal(err)
	}
	if limits.EffectiveVCPUs != 4 || limits.AvailableMemoryBytes != 17179869184-2147483648 || limits.Source != "cgroup v2 cpuset; cgroup v1 memory" {
		t.Fatalf("limits=%+v, want mixed cgroup v2 cpuset and cgroup v1 memory", limits)
	}
}

func TestProbeLinuxRejectsSubCPUQuotaAndMalformedFiles(t *testing.T) {
	for _, test := range []struct {
		name   string
		cpuMax string
		cpuset string
	}{
		{name: "below one cpu", cpuMax: "50000 100000", cpuset: "0"},
		{name: "malformed quota", cpuMax: "four 100000", cpuset: "0"},
		{name: "malformed cpuset", cpuMax: "100000 100000", cpuset: "2-1"},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeFixture(t, filepath.Join(root, "cpu.max"), test.cpuMax)
			writeFixture(t, filepath.Join(root, "cpuset.cpus.effective"), test.cpuset)
			writeFixture(t, filepath.Join(root, "memory.max"), "10485760000")
			writeFixture(t, filepath.Join(root, "memory.current"), "0")
			meminfo := filepath.Join(root, "meminfo")
			writeFixture(t, meminfo, "MemAvailable: 10240000 kB\n")
			if _, err := probeLinuxLimits(root, meminfo); err == nil {
				t.Fatal("probe accepted invalid CPU limit")
			}
		})
	}
}

func TestValidateHostRejectsCPUAndMemoryShortfalls(t *testing.T) {
	for _, limits := range []HostLimits{
		{EffectiveVCPUs: 2, AvailableMemoryBytes: 16 * 1024 * 1024 * 1024, Source: "fixture"},
		{EffectiveVCPUs: 4, AvailableMemoryBytes: 11 * 1024 * 1024 * 1024, Source: "fixture"},
	} {
		if err := validRuntime().ValidateHost(limits); err == nil {
			t.Fatalf("ValidateHost accepted insufficient capacity: %+v", limits)
		}
	}
	if err := validRuntime().ValidateHost(HostLimits{}); err == nil {
		t.Fatal("ValidateHost accepted unknown limits")
	}
}

func TestReadHostLimitsFromCurrentExecutor(t *testing.T) {
	limits, err := ReadHostLimits()
	if err != nil {
		t.Fatal(err)
	}
	if limits.EffectiveVCPUs < 1 || limits.AvailableMemoryBytes == 0 || limits.Source == "" {
		t.Fatalf("host limits are incomplete: %+v", limits)
	}
	t.Logf("observed host limits: vcpus=%d available_memory_bytes=%d source=%q", limits.EffectiveVCPUs, limits.AvailableMemoryBytes, limits.Source)
	t.Logf("SPEC runtime example host check: %v", validRuntime().ValidateHost(limits))
}

func TestParseCPUSet(t *testing.T) {
	for _, test := range []struct {
		value string
		want  int
	}{
		{value: "0-4", want: 5},
		{value: "0-2,5,8-9", want: 6},
		{value: "", want: 0},
	} {
		got, err := parseCPUSet(test.value)
		if err != nil || got != test.want {
			t.Errorf("parseCPUSet(%q)=%d error=%v, want %d", test.value, got, err, test.want)
		}
	}
	for _, value := range []string{"-1", "4-2", "0,,2", "0-1-2", "999999999999999999999999999"} {
		if _, err := parseCPUSet(value); err == nil {
			t.Errorf("parseCPUSet(%q) accepted invalid set", value)
		}
	}
}

func writeFixture(t *testing.T, path, value string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(value), 0o600); err != nil {
		t.Fatal(err)
	}
}
