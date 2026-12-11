//go:build darwin

package runtimeconfig

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

func readHostLimits() (HostLimits, error) {
	cpuCount, err := runDarwinCommand("/usr/sbin/sysctl", "hw.ncpu")
	if err != nil {
		return HostLimits{}, fmt.Errorf("host limits: read hw.ncpu: %w", err)
	}
	cpus, err := strconv.Atoi(strings.TrimSpace(cpuCount))
	if err != nil || cpus < 1 {
		return HostLimits{}, errors.New("host limits: sysctl returned invalid hw.ncpu")
	}
	vmStat, err := runDarwinCommand("/usr/bin/vm_stat")
	if err != nil {
		return HostLimits{}, fmt.Errorf("host limits: read vm_stat: %w", err)
	}
	available, err := parseVMStatAvailable(vmStat)
	if err != nil {
		return HostLimits{}, err
	}
	return HostLimits{EffectiveVCPUs: cpus, AvailableMemoryBytes: available, Source: "sysctl hw.ncpu; vm_stat available pages"}, nil
}

func runDarwinCommand(binary string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, binary, args...)
	command.Dir = "/"
	command.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL=C"}
	output, err := command.Output()
	if err != nil {
		return "", err
	}
	return string(output), nil
}

func parseVMStatAvailable(output string) (uint64, error) {
	var pageSize uint64
	pages := make(map[string]uint64)
	for _, line := range strings.Split(output, "\n") {
		if strings.Contains(line, "page size of ") {
			fields := strings.Fields(line)
			for i, field := range fields {
				if field == "of" && i+2 < len(fields) {
					value := strings.TrimSuffix(fields[i+1], ",")
					pageSize, _ = strconv.ParseUint(value, 10, 64)
					break
				}
			}
			continue
		}
		colon := strings.IndexByte(line, ':')
		if colon < 0 {
			continue
		}
		key := strings.TrimSpace(line[:colon])
		value := strings.Trim(strings.TrimSpace(line[colon+1:]), ".")
		value = strings.ReplaceAll(value, ",", "")
		count, err := strconv.ParseUint(value, 10, 64)
		if err == nil {
			pages[key] = count
		}
	}
	if pageSize == 0 {
		return 0, errors.New("host limits: vm_stat page size is unavailable")
	}
	var total uint64
	for _, key := range []string{"Pages free", "Pages inactive", "Pages speculative"} {
		count, ok := pages[key]
		if !ok || ^uint64(0)-total < count {
			return 0, fmt.Errorf("host limits: vm_stat lacks valid %s pages", key)
		}
		total += count
	}
	if total > ^uint64(0)/pageSize {
		return 0, errors.New("host limits: vm_stat available memory overflows")
	}
	return total * pageSize, nil
}
