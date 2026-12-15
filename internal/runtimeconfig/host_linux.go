//go:build linux

package runtimeconfig

import (
	"bufio"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

func readHostLimits() (HostLimits, error) {
	return probeLinuxLimits("/sys/fs/cgroup", "/proc/meminfo")
}

func probeLinuxLimits(cgroupRoot, meminfoPath string) (HostLimits, error) {
	cpus := runtime.NumCPU()
	if cpus < 1 {
		return HostLimits{}, errors.New("host limits: runtime reported no CPUs")
	}
	cpuSource := "runtime affinity"
	if text, err := readOptional(filepath.Join(cgroupRoot, "cpuset.cpus.effective")); err == nil {
		if count, parseErr := parseCPUSet(text); parseErr != nil {
			return HostLimits{}, fmt.Errorf("host limits: parse cgroup v2 cpuset: %w", parseErr)
		} else if count > 0 && count < cpus {
			cpus, cpuSource = count, "cgroup v2 cpuset"
		}
	} else if errors.Is(err, os.ErrNotExist) {
		if text, legacyErr := readOptional(filepath.Join(cgroupRoot, "cpuset", "cpuset.cpus")); legacyErr == nil {
			if count, parseErr := parseCPUSet(text); parseErr != nil {
				return HostLimits{}, fmt.Errorf("host limits: parse cgroup v1 cpuset: %w", parseErr)
			} else if count > 0 && count < cpus {
				cpus, cpuSource = count, "cgroup v1 cpuset"
			}
		} else if !errors.Is(legacyErr, os.ErrNotExist) {
			return HostLimits{}, legacyErr
		}
	} else {
		return HostLimits{}, err
	}
	quota, period, source, err := readCPUQuota(cgroupRoot)
	if err != nil {
		return HostLimits{}, err
	}
	if quota > 0 {
		quotaCPUs := int(quota / period)
		if quotaCPUs < cpus {
			cpus, cpuSource = quotaCPUs, source
		}
	}
	if cpus < 1 {
		return HostLimits{}, errors.New("host limits: effective CPU quota is below one vCPU")
	}
	memory, memorySource, err := readMemoryAvailable(cgroupRoot, meminfoPath)
	if err != nil {
		return HostLimits{}, err
	}
	return HostLimits{
		EffectiveVCPUs: cpus, AvailableMemoryBytes: memory,
		Source: cpuSource + "; " + memorySource,
	}, nil
}

func readCPUQuota(root string) (quota, period int64, source string, err error) {
	text, err := readOptional(filepath.Join(root, "cpu.max"))
	if err == nil {
		fields := strings.Fields(text)
		if len(fields) != 2 {
			return 0, 0, "", errors.New("host limits: cgroup v2 cpu.max must contain quota and period")
		}
		if fields[0] == "max" {
			return 0, 0, "", nil
		}
		quota, err = strconv.ParseInt(fields[0], 10, 64)
		if err != nil || quota < 1 {
			return 0, 0, "", errors.New("host limits: cgroup v2 CPU quota is invalid")
		}
		period, err = strconv.ParseInt(fields[1], 10, 64)
		if err != nil || period < 1 {
			return 0, 0, "", errors.New("host limits: cgroup v2 CPU period is invalid")
		}
		return quota, period, "cgroup v2 CPU quota", nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return 0, 0, "", err
	}
	quotaText, quotaErr := readOptional(filepath.Join(root, "cpu", "cpu.cfs_quota_us"))
	periodText, periodErr := readOptional(filepath.Join(root, "cpu", "cpu.cfs_period_us"))
	if errors.Is(quotaErr, os.ErrNotExist) && errors.Is(periodErr, os.ErrNotExist) {
		return 0, 0, "", nil
	}
	if quotaErr != nil || periodErr != nil {
		return 0, 0, "", errors.Join(quotaErr, periodErr)
	}
	quota, err = strconv.ParseInt(strings.TrimSpace(quotaText), 10, 64)
	if err != nil {
		return 0, 0, "", fmt.Errorf("host limits: invalid cgroup v1 CPU quota: %w", err)
	}
	period, err = strconv.ParseInt(strings.TrimSpace(periodText), 10, 64)
	if err != nil || period < 1 {
		return 0, 0, "", errors.New("host limits: invalid cgroup v1 CPU period")
	}
	if quota < 0 {
		return 0, 0, "", nil
	}
	if quota == 0 {
		return 0, 0, "", errors.New("host limits: cgroup v1 CPU quota is zero")
	}
	return quota, period, "cgroup v1 CPU quota", nil
}

func readMemoryAvailable(root, meminfoPath string) (uint64, string, error) {
	maxText, err := readOptional(filepath.Join(root, "memory.max"))
	if err == nil {
		if strings.TrimSpace(maxText) == "max" {
			available, err := readMemAvailable(meminfoPath)
			return available, "MemAvailable", err
		}
		limit, err := strconv.ParseUint(strings.TrimSpace(maxText), 10, 64)
		if err != nil || limit == 0 {
			return 0, "", errors.New("host limits: cgroup v2 memory.max is invalid")
		}
		currentText, err := readOptional(filepath.Join(root, "memory.current"))
		if err != nil {
			return 0, "", fmt.Errorf("host limits: read cgroup v2 memory.current: %w", err)
		}
		current, err := strconv.ParseUint(strings.TrimSpace(currentText), 10, 64)
		if err != nil {
			return 0, "", errors.New("host limits: cgroup v2 memory.current is invalid")
		}
		if current >= limit {
			return 0, "cgroup v2 memory", nil
		}
		available := limit - current
		reclaimable, ok := readCgroupV2Reclaimable(filepath.Join(root, "memory.stat"))
		if !ok {
			return capCgroupMemoryByMemAvailable(available, meminfoPath, "cgroup v2 memory")
		}
		available = addSaturating(available, reclaimable)
		return capCgroupMemoryByMemAvailable(available, meminfoPath, "cgroup v2 memory including reclaimable cache and slab")
	}
	if !errors.Is(err, os.ErrNotExist) {
		return 0, "", err
	}
	limitText, limitErr := readOptional(filepath.Join(root, "memory", "memory.limit_in_bytes"))
	usageText, usageErr := readOptional(filepath.Join(root, "memory", "memory.usage_in_bytes"))
	if limitErr == nil {
		limit, parseErr := strconv.ParseUint(strings.TrimSpace(limitText), 10, 64)
		if parseErr != nil {
			return 0, "", errors.New("host limits: cgroup v1 memory limit is invalid")
		}
		if limit < 1<<60 {
			if usageErr != nil {
				return 0, "", fmt.Errorf("host limits: read cgroup v1 memory usage: %w", usageErr)
			}
			usage, parseErr := strconv.ParseUint(strings.TrimSpace(usageText), 10, 64)
			if parseErr != nil {
				return 0, "", errors.New("host limits: cgroup v1 memory usage is invalid")
			}
			if usage >= limit {
				return 0, "cgroup v1 memory", nil
			}
			return limit - usage, "cgroup v1 memory", nil
		}
	} else if !errors.Is(limitErr, os.ErrNotExist) {
		return 0, "", limitErr
	}
	available, err := readMemAvailable(meminfoPath)
	return available, "MemAvailable", err
}

// readCgroupV2Reclaimable reports clean file-backed cache (excluding tmpfs and
// shared memory) plus reclaimable slab. Those pages count in memory.current,
// but Linux can evict them before satisfying a guest allocation. Dirty and
// writeback pages stay excluded so capacity admission remains conservative.
func readCgroupV2Reclaimable(path string) (uint64, bool) {
	file, err := os.Open(path)
	if err != nil {
		return 0, false
	}
	defer file.Close()
	values := make(map[string]uint64, 5)
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) != 2 {
			continue
		}
		switch fields[0] {
		case "file", "shmem", "file_dirty", "file_writeback", "slab_reclaimable":
			value, parseErr := strconv.ParseUint(fields[1], 10, 64)
			if parseErr != nil {
				return 0, false
			}
			if _, duplicate := values[fields[0]]; duplicate {
				return 0, false
			}
			values[fields[0]] = value
		}
	}
	if scanner.Err() != nil {
		return 0, false
	}
	fileBytes, hasFile := values["file"]
	shmemBytes, hasShmem := values["shmem"]
	if !hasFile || !hasShmem || shmemBytes > fileBytes {
		return 0, false
	}
	cleanFileCache := fileBytes - shmemBytes
	if dirty := values["file_dirty"]; dirty < cleanFileCache {
		cleanFileCache -= dirty
	} else {
		cleanFileCache = 0
	}
	if writeback := values["file_writeback"]; writeback < cleanFileCache {
		cleanFileCache -= writeback
	} else {
		cleanFileCache = 0
	}
	return addSaturating(cleanFileCache, values["slab_reclaimable"]), true
}

func capCgroupMemoryByMemAvailable(available uint64, meminfoPath, source string) (uint64, string, error) {
	memAvailable, err := readMemAvailable(meminfoPath)
	if err == nil && memAvailable < available {
		available = memAvailable
	}
	return available, source, nil
}

func addSaturating(left, right uint64) uint64 {
	if math.MaxUint64-left < right {
		return math.MaxUint64
	}
	return left + right
}

func readMemAvailable(path string) (uint64, error) {
	file, err := os.Open(path)
	if err != nil {
		return 0, fmt.Errorf("host limits: open %s: %w", path, err)
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 3 || fields[0] != "MemAvailable:" {
			continue
		}
		kib, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil || fields[2] != "kB" || kib > math.MaxUint64/1024 {
			return 0, errors.New("host limits: /proc/meminfo MemAvailable value is invalid")
		}
		return kib * 1024, nil
	}
	if err := scanner.Err(); err != nil {
		return 0, fmt.Errorf("host limits: scan %s: %w", path, err)
	}
	return 0, errors.New("host limits: /proc/meminfo has no MemAvailable value")
}

func parseCPUSet(value string) (int, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return 0, nil
	}
	var count uint64
	for _, part := range strings.Split(value, ",") {
		bounds := strings.Split(part, "-")
		if len(bounds) > 2 || len(bounds) == 0 {
			return 0, errors.New("invalid CPU range")
		}
		start, err := strconv.ParseUint(bounds[0], 10, 64)
		if err != nil {
			return 0, errors.New("invalid CPU index")
		}
		end := start
		if len(bounds) == 2 {
			end, err = strconv.ParseUint(bounds[1], 10, 64)
			if err != nil || end < start {
				return 0, errors.New("invalid CPU range bounds")
			}
		}
		span := end - start + 1
		if math.MaxUint64-count < span {
			return 0, errors.New("CPU set size overflows")
		}
		count += span
	}
	if count > uint64(math.MaxInt) {
		return 0, errors.New("CPU set size exceeds int range")
	}
	return int(count), nil
}

func readOptional(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return string(data), nil
}
