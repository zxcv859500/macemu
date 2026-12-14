//go:build linux

package restoreorchestrator

import (
	"errors"
	"os"
	"strconv"
	"strings"
)

func restoreGroupAlive(group int) bool {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return true
	}
	for _, entry := range entries {
		name := entry.Name()
		if name == "" || name[0] < '0' || name[0] > '9' {
			continue
		}
		data, err := os.ReadFile("/proc/" + name + "/stat")
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return true
		}
		endCommand := strings.LastIndexByte(string(data), ')')
		if endCommand < 0 {
			return true
		}
		fields := strings.Fields(string(data[endCommand+1:]))
		if len(fields) < 3 {
			return true
		}
		processGroup, err := strconv.Atoi(fields[2])
		if err != nil {
			return true
		}
		if processGroup == group && fields[0] != "Z" && fields[0] != "X" {
			return true
		}
	}
	return false
}
