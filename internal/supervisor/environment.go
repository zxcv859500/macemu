package supervisor

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
)

var explicitQEMUEnvironmentAllowlist = map[string]struct{}{
	"DYLD_LIBRARY_PATH": {},
	"LANG":              {},
	"LC_ALL":            {},
	"LD_LIBRARY_PATH":   {},
	"REIMS_VGPU_WINDOW": {},
	"TZ":                {},
	"VK_ICD_FILENAMES":  {},
}

// qemuEnvironment builds a small, deterministic environment for QEMU. It
// never inherits SSH agents, host homes, Cloud credentials, or repository tokens.
func qemuEnvironment(explicit []string, privateDir string) ([]string, error) {
	privateDir, err := filepath.Abs(privateDir)
	if err != nil {
		return nil, fmt.Errorf("supervisor: resolve private QEMU directory: %w", err)
	}
	values := map[string]string{
		"HOME":   privateDir,
		"PATH":   qemuDefaultPath(),
		"TMP":    privateDir,
		"TEMP":   privateDir,
		"TMPDIR": privateDir,
	}
	for _, key := range []string{"LANG", "LC_ALL", "TZ"} {
		if value, ok := os.LookupEnv(key); ok && value != "" {
			values[key] = value
		}
	}
	seen := make(map[string]struct{}, len(explicit))
	for _, item := range explicit {
		key, value, ok := strings.Cut(item, "=")
		if !ok || key == "" || strings.ContainsRune(key, '\x00') || strings.ContainsRune(value, '\x00') {
			return nil, fmt.Errorf("supervisor: invalid explicit QEMU environment entry")
		}
		if _, allowed := explicitQEMUEnvironmentAllowlist[key]; !allowed {
			return nil, fmt.Errorf("supervisor: QEMU environment variable %q is not allowlisted", key)
		}
		if _, duplicate := seen[key]; duplicate {
			return nil, fmt.Errorf("supervisor: duplicate explicit QEMU environment variable %q", key)
		}
		seen[key] = struct{}{}
		values[key] = value
	}

	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	env := make([]string, 0, len(keys))
	for _, key := range keys {
		env = append(env, key+"="+values[key])
	}
	return env, nil
}

func qemuDefaultPath() string {
	if runtime.GOOS == "darwin" {
		return "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
	}
	return "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
}
