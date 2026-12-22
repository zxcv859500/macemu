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

// daemonEnvironment adds the host's configured HTTP proxy only when the
// detached supervisor needs host-side network access for provisioning or
// strict range-backed source reads. QEMU continues to receive
// qemuEnvironment's restricted environment, so Cloud credentials and proxy
// settings are not passed into the guest device process.
func daemonEnvironment(privateDir string, networkMode string, strictRangeBackedSource bool, buildCacheRoot string) ([]string, error) {
	env, err := qemuEnvironment(nil, privateDir)
	if err != nil {
		return nil, err
	}
	values := make(map[string]string, len(env)+6)
	for _, entry := range env {
		key, value, _ := strings.Cut(entry, "=")
		values[key] = value
	}
	if networkMode == NetworkModeProvisioning || strictRangeBackedSource {
		for _, key := range []string{"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy"} {
			if value, ok := os.LookupEnv(key); ok && value != "" {
				values[key] = value
			}
		}
	}
	if buildCacheRoot != "" {
		if !filepath.IsAbs(buildCacheRoot) || filepath.Clean(buildCacheRoot) != buildCacheRoot {
			return nil, fmt.Errorf("supervisor: MACEMU_BUILD_CACHE_ROOT must be an absolute clean path")
		}
		values["MACEMU_BUILD_CACHE_ROOT"] = buildCacheRoot
	}

	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	result := make([]string, 0, len(keys))
	for _, key := range keys {
		result = append(result, key+"="+values[key])
	}
	return result, nil
}

func qemuDefaultPath() string {
	if runtime.GOOS == "darwin" {
		return "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
	}
	return "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
}
