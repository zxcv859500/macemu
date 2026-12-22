package supervisor

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestQEMUEnvironmentAllowsPinnedLavapipeSettingsOnly(t *testing.T) {
	runDir := t.TempDir()
	if err := os.Chmod(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	manifest := filepath.Join(t.TempDir(), "lvp_icd.json")
	env, err := qemuEnvironment([]string{
		"VK_ICD_FILENAMES=" + manifest,
		"REIMS_VGPU_WINDOW=0",
	}, runDir)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(env, "\n")
	if !strings.Contains(joined, "VK_ICD_FILENAMES="+manifest) || !strings.Contains(joined, "REIMS_VGPU_WINDOW=0") {
		t.Fatalf("QEMU environment=%q; want pinned Vulkan ICD and headless REIMS window settings", env)
	}
	if _, err := qemuEnvironment([]string{"LD_PRELOAD=/tmp/untrusted.so"}, runDir); err == nil {
		t.Fatal("QEMU environment accepted an unallowlisted variable")
	}
}

func TestDaemonEnvironmentPassesHostProxyOnlyForProvisioningOrStrictRangeReads(t *testing.T) {
	runDir := t.TempDir()
	if err := os.Chmod(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HTTPS_PROXY", "http://cloud-egress-proxy:8080")
	t.Setenv("https_proxy", "http://cloud-egress-proxy:8080")
	t.Setenv("NO_PROXY", "localhost,127.0.0.1")
	t.Setenv("no_proxy", "localhost,127.0.0.1")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "must-not-be-inherited")
	t.Setenv("SSH_AUTH_SOCK", "/tmp/ssh-agent.sock")

	provisioning, err := daemonEnvironment(runDir, NetworkModeProvisioning, false, "")
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(provisioning, "\n")
	if !strings.Contains(joined, "HTTPS_PROXY=http://cloud-egress-proxy:8080") ||
		!strings.Contains(joined, "https_proxy=http://cloud-egress-proxy:8080") {
		t.Fatalf("provisioning daemon environment=%q; want configured host proxy", provisioning)
	}
	if strings.Contains(joined, "AWS_SECRET_ACCESS_KEY") || strings.Contains(joined, "SSH_AUTH_SOCK") {
		t.Fatalf("provisioning daemon environment inherited an unrelated host secret: %q", provisioning)
	}

	qemu, err := qemuEnvironment(nil, runDir)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.Join(qemu, "\n"), "PROXY") {
		t.Fatalf("QEMU environment inherited a host proxy setting: %q", qemu)
	}

	offline, err := daemonEnvironment(runDir, NetworkModeDisabled, false, "")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.Join(offline, "\n"), "PROXY") {
		t.Fatalf("offline daemon environment inherited a host proxy setting: %q", offline)
	}

	rangeBacked, err := daemonEnvironment(runDir, NetworkModeDisabled, true, "")
	if err != nil {
		t.Fatal(err)
	}
	rangeEnv := strings.Join(rangeBacked, "\n")
	if !strings.Contains(rangeEnv, "HTTPS_PROXY=http://cloud-egress-proxy:8080") ||
		!strings.Contains(rangeEnv, "https_proxy=http://cloud-egress-proxy:8080") {
		t.Fatalf("strict range-backed daemon environment=%q; want configured host proxy for source extents", rangeBacked)
	}
	if strings.Contains(rangeEnv, "AWS_SECRET_ACCESS_KEY") || strings.Contains(rangeEnv, "SSH_AUTH_SOCK") {
		t.Fatalf("strict range-backed daemon environment inherited an unrelated host secret: %q", rangeBacked)
	}
}

func TestDaemonEnvironmentPassesBuildCacheRootOnlyToSupervisor(t *testing.T) {
	runDir := t.TempDir()
	if err := os.Chmod(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cacheRoot := filepath.Join(t.TempDir(), "private-cache-root")
	daemon, err := daemonEnvironment(runDir, NetworkModeDisabled, false, cacheRoot)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(daemon, "\n"), "MACEMU_BUILD_CACHE_ROOT="+cacheRoot) {
		t.Fatalf("supervisor environment=%q; want configured cache root", daemon)
	}
	qemu, err := qemuEnvironment(nil, runDir)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.Join(qemu, "\n"), "MACEMU_BUILD_CACHE_ROOT") {
		t.Fatalf("QEMU received host-only build-cache path: %q", qemu)
	}
	t.Setenv("MACEMU_BUILD_CACHE_ROOT", "relative-cache")
	if _, err := daemonEnvironment(runDir, NetworkModeDisabled, false, "relative-cache"); err == nil {
		t.Fatal("relative build-cache root was accepted")
	}
}
