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
