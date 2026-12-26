package supervisor

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReclaimRegenerableBuildCachesRemovesOnlyAllowlistedPaths(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, parts := range regenerableBuildCachePaths {
		path := filepath.Join(append([]string{root}, parts...)...)
		if err := os.MkdirAll(path, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(path, "cache.bin"), []byte(strings.Repeat("x", 8192)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, preserved := range []string{"images/good-tuple", "runs/passed-run", "evidence/native-job", "build/reims-restore/rustup-home", "build/reims-restore/inspect-src"} {
		path := filepath.Join(root, preserved)
		if err := os.MkdirAll(path, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(path, "keep"), []byte("preserve"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, preserved := range []string{"build-cache/reims-vgpu-cargo/config.toml", "build/reims-restore/cargo-home/config.toml", "build/reims-restore/cargo-home/credentials.toml"} {
		path := filepath.Join(root, preserved)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("private configuration"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	result, err := reclaimRegenerableBuildCaches(root, []string{root}, func() ([]string, error) { return nil, nil })
	if err != nil {
		t.Fatal(err)
	}
	if result.BytesRemoved == 0 || len(result.PathsRemoved) != len(regenerableBuildCachePaths) {
		t.Fatalf("result=%+v; want every allowlisted cache reclaimed", result)
	}
	if len(result.Failures) != 0 || result.Skipped != "" {
		t.Fatalf("result=%+v; unexpected failure or skip", result)
	}
	for _, parts := range regenerableBuildCachePaths {
		if _, err := os.Lstat(filepath.Join(append([]string{root}, parts...)...)); !os.IsNotExist(err) {
			t.Fatalf("cache path %q still exists or could not be inspected: %v", parts, err)
		}
	}
	for _, preserved := range []string{"images/good-tuple/keep", "runs/passed-run/keep", "evidence/native-job/keep", "build/reims-restore/rustup-home/keep", "build/reims-restore/inspect-src/keep", "build-cache/reims-vgpu-cargo/config.toml", "build/reims-restore/cargo-home/config.toml", "build/reims-restore/cargo-home/credentials.toml"} {
		if _, err := os.Stat(filepath.Join(root, preserved)); err != nil {
			t.Fatalf("preserved path %q: %v", preserved, err)
		}
	}
}

func TestReclaimRegenerableBuildCachesRemovesConfiguredGoBuildCache(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	cache := filepath.Join(root, "build-cache", "go-build")
	if err := os.MkdirAll(cache, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cache, "cache.bin"), []byte("regenerable Go build cache"), 0o600); err != nil {
		t.Fatal(err)
	}

	result, err := reclaimRegenerableBuildCaches(root, []string{root}, func() ([]string, error) { return nil, nil })
	if err != nil {
		t.Fatal(err)
	}
	if result.BytesRemoved == 0 || len(result.PathsRemoved) != 1 || result.PathsRemoved[0] != "build-cache/go-build" {
		t.Fatalf("result=%+v; want only the configured Go build cache reclaimed", result)
	}
	if _, err := os.Lstat(cache); !os.IsNotExist(err) {
		t.Fatalf("configured Go build cache remains or could not be inspected: %v", err)
	}
}

func TestReclaimRegenerableBuildCachesRemovesAgentModuleCache(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	cache := filepath.Join(root, "build-cache", "go-mod-agent")
	if err := os.MkdirAll(cache, 0o700); err != nil {
		t.Fatal(err)
	}
	moduleDir := filepath.Join(cache, "github.com", "vendor", "module@v1")
	if err := os.MkdirAll(moduleDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(moduleDir, "module.go"), []byte("regenerable Go module cache"), 0o400); err != nil {
		t.Fatal(err)
	}
	for _, directory := range []string{
		moduleDir,
		filepath.Dir(moduleDir),
		filepath.Dir(filepath.Dir(moduleDir)),
		cache,
	} {
		if err := os.Chmod(directory, 0o500); err != nil {
			t.Fatal(err)
		}
	}

	result, err := reclaimRegenerableBuildCaches(root, []string{root}, func() ([]string, error) { return nil, nil })
	if err != nil {
		t.Fatal(err)
	}
	if result.BytesRemoved == 0 || len(result.PathsRemoved) != 1 || result.PathsRemoved[0] != "build-cache/go-mod-agent" {
		t.Fatalf("result=%+v; want only the configured agent module cache reclaimed", result)
	}
	if _, err := os.Lstat(cache); !os.IsNotExist(err) {
		t.Fatalf("configured Go module cache remains or could not be inspected: %v", err)
	}
}

func TestReclaimRegenerableBuildCachesSkipsActiveBuildAndUnmonitoredRoot(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	cache := filepath.Join(root, "build-cache", "go")
	if err := os.MkdirAll(cache, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cache, "cache.bin"), []byte("keep while active"), 0o600); err != nil {
		t.Fatal(err)
	}
	active := func() ([]string, error) { return []string{"cargo(pid=123)"}, nil }
	result, err := reclaimRegenerableBuildCaches(root, []string{root}, active)
	if err != nil {
		t.Fatal(err)
	}
	if result.BytesRemoved != 0 || !strings.Contains(result.Skipped, "cargo(pid=123)") {
		t.Fatalf("active-process result=%+v; want a no-delete skip", result)
	}
	if _, err := os.Stat(filepath.Join(cache, "cache.bin")); err != nil {
		t.Fatalf("active build cache changed: %v", err)
	}

	result, err = reclaimRegenerableBuildCaches(root, nil, func() ([]string, error) { return nil, nil })
	if err != nil {
		t.Fatal(err)
	}
	if result.BytesRemoved != 0 || !strings.Contains(result.Skipped, "outside the monitored") {
		t.Fatalf("unmonitored-root result=%+v; want a no-delete skip", result)
	}
	if _, err := os.Stat(filepath.Join(cache, "cache.bin")); err != nil {
		t.Fatalf("unmonitored cache changed: %v", err)
	}
}

func TestReclaimRegenerableBuildCachesRejectsSymlinkedCacheCandidate(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "important")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	safeCache := filepath.Join(root, "build", "reims-restore", "target")
	if err := os.MkdirAll(safeCache, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(safeCache, "cache.bin"), []byte("safe cache"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(root, "build-cache")); err != nil {
		t.Fatal(err)
	}
	result, err := reclaimRegenerableBuildCaches(root, []string{root}, func() ([]string, error) { return nil, nil })
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Failures) == 0 {
		t.Fatal("symlinked cache path was not reported")
	}
	if len(result.PathsRemoved) != 1 || result.PathsRemoved[0] != "build/reims-restore/target" {
		t.Fatalf("result=%+v; want the independent safe cache removed after the symlinked path was skipped", result)
	}
	if _, err := os.Stat(target); err != nil {
		t.Fatalf("external target was changed: %v", err)
	}
	if _, err := os.Lstat(safeCache); !os.IsNotExist(err) {
		t.Fatalf("safe cache path remains or could not be inspected: %v", err)
	}
}

func TestReclaimRegenerableBuildCachesRejectsHardLinkedFile(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	cache := filepath.Join(root, "build-cache", "go")
	if err := os.MkdirAll(cache, 0o700); err != nil {
		t.Fatal(err)
	}
	external := filepath.Join(root, "preserved-outside-cache")
	if err := os.WriteFile(external, []byte("preserve both links"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(external, filepath.Join(cache, "linked-cache-file")); err != nil {
		t.Skipf("hard links are unavailable on this test filesystem: %v", err)
	}
	result, err := reclaimRegenerableBuildCaches(root, []string{root}, func() ([]string, error) { return nil, nil })
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Failures) == 0 {
		t.Fatal("hard-linked cache file was not reported")
	}
	for _, path := range []string{external, filepath.Join(cache, "linked-cache-file")} {
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("hard-linked file %q was changed: %v", path, err)
		}
	}
}
