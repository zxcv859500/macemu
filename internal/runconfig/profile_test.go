package runconfig

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestBuildWriteAndVerifyBackendProfile(t *testing.T) {
	fixture := newBackendProfileFixture(t)
	backend, err := BuildBackendProfile(testBackendID, fixture.qemu, fixture.qemuImg, fixture.dataDir, fixture.firmware, fixture.runtimeLibs)
	if err != nil {
		t.Fatal(err)
	}
	if backend.QEMUProgramSHA256 == "" || backend.QEMUImgSHA256 == "" || backend.QEMUDataDirSHA256 == "" || backend.FirmwareSHA256 == "" || backend.QEMURuntimeLibDirSHA256 == "" {
		t.Fatalf("backend profile is missing artifact digests: %+v", backend)
	}

	profilePath := filepath.Join(fixture.root, "backend.json")
	if err := WriteBackendFile(profilePath, backend); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(profilePath)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
		t.Fatalf("profile file info=%v error=%v, want mode 0600 regular file", info, err)
	}
	verified, err := VerifyBackendProfile(profilePath)
	if err != nil {
		t.Fatal(err)
	}
	if verified != backend {
		t.Fatalf("verified profile=%+v, want %+v", verified, backend)
	}
	data, err := os.ReadFile(profilePath)
	if err != nil {
		t.Fatal(err)
	}
	var decoded Backend
	if err := json.Unmarshal(data, &decoded); err != nil || decoded != backend {
		t.Fatalf("profile JSON=%+v error=%v, want %+v", decoded, err, backend)
	}
	if err := WriteBackendFile(profilePath, backend); !errors.Is(err, os.ErrExist) {
		t.Fatalf("WriteBackendFile overwrite error=%v, want os.ErrExist", err)
	}
}

func TestBackendProfileCanUseHostRuntimeLibraries(t *testing.T) {
	fixture := newBackendProfileFixture(t)
	backend, err := BuildBackendProfile(testBackendID, fixture.qemu, fixture.qemuImg, fixture.dataDir, fixture.firmware, "")
	if err != nil {
		t.Fatal(err)
	}
	if backend.QEMURuntimeLibDir != "" || backend.QEMURuntimeLibDirSHA256 != "" {
		t.Fatalf("host-library profile has runtime directory fields: %+v", backend)
	}
	profilePath := filepath.Join(fixture.root, "system-libraries.json")
	if err := WriteBackendFile(profilePath, backend); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyBackendProfile(profilePath); err != nil {
		t.Fatal(err)
	}
}

func TestBuildBackendProfileRejectsUnverifiableArtifacts(t *testing.T) {
	t.Run("runtime library path list", func(t *testing.T) {
		fixture := newBackendProfileFixture(t)
		_, err := BuildBackendProfile(testBackendID, fixture.qemu, fixture.qemuImg, fixture.dataDir, fixture.firmware, fixture.runtimeLibs+string(os.PathListSeparator)+"/unpinned")
		if err == nil {
			t.Fatal("BuildBackendProfile accepted a runtime path list")
		}
	})
	t.Run("runtime library tree changed after profile write", func(t *testing.T) {
		fixture := newBackendProfileFixture(t)
		backend, err := BuildBackendProfile(testBackendID, fixture.qemu, fixture.qemuImg, fixture.dataDir, fixture.firmware, fixture.runtimeLibs)
		if err != nil {
			t.Fatal(err)
		}
		profilePath := filepath.Join(fixture.root, "backend.json")
		if err := WriteBackendFile(profilePath, backend); err != nil {
			t.Fatal(err)
		}
		libraryPath := filepath.Join(fixture.runtimeLibs, "libfixture.so")
		if err := os.Chmod(libraryPath, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(libraryPath, []byte("changed library"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := VerifyBackendProfile(profilePath); err == nil {
			t.Fatal("VerifyBackendProfile accepted a changed runtime library")
		}
	})
}

type backendProfileFixture struct {
	root, qemu, qemuImg, dataDir, firmware, runtimeLibs string
}

func newBackendProfileFixture(t *testing.T) backendProfileFixture {
	t.Helper()
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	write := func(name string, data []byte, mode os.FileMode) string {
		t.Helper()
		path := filepath.Join(root, name)
		if err := os.WriteFile(path, data, mode); err != nil {
			t.Fatal(err)
		}
		return path
	}
	qemu := write("qemu", []byte("synthetic qemu"), 0o700)
	qemuImg := write("qemu-img", []byte("synthetic qemu-img"), 0o700)
	firmware := write("firmware.bin", []byte("synthetic firmware"), 0o600)
	dataDir := filepath.Join(root, "qemu-data")
	if err := os.Mkdir(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, "asset.bin"), []byte("synthetic QEMU asset"), 0o644); err != nil {
		t.Fatal(err)
	}
	runtimeLibs := filepath.Join(root, "runtime-libs")
	if err := os.Mkdir(runtimeLibs, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(runtimeLibs, "libfixture.so"), []byte("synthetic shared library"), 0o600); err != nil {
		t.Fatal(err)
	}
	return backendProfileFixture{root: root, qemu: qemu, qemuImg: qemuImg, dataDir: dataDir, firmware: firmware, runtimeLibs: runtimeLibs}
}
