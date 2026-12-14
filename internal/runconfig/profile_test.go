package runconfig

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestBuildWriteAndVerifyBackendProfile(t *testing.T) {
	fixture := newBackendProfileFixture(t)
	backend, err := BuildBackendProfile(testBackendID, fixture.qemu, fixture.qemuImg, fixture.dataDir, fixture.firmware, fixture.runtimeLibs, fixture.flushEvidence)
	if err != nil {
		t.Fatal(err)
	}
	if backend.QEMUProgramSHA256 == "" || backend.QEMUImgSHA256 == "" || backend.QEMUDataDirSHA256 == "" || backend.FirmwareSHA256 == "" || backend.QEMURuntimeLibDirSHA256 == "" || backend.QEMUFlushContract.ReportSHA256 == "" {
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

func TestReadBackendFileForQualificationAllowsOnlyMissingFlushContract(t *testing.T) {
	fixture := newBackendProfileFixture(t)
	backend, err := BuildBackendProfile(testBackendID, fixture.qemu, fixture.qemuImg, fixture.dataDir, fixture.firmware, fixture.runtimeLibs, fixture.flushEvidence)
	if err != nil {
		t.Fatal(err)
	}
	backend.QEMUFlushContract = QEMUFlushContract{}
	profilePath := filepath.Join(fixture.root, "qualification-backend.json")
	write := func() {
		t.Helper()
		data, err := json.Marshal(backend)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(profilePath, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write()
	if _, err := ReadBackendFile(profilePath); err == nil {
		t.Fatal("ordinary backend reader accepted a missing flush contract")
	}
	qualified, err := ReadBackendFileForQualification(profilePath)
	if err != nil || qualified.QEMUFlushContract != (QEMUFlushContract{}) {
		t.Fatalf("qualification backend=%+v error=%v, want pinned artifacts with an empty flush contract", qualified, err)
	}
	backend.QEMUFlushContract = QEMUFlushContract{ReportSHA256: hex.EncodeToString(make([]byte, sha256.Size)), ReportJSON: "{}"}
	write()
	if _, err := ReadBackendFileForQualification(profilePath); err == nil {
		t.Fatal("qualification backend reader accepted a present but invalid flush contract")
	}
}

func TestQEMUFlushContractRejectsChangedOrUnqualifiedEvidence(t *testing.T) {
	fixture := newBackendProfileFixture(t)
	qemuSHA256 := fileHashForTest(t, fixture.qemu)
	contract := validTestQEMUFlushContract(t, qemuSHA256)
	if err := VerifyQEMUFlushContract(contract, qemuSHA256); err != nil {
		t.Fatal(err)
	}
	if err := VerifyQEMUFlushContract(contract, "0000000000000000000000000000000000000000000000000000000000000000"); err == nil {
		t.Fatal("flush contract accepted evidence for another QEMU digest")
	}
	changed := contract
	changed.ReportJSON += " "
	if err := VerifyQEMUFlushContract(changed, qemuSHA256); err == nil {
		t.Fatal("flush contract accepted changed embedded report bytes")
	}

	var report qemuFlushProbeReport
	if err := json.Unmarshal([]byte(contract.ReportJSON), &report); err != nil {
		t.Fatal(err)
	}
	faulted := report.Cases["injected_flush_error"]
	faulted.QEMUExitCode = 0
	report.Cases["injected_flush_error"] = faulted
	data, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(data)
	incorrect := QEMUFlushContract{ReportSHA256: hex.EncodeToString(digest[:]), ReportJSON: string(data)}
	if err := VerifyQEMUFlushContract(incorrect, qemuSHA256); err == nil {
		t.Fatal("flush contract accepted an injected-flush case without nonzero exit")
	}
}

func TestBackendProfileCanUseHostRuntimeLibraries(t *testing.T) {
	fixture := newBackendProfileFixture(t)
	backend, err := BuildBackendProfile(testBackendID, fixture.qemu, fixture.qemuImg, fixture.dataDir, fixture.firmware, "", fixture.flushEvidence)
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
		_, err := BuildBackendProfile(testBackendID, fixture.qemu, fixture.qemuImg, fixture.dataDir, fixture.firmware, fixture.runtimeLibs+string(os.PathListSeparator)+"/unpinned", fixture.flushEvidence)
		if err == nil {
			t.Fatal("BuildBackendProfile accepted a runtime path list")
		}
	})
	t.Run("runtime library tree changed after profile write", func(t *testing.T) {
		fixture := newBackendProfileFixture(t)
		backend, err := BuildBackendProfile(testBackendID, fixture.qemu, fixture.qemuImg, fixture.dataDir, fixture.firmware, fixture.runtimeLibs, fixture.flushEvidence)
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
	root, qemu, qemuImg, dataDir, firmware, runtimeLibs, flushEvidence string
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
	flushEvidence := filepath.Join(root, "flush-evidence.json")
	contract := validTestQEMUFlushContract(t, fileHashForTest(t, qemu))
	if err := os.WriteFile(flushEvidence, []byte(contract.ReportJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	return backendProfileFixture{root: root, qemu: qemu, qemuImg: qemuImg, dataDir: dataDir, firmware: firmware, runtimeLibs: runtimeLibs, flushEvidence: flushEvidence}
}

func validTestQEMUFlushContract(t *testing.T, qemuSHA256 string) QEMUFlushContract {
	t.Helper()
	newCase := func(injected bool, exit int, stderr string) qemuFlushCase {
		var event qemuShutdownEvent
		event.Event = "SHUTDOWN"
		event.Data.Guest = true
		event.Data.Reason = "guest-shutdown"
		event.Timestamp.Seconds = 1
		event.Timestamp.Microseconds = 2
		return qemuFlushCase{FlushErrorInjected: injected, ExpectedExitCode: exit, QEMUExitCode: exit,
			QMPShutdownEvent: event, GuestPoweroffMarker: true, TestBlockWritePersisted: true,
			SerialTail: "MACEMU_GUEST_POWEROFF_TEST\r\n", QEMUStderrTail: stderr}
	}
	report := qemuFlushProbeReport{SchemaVersion: 1, QEMUSHA256: qemuSHA256,
		GuestKernelSHA256: flushProbeKernelSHA, GuestInitramfsSHA256: flushProbeInitrdSHA,
		TestInitramfsSHA256: flushProbeInitrdSHA, Guest: "Alpine Linux ARM64 test initramfs",
		Cases: map[string]qemuFlushCase{"normal_flush": newCase(false, 0, ""),
			"injected_flush_error": newCase(true, 1, "VM shutdown failed with error -5")},
		QualificationBoundary: flushProbeBoundary, PinnedKernelSHA256: flushProbeKernelSHA,
		PinnedInitramfsSHA256: flushProbeInitrdSHA, Outcome: "passed"}
	data, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(data)
	return QEMUFlushContract{ReportSHA256: hex.EncodeToString(digest[:]), ReportJSON: string(data)}
}

func fileHashForTest(t *testing.T, filename string) string {
	t.Helper()
	digest, err := hashFile(filename)
	if err != nil {
		t.Fatal(err)
	}
	return digest
}
