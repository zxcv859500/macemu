package supervisor

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReadGuestShutdownEvidenceBindsSingleQMPEvent(t *testing.T) {
	log := "{\"observed_at\":\"2026-12-13T00:00:00Z\",\"kind\":\"event\",\"record\":{\"name\":\"SHUTDOWN\",\"data\":{\"guest\":true,\"reason\":\"guest-shutdown\"},\"timestamp\":{\"seconds\":1797120000,\"microseconds\":123456}}}\n"
	stop := StopResult{ProcessExited: true, GuestShutdown: true, Method: "guest-powerdown", ExitCode: 0}
	runDir := writeQMPShutdownFixture(t, log)

	evidence, digest, err := ReadGuestShutdownEvidence(runDir, stop)
	if err != nil {
		t.Fatal(err)
	}
	wantDigest := sha256.Sum256([]byte(log))
	if evidence.Event != "SHUTDOWN" || !evidence.Guest || evidence.Reason != "guest-shutdown" ||
		evidence.Timestamp != (QMPShutdownTimestamp{Seconds: 1797120000, Microseconds: 123456}) ||
		digest != hex.EncodeToString(wantDigest[:]) {
		t.Fatalf("evidence=%+v digest=%s", evidence, digest)
	}
}

func TestReadGuestShutdownEvidenceAcceptsGuestShutdownBeforeSupervisorStop(t *testing.T) {
	log := "{\"observed_at\":\"2026-12-13T00:00:00Z\",\"kind\":\"event\",\"record\":{\"name\":\"SHUTDOWN\",\"data\":{\"guest\":true,\"reason\":\"guest-shutdown\"},\"timestamp\":{\"seconds\":1797120000,\"microseconds\":0}}}\n"
	runDir := writeQMPShutdownFixture(t, log)
	stop := StopResult{ProcessExited: true, GuestShutdown: true, Method: "guest-shutdown", ExitCode: 0}
	if _, _, err := ReadGuestShutdownEvidence(runDir, stop); err != nil {
		t.Fatalf("read guest-initiated shutdown evidence: %v", err)
	}
}

func TestReadGuestShutdownEvidenceRejectsUntrustworthyLogsAndStopResults(t *testing.T) {
	valid := "{\"observed_at\":\"2026-12-13T00:00:00Z\",\"kind\":\"event\",\"record\":{\"name\":\"SHUTDOWN\",\"data\":{\"guest\":true,\"reason\":\"guest-shutdown\"},\"timestamp\":{\"seconds\":1797120000,\"microseconds\":0}}}\n"
	duplicate := valid + valid
	nonGuest := strings.Replace(valid, `"guest":true`, `"guest":false`, 1)
	truncated := valid + "{\"observed_at\":"
	for name, fixture := range map[string]string{"duplicate shutdown": duplicate, "host shutdown": nonGuest, "partial record": truncated} {
		t.Run(name, func(t *testing.T) {
			runDir := writeQMPShutdownFixture(t, fixture)
			stop := StopResult{ProcessExited: true, GuestShutdown: true, Method: "guest-powerdown", ExitCode: 0}
			if _, _, err := ReadGuestShutdownEvidence(runDir, stop); err == nil {
				t.Fatal("untrustworthy QMP evidence accepted")
			}
		})
	}
	runDir := writeQMPShutdownFixture(t, valid)
	forced := StopResult{ProcessExited: true, GuestShutdown: true, Method: "qmp-quit", ExitCode: 0}
	if _, _, err := ReadGuestShutdownEvidence(runDir, forced); err == nil {
		t.Fatal("forced QMP quit accepted")
	}
}

func writeQMPShutdownFixture(t *testing.T, contents string) string {
	t.Helper()
	runDir := t.TempDir()
	if err := os.Chmod(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(runDir, "qmp.jsonl"), []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	return runDir
}
