package supervisor

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestWriteGuestJobPreDispatchFailureIsPrivateAndReadable(t *testing.T) {
	runDir := t.TempDir()
	if err := os.Chmod(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := writeGuestJobPreDispatchFailure(runDir, "run-diagnostic-001", "request-diagnostic-001", "GUEST_SOURCE_TRANSFER_FAILED", "GUEST_SOURCE_TRANSFER_FAILED: SFTP phase failed", "SFTP phase failed; process_error=exit status 1; stderr=server rejected path"); err != nil {
		t.Fatalf("write guest job diagnostic: %v", err)
	}
	path := filepath.Join(runDir, "private", "job-pre-dispatch-failure.json")
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("diagnostic permissions=%o, want 0600", info.Mode().Perm())
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var record guestJobPreDispatchFailureRecord
	if err := json.Unmarshal(data, &record); err != nil {
		t.Fatal(err)
	}
	if record.RunID != "run-diagnostic-001" || record.RequestID != "request-diagnostic-001" ||
		record.ReasonCode != "GUEST_SOURCE_TRANSFER_FAILED" || record.Diagnostic == "" || record.ObservedAtUTC == "" {
		t.Fatalf("diagnostic record=%+v", record)
	}
}
