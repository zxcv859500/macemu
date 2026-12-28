package supervisor

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"time"
)

type guestJobPreDispatchFailureRecord struct {
	SchemaVersion int    `json:"schema_version"`
	RunID         string `json:"run_id"`
	RequestID     string `json:"request_id"`
	ReasonCode    string `json:"reason_code"`
	Error         string `json:"error"`
	Diagnostic    string `json:"diagnostic"`
	ObservedAtUTC string `json:"observed_at_utc"`
}

func writeGuestJobPreDispatchFailure(runDir, runID, requestID, reasonCode, message, diagnostic string) error {
	if runDir == "" || runID == "" || requestID == "" || reasonCode == "" || diagnostic == "" {
		return errors.New("guest job pre-dispatch failure diagnostic is incomplete")
	}
	privateDir := filepath.Join(runDir, "private")
	if err := ensurePrivateGCSubdirectory(runDir, privateDir); err != nil {
		return err
	}
	record := guestJobPreDispatchFailureRecord{
		SchemaVersion: 1,
		RunID:         runID,
		RequestID:     requestID,
		ReasonCode:    reasonCode,
		Error:         message,
		Diagnostic:    diagnostic,
		ObservedAtUTC: time.Now().UTC().Format(time.RFC3339Nano),
	}
	encoded, err := json.MarshalIndent(record, "", "  ")
	if err != nil {
		return err
	}
	encoded = append(encoded, '\n')
	return atomicWrite(filepath.Join(privateDir, "job-pre-dispatch-failure.json"), encoded)
}
