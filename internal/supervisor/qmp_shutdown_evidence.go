package supervisor

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
)

const maxQMPShutdownLogBytes = 64 << 20

type QMPShutdownTimestamp struct {
	Seconds      int64 `json:"seconds"`
	Microseconds int64 `json:"microseconds"`
}

type QMPShutdownEvidence struct {
	Event     string               `json:"event"`
	Guest     bool                 `json:"guest"`
	Reason    string               `json:"reason"`
	Timestamp QMPShutdownTimestamp `json:"timestamp"`
}

// ReadGuestShutdownEvidence extracts the sole guest-initiated SHUTDOWN event
// from the supervisor's complete private QMP log and binds its digest. A
// StopResult boolean alone is not enough to qualify a retained disk pair.
func ReadGuestShutdownEvidence(runDir string, stop StopResult) (QMPShutdownEvidence, string, error) {
	if !filepath.IsAbs(runDir) || filepath.Clean(runDir) != runDir {
		return QMPShutdownEvidence{}, "", errors.New("QMP shutdown evidence: run directory must be absolute and clean")
	}
	if (stop.Method != "guest-powerdown" && stop.Method != "guest-shutdown") || stop.Forced || !stop.ProcessExited || !stop.GuestShutdown || stop.ExitCode != 0 ||
		stop.QMPLogTruncated || stop.QMPLogDiscardedBytes != 0 || stop.OutputLogError != "" || stop.SerialLogError != "" {
		return QMPShutdownEvidence{}, "", errors.New("QMP shutdown evidence: final stop result is incomplete, forced, truncated, or unsuccessful")
	}
	if err := requirePrivateDirectory(runDir); err != nil {
		return QMPShutdownEvidence{}, "", fmt.Errorf("QMP shutdown evidence: run directory: %w", err)
	}
	data, err := readPrivateQMPLog(runDir)
	if err != nil {
		return QMPShutdownEvidence{}, "", err
	}
	digest := sha256.Sum256(data)
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 4096), 1<<20)
	var found *QMPShutdownEvidence
	lineNumber := 0
	for scanner.Scan() {
		lineNumber++
		line := scanner.Bytes()
		var entry struct {
			ObservedAt string          `json:"observed_at"`
			Kind       string          `json:"kind"`
			Record     json.RawMessage `json:"record"`
		}
		if err := decodeStrictQMPJSON(line, &entry, "observed_at", "kind", "record"); err != nil {
			return QMPShutdownEvidence{}, "", fmt.Errorf("QMP shutdown evidence: log line %d: %w", lineNumber, err)
		}
		if _, err := time.Parse(time.RFC3339Nano, entry.ObservedAt); err != nil {
			return QMPShutdownEvidence{}, "", fmt.Errorf("QMP shutdown evidence: log line %d has an invalid observation time", lineNumber)
		}
		switch entry.Kind {
		case "event":
			var event struct {
				Name      string          `json:"name"`
				Data      json.RawMessage `json:"data"`
				Timestamp json.RawMessage `json:"timestamp"`
			}
			if err := decodeStrictQMPJSON(entry.Record, &event, "name", "data", "timestamp"); err != nil {
				return QMPShutdownEvidence{}, "", fmt.Errorf("QMP shutdown evidence: log line %d event: %w", lineNumber, err)
			}
			if event.Name != "SHUTDOWN" {
				continue
			}
			if found != nil {
				return QMPShutdownEvidence{}, "", errors.New("QMP shutdown evidence: multiple SHUTDOWN events were recorded")
			}
			var data struct {
				Guest  bool   `json:"guest"`
				Reason string `json:"reason"`
			}
			if err := decodeStrictQMPJSON(event.Data, &data, "guest", "reason"); err != nil {
				return QMPShutdownEvidence{}, "", fmt.Errorf("QMP shutdown evidence: invalid SHUTDOWN data: %w", err)
			}
			var timestamp QMPShutdownTimestamp
			if err := decodeStrictQMPJSON(event.Timestamp, &timestamp, "seconds", "microseconds"); err != nil {
				return QMPShutdownEvidence{}, "", fmt.Errorf("QMP shutdown evidence: invalid SHUTDOWN timestamp: %w", err)
			}
			found = &QMPShutdownEvidence{Event: event.Name, Guest: data.Guest, Reason: data.Reason, Timestamp: timestamp}
		case "truncated":
			return QMPShutdownEvidence{}, "", errors.New("QMP shutdown evidence: QMP log contains a truncation marker")
		case "session", "request", "response":
		default:
			return QMPShutdownEvidence{}, "", fmt.Errorf("QMP shutdown evidence: unsupported log record kind %q", entry.Kind)
		}
	}
	if err := scanner.Err(); err != nil {
		return QMPShutdownEvidence{}, "", fmt.Errorf("QMP shutdown evidence: scan QMP log: %w", err)
	}
	if found == nil || found.Event != "SHUTDOWN" || !found.Guest || found.Reason != "guest-shutdown" ||
		found.Timestamp.Seconds <= 0 || found.Timestamp.Microseconds < 0 || found.Timestamp.Microseconds >= 1_000_000 {
		return QMPShutdownEvidence{}, "", errors.New("QMP shutdown evidence: expected one SHUTDOWN guest=true reason=guest-shutdown event with a valid timestamp")
	}
	return *found, hex.EncodeToString(digest[:]), nil
}

func readPrivateQMPLog(runDir string) ([]byte, error) {
	root, err := os.OpenRoot(runDir)
	if err != nil {
		return nil, fmt.Errorf("QMP shutdown evidence: open run root: %w", err)
	}
	defer root.Close()
	before, err := root.Lstat("qmp.jsonl")
	if err != nil {
		return nil, fmt.Errorf("QMP shutdown evidence: inspect qmp.jsonl: %w", err)
	}
	if before.Mode()&os.ModeSymlink != 0 || !before.Mode().IsRegular() || before.Mode().Perm()&0o077 != 0 ||
		before.Size() <= 0 || before.Size() > maxQMPShutdownLogBytes {
		return nil, errors.New("QMP shutdown evidence: qmp.jsonl must be a private bounded regular file")
	}
	file, err := root.Open("qmp.jsonl")
	if err != nil {
		return nil, fmt.Errorf("QMP shutdown evidence: open qmp.jsonl: %w", err)
	}
	defer file.Close()
	after, err := file.Stat()
	if err != nil || !os.SameFile(before, after) || !after.Mode().IsRegular() || after.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("QMP shutdown evidence: qmp.jsonl changed while opening or is not private")
	}
	data, err := io.ReadAll(io.LimitReader(file, maxQMPShutdownLogBytes+1))
	if err != nil || int64(len(data)) != before.Size() || int64(len(data)) > maxQMPShutdownLogBytes {
		return nil, errors.New("QMP shutdown evidence: qmp.jsonl changed while reading or exceeds its limit")
	}
	if len(data) == 0 || data[len(data)-1] != '\n' {
		return nil, errors.New("QMP shutdown evidence: qmp.jsonl is empty or ends with a partial record")
	}
	return data, nil
}

func decodeStrictQMPJSON(data []byte, target any, allowed ...string) error {
	if len(data) == 0 || len(data) > 1<<20 {
		return errors.New("JSON record is empty or oversized")
	}
	if err := rejectDuplicateControlKeys(data); err != nil {
		return err
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	var extra any
	if !errors.Is(decoder.Decode(&extra), io.EOF) {
		return errors.New("trailing JSON data")
	}
	return requireQMPFields(data, allowed)
}

func requireQMPFields(data []byte, allowed []string) error {
	var object map[string]json.RawMessage
	if err := json.Unmarshal(data, &object); err != nil {
		return err
	}
	for _, field := range allowed {
		if _, exists := object[field]; !exists {
			return fmt.Errorf("missing required field %q", field)
		}
	}
	return nil
}
