package guestprobe

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
)

var authRotationRunIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// AuthRotationEvidence records checks completed by RotateToPerRunCredentials.
// It contains only public-key fingerprints and boolean observations.
type AuthRotationEvidence struct {
	SchemaVersion                  int    `json:"schema_version"`
	RunID                          string `json:"run_id"`
	GuestHostKeySHA256             string `json:"guest_host_key_sha256"`
	BootstrapPublicKeySHA256       string `json:"bootstrap_public_key_sha256"`
	PerRunPublicKeySHA256          string `json:"per_run_public_key_sha256"`
	PerRunAuthorizationInstalled   bool   `json:"per_run_authorization_installed"`
	PerRunAuthorizationVerified    bool   `json:"per_run_authorization_verified"`
	BootstrapAuthorizationRemoved  bool   `json:"bootstrap_authorization_removed"`
	BootstrapAuthorizationRejected bool   `json:"bootstrap_authorization_rejected"`
	KnownHostsUnchanged            bool   `json:"known_hosts_unchanged"`
	PrivateIdentityRemoved         bool   `json:"private_identity_removed"`
}

// Validate checks the supported schema and evidence relationships.
func (e AuthRotationEvidence) Validate() error {
	if e.SchemaVersion != 1 || !validAuthRotationRunID(e.RunID) {
		return errors.New("authentication rotation evidence has an unsupported schema or run ID")
	}
	for _, digest := range []string{e.GuestHostKeySHA256, e.BootstrapPublicKeySHA256, e.PerRunPublicKeySHA256} {
		if !validAuthRotationDigest(digest) {
			return errors.New("authentication rotation evidence contains an invalid SHA-256 digest")
		}
	}
	if e.BootstrapPublicKeySHA256 == e.PerRunPublicKeySHA256 || !e.PerRunAuthorizationInstalled ||
		!e.PerRunAuthorizationVerified || !e.BootstrapAuthorizationRemoved || !e.BootstrapAuthorizationRejected ||
		!e.KnownHostsUnchanged {
		return errors.New("authentication rotation evidence does not record a verified key replacement")
	}
	return nil
}

// ParseAuthRotationEvidence strictly decodes a private run-authentication record.
func ParseAuthRotationEvidence(data []byte, expectedRunID string) (AuthRotationEvidence, error) {
	if len(data) == 0 || len(data) > 16<<10 {
		return AuthRotationEvidence{}, errors.New("authentication rotation evidence is empty or oversized")
	}
	if err := rejectDuplicateAuthJSONKeys(data); err != nil {
		return AuthRotationEvidence{}, fmt.Errorf("authentication rotation evidence JSON: %w", err)
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var evidence AuthRotationEvidence
	if err := decoder.Decode(&evidence); err != nil {
		return AuthRotationEvidence{}, fmt.Errorf("decode authentication rotation evidence: %w", err)
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return AuthRotationEvidence{}, errors.New("authentication rotation evidence has trailing JSON data")
	}
	if err := evidence.Validate(); err != nil {
		return AuthRotationEvidence{}, err
	}
	if expectedRunID == "" || evidence.RunID != expectedRunID {
		return AuthRotationEvidence{}, errors.New("authentication rotation evidence does not match the expected run")
	}
	return evidence, nil
}

func writeAuthRotationEvidence(filename string, evidence AuthRotationEvidence, replace bool) error {
	if err := evidence.Validate(); err != nil {
		return err
	}
	data, err := json.Marshal(evidence)
	if err != nil {
		return err
	}
	data = append(data, '\n')
	directory := filepath.Dir(filename)
	if err := requirePrivateDirectory(directory); err != nil {
		return err
	}
	if !replace {
		file, err := os.OpenFile(filename, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
		writeErr := file.Chmod(0o600)
		if writeErr == nil {
			_, writeErr = file.Write(data)
		}
		if writeErr == nil {
			writeErr = file.Sync()
		}
		closeErr := file.Close()
		if err := errors.Join(writeErr, closeErr); err != nil {
			_ = os.Remove(filename)
			return err
		}
		if err := syncAuthRotationDirectory(directory); err != nil {
			_ = os.Remove(filename)
			return err
		}
		return nil
	}
	info, err := os.Lstat(filename)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
		return errors.New("authentication rotation evidence is not a private regular file")
	}
	temporary, err := os.CreateTemp(directory, ".auth-rotation-*.tmp")
	if err != nil {
		return err
	}
	temporaryPath := temporary.Name()
	defer os.Remove(temporaryPath)
	if err := temporary.Chmod(0o600); err != nil {
		_ = temporary.Close()
		return err
	}
	if _, err := temporary.Write(data); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	if err := os.Rename(temporaryPath, filename); err != nil {
		return err
	}
	return syncAuthRotationDirectory(directory)
}

func syncAuthRotationDirectory(path string) error {
	directory, err := os.Open(path)
	if err != nil {
		return err
	}
	defer directory.Close()
	return directory.Sync()
}

func validAuthRotationRunID(value string) bool {
	return authRotationRunIDPattern.MatchString(value)
}

func validAuthRotationDigest(value string) bool {
	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == sha256.Size
}

func rejectDuplicateAuthJSONKeys(data []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	var walk func() error
	walk = func() error {
		token, err := decoder.Token()
		if err != nil {
			return err
		}
		delimiter, ok := token.(json.Delim)
		if !ok {
			return nil
		}
		switch delimiter {
		case '{':
			seen := map[string]struct{}{}
			for decoder.More() {
				keyToken, err := decoder.Token()
				if err != nil {
					return err
				}
				key, ok := keyToken.(string)
				if !ok {
					return errors.New("object key is not a string")
				}
				if _, exists := seen[key]; exists {
					return fmt.Errorf("duplicate object key %q", key)
				}
				seen[key] = struct{}{}
				if err := walk(); err != nil {
					return err
				}
			}
			_, err := decoder.Token()
			return err
		case '[':
			for decoder.More() {
				if err := walk(); err != nil {
					return err
				}
			}
			_, err := decoder.Token()
			return err
		default:
			return errors.New("unexpected JSON delimiter")
		}
	}
	if err := walk(); err != nil {
		return err
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return errors.New("trailing JSON data")
	}
	return nil
}
