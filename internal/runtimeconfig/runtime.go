// Package runtimeconfig parses the strict V1 host runtime configuration from
// SPEC §11.1. Parsing it does not authorize a run or prove backend readiness.
package runtimeconfig

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

const SchemaVersion = 1

const maxConfigBytes = 1 << 20

const (
	maxVCPUs          = 4
	maxGuestMemoryMiB = 8192
	maxBootTimeout    = 900
	maxReadyTimeout   = 600
	maxIdleTimeout    = 300
	// APFS and NVRAM teardown can take longer than the previous 30-second
	// cap on a busy Cloud guest. Keep shutdown bounded while allowing enough
	// time for the guest to finish its own flush and unmount sequence.
	maxShutdownTimeout = 120
)

// Runtime is the SPEC V1 runtime selection. Values are validated before use.
type Runtime struct {
	SchemaVersion int       `json:"schema_version"`
	BackendID     string    `json:"backend_id"`
	ImageID       string    `json:"image_id"`
	Resources     Resources `json:"resources"`
	Graphics      string    `json:"graphics"`
	Network       Network   `json:"network"`
	Storage       Storage   `json:"storage"`
	Readiness     Readiness `json:"readiness"`
	Timeouts      Timeouts  `json:"timeouts_seconds"`
	RetryCount    int       `json:"retry_count"`
}

type Resources struct {
	VCPUs          int `json:"vcpus"`
	GuestMemoryMiB int `json:"guest_memory_mib"`
}

type Network struct {
	GuestEgress string `json:"guest_egress"`
	SSHBind     string `json:"ssh_bind"`
}

type Storage struct {
	ResetPolicy                     string `json:"reset_policy"`
	CopyMode                        string `json:"copy_mode"`
	RetainForPromotion              bool   `json:"retain_for_promotion,omitempty"`
	PromotionBootstrapCredentialRef string `json:"promotion_bootstrap_credential_ref,omitempty"`
}

type Readiness struct {
	Profile string `json:"profile"`
	Version int    `json:"version"`
}

type Timeouts struct {
	Boot      int `json:"boot"`
	Readiness int `json:"readiness"`
	Idle      int `json:"idle"`
	Shutdown  int `json:"shutdown"`
}

// Parse decodes a bounded, strict, duplicate-free JSON runtime config.
func Parse(data []byte) (Runtime, error) {
	if len(data) == 0 || len(data) > maxConfigBytes {
		return Runtime{}, fmt.Errorf("runtime config: size must be between 1 and %d bytes", maxConfigBytes)
	}
	if err := rejectDuplicateKeys(data); err != nil {
		return Runtime{}, fmt.Errorf("runtime config: %w", err)
	}
	var present map[string]json.RawMessage
	if err := json.Unmarshal(data, &present); err != nil {
		return Runtime{}, fmt.Errorf("runtime config: decode object: %w", err)
	}
	if present == nil {
		return Runtime{}, errors.New("runtime config: top-level value must be an object")
	}
	for _, key := range []string{
		"schema_version", "backend_id", "image_id", "resources", "graphics", "network",
		"storage", "readiness", "timeouts_seconds", "retry_count",
	} {
		value, ok := present[key]
		if !ok || bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return Runtime{}, fmt.Errorf("runtime config: required field %q is missing or null", key)
		}
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var config Runtime
	if err := decoder.Decode(&config); err != nil {
		return Runtime{}, fmt.Errorf("runtime config: decode: %w", err)
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			return Runtime{}, errors.New("runtime config: trailing JSON value")
		}
		return Runtime{}, fmt.Errorf("runtime config: trailing data: %w", err)
	}
	if err := config.Validate(); err != nil {
		return Runtime{}, err
	}
	return config, nil
}

// ReadFile reads a runtime config from a regular file no larger than 1 MiB.
func ReadFile(path string) (Runtime, error) {
	if path == "" {
		return Runtime{}, errors.New("runtime config: path is required")
	}
	info, err := os.Lstat(path)
	if err != nil {
		return Runtime{}, fmt.Errorf("runtime config: inspect file: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() > maxConfigBytes {
		return Runtime{}, errors.New("runtime config: file must be regular, not a symlink, and within size limit")
	}
	file, err := os.Open(path)
	if err != nil {
		return Runtime{}, fmt.Errorf("runtime config: open file: %w", err)
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil {
		return Runtime{}, fmt.Errorf("runtime config: stat opened file: %w", err)
	}
	if !os.SameFile(info, opened) {
		return Runtime{}, errors.New("runtime config: file changed while opening")
	}
	data, err := io.ReadAll(io.LimitReader(file, maxConfigBytes+1))
	if err != nil {
		return Runtime{}, fmt.Errorf("runtime config: read file: %w", err)
	}
	return Parse(data)
}

// Validate enforces V1's supported headless profile and conservative limits.
func (config Runtime) Validate() error {
	if config.SchemaVersion != SchemaVersion {
		return fmt.Errorf("runtime config: schema_version must be %d", SchemaVersion)
	}
	if !validIdentifier(config.BackendID) || !validIdentifier(config.ImageID) {
		return errors.New("runtime config: backend_id and image_id must be path-safe identifiers")
	}
	if err := ValidateResources(config.Resources); err != nil {
		return err
	}
	if config.Graphics != "none" {
		return errors.New("runtime config: graphics must be none in V1")
	}
	if config.Network.GuestEgress != "deny" || config.Network.SSHBind != "127.0.0.1" {
		return errors.New("runtime config: V1 network requires guest_egress=deny and ssh_bind=127.0.0.1")
	}
	if config.Storage.ResetPolicy != "fresh-root-and-aux" || config.Storage.CopyMode != "qualified-backend-default" {
		return errors.New("runtime config: V1 storage requires fresh-root-and-aux and qualified-backend-default")
	}
	if config.Storage.RetainForPromotion && config.Readiness.Profile != "native-smoke" {
		return errors.New("runtime config: retain_for_promotion requires native-smoke readiness")
	}
	if config.Storage.RetainForPromotion && config.Storage.PromotionBootstrapCredentialRef == "" {
		return errors.New("runtime config: retaining a promotion candidate requires a replacement bootstrap credential reference")
	}
	if !config.Storage.RetainForPromotion && config.Storage.PromotionBootstrapCredentialRef != "" {
		return errors.New("runtime config: promotion bootstrap credential reference requires retain_for_promotion")
	}
	if reference := config.Storage.PromotionBootstrapCredentialRef; reference != "" &&
		(len(reference) > 512 || strings.TrimSpace(reference) != reference || !strings.HasPrefix(reference, "secret://")) {
		return errors.New("runtime config: promotion bootstrap credential must be a valid secret reference")
	}
	if config.Readiness.Version != 1 || (config.Readiness.Profile != "os-probe" && config.Readiness.Profile != "native-smoke") {
		return errors.New("runtime config: readiness must select supported profile os-probe or native-smoke version 1")
	}
	if err := validateTimeout("boot", config.Timeouts.Boot, maxBootTimeout); err != nil {
		return err
	}
	if err := validateTimeout("readiness", config.Timeouts.Readiness, maxReadyTimeout); err != nil {
		return err
	}
	if err := validateTimeout("idle", config.Timeouts.Idle, maxIdleTimeout); err != nil {
		return err
	}
	if err := validateTimeout("shutdown", config.Timeouts.Shutdown, maxShutdownTimeout); err != nil {
		return err
	}
	if config.RetryCount < 0 {
		return errors.New("runtime config: retry_count cannot be negative")
	}
	return nil
}

func validateTimeout(name string, seconds, maximum int) error {
	if seconds < 1 || seconds > maximum {
		return fmt.Errorf("runtime config: %s timeout must be between 1 and %d seconds", name, maximum)
	}
	return nil
}

func validIdentifier(value string) bool {
	if value == "" || len(value) > 128 || value == "." || value == ".." || strings.TrimSpace(value) != value {
		return false
	}
	for _, char := range value {
		if (char >= 'a' && char <= 'z') || (char >= 'A' && char <= 'Z') ||
			(char >= '0' && char <= '9') || char == '-' || char == '_' || char == '.' {
			continue
		}
		return false
	}
	return true
}

func rejectDuplicateKeys(data []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	if err := consumeJSONValue(decoder); err != nil {
		return fmt.Errorf("invalid JSON: %w", err)
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("trailing JSON value")
		}
		return fmt.Errorf("trailing data: %w", err)
	}
	return nil
}

func consumeJSONValue(decoder *json.Decoder) error {
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delim, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := make(map[string]struct{})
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
				return fmt.Errorf("duplicate field %q", key)
			}
			seen[key] = struct{}{}
			if err := consumeJSONValue(decoder); err != nil {
				return err
			}
		}
		end, err := decoder.Token()
		if err != nil || end != json.Delim('}') {
			return errors.New("unterminated object")
		}
	case '[':
		for decoder.More() {
			if err := consumeJSONValue(decoder); err != nil {
				return err
			}
		}
		end, err := decoder.Token()
		if err != nil || end != json.Delim(']') {
			return errors.New("unterminated array")
		}
	default:
		return fmt.Errorf("unexpected delimiter %q", delim)
	}
	return nil
}
