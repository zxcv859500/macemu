// Package provisioning validates pinned HTTPS artifacts used by controlled
// guest provisioning operations.
package provisioning

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"

	"github.com/zxcv859500/macemu/internal/provisionproxy"
)

const (
	ManifestVersion    = 1
	maxManifestBytes   = 256 << 10
	maxArtifactCount   = 64
	maxArtifactBytes   = uint64(8) << 30
	maxTotalBytes      = uint64(16) << 30
	maxSourceURLLength = 4096
)

// Manifest pins exact HTTPS artifact locations, sizes, and SHA-256 digests.
// It contains no install commands, credentials, or destination paths.
type Manifest struct {
	SchemaVersion int        `json:"schema_version"`
	PlanID        string     `json:"plan_id"`
	SourceHosts   []string   `json:"source_hosts"`
	Artifacts     []Artifact `json:"artifacts"`
}

// Artifact identifies one create-only file to download into the private run
// directory. ID is also used as its safe local filename.
type Artifact struct {
	ID        string `json:"id"`
	URL       string `json:"url"`
	SizeBytes uint64 `json:"size_bytes"`
	SHA256    string `json:"sha256"`
}

// Parse strictly decodes and validates a bounded provisioning manifest.
func Parse(data []byte) (Manifest, error) {
	if len(data) == 0 || len(data) > maxManifestBytes {
		return Manifest{}, fmt.Errorf("provisioning manifest: size must be between 1 and %d bytes", maxManifestBytes)
	}
	if err := rejectDuplicateKeys(data); err != nil {
		return Manifest{}, fmt.Errorf("provisioning manifest: %w", err)
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var manifest Manifest
	if err := decoder.Decode(&manifest); err != nil {
		return Manifest{}, fmt.Errorf("provisioning manifest: decode: %w", err)
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			return Manifest{}, errors.New("provisioning manifest: trailing JSON value")
		}
		return Manifest{}, fmt.Errorf("provisioning manifest: trailing data: %w", err)
	}
	if err := manifest.Validate(); err != nil {
		return Manifest{}, err
	}
	return manifest, nil
}

// Validate rejects ambiguous host policy, unbounded downloads, unsafe IDs,
// and artifact URLs that do not match an exact source host.
func (manifest Manifest) Validate() error {
	if manifest.SchemaVersion != ManifestVersion {
		return fmt.Errorf("provisioning manifest: schema_version must be %d", ManifestVersion)
	}
	if !validID(manifest.PlanID) {
		return errors.New("provisioning manifest: plan_id must be a bounded path-safe identifier")
	}
	if len(manifest.SourceHosts) == 0 || len(manifest.SourceHosts) > 256 {
		return errors.New("provisioning manifest: source_hosts count must be between 1 and 256")
	}
	if _, err := provisionproxy.New(manifest.SourceHosts); err != nil {
		return fmt.Errorf("provisioning manifest: invalid source host list: %w", err)
	}
	if len(manifest.Artifacts) == 0 || len(manifest.Artifacts) > maxArtifactCount {
		return fmt.Errorf("provisioning manifest: artifacts count must be between 1 and %d", maxArtifactCount)
	}
	hosts := make(map[string]struct{}, len(manifest.SourceHosts))
	for _, value := range manifest.SourceHosts {
		hosts[strings.ToLower(strings.TrimSuffix(value, "."))] = struct{}{}
	}
	seenIDs := make(map[string]struct{}, len(manifest.Artifacts))
	seenURLs := make(map[string]struct{}, len(manifest.Artifacts))
	var total uint64
	for _, artifact := range manifest.Artifacts {
		if !validID(artifact.ID) {
			return errors.New("provisioning manifest: artifact id must be a bounded path-safe identifier")
		}
		if _, exists := seenIDs[artifact.ID]; exists {
			return fmt.Errorf("provisioning manifest: duplicate artifact id %q", artifact.ID)
		}
		seenIDs[artifact.ID] = struct{}{}
		if len(artifact.URL) == 0 || len(artifact.URL) > maxSourceURLLength || strings.TrimSpace(artifact.URL) != artifact.URL {
			return fmt.Errorf("provisioning manifest: artifact %q URL is empty, oversized, or has surrounding whitespace", artifact.ID)
		}
		parsed, err := url.Parse(artifact.URL)
		if err != nil || parsed.Scheme != "https" || parsed.Opaque != "" || parsed.User != nil || parsed.Fragment != "" || parsed.RawQuery != "" || parsed.Hostname() == "" {
			return fmt.Errorf("provisioning manifest: artifact %q must use a credential-free HTTPS URL without a query or fragment", artifact.ID)
		}
		if port := parsed.Port(); port != "" && port != "443" {
			return fmt.Errorf("provisioning manifest: artifact %q URL must use HTTPS port 443", artifact.ID)
		}
		host := strings.ToLower(strings.TrimSuffix(parsed.Hostname(), "."))
		if _, ok := hosts[host]; !ok {
			return fmt.Errorf("provisioning manifest: artifact %q URL host is not in source_hosts", artifact.ID)
		}
		if _, exists := seenURLs[artifact.URL]; exists {
			return fmt.Errorf("provisioning manifest: duplicate artifact URL for %q", artifact.ID)
		}
		seenURLs[artifact.URL] = struct{}{}
		if artifact.SizeBytes == 0 || artifact.SizeBytes > maxArtifactBytes || total > maxTotalBytes-artifact.SizeBytes {
			return fmt.Errorf("provisioning manifest: artifact %q size exceeds the bounded download budget", artifact.ID)
		}
		total += artifact.SizeBytes
		if len(artifact.SHA256) != 64 || strings.ToLower(artifact.SHA256) != artifact.SHA256 {
			return fmt.Errorf("provisioning manifest: artifact %q SHA-256 must be 64 lowercase hexadecimal characters", artifact.ID)
		}
		if _, err := hex.DecodeString(artifact.SHA256); err != nil {
			return fmt.Errorf("provisioning manifest: artifact %q SHA-256 is not hexadecimal", artifact.ID)
		}
	}
	return nil
}

func validID(value string) bool {
	if value == "" || len(value) > 128 || strings.TrimSpace(value) != value {
		return false
	}
	for index, char := range value {
		valid := char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z' || char >= '0' && char <= '9' || char == '-' || char == '_' || char == '.'
		if !valid || index == 0 && !(char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z' || char >= '0' && char <= '9') {
			return false
		}
	}
	return value != "." && value != ".."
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
