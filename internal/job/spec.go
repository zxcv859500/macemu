// Package job validates versioned guest job requests before dispatch.
package job

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"
	"unicode/utf8"
)

const (
	SchemaVersion                = 1
	CanonicalizationVersion      = "macemu-job-json-v1"
	maxSpecBytes                 = 1 << 20
	maxRequestIDBytes            = 128
	maxCommandsHard              = 64
	maxArgumentsPerCommandHard   = 128
	maxArgumentBytesHard         = 32 << 10
	maxTotalArgumentBytesHard    = 128 << 10
	maxEnvironmentEntriesHard    = 64
	maxEnvironmentBytesHard      = 64 << 10
	maxSecretReferencesHard      = 32
	maxArtifactsHard             = 128
	maxJobTimeoutSecondsHard     = 60 * 60
	maxCommandTimeoutSecondsHard = 60 * 60
	maxArtifactLimitMiBHard      = 512
	maxArchiveBytesHard          = int64(4) << 30
	maxExpandedBytesHard         = int64(8) << 30
	maxArchiveEntriesHard        = 100_000
	maxCommandOutputBytesHard    = int64(64) << 20
	minArchiveFreeSpaceHard      = uint64(1) << 30
)

// Policy bounds resource-consuming fields that a syntactically valid request may set.
type Policy struct {
	MaxCommands              int
	MaxArgumentsPerCommand   int
	MaxArgumentBytes         int
	MaxTotalArgumentBytes    int
	MaxEnvironmentEntries    int
	MaxEnvironmentBytes      int
	MaxSecretReferences      int
	MaxArtifacts             int
	MaxJobTimeoutSeconds     int
	MaxCommandTimeoutSeconds int
	MaxArtifactLimitMiB      int
	MaxArchiveBytes          int64
	MaxExpandedBytes         int64
	MaxArchiveEntries        int
	MaxCommandOutputBytes    int64
	MinArchiveFreeSpaceBytes uint64
}

// DefaultPolicy is the fixed V1 upper bound. Deployments may construct a stricter policy.
func DefaultPolicy() Policy {
	return Policy{
		MaxCommands: maxCommandsHard, MaxArgumentsPerCommand: maxArgumentsPerCommandHard,
		MaxArgumentBytes: maxArgumentBytesHard, MaxTotalArgumentBytes: maxTotalArgumentBytesHard,
		MaxEnvironmentEntries: maxEnvironmentEntriesHard, MaxEnvironmentBytes: maxEnvironmentBytesHard,
		MaxSecretReferences: maxSecretReferencesHard, MaxArtifacts: maxArtifactsHard,
		MaxJobTimeoutSeconds: maxJobTimeoutSecondsHard, MaxCommandTimeoutSeconds: maxCommandTimeoutSecondsHard,
		MaxArtifactLimitMiB: maxArtifactLimitMiBHard, MaxArchiveBytes: maxArchiveBytesHard,
		MaxExpandedBytes: maxExpandedBytesHard, MaxArchiveEntries: maxArchiveEntriesHard,
		MaxCommandOutputBytes: maxCommandOutputBytesHard, MinArchiveFreeSpaceBytes: minArchiveFreeSpaceHard,
	}
}

// Spec is one strict V1 guest job request.
type Spec struct {
	SchemaVersion    int               `json:"schema_version"`
	RequestID        string            `json:"request_id"`
	Profile          Profile           `json:"profile"`
	Source           Source            `json:"source"`
	WorkingDirectory string            `json:"working_directory"`
	Commands         []Command         `json:"commands"`
	Environment      map[string]string `json:"environment"`
	SecretRefs       []string          `json:"secret_refs"`
	Artifacts        []Artifact        `json:"artifacts"`
	ArtifactLimitMiB int               `json:"artifact_limit_mib"`
	TimeoutSeconds   int               `json:"timeout_seconds"`
}

// Profile chooses one built-in job contract.
type Profile struct {
	Name    string `json:"name"`
	Version int    `json:"version"`
}

// Source identifies the caller-provided source archive.
type Source struct {
	Archive string `json:"archive"`
	SHA256  string `json:"sha256"`
}

// Command is one argv vector executed without a shell.
type Command struct {
	Argv           []string `json:"argv"`
	TimeoutSeconds int      `json:"timeout_seconds"`
}

// Artifact identifies a file to collect from the extracted source root.
type Artifact struct {
	Path     string `json:"path"`
	Required bool   `json:"required"`
}

// CanonicalIdentity records the versioned canonical bytes and digest used for deduplication.
type CanonicalIdentity struct {
	Version string
	JSON    []byte
	Digest  string
}

// Decode parses bounded strict JSON and validates it with the default V1 policy.
func Decode(data []byte) (Spec, error) {
	if len(data) > maxSpecBytes {
		return Spec{}, fmt.Errorf("job spec: exceeds %d bytes", maxSpecBytes)
	}
	if err := rejectDuplicateKeys(data); err != nil {
		return Spec{}, fmt.Errorf("job spec: %w", err)
	}
	var spec Spec
	if err := decodeStrictObject(data, &spec,
		"schema_version", "request_id", "profile", "source", "working_directory", "commands",
		"environment", "secret_refs", "artifacts", "artifact_limit_mib", "timeout_seconds"); err != nil {
		return Spec{}, fmt.Errorf("job spec: decode: %w", err)
	}
	if err := requireObjectField(data, "profile"); err != nil {
		return Spec{}, err
	}
	if err := requireObjectField(data, "source"); err != nil {
		return Spec{}, err
	}
	if err := requireObjectField(data, "environment"); err != nil {
		return Spec{}, err
	}
	if err := requireArrayField(data, "commands"); err != nil {
		return Spec{}, err
	}
	if err := requireArrayField(data, "secret_refs"); err != nil {
		return Spec{}, err
	}
	if err := requireArrayField(data, "artifacts"); err != nil {
		return Spec{}, err
	}
	if err := validateNestedObjects(data); err != nil {
		return Spec{}, err
	}
	if spec.Environment == nil {
		spec.Environment = map[string]string{}
	}
	if spec.Commands == nil {
		spec.Commands = []Command{}
	}
	if spec.SecretRefs == nil {
		spec.SecretRefs = []string{}
	}
	if spec.Artifacts == nil {
		spec.Artifacts = []Artifact{}
	}
	if err := spec.Validate(DefaultPolicy()); err != nil {
		return Spec{}, err
	}
	return spec, nil
}

// Validate enforces SPEC V1 shape and resource limits before dispatch.
func (s Spec) Validate(policy Policy) error {
	if err := validatePolicy(policy); err != nil {
		return err
	}
	if s.SchemaVersion != SchemaVersion {
		return fmt.Errorf("job spec: schema_version must be %d", SchemaVersion)
	}
	if !validIdentifier(s.RequestID, maxRequestIDBytes) {
		return errors.New("job spec: request_id is not a bounded path-safe identifier")
	}
	if s.Profile.Name != "native-cli" || s.Profile.Version != 1 {
		return fmt.Errorf("job spec: unsupported profile %q version %d", s.Profile.Name, s.Profile.Version)
	}
	if err := validateRelativePath(s.Source.Archive, "source.archive", false); err != nil {
		return err
	}
	if !validSHA256(s.Source.SHA256) {
		return errors.New("job spec: source.sha256 must contain 64 hexadecimal characters")
	}
	if err := validateRelativePath(s.WorkingDirectory, "working_directory", true); err != nil {
		return err
	}
	if len(s.Commands) == 0 || len(s.Commands) > policy.MaxCommands {
		return fmt.Errorf("job spec: commands count must be between 1 and %d", policy.MaxCommands)
	}
	if s.TimeoutSeconds <= 0 || s.TimeoutSeconds > policy.MaxJobTimeoutSeconds {
		return fmt.Errorf("job spec: timeout_seconds must be in [1,%d]", policy.MaxJobTimeoutSeconds)
	}
	if s.ArtifactLimitMiB <= 0 || s.ArtifactLimitMiB > policy.MaxArtifactLimitMiB {
		return fmt.Errorf("job spec: artifact_limit_mib must be in [1,%d]", policy.MaxArtifactLimitMiB)
	}
	if len(s.Environment) > policy.MaxEnvironmentEntries {
		return fmt.Errorf("job spec: environment contains more than %d entries", policy.MaxEnvironmentEntries)
	}
	environmentBytes := 0
	for key, value := range s.Environment {
		if !validEnvironmentName(key) {
			return fmt.Errorf("job spec: invalid environment name %q", key)
		}
		if strings.ContainsRune(value, '\x00') {
			return fmt.Errorf("job spec: environment value for %q contains NUL", key)
		}
		environmentBytes += len(key) + len(value)
	}
	if environmentBytes > policy.MaxEnvironmentBytes {
		return fmt.Errorf("job spec: environment exceeds %d bytes", policy.MaxEnvironmentBytes)
	}
	for index, command := range s.Commands {
		if len(command.Argv) == 0 || len(command.Argv) > policy.MaxArgumentsPerCommand || command.Argv[0] == "" {
			return fmt.Errorf("job spec: command %d argv must contain an executable and at most %d arguments", index, policy.MaxArgumentsPerCommand)
		}
		argumentBytes := 0
		for argumentIndex, argument := range command.Argv {
			if strings.ContainsRune(argument, '\x00') {
				return fmt.Errorf("job spec: command %d argument %d contains NUL", index, argumentIndex)
			}
			if len(argument) > policy.MaxArgumentBytes {
				return fmt.Errorf("job spec: command %d argument %d exceeds %d bytes", index, argumentIndex, policy.MaxArgumentBytes)
			}
			argumentBytes += len(argument)
		}
		if argumentBytes > policy.MaxTotalArgumentBytes {
			return fmt.Errorf("job spec: command %d arguments exceed %d bytes total", index, policy.MaxTotalArgumentBytes)
		}
		if command.TimeoutSeconds <= 0 || command.TimeoutSeconds > policy.MaxCommandTimeoutSeconds {
			return fmt.Errorf("job spec: command %d timeout_seconds must be in [1,%d]", index, policy.MaxCommandTimeoutSeconds)
		}
		if err := validateRelativeExecutable(s.WorkingDirectory, command.Argv[0]); err != nil {
			return fmt.Errorf("job spec: command %d: %w", index, err)
		}
	}
	if len(s.SecretRefs) > policy.MaxSecretReferences {
		return fmt.Errorf("job spec: secret_refs contains more than %d references", policy.MaxSecretReferences)
	}
	seenSecrets := make(map[string]struct{}, len(s.SecretRefs))
	for _, reference := range s.SecretRefs {
		if !validSecretReference(reference) {
			return errors.New("job spec: secret_refs contains an invalid reference")
		}
		if _, exists := seenSecrets[reference]; exists {
			return fmt.Errorf("job spec: duplicate secret reference %q", reference)
		}
		seenSecrets[reference] = struct{}{}
	}
	boundSecrets := make(map[string]struct{}, len(s.SecretRefs))
	for _, reference := range s.Environment {
		if _, declared := seenSecrets[reference]; declared {
			boundSecrets[reference] = struct{}{}
		}
	}
	if len(boundSecrets) != len(seenSecrets) {
		return errors.New("job spec: every secret_refs entry must be bound to an environment value")
	}
	if len(s.Artifacts) > policy.MaxArtifacts {
		return fmt.Errorf("job spec: artifacts contains more than %d entries", policy.MaxArtifacts)
	}
	seenArtifacts := make(map[string]struct{}, len(s.Artifacts))
	for index, artifact := range s.Artifacts {
		if err := validateRelativePath(artifact.Path, fmt.Sprintf("artifacts[%d].path", index), false); err != nil {
			return err
		}
		if _, exists := seenArtifacts[artifact.Path]; exists {
			return fmt.Errorf("job spec: duplicate artifact path %q", artifact.Path)
		}
		for previous := range seenArtifacts {
			if strings.HasPrefix(artifact.Path, previous+"/") || strings.HasPrefix(previous, artifact.Path+"/") {
				return fmt.Errorf("job spec: artifact paths %q and %q conflict as file and directory", previous, artifact.Path)
			}
		}
		seenArtifacts[artifact.Path] = struct{}{}
	}
	return nil
}

// ValidateArchiveSize applies the selected policy to the acquired archive before extraction.
func ValidateArchiveSize(size int64, policy Policy) error {
	if err := validatePolicy(policy); err != nil {
		return err
	}
	if size <= 0 || size > policy.MaxArchiveBytes {
		return fmt.Errorf("%w: source archive size %d is outside (0,%d] bytes", ErrArchiveSizeLimit, size, policy.MaxArchiveBytes)
	}
	return nil
}

// ValidateResolvedSecretRefs verifies references without accepting or retaining secret values.
func (s Spec) ValidateResolvedSecretRefs(resolved map[string]struct{}) error {
	for _, reference := range s.SecretRefs {
		if _, ok := resolved[reference]; !ok {
			return fmt.Errorf("job spec: unresolved secret reference %q", reference)
		}
	}
	return nil
}

// ValidateResolvedJobSecrets requires a bounded private value for every declared
// reference. Secret material is accepted separately from the canonical job spec.
func (s Spec) ValidateResolvedJobSecrets(resolved map[string][]byte) error {
	if err := s.ValidateResolvedSecretRefs(secretReferenceSet(resolved)); err != nil {
		return err
	}
	if len(resolved) != len(s.SecretRefs) {
		return errors.New("job spec: resolved secret values do not match declared references")
	}
	var total int
	for _, reference := range s.SecretRefs {
		value := resolved[reference]
		if len(value) == 0 || len(value) > MaxSecretValueBytes || bytes.IndexByte(value, 0) >= 0 || !utf8.Valid(value) {
			return fmt.Errorf("job spec: resolved secret reference %q has an invalid value", reference)
		}
		total += len(value)
		if total > MaxSecretValuesBytes {
			return fmt.Errorf("job spec: resolved secret values exceed %d bytes", MaxSecretValuesBytes)
		}
	}
	return nil
}

const (
	MaxSecretValueBytes  = 16 << 10
	MaxSecretValuesBytes = 64 << 10
)

func secretReferenceSet(values map[string][]byte) map[string]struct{} {
	resolved := make(map[string]struct{}, len(values))
	for reference := range values {
		resolved[reference] = struct{}{}
	}
	return resolved
}

// CanonicalIdentity returns deterministic JSON and a version-prefixed SHA-256 digest.
// encoding/json preserves struct field order and sorts map keys; semantically equivalent
// JSON input with different whitespace or object-key order therefore has the same identity.
func (s Spec) CanonicalIdentity() (CanonicalIdentity, error) {
	if err := s.Validate(DefaultPolicy()); err != nil {
		return CanonicalIdentity{}, err
	}
	canonical := s
	canonical.Source.SHA256 = strings.ToLower(canonical.Source.SHA256)
	if canonical.Environment == nil {
		canonical.Environment = map[string]string{}
	}
	if canonical.SecretRefs == nil {
		canonical.SecretRefs = []string{}
	}
	if canonical.Artifacts == nil {
		canonical.Artifacts = []Artifact{}
	}
	data, err := json.Marshal(canonical)
	if err != nil {
		return CanonicalIdentity{}, fmt.Errorf("job spec: canonicalize: %w", err)
	}
	hash := sha256.New()
	_, _ = io.WriteString(hash, CanonicalizationVersion)
	_, _ = hash.Write([]byte{0})
	_, _ = hash.Write(data)
	return CanonicalIdentity{
		Version: CanonicalizationVersion,
		JSON:    data,
		Digest:  "sha256:" + hex.EncodeToString(hash.Sum(nil)),
	}, nil
}

func validatePolicy(policy Policy) error {
	limits := []struct {
		name  string
		value int
		hard  int
	}{
		{"max commands", policy.MaxCommands, maxCommandsHard},
		{"max arguments per command", policy.MaxArgumentsPerCommand, maxArgumentsPerCommandHard},
		{"max argument bytes", policy.MaxArgumentBytes, maxArgumentBytesHard},
		{"max total argument bytes", policy.MaxTotalArgumentBytes, maxTotalArgumentBytesHard},
		{"max environment entries", policy.MaxEnvironmentEntries, maxEnvironmentEntriesHard},
		{"max environment bytes", policy.MaxEnvironmentBytes, maxEnvironmentBytesHard},
		{"max secret references", policy.MaxSecretReferences, maxSecretReferencesHard},
		{"max artifacts", policy.MaxArtifacts, maxArtifactsHard},
		{"max job timeout", policy.MaxJobTimeoutSeconds, maxJobTimeoutSecondsHard},
		{"max command timeout", policy.MaxCommandTimeoutSeconds, maxCommandTimeoutSecondsHard},
		{"max artifact limit", policy.MaxArtifactLimitMiB, maxArtifactLimitMiBHard},
	}
	for _, limit := range limits {
		if limit.value <= 0 || limit.value > limit.hard {
			return fmt.Errorf("job spec: policy %s must be in [1,%d]", limit.name, limit.hard)
		}
	}
	if policy.MaxArchiveBytes <= 0 || policy.MaxArchiveBytes > maxArchiveBytesHard {
		return fmt.Errorf("job spec: policy max archive bytes must be in [1,%d]", maxArchiveBytesHard)
	}
	if policy.MaxExpandedBytes <= 0 || policy.MaxExpandedBytes > maxExpandedBytesHard {
		return fmt.Errorf("job spec: policy max expanded bytes must be in [1,%d]", maxExpandedBytesHard)
	}
	if policy.MaxArchiveEntries <= 0 || policy.MaxArchiveEntries > maxArchiveEntriesHard {
		return fmt.Errorf("job spec: policy max archive entries must be in [1,%d]", maxArchiveEntriesHard)
	}
	if policy.MaxCommandOutputBytes <= 0 || policy.MaxCommandOutputBytes > maxCommandOutputBytesHard {
		return fmt.Errorf("job spec: policy max command output bytes must be in [1,%d]", maxCommandOutputBytesHard)
	}
	if policy.MinArchiveFreeSpaceBytes < minArchiveFreeSpaceHard {
		return fmt.Errorf("job spec: policy minimum archive free space must be at least %d bytes", minArchiveFreeSpaceHard)
	}
	return nil
}

func validateNestedObjects(data []byte) error {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(data, &top); err != nil {
		return err
	}
	var profile Profile
	if err := decodeStrictObject(top["profile"], &profile, "name", "version"); err != nil {
		return fmt.Errorf("job spec: profile: %w", err)
	}
	var source Source
	if err := decodeStrictObject(top["source"], &source, "archive", "sha256"); err != nil {
		return fmt.Errorf("job spec: source: %w", err)
	}
	var commands []json.RawMessage
	if err := json.Unmarshal(top["commands"], &commands); err != nil {
		return fmt.Errorf("job spec: commands must be an array: %w", err)
	}
	for index, rawCommand := range commands {
		var command Command
		if err := decodeStrictObject(rawCommand, &command, "argv", "timeout_seconds"); err != nil {
			return fmt.Errorf("job spec: command %d: %w", index, err)
		}
		if err := requireArrayField(rawCommand, "argv"); err != nil {
			return fmt.Errorf("job spec: command %d: %w", index, err)
		}
	}
	var artifacts []json.RawMessage
	if err := json.Unmarshal(top["artifacts"], &artifacts); err != nil {
		return fmt.Errorf("job spec: artifacts must be an array: %w", err)
	}
	for index, rawArtifact := range artifacts {
		var artifact Artifact
		if err := decodeStrictObject(rawArtifact, &artifact, "path", "required"); err != nil {
			return fmt.Errorf("job spec: artifact %d: %w", index, err)
		}
	}
	var environment map[string]json.RawMessage
	if err := json.Unmarshal(top["environment"], &environment); err != nil || environment == nil {
		if err == nil {
			err = errors.New("expected a JSON object")
		}
		return fmt.Errorf("job spec: environment: %w", err)
	}
	for name, value := range environment {
		if bytes.Equal(bytes.TrimSpace(value), []byte("null")) || value[0] != '"' {
			return fmt.Errorf("job spec: environment value for %q must be a string", name)
		}
	}
	var secretRefs []json.RawMessage
	if err := json.Unmarshal(top["secret_refs"], &secretRefs); err != nil {
		return fmt.Errorf("job spec: secret_refs must be an array: %w", err)
	}
	for index, reference := range secretRefs {
		var value string
		if err := json.Unmarshal(reference, &value); err != nil || value == "" {
			return fmt.Errorf("job spec: secret_refs[%d] must be a non-empty string", index)
		}
	}
	return nil
}

func decodeStrictObject(data []byte, target any, required ...string) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return errors.New("expected a JSON object")
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &fields); err != nil {
		return err
	}
	for _, field := range required {
		value, ok := fields[field]
		if !ok {
			return fmt.Errorf("missing required field %q", field)
		}
		if bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return fmt.Errorf("field %q must not be null", field)
		}
	}
	decoder := json.NewDecoder(bytes.NewReader(trimmed))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("trailing JSON value")
		}
		return fmt.Errorf("trailing JSON data: %w", err)
	}
	return nil
}

func requireObjectField(data []byte, name string) error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return fmt.Errorf("job spec: inspect %s: %w", name, err)
	}
	value := bytes.TrimSpace(fields[name])
	if len(value) == 0 || value[0] != '{' {
		return fmt.Errorf("job spec: %s must be an object", name)
	}
	return nil
}

func requireArrayField(data []byte, name string) error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return fmt.Errorf("job spec: inspect %s: %w", name, err)
	}
	value := bytes.TrimSpace(fields[name])
	if len(value) == 0 || value[0] != '[' {
		return fmt.Errorf("job spec: %s must be an array", name)
	}
	return nil
}

func validateRelativePath(value, field string, allowDot bool) error {
	if value == "" || strings.ContainsAny(value, "\\\x00\r\n") || path.IsAbs(value) || path.Clean(value) != value {
		return fmt.Errorf("job spec: %s must be a normalized relative path", field)
	}
	if value == "." && allowDot {
		return nil
	}
	for _, component := range strings.Split(value, "/") {
		if component == "" || component == "." || component == ".." {
			return fmt.Errorf("job spec: %s contains an unsafe path component", field)
		}
	}
	return nil
}

func validateRelativeExecutable(workingDirectory, executable string) error {
	if executable == "" || strings.ContainsRune(executable, '\x00') {
		return errors.New("argv[0] must be a non-empty executable without NUL")
	}
	if path.IsAbs(executable) || !strings.Contains(executable, "/") {
		return nil
	}
	for _, component := range strings.Split(executable, "/") {
		if component == ".." {
			return errors.New("relative executable contains parent traversal")
		}
	}
	resolved := path.Clean(path.Join(workingDirectory, executable))
	if resolved == ".." || strings.HasPrefix(resolved, "../") || path.IsAbs(resolved) {
		return errors.New("relative executable escapes the source archive root")
	}
	return nil
}

func validIdentifier(value string, limit int) bool {
	if value == "" || len(value) > limit || value == "." || value == ".." {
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

func validEnvironmentName(value string) bool {
	if value == "" {
		return false
	}
	for index, char := range value {
		valid := char == '_' || (char >= 'a' && char <= 'z') || (char >= 'A' && char <= 'Z') ||
			(index > 0 && char >= '0' && char <= '9')
		if !valid {
			return false
		}
	}
	return true
}

func validSecretReference(value string) bool {
	if value == "" || len(value) > 512 || strings.ContainsAny(value, "\x00\r\n\t ") {
		return false
	}
	return true
}

// ValidSecretReference exposes the V1 reference syntax to private secret-store
// adapters without exposing or handling the referenced value.
func ValidSecretReference(value string) bool { return validSecretReference(value) }

func validSHA256(value string) bool {
	if len(value) != sha256.Size*2 {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func rejectDuplicateKeys(data []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	var parseValue func() error
	parseValue = func() error {
		token, err := decoder.Token()
		if err != nil {
			return err
		}
		delim, isDelim := token.(json.Delim)
		if !isDelim {
			return nil
		}
		switch delim {
		case '{':
			seen := map[string]struct{}{}
			for decoder.More() {
				keyToken, err := decoder.Token()
				if err != nil {
					return err
				}
				key, ok := keyToken.(string)
				if !ok {
					return errors.New("invalid object key")
				}
				if _, exists := seen[key]; exists {
					return fmt.Errorf("duplicate object key %q", key)
				}
				seen[key] = struct{}{}
				if err := parseValue(); err != nil {
					return err
				}
			}
			closing, err := decoder.Token()
			if err != nil || closing != json.Delim('}') {
				return errors.New("invalid JSON object")
			}
		case '[':
			for decoder.More() {
				if err := parseValue(); err != nil {
					return err
				}
			}
			closing, err := decoder.Token()
			if err != nil || closing != json.Delim(']') {
				return errors.New("invalid JSON array")
			}
		default:
			return fmt.Errorf("unexpected JSON delimiter %q", delim)
		}
		return nil
	}
	if err := parseValue(); err != nil {
		return err
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("trailing JSON value")
		}
		return fmt.Errorf("trailing JSON data: %w", err)
	}
	return nil
}
