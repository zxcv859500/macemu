package job

import (
	"strings"
	"testing"
)

const validJobJSON = `{
  "schema_version": 1,
  "request_id": "request-001",
  "profile": {"name": "native-cli", "version": 1},
  "source": {"archive": "source.tar", "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
  "working_directory": "project",
  "commands": [
    {"argv": ["/usr/bin/xcrun", "swiftc", "Smoke.swift", "-o", "smoke"], "timeout_seconds": 180},
    {"argv": ["./smoke"], "timeout_seconds": 30}
  ],
  "environment": {"LANG": "en_US.UTF-8"},
  "secret_refs": [],
  "artifacts": [{"path": "project/smoke", "required": true}],
  "artifact_limit_mib": 512,
  "timeout_seconds": 300
}`

func TestDecodeValidSpecAndCanonicalIdentity(t *testing.T) {
	spec, err := Decode([]byte(validJobJSON))
	if err != nil {
		t.Fatal(err)
	}
	if spec.RequestID != "request-001" || spec.Profile.Name != "native-cli" || len(spec.Commands) != 2 || len(spec.Artifacts) != 1 {
		t.Fatalf("decoded spec=%+v", spec)
	}
	identity, err := spec.CanonicalIdentity()
	if err != nil {
		t.Fatal(err)
	}
	if identity.Version != CanonicalizationVersion || !strings.HasPrefix(identity.Digest, "sha256:") || len(identity.Digest) != len("sha256:")+64 {
		t.Fatalf("canonical identity=%+v", identity)
	}
	if strings.Contains(string(identity.JSON), "secret values") {
		t.Fatal("canonical JSON unexpectedly contains a secret value")
	}
}

func TestDecodeAcceptsOneHourJobAndCommandTimeouts(t *testing.T) {
	data := strings.Replace(validJobJSON, `"timeout_seconds": 180`, `"timeout_seconds": 3600`, 1)
	data = strings.Replace(data, `"timeout_seconds": 300`, `"timeout_seconds": 3600`, 1)
	spec, err := Decode([]byte(data))
	if err != nil {
		t.Fatalf("Decode one-hour timeouts: %v", err)
	}
	if spec.TimeoutSeconds != 3600 || spec.Commands[0].TimeoutSeconds != 3600 {
		t.Fatalf("decoded timeouts job=%d command=%d, want both 3600", spec.TimeoutSeconds, spec.Commands[0].TimeoutSeconds)
	}
}

func TestCanonicalIdentityIgnoresJSONWhitespaceAndObjectKeyOrder(t *testing.T) {
	first := `{"schema_version":1,"request_id":"request-001","profile":{"name":"native-cli","version":1},"source":{"archive":"source.tar","sha256":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"},"working_directory":"project","commands":[{"argv":["/usr/bin/xcrun","swiftc","Smoke.swift","-o","smoke"],"timeout_seconds":180}],"environment":{"Z":"2","LANG":"en_US.UTF-8","A":"1"},"secret_refs":[],"artifacts":[],"artifact_limit_mib":512,"timeout_seconds":300}`
	second := `{
  "timeout_seconds": 300,
  "artifact_limit_mib": 512,
  "artifacts": [],
  "secret_refs": [],
  "environment": {"A":"1", "Z":"2", "LANG":"en_US.UTF-8"},
  "commands": [{"timeout_seconds":180,"argv":["/usr/bin/xcrun","swiftc","Smoke.swift","-o","smoke"]}],
  "working_directory":"project",
  "source":{"sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","archive":"source.tar"},
  "profile":{"version":1,"name":"native-cli"},
  "request_id":"request-001",
  "schema_version":1
}`
	firstSpec, err := Decode([]byte(first))
	if err != nil {
		t.Fatal(err)
	}
	secondSpec, err := Decode([]byte(second))
	if err != nil {
		t.Fatal(err)
	}
	firstIdentity, err := firstSpec.CanonicalIdentity()
	if err != nil {
		t.Fatal(err)
	}
	secondIdentity, err := secondSpec.CanonicalIdentity()
	if err != nil {
		t.Fatal(err)
	}
	if firstIdentity.Digest != secondIdentity.Digest || string(firstIdentity.JSON) != string(secondIdentity.JSON) {
		t.Fatalf("canonical identities differ:\nfirst=%+v\nsecond=%+v", firstIdentity, secondIdentity)
	}
}

func TestDecodeRejectsSchemaDriftAndMalformedJSON(t *testing.T) {
	validCommands := `  "commands": [
    {"argv": ["/usr/bin/xcrun", "swiftc", "Smoke.swift", "-o", "smoke"], "timeout_seconds": 180},
    {"argv": ["./smoke"], "timeout_seconds": 30}
  ],`
	cases := []struct {
		name string
		data string
		want string
	}{
		{name: "unknown major version", data: strings.Replace(validJobJSON, `"schema_version": 1`, `"schema_version": 2`, 1), want: "schema_version must be 1"},
		{name: "missing field", data: strings.Replace(validJobJSON, `,
  "timeout_seconds": 300`, "", 1), want: `missing required field "timeout_seconds"`},
		{name: "unknown root field", data: strings.Replace(validJobJSON, `  "request_id": "request-001",`, `  "request_id": "request-001", "extra": true,`, 1), want: "unknown field"},
		{name: "unknown nested field", data: strings.Replace(validJobJSON, `"name": "native-cli",`, `"name": "native-cli", "extra": true,`, 1), want: "unknown field"},
		{name: "duplicate field", data: strings.Replace(validJobJSON, `"request_id": "request-001",`, `"request_id": "request-001", "request_id": "other",`, 1), want: `duplicate object key "request_id"`},
		{name: "nested duplicate field", data: strings.Replace(validJobJSON, `"timeout_seconds": 180`, `"timeout_seconds": 180, "timeout_seconds": 1`, 1), want: `duplicate object key "timeout_seconds"`},
		{name: "null object", data: strings.Replace(validJobJSON, `"profile": {"name": "native-cli", "version": 1}`, `"profile": null`, 1), want: `field "profile" must not be null`},
		{name: "null required array", data: strings.Replace(validJobJSON, validCommands, `  "commands": null,`, 1), want: `field "commands" must not be null`},
		{name: "null source digest", data: strings.Replace(validJobJSON, `"sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"`, `"sha256": null`, 1), want: `field "sha256" must not be null`},
		{name: "trailing JSON value", data: validJobJSON + ` {}`, want: "trailing JSON"},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			_, err := Decode([]byte(test.data))
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("Decode error=%v, want substring %q", err, test.want)
			}
		})
	}
}

func TestValidateRejectsUnsafeOrUnboundedFields(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*Spec)
		want   string
	}{
		{name: "unsafe request ID", mutate: func(s *Spec) { s.RequestID = "../../outside" }, want: "path-safe identifier"},
		{name: "missing archive digest", mutate: func(s *Spec) { s.Source.SHA256 = "" }, want: "source.sha256"},
		{name: "archive traversal", mutate: func(s *Spec) { s.Source.Archive = "../source.tar" }, want: "source.archive"},
		{name: "working directory traversal", mutate: func(s *Spec) { s.WorkingDirectory = "project/../../outside" }, want: "working_directory"},
		{name: "relative executable escape", mutate: func(s *Spec) { s.Commands[0].Argv[0] = "../../outside" }, want: "parent traversal"},
		{name: "empty argv", mutate: func(s *Spec) { s.Commands[0].Argv = []string{} }, want: "argv must contain an executable"},
		{name: "NUL argument", mutate: func(s *Spec) { s.Commands[0].Argv[1] = "bad\x00arg" }, want: "contains NUL"},
		{name: "zero command timeout", mutate: func(s *Spec) { s.Commands[0].TimeoutSeconds = 0 }, want: "command 0 timeout_seconds"},
		{name: "excessive job timeout", mutate: func(s *Spec) { s.TimeoutSeconds = maxJobTimeoutSecondsHard + 1 }, want: "timeout_seconds"},
		{name: "excessive command timeout", mutate: func(s *Spec) { s.Commands[0].TimeoutSeconds = maxCommandTimeoutSecondsHard + 1 }, want: "command 0 timeout_seconds"},
		{name: "excessive artifact limit", mutate: func(s *Spec) { s.ArtifactLimitMiB = maxArtifactLimitMiBHard + 1 }, want: "artifact_limit_mib"},
		{name: "invalid environment name", mutate: func(s *Spec) { s.Environment["BAD-NAME"] = "x" }, want: "invalid environment name"},
		{name: "environment NUL", mutate: func(s *Spec) { s.Environment["LANG"] = "bad\x00value" }, want: "contains NUL"},
		{name: "duplicate secret reference", mutate: func(s *Spec) { s.SecretRefs = []string{"vault://team/key", "vault://team/key"} }, want: "duplicate secret reference"},
		{name: "unbound secret reference", mutate: func(s *Spec) { s.SecretRefs = []string{"vault://team/key"} }, want: "must be bound to an environment value"},
		{name: "artifact traversal", mutate: func(s *Spec) { s.Artifacts[0].Path = "../outside" }, want: "artifacts[0].path"},
		{name: "duplicate artifact", mutate: func(s *Spec) { s.Artifacts = []Artifact{{Path: "project/smoke"}, {Path: "project/smoke"}} }, want: "duplicate artifact path"},
		{name: "unknown profile", mutate: func(s *Spec) { s.Profile.Name = "project-tests" }, want: "unsupported profile"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			spec, err := Decode([]byte(validJobJSON))
			if err != nil {
				t.Fatal(err)
			}
			test.mutate(&spec)
			if err := spec.Validate(DefaultPolicy()); err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("Validate error=%v, want substring %q", err, test.want)
			}
		})
	}
}

func TestPolicyArchiveSizeAndSecretResolution(t *testing.T) {
	spec, err := Decode([]byte(validJobJSON))
	if err != nil {
		t.Fatal(err)
	}
	spec.SecretRefs = []string{"vault://team/build-key"}
	spec.Environment["BUILD_KEY"] = spec.SecretRefs[0]
	if err := spec.Validate(DefaultPolicy()); err != nil {
		t.Fatal(err)
	}
	if err := spec.ValidateResolvedSecretRefs(map[string]struct{}{}); err == nil || !strings.Contains(err.Error(), "unresolved secret reference") {
		t.Fatalf("unresolved reference error=%v", err)
	}
	if err := spec.ValidateResolvedSecretRefs(map[string]struct{}{"vault://team/build-key": {}}); err != nil {
		t.Fatalf("resolved reference: %v", err)
	}
	if err := spec.ValidateResolvedJobSecrets(map[string][]byte{"vault://team/build-key": []byte("synthetic-private-value")}); err != nil {
		t.Fatalf("resolved secret value: %v", err)
	}
	if err := spec.ValidateResolvedJobSecrets(map[string][]byte{"vault://team/build-key": {}}); err == nil || !strings.Contains(err.Error(), "invalid value") {
		t.Fatalf("empty secret value error=%v", err)
	}
	if err := ValidateArchiveSize(1, DefaultPolicy()); err != nil {
		t.Fatal(err)
	}
	if err := ValidateArchiveSize(maxArchiveBytesHard+1, DefaultPolicy()); err == nil || !strings.Contains(err.Error(), "source archive size") {
		t.Fatalf("oversized archive error=%v", err)
	}
	policy := DefaultPolicy()
	policy.MaxCommands = maxCommandsHard + 1
	if err := spec.Validate(policy); err == nil || !strings.Contains(err.Error(), "policy max commands") {
		t.Fatalf("invalid policy error=%v", err)
	}
}

func TestDecodeRejectsOversizedInput(t *testing.T) {
	_, err := Decode([]byte(strings.Repeat(" ", maxSpecBytes+1)))
	if err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("oversized spec error=%v", err)
	}
}

func TestDecodeRequiresCommandAndArtifactObjectFields(t *testing.T) {
	for _, test := range []struct {
		name string
		data string
		want string
	}{
		{name: "missing command argv", data: strings.Replace(validJobJSON, `{"argv": ["./smoke"], "timeout_seconds": 30}`, `{"timeout_seconds": 30}`, 1), want: `missing required field "argv"`},
		{name: "null artifact required", data: strings.Replace(validJobJSON, `"required": true`, `"required": null`, 1), want: `field "required" must not be null`},
		{name: "null environment", data: strings.Replace(validJobJSON, `"environment": {"LANG": "en_US.UTF-8"}`, `"environment": null`, 1), want: `field "environment" must not be null`},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, err := Decode([]byte(test.data))
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("Decode error=%v, want substring %q", err, test.want)
			}
		})
	}
}

func TestCanonicalIdentityContainsSecretReferencesButNoSecretValues(t *testing.T) {
	spec, err := Decode([]byte(validJobJSON))
	if err != nil {
		t.Fatal(err)
	}
	spec.SecretRefs = []string{"vault://team/private-key"}
	spec.Environment["PRIVATE_KEY"] = spec.SecretRefs[0]
	identity, err := spec.CanonicalIdentity()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(identity.JSON), "vault://team/private-key") || strings.Contains(string(identity.JSON), "private-key-value") {
		t.Fatal("canonical request contains a secret value")
	}
}
