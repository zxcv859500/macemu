package runtimeconfig

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseSPECV1RuntimeExample(t *testing.T) {
	got, err := Parse([]byte(specExample))
	if err != nil {
		t.Fatal(err)
	}
	want := validRuntime()
	if got != want {
		t.Fatalf("Parse()=%+v, want %+v", got, want)
	}
}

func TestParseRejectsInvalidJSONSchema(t *testing.T) {
	cases := map[string]string{
		"empty":             "",
		"top-level array":   "[]",
		"top-level null":    "null",
		"unknown field":     strings.Replace(specExample, `"retry_count": 0`, `"retry_count": 0, "extra": true`, 1),
		"unknown nested":    strings.Replace(specExample, `"vcpus": 4`, `"vcpus": 4, "memory_gib": 8`, 1),
		"unsupported major": strings.Replace(specExample, `"schema_version": 1`, `"schema_version": 2`, 1),
		"missing retry": strings.Replace(specExample, `,
  "retry_count": 0`, "", 1),
		"null network":    strings.Replace(specExample, `"network": {"guest_egress": "deny", "ssh_bind": "127.0.0.1"}`, `"network": null`, 1),
		"duplicate field": strings.Replace(specExample, `"retry_count": 0`, `"retry_count": 0, "retry_count": 0`, 1),
		"trailing object": specExample + `{}`,
		"malformed":       `{"schema_version":`,
	}
	for name, data := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse([]byte(data)); err == nil {
				t.Fatal("Parse accepted invalid config")
			}
		})
	}
	if _, err := Parse(make([]byte, maxConfigBytes+1)); err == nil {
		t.Fatal("Parse accepted a config larger than its byte limit")
	}
}

func TestValidateEnforcesV1HeadlessPolicyAndBounds(t *testing.T) {
	for _, test := range []struct {
		name   string
		mutate func(*Runtime)
	}{
		{name: "unsafe backend ID", mutate: func(c *Runtime) { c.BackendID = "../backend" }},
		{name: "unsafe image ID", mutate: func(c *Runtime) { c.ImageID = "image/name" }},
		{name: "too many vCPUs", mutate: func(c *Runtime) { c.Resources.VCPUs = maxVCPUs + 1 }},
		{name: "zero memory", mutate: func(c *Runtime) { c.Resources.GuestMemoryMiB = 0 }},
		{name: "memory exceeds budget", mutate: func(c *Runtime) { c.Resources.GuestMemoryMiB = maxGuestMemoryMiB + 1 }},
		{name: "graphics", mutate: func(c *Runtime) { c.Graphics = "gui" }},
		{name: "guest egress", mutate: func(c *Runtime) { c.Network.GuestEgress = "allow" }},
		{name: "ssh not loopback", mutate: func(c *Runtime) { c.Network.SSHBind = "0.0.0.0" }},
		{name: "reset policy", mutate: func(c *Runtime) { c.Storage.ResetPolicy = "reuse" }},
		{name: "copy strategy", mutate: func(c *Runtime) { c.Storage.CopyMode = "raw" }},
		{name: "retention requires native readiness", mutate: func(c *Runtime) {
			c.Storage.RetainForPromotion = true
			c.Readiness.Profile = "os-probe"
		}},
		{name: "retention requires a replacement bootstrap credential", mutate: func(c *Runtime) {
			c.Storage.RetainForPromotion = true
			c.Readiness.Profile = "native-smoke"
		}},
		{name: "replacement credential requires retention", mutate: func(c *Runtime) {
			c.Storage.PromotionBootstrapCredentialRef = "secret://macemu/next-baseline"
		}},
		{name: "replacement credential scheme", mutate: func(c *Runtime) {
			c.Storage.RetainForPromotion = true
			c.Storage.PromotionBootstrapCredentialRef = "hostkey://macemu/next-baseline"
		}},
		{name: "unsupported readiness", mutate: func(c *Runtime) { c.Readiness.Profile = "gui-app" }},
		{name: "readiness version", mutate: func(c *Runtime) { c.Readiness.Version++ }},
		{name: "boot timeout", mutate: func(c *Runtime) { c.Timeouts.Boot = maxBootTimeout + 1 }},
		{name: "readiness timeout", mutate: func(c *Runtime) { c.Timeouts.Readiness = 0 }},
		{name: "idle timeout", mutate: func(c *Runtime) { c.Timeouts.Idle = -1 }},
		{name: "shutdown timeout", mutate: func(c *Runtime) { c.Timeouts.Shutdown = maxShutdownTimeout + 1 }},
		{name: "negative retry count", mutate: func(c *Runtime) { c.RetryCount = -1 }},
	} {
		t.Run(test.name, func(t *testing.T) {
			config := validRuntime()
			test.mutate(&config)
			if err := config.Validate(); err == nil {
				t.Fatal("Validate accepted unsupported value")
			}
		})
	}
}

func TestValidateAllowsExtendedGuestShutdownTimeout(t *testing.T) {
	config := validRuntime()
	config.Timeouts.Shutdown = maxShutdownTimeout
	if err := config.Validate(); err != nil {
		t.Fatalf("Validate rejected the %d-second guest shutdown bound: %v", maxShutdownTimeout, err)
	}
}

func TestReadFileRejectsSymlinkAndOversize(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "runtime.json")
	if err := os.WriteFile(configPath, []byte(specExample), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := ReadFile(configPath); err != nil || got != validRuntime() {
		t.Fatalf("ReadFile()=%+v error=%v", got, err)
	}
	linkPath := filepath.Join(dir, "runtime-link.json")
	if err := os.Symlink(configPath, linkPath); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadFile(linkPath); err == nil {
		t.Fatal("ReadFile accepted a symlink")
	}
	largePath := filepath.Join(dir, "large.json")
	if err := os.WriteFile(largePath, make([]byte, maxConfigBytes+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadFile(largePath); err == nil {
		t.Fatal("ReadFile accepted an oversized file")
	}
}

func TestParseMarshalRoundTrip(t *testing.T) {
	data, err := json.Marshal(validRuntime())
	if err != nil {
		t.Fatal(err)
	}
	got, err := Parse(data)
	if err != nil || got != validRuntime() {
		t.Fatalf("round trip=%+v error=%v", got, err)
	}
}

func validRuntime() Runtime {
	return Runtime{
		SchemaVersion: SchemaVersion,
		BackendID:     "ambrosia-vmapple-tcg-candidate",
		ImageID:       "macos-14.6.1-arm64-candidate",
		Resources:     Resources{VCPUs: 4, GuestMemoryMiB: 8192},
		Graphics:      "none",
		Network:       Network{GuestEgress: "deny", SSHBind: "127.0.0.1"},
		Storage:       Storage{ResetPolicy: "fresh-root-and-aux", CopyMode: "qualified-backend-default"},
		Readiness:     Readiness{Profile: "native-smoke", Version: 1},
		Timeouts:      Timeouts{Boot: 900, Readiness: 600, Idle: 300, Shutdown: 30},
		RetryCount:    0,
	}
}

const specExample = `{
  "schema_version": 1,
  "backend_id": "ambrosia-vmapple-tcg-candidate",
  "image_id": "macos-14.6.1-arm64-candidate",
  "resources": {"vcpus": 4, "guest_memory_mib": 8192},
  "graphics": "none",
  "network": {"guest_egress": "deny", "ssh_bind": "127.0.0.1"},
  "storage": {"reset_policy": "fresh-root-and-aux", "copy_mode": "qualified-backend-default"},
  "readiness": {"profile": "native-smoke", "version": 1},
  "timeouts_seconds": {"boot": 900, "readiness": 600, "idle": 300, "shutdown": 30},
  "retry_count": 0
}`
