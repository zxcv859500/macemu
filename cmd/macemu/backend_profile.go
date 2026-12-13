package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"

	"github.com/zxcv859500/macemu/internal/runconfig"
)

type backendProfileArgs struct {
	operation     string
	id            string
	directory     string
	qemu          string
	qemuImg       string
	dataDir       string
	firmware      string
	runtimeLibs   string
	flushEvidence string
	output        string
	profile       string
}

type backendProfileListEntry struct {
	ProfileFile   string `json:"profile_file"`
	ID            string `json:"id,omitempty"`
	ProfileSHA256 string `json:"profile_sha256,omitempty"`
	Status        string `json:"status"`
	ReasonCode    string `json:"reason_code,omitempty"`
}

type backendProfileResponse struct {
	SchemaVersion   int                        `json:"schema_version"`
	Operation       string                     `json:"operation"`
	OperationStatus string                     `json:"operation_status"`
	ProfilePath     string                     `json:"profile_path,omitempty"`
	ProfileSHA256   string                     `json:"profile_sha256,omitempty"`
	Profiles        *[]backendProfileListEntry `json:"profiles,omitempty"`
	Backend         *runconfig.Backend         `json:"backend,omitempty"`
	Error           string                     `json:"error,omitempty"`
}

func runBackendProfile(args []string, stdout io.Writer) int {
	parsed, err := parseBackendProfileArgs(args)
	response := backendProfileResponse{
		SchemaVersion: cliSchemaVersion, Operation: "backend_profile", OperationStatus: "failed",
	}
	if parsed.operation != "" {
		response.Operation = "backend_profile_" + parsed.operation
	}
	if err != nil {
		response.Error = err.Error()
		return encodeBackendProfileResponse(stdout, response, 2)
	}

	path := parsed.profile
	var backend runconfig.Backend
	if parsed.operation == "create" {
		backend, err = runconfig.BuildBackendProfile(parsed.id, parsed.qemu, parsed.qemuImg, parsed.dataDir, parsed.firmware, parsed.runtimeLibs, parsed.flushEvidence)
		if err == nil {
			err = runconfig.WriteBackendFile(parsed.output, backend)
		}
		path = parsed.output
	} else if parsed.operation == "verify" {
		backend, err = runconfig.VerifyBackendProfile(parsed.profile)
	} else {
		profiles, listErr := listBackendProfiles(parsed.directory)
		if listErr != nil {
			response.Error = listErr.Error()
			return encodeBackendProfileResponse(stdout, response, backendProfileErrorCode(listErr))
		}
		response.OperationStatus = "succeeded"
		response.Profiles = &profiles
		return encodeBackendProfileResponse(stdout, response, 0)
	}
	if err != nil {
		response.Error = err.Error()
		return encodeBackendProfileResponse(stdout, response, backendProfileErrorCode(err))
	}

	digest, err := backendProfileDigest(path)
	if err != nil {
		response.Error = err.Error()
		return encodeBackendProfileResponse(stdout, response, 4)
	}
	response.OperationStatus = "succeeded"
	response.ProfilePath = path
	response.ProfileSHA256 = digest
	response.Backend = &backend
	return encodeBackendProfileResponse(stdout, response, 0)
}

func parseBackendProfileArgs(args []string) (backendProfileArgs, error) {
	parsed := backendProfileArgs{}
	if len(args) < 4 || args[0] != "backend" || args[1] != "profile" {
		return parsed, errors.New("usage: macemu backend profile {create|verify|list} [options] --json")
	}
	parsed.operation = args[2]
	if parsed.operation != "create" && parsed.operation != "verify" && parsed.operation != "list" {
		return parsed, fmt.Errorf("unsupported backend profile operation %q", parsed.operation)
	}
	values := map[string]*string{
		"--id": &parsed.id, "--directory": &parsed.directory, "--qemu": &parsed.qemu, "--qemu-img": &parsed.qemuImg,
		"--data-dir": &parsed.dataDir, "--firmware": &parsed.firmware,
		"--runtime-lib-dir": &parsed.runtimeLibs, "--flush-evidence": &parsed.flushEvidence, "--output": &parsed.output,
		"--profile": &parsed.profile,
	}
	seen := make(map[string]struct{}, len(values)+1)
	jsonRequested := false
	for i := 3; i < len(args); i++ {
		flag := args[i]
		if flag == "--json" {
			if jsonRequested {
				return parsed, errors.New("--json may be provided only once")
			}
			jsonRequested = true
			continue
		}
		target, ok := values[flag]
		if !ok {
			return parsed, fmt.Errorf("unsupported argument %q", flag)
		}
		if _, exists := seen[flag]; exists || i+1 >= len(args) || args[i+1] == "" {
			return parsed, fmt.Errorf("%s must be provided exactly once with a value", flag)
		}
		seen[flag] = struct{}{}
		*target = args[i+1]
		i++
	}
	if !jsonRequested {
		return parsed, errors.New("--json is required")
	}
	if parsed.operation == "create" {
		if parsed.id == "" || parsed.qemu == "" || parsed.qemuImg == "" || parsed.dataDir == "" || parsed.firmware == "" || parsed.flushEvidence == "" || parsed.output == "" {
			return parsed, errors.New("create requires --id, --qemu, --qemu-img, --data-dir, --firmware, --flush-evidence, and --output")
		}
		if !validRunID(parsed.id) {
			return parsed, errors.New("--id must be a path-safe backend identifier")
		}
		if parsed.profile != "" || parsed.directory != "" {
			return parsed, errors.New("create does not accept --profile or --directory")
		}
		for name, path := range map[string]string{
			"--qemu": parsed.qemu, "--qemu-img": parsed.qemuImg, "--data-dir": parsed.dataDir,
			"--firmware": parsed.firmware, "--flush-evidence": parsed.flushEvidence, "--output": parsed.output,
		} {
			if !filepath.IsAbs(path) {
				return parsed, fmt.Errorf("%s must be an absolute path", name)
			}
		}
		if parsed.runtimeLibs != "" && !filepath.IsAbs(parsed.runtimeLibs) {
			return parsed, errors.New("--runtime-lib-dir must be an absolute path")
		}
		if !filepath.IsAbs(parsed.flushEvidence) {
			return parsed, errors.New("--flush-evidence must be an absolute path")
		}
	} else if parsed.operation == "verify" {
		if parsed.profile == "" || !filepath.IsAbs(parsed.profile) {
			return parsed, errors.New("verify requires an absolute --profile path")
		}
		if parsed.id != "" || parsed.directory != "" || parsed.qemu != "" || parsed.qemuImg != "" || parsed.dataDir != "" || parsed.firmware != "" || parsed.runtimeLibs != "" || parsed.flushEvidence != "" || parsed.output != "" {
			return parsed, errors.New("verify accepts only --profile and --json")
		}
	} else {
		if parsed.directory == "" || !filepath.IsAbs(parsed.directory) {
			return parsed, errors.New("list requires an absolute --directory path")
		}
		if parsed.id != "" || parsed.profile != "" || parsed.qemu != "" || parsed.qemuImg != "" || parsed.dataDir != "" || parsed.firmware != "" || parsed.runtimeLibs != "" || parsed.flushEvidence != "" || parsed.output != "" {
			return parsed, errors.New("list accepts only --directory and --json")
		}
	}
	return parsed, nil
}

func listBackendProfiles(directory string) ([]backendProfileListEntry, error) {
	if !filepath.IsAbs(directory) {
		return nil, errors.New("backend profile list: directory path must be absolute")
	}
	info, err := os.Lstat(directory)
	if err != nil {
		return nil, fmt.Errorf("backend profile list: inspect directory: %w", err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("backend profile list: directory must be private and not a symlink")
	}
	directoryHandle, err := os.Open(directory)
	if err != nil {
		return nil, fmt.Errorf("backend profile list: open directory: %w", err)
	}
	openedInfo, err := directoryHandle.Stat()
	if err != nil {
		_ = directoryHandle.Close()
		return nil, fmt.Errorf("backend profile list: stat opened directory: %w", err)
	}
	if !os.SameFile(info, openedInfo) || !openedInfo.IsDir() || openedInfo.Mode().Perm()&0o077 != 0 {
		_ = directoryHandle.Close()
		return nil, errors.New("backend profile list: directory changed while opening or is not private")
	}
	files, err := directoryHandle.ReadDir(-1)
	closeErr := directoryHandle.Close()
	if err != nil {
		return nil, fmt.Errorf("backend profile list: read directory: %w", err)
	}
	if closeErr != nil {
		return nil, fmt.Errorf("backend profile list: close directory: %w", closeErr)
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Name() < files[j].Name() })
	profiles := make([]backendProfileListEntry, 0)
	for _, file := range files {
		if filepath.Ext(file.Name()) != ".json" {
			continue
		}
		entry := backendProfileListEntry{ProfileFile: file.Name(), Status: "invalid", ReasonCode: "PROFILE_UNSAFE_FILE"}
		path := filepath.Join(directory, file.Name())
		fileInfo, err := os.Lstat(path)
		if err != nil {
			entry.ReasonCode = "PROFILE_UNAVAILABLE"
			profiles = append(profiles, entry)
			continue
		}
		if fileInfo.Mode()&os.ModeSymlink != 0 || !fileInfo.Mode().IsRegular() || fileInfo.Mode().Perm()&0o077 != 0 || fileInfo.Size() <= 0 || fileInfo.Size() > 64<<10 {
			profiles = append(profiles, entry)
			continue
		}
		backend, err := runconfig.VerifyBackendProfile(path)
		if err != nil {
			entry.ReasonCode = "PROFILE_INVALID"
			if errors.Is(err, os.ErrNotExist) {
				entry.ReasonCode = "PROFILE_ARTIFACT_MISSING"
			}
			profiles = append(profiles, entry)
			continue
		}
		digest, err := backendProfileDigest(path)
		if err != nil {
			entry.ReasonCode = "PROFILE_UNAVAILABLE"
			profiles = append(profiles, entry)
			continue
		}
		entry.ID = backend.ID
		entry.ProfileSHA256 = digest
		entry.Status = "verified"
		entry.ReasonCode = ""
		profiles = append(profiles, entry)
	}
	return profiles, nil
}

func backendProfileDigest(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("backend profile: read profile for digest: %w", err)
	}
	if len(data) == 0 || len(data) > 64<<10 {
		return "", errors.New("backend profile: profile is empty or exceeds 64 KiB")
	}
	digest := sha256.Sum256(data)
	return hex.EncodeToString(digest[:]), nil
}

func backendProfileErrorCode(err error) int {
	if errors.Is(err, os.ErrNotExist) {
		return 3
	}
	if errors.Is(err, os.ErrExist) {
		return 2
	}
	return 4
}

func encodeBackendProfileResponse(stdout io.Writer, response backendProfileResponse, exitCode int) int {
	if err := json.NewEncoder(stdout).Encode(response); err != nil {
		return 4
	}
	return exitCode
}
