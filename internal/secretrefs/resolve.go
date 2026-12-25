// Package secretrefs resolves image bootstrap references to private host files.
// It never reads secret material into public output or a guest environment.
package secretrefs

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/zxcv859500/macemu/internal/guestprobe"
	"github.com/zxcv859500/macemu/internal/imagemanifest"
	"github.com/zxcv859500/macemu/internal/job"
)

const (
	SchemaVersion = 1
	maxIndexBytes = 1 << 20
)

// Index is a private mapping from manifest references to files inside Root.
// Credential files contain only a username and a relative private-key path;
// host-key files use OpenSSH known_hosts syntax with the derived stable alias.
type Index struct {
	SchemaVersion int                         `json:"schema_version"`
	Credentials   map[string]CredentialRecord `json:"credentials"`
	HostKeys      map[string]string           `json:"host_keys"`
	JobValues     map[string]string           `json:"job_values,omitempty"`
}

type CredentialRecord struct {
	Username     string `json:"username"`
	IdentityFile string `json:"identity_file"`
}

// Resolve turns the two references in a qualified image manifest into files
// verified beneath a private secret root. The returned HostKeyAlias is stable
// across per-run loopback ports and must name an entry in the selected
// known_hosts file.
func Resolve(manifest imagemanifest.Manifest, root, indexPath string) (guestprobe.Credentials, error) {
	if err := manifest.Validate(); err != nil {
		return guestprobe.Credentials{}, fmt.Errorf("secret refs: invalid image manifest: %w", err)
	}
	if manifest.Bootstrap.SSHEnabled == nil || !*manifest.Bootstrap.SSHEnabled ||
		manifest.Bootstrap.CredentialRef == nil || manifest.Bootstrap.HostKeyEnrollment == nil {
		return guestprobe.Credentials{}, errors.New("secret refs: image does not declare usable SSH bootstrap references")
	}
	return ResolveBootstrapReferences(*manifest.Bootstrap.CredentialRef, *manifest.Bootstrap.HostKeyEnrollment, root, indexPath)
}

// ResolveBootstrapReferences resolves caller-supplied references for an
// unverified candidate without adding bootstrap credentials to its immutable
// image manifest. The index maps both references to private local files.
func ResolveBootstrapReferences(credentialRef, hostKeyRef, root, indexPath string) (guestprobe.Credentials, error) {
	return resolveBootstrapReferences(credentialRef, hostKeyRef, root, indexPath, false)
}

// ResolveBootstrapReferencesForFirstBoot permits the indexed host-key target
// to be absent or empty while retaining all private-path checks. The
// supervisor must enroll it from the guest's serial host-key proof before
// attempting SSH. Existing nonempty pins are checked there and are never
// overwritten.
func ResolveBootstrapReferencesForFirstBoot(credentialRef, hostKeyRef, root, indexPath string) (guestprobe.Credentials, error) {
	return resolveBootstrapReferences(credentialRef, hostKeyRef, root, indexPath, true)
}

func resolveBootstrapReferences(credentialRef, hostKeyRef, root, indexPath string, firstBootEnrollment bool) (guestprobe.Credentials, error) {
	if !filepath.IsAbs(root) || !filepath.IsAbs(indexPath) {
		return guestprobe.Credentials{}, errors.New("secret refs: root and index paths must be absolute")
	}
	if err := validateReference(credentialRef, "secret"); err != nil {
		return guestprobe.Credentials{}, fmt.Errorf("secret refs: credential reference: %w", err)
	}
	if err := validateReference(hostKeyRef, "hostkey"); err != nil {
		return guestprobe.Credentials{}, fmt.Errorf("secret refs: host-key reference: %w", err)
	}
	if err := requirePrivateDirectory(root); err != nil {
		return guestprobe.Credentials{}, fmt.Errorf("secret refs: root: %w", err)
	}
	indexRelative, err := filepath.Rel(filepath.Clean(root), filepath.Clean(indexPath))
	if err != nil || indexRelative == "." || indexRelative == ".." || strings.HasPrefix(indexRelative, ".."+string(filepath.Separator)) {
		return guestprobe.Credentials{}, errors.New("secret refs: index must be located beneath the secret root")
	}
	if _, err := resolvePrivateFile(root, filepath.ToSlash(indexRelative)); err != nil {
		return guestprobe.Credentials{}, fmt.Errorf("secret refs: index: %w", err)
	}
	data, err := readPrivateFile(indexPath, maxIndexBytes)
	if err != nil {
		return guestprobe.Credentials{}, fmt.Errorf("secret refs: read index: %w", err)
	}
	index, err := ParseIndex(data)
	if err != nil {
		return guestprobe.Credentials{}, err
	}
	credential, ok := index.Credentials[credentialRef]
	if !ok {
		return guestprobe.Credentials{}, errors.New("secret refs: bootstrap credential reference is unresolved")
	}
	hostKeyPath, ok := index.HostKeys[hostKeyRef]
	if !ok {
		return guestprobe.Credentials{}, errors.New("secret refs: bootstrap host-key reference is unresolved")
	}
	identityPath, err := resolvePrivateFile(root, credential.IdentityFile)
	if err != nil {
		return guestprobe.Credentials{}, fmt.Errorf("secret refs: identity file: %w", err)
	}
	var knownHostsPath string
	if firstBootEnrollment {
		knownHostsPath, err = resolvePrivateHostKeyTarget(root, hostKeyPath)
	} else {
		knownHostsPath, err = resolvePrivateFile(root, hostKeyPath)
	}
	if err != nil {
		return guestprobe.Credentials{}, fmt.Errorf("secret refs: host-key file: %w", err)
	}
	alias := guestprobe.HostKeyAlias(hostKeyRef)
	if !firstBootEnrollment {
		if err := requireKnownHostAlias(knownHostsPath, alias); err != nil {
			return guestprobe.Credentials{}, fmt.Errorf("secret refs: pinned host key: %w", err)
		}
	}
	credentials := guestprobe.Credentials{
		Username: credential.Username, IdentityFile: identityPath,
		KnownHostsFile: knownHostsPath, HostKeyAlias: alias,
	}
	validateInputs := guestprobe.ValidateInputs
	if firstBootEnrollment {
		validateInputs = guestprobe.ValidateIdentityInputs
	}
	if err := validateInputs(guestprobe.DefaultSSHProgram, credentials); err != nil {
		return guestprobe.Credentials{}, fmt.Errorf("secret refs: SSH inputs: %w", err)
	}
	return credentials, nil
}

// ResolveCredential resolves an alternate bootstrap client identity from the
// same private index and host-key enrollment as the qualified image. It is
// used when a retained run is prepared to become the next baseline.
func ResolveCredential(manifest imagemanifest.Manifest, reference, root, indexPath string) (guestprobe.Credentials, error) {
	if manifest.Bootstrap.CredentialRef != nil && reference == *manifest.Bootstrap.CredentialRef {
		return guestprobe.Credentials{}, errors.New("secret refs: replacement bootstrap identity must use a new credential reference")
	}
	manifest.Bootstrap.CredentialRef = &reference
	return Resolve(manifest, root, indexPath)
}

// ResolveJobValues reads only the explicitly requested values from the shared
// private secret index. Returned byte slices are transient and callers should
// wipe them after dispatch.
func ResolveJobValues(root, indexPath string, references []string) (map[string][]byte, error) {
	resolved := make(map[string][]byte, len(references))
	if len(references) == 0 {
		return resolved, nil
	}
	success := false
	defer func() {
		if !success {
			for reference, value := range resolved {
				clear(value)
				delete(resolved, reference)
			}
		}
	}()
	if !filepath.IsAbs(root) || !filepath.IsAbs(indexPath) {
		return nil, errors.New("secret refs: job secret root and index must be absolute paths")
	}
	if err := requirePrivateDirectory(root); err != nil {
		return nil, fmt.Errorf("secret refs: job secret root: %w", err)
	}
	indexRelative, err := filepath.Rel(filepath.Clean(root), filepath.Clean(indexPath))
	if err != nil || indexRelative == "." || indexRelative == ".." || strings.HasPrefix(indexRelative, ".."+string(filepath.Separator)) {
		return nil, errors.New("secret refs: job secret index must be located beneath the secret root")
	}
	if _, err := resolvePrivateFile(root, filepath.ToSlash(indexRelative)); err != nil {
		return nil, fmt.Errorf("secret refs: job secret index: %w", err)
	}
	data, err := readPrivateFile(indexPath, maxIndexBytes)
	if err != nil {
		return nil, fmt.Errorf("secret refs: read job secret index: %w", err)
	}
	index, err := ParseIndex(data)
	clear(data)
	if err != nil {
		return nil, err
	}
	var total int
	for _, reference := range references {
		if !job.ValidSecretReference(reference) {
			return nil, errors.New("secret refs: job secret reference is invalid")
		}
		if _, duplicate := resolved[reference]; duplicate {
			return nil, errors.New("secret refs: duplicate job secret reference")
		}
		relative, ok := index.JobValues[reference]
		if !ok {
			return nil, errors.New("secret refs: job secret reference is unresolved")
		}
		filename, err := resolvePrivateFile(root, relative)
		if err != nil {
			return nil, fmt.Errorf("secret refs: job secret file: %w", err)
		}
		value, err := readJobSecretFile(filename, job.MaxSecretValueBytes)
		if err != nil {
			return nil, fmt.Errorf("secret refs: read job secret file: %w", err)
		}
		if len(value) == 0 || bytes.IndexByte(value, 0) >= 0 || !utf8.Valid(value) {
			clear(value)
			return nil, errors.New("secret refs: job secret value must be non-empty UTF-8 without NUL")
		}
		total += len(value)
		if total > job.MaxSecretValuesBytes {
			clear(value)
			return nil, fmt.Errorf("secret refs: job secret values exceed %d bytes", job.MaxSecretValuesBytes)
		}
		resolved[reference] = value
	}
	success = true
	return resolved, nil
}

func readJobSecretFile(filename string, limit int64) ([]byte, error) {
	before, err := os.Lstat(filename)
	if err != nil {
		return nil, err
	}
	if before.Mode()&os.ModeSymlink != 0 || !before.Mode().IsRegular() || before.Mode().Perm() != 0o600 || before.Size() <= 0 || before.Size() > limit {
		return nil, errors.New("job secret file must be non-empty, regular, mode 0600, and within the size limit")
	}
	file, err := os.Open(filename)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !opened.Mode().IsRegular() || opened.Mode().Perm() != 0o600 || !os.SameFile(before, opened) {
		return nil, errors.New("job secret file changed while opening or is not mode 0600")
	}
	value, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		clear(value)
		return nil, err
	}
	if len(value) == 0 || int64(len(value)) > limit {
		clear(value)
		return nil, errors.New("job secret file is empty or exceeds the size limit")
	}
	return value, nil
}

// ParseIndex performs bounded, duplicate-free, strict JSON decoding and
// validates every reference and relative path before any lookup occurs.
func ParseIndex(data []byte) (Index, error) {
	if len(data) == 0 || len(data) > maxIndexBytes {
		return Index{}, fmt.Errorf("secret refs: index size must be between 1 and %d bytes", maxIndexBytes)
	}
	if err := rejectDuplicateKeys(data); err != nil {
		return Index{}, fmt.Errorf("secret refs: %w", err)
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var index Index
	if err := decoder.Decode(&index); err != nil {
		return Index{}, fmt.Errorf("secret refs: decode index: %w", err)
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return Index{}, errors.New("secret refs: index contains trailing data")
	}
	if index.SchemaVersion != SchemaVersion || index.Credentials == nil || index.HostKeys == nil {
		return Index{}, errors.New("secret refs: index requires schema_version 1 and credential and host-key maps")
	}
	if index.JobValues == nil {
		index.JobValues = map[string]string{}
	}
	for reference, record := range index.Credentials {
		if err := validateReference(reference, "secret"); err != nil {
			return Index{}, fmt.Errorf("secret refs: credential map key: %w", err)
		}
		if strings.TrimSpace(record.Username) != record.Username || record.Username == "" {
			return Index{}, errors.New("secret refs: credential username is invalid")
		}
		if err := validateRelativePath(record.IdentityFile); err != nil {
			return Index{}, fmt.Errorf("secret refs: credential identity_file: %w", err)
		}
	}
	for reference, filename := range index.HostKeys {
		if err := validateReference(reference, "hostkey"); err != nil {
			return Index{}, fmt.Errorf("secret refs: host-key map key: %w", err)
		}
		if err := validateRelativePath(filename); err != nil {
			return Index{}, fmt.Errorf("secret refs: host-key path: %w", err)
		}
	}
	for reference, filename := range index.JobValues {
		if !job.ValidSecretReference(reference) {
			return Index{}, errors.New("secret refs: job-value map contains an invalid reference")
		}
		if err := validateRelativePath(filename); err != nil {
			return Index{}, fmt.Errorf("secret refs: job-value path: %w", err)
		}
	}
	return index, nil
}

func validateReference(value, scheme string) error {
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme != scheme || parsed.Host == "" || parsed.User != nil ||
		parsed.RawQuery != "" || parsed.Fragment != "" || parsed.RawPath != "" {
		return fmt.Errorf("must be an opaque %s://authority/name reference", scheme)
	}
	if !referenceToken(parsed.Host) {
		return errors.New("authority contains unsupported characters")
	}
	segments := strings.Split(strings.TrimPrefix(parsed.Path, "/"), "/")
	if len(segments) == 0 || segments[0] == "" {
		return errors.New("path is empty")
	}
	for _, segment := range segments {
		if !referenceToken(segment) || segment == "." || segment == ".." {
			return errors.New("path contains an unsafe segment")
		}
	}
	return nil
}

func referenceToken(value string) bool {
	if value == "" || len(value) > 128 {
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

func validateRelativePath(value string) error {
	if value == "" || strings.ContainsAny(value, "\\\x00") || path.IsAbs(value) || filepath.IsAbs(value) {
		return errors.New("path must be a non-empty relative path")
	}
	clean := path.Clean(value)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || clean != value {
		return errors.New("path must not contain dot segments or non-canonical components")
	}
	return nil
}

func resolvePrivateFile(root, relative string) (string, error) {
	if err := validateRelativePath(relative); err != nil {
		return "", err
	}
	if filepath.IsAbs(relative) {
		return "", errors.New("path must be relative to secret root")
	}
	if err := requirePrivateDirectory(root); err != nil {
		return "", err
	}
	current := filepath.Clean(root)
	segments := strings.Split(filepath.FromSlash(relative), string(filepath.Separator))
	for index, segment := range segments {
		current = filepath.Join(current, segment)
		info, err := os.Lstat(current)
		if err != nil {
			return "", err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return "", errors.New("symlink paths are not permitted")
		}
		if index < len(segments)-1 {
			if !info.IsDir() || info.Mode().Perm()&0o077 != 0 {
				return "", errors.New("parent path must be a private directory")
			}
			continue
		}
		if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 || info.Size() == 0 {
			return "", errors.New("file must be non-empty, regular, private, and not a symlink")
		}
	}
	return current, nil
}

// resolvePrivateHostKeyTarget validates every parent component and permits
// only the final known_hosts file to be absent or empty for first-boot
// enrollment. It never follows symlinks or accepts a public path component.
func resolvePrivateHostKeyTarget(root, relative string) (string, error) {
	if err := validateRelativePath(relative); err != nil {
		return "", err
	}
	if err := requirePrivateDirectory(root); err != nil {
		return "", err
	}
	current := filepath.Clean(root)
	segments := strings.Split(filepath.FromSlash(relative), string(filepath.Separator))
	for index, segment := range segments {
		current = filepath.Join(current, segment)
		info, err := os.Lstat(current)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) && index == len(segments)-1 {
				return current, nil
			}
			return "", err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return "", errors.New("symlink paths are not permitted")
		}
		if index < len(segments)-1 {
			if !info.IsDir() || info.Mode().Perm()&0o077 != 0 {
				return "", errors.New("parent path must be a private directory")
			}
			continue
		}
		if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
			return "", errors.New("file must be regular, private, and not a symlink")
		}
	}
	return current, nil
}

func readPrivateFile(filename string, limit int64) ([]byte, error) {
	before, err := os.Lstat(filename)
	if err != nil {
		return nil, err
	}
	if !before.Mode().IsRegular() || before.Mode()&os.ModeSymlink != 0 || before.Mode().Perm()&0o077 != 0 || before.Size() <= 0 || before.Size() > limit {
		return nil, errors.New("file must be non-empty, regular, private, and within size limit")
	}
	file, err := os.Open(filename)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	after, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !after.Mode().IsRegular() || after.Mode().Perm()&0o077 != 0 || !os.SameFile(before, after) {
		return nil, errors.New("file changed while opening or is not private")
	}
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, errors.New("file exceeds size limit")
	}
	return data, nil
}

func requireKnownHostAlias(filename, alias string) error {
	data, err := readPrivateFile(filename, maxIndexBytes)
	if err != nil {
		return err
	}
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 4096), int(maxIndexBytes))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		for _, host := range strings.Split(fields[0], ",") {
			if host != alias {
				continue
			}
			if fields[1] == "" {
				continue
			}
			key, err := base64.StdEncoding.DecodeString(fields[2])
			if err == nil && len(key) > 0 {
				return nil
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("read known_hosts: %w", err)
	}
	return errors.New("known_hosts has no valid pinned key for the manifest enrollment reference")
}

func requirePrivateDirectory(directory string) error {
	info, err := os.Lstat(directory)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o077 != 0 {
		return errors.New("directory must be private and not a symlink")
	}
	return nil
}

func rejectDuplicateKeys(data []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	var walk func() error
	walk = func() error {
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
					return errors.New("invalid JSON object key")
				}
				if _, found := seen[key]; found {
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
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("trailing JSON data")
	}
	return nil
}
