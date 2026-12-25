package supervisor

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
)

var firstBootHostKeyMarker = []byte("MACEMU_FIRSTBOOT_SSH_HOSTKEY ")

const maximumFirstBootSerialBytes = 64 << 20

// enrollFirstBootHostKey trusts only the public key emitted by the guest's
// first-boot bootstrap over this run's private QEMU serial capture. It creates
// an absent pin atomically and refuses to replace a different existing pin.
func enrollFirstBootHostKey(config DaemonConfig) (bool, error) {
	readiness := config.GuestReadiness
	if readiness == nil || !readiness.FirstBootHostKeyEnrollment {
		return false, nil
	}
	serial, err := os.ReadFile(config.QEMU.SerialPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, errors.New("cannot read first-boot serial evidence")
	}
	if len(serial) > maximumFirstBootSerialBytes {
		return false, errors.New("first-boot serial evidence exceeds its size limit")
	}
	key, found, err := firstBootHostKeyFromSerial(serial)
	if err != nil || !found {
		return false, err
	}
	if !validFirstBootHostKeyAlias(readiness.HostKeyAlias) {
		return false, errors.New("first-boot host-key alias is invalid")
	}
	entry := []byte(readiness.HostKeyAlias + " ssh-ed25519 " + key + "\n")
	if err := validateFirstBootHostKeyTarget(readiness.FirstBootHostKeyEnrollmentRoot, readiness.KnownHostsFile); err != nil {
		return false, err
	}
	if existing, exists, err := readExistingHostKeyPin(readiness.KnownHostsFile); err != nil {
		return false, err
	} else if exists {
		if len(existing) == 0 {
			if err := writeEmptyHostKeyPin(readiness.KnownHostsFile, entry); err != nil {
				return false, err
			}
			return true, nil
		}
		if !bytes.Equal(existing, entry) {
			return false, errors.New("existing host-key pin conflicts with serial proof")
		}
		return true, nil
	}
	file, err := os.OpenFile(readiness.KnownHostsFile, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			existing, exists, readErr := readExistingHostKeyPin(readiness.KnownHostsFile)
			if readErr == nil && exists && bytes.Equal(existing, entry) {
				return true, nil
			}
			if readErr != nil {
				return false, readErr
			}
			return false, errors.New("existing host-key pin conflicts with serial proof")
		}
		return false, errors.New("cannot create first-boot host-key pin")
	}
	if _, err := file.Write(entry); err != nil {
		_ = file.Close()
		_ = os.Remove(readiness.KnownHostsFile)
		return false, errors.New("cannot write first-boot host-key pin")
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		_ = os.Remove(readiness.KnownHostsFile)
		return false, errors.New("cannot sync first-boot host-key pin")
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(readiness.KnownHostsFile)
		return false, errors.New("cannot close first-boot host-key pin")
	}
	if err := syncDirectory(filepath.Dir(readiness.KnownHostsFile)); err != nil {
		_ = os.Remove(readiness.KnownHostsFile)
		return false, errors.New("cannot persist first-boot host-key directory")
	}
	return true, nil
}

func firstBootHostKeyFromSerial(serial []byte) (string, bool, error) {
	var enrolled []byte
	lines := bytes.Split(serial, []byte{'\n'})
	for index, line := range lines {
		position := bytes.Index(line, firstBootHostKeyMarker)
		if position < 0 {
			continue
		}
		if index == len(lines)-1 && len(serial) > 0 && serial[len(serial)-1] != '\n' {
			return "", false, nil
		}
		fields := strings.Fields(string(bytes.TrimSpace(line[position+len(firstBootHostKeyMarker):])))
		if len(fields) != 2 || fields[0] != "ssh-ed25519" {
			return "", false, errors.New("first-boot serial host-key proof is malformed")
		}
		if err := validateEd25519HostKey(fields[1]); err != nil {
			return "", false, err
		}
		if enrolled != nil && !bytes.Equal(enrolled, []byte(fields[1])) {
			return "", false, errors.New("first-boot serial contains conflicting host keys")
		}
		enrolled = []byte(fields[1])
	}
	if enrolled == nil {
		return "", false, nil
	}
	return string(enrolled), true, nil
}

func validateEd25519HostKey(encoded string) error {
	blob, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(blob) < 4 {
		return errors.New("first-boot serial host key is invalid")
	}
	typeLength := int(binary.BigEndian.Uint32(blob[:4]))
	if typeLength != len("ssh-ed25519") || len(blob) < 4+typeLength+4 || string(blob[4:4+typeLength]) != "ssh-ed25519" {
		return errors.New("first-boot serial host key type is invalid")
	}
	keyLengthOffset := 4 + typeLength
	keyLength := int(binary.BigEndian.Uint32(blob[keyLengthOffset : keyLengthOffset+4]))
	if keyLength != 32 || len(blob) != keyLengthOffset+4+keyLength {
		return errors.New("first-boot serial Ed25519 host key length is invalid")
	}
	return nil
}

func validFirstBootHostKeyAlias(alias string) bool {
	const prefix = "macemu-hk-"
	if !strings.HasPrefix(alias, prefix) || len(alias) != len(prefix)+64 {
		return false
	}
	_, err := hex.DecodeString(strings.TrimPrefix(alias, prefix))
	return err == nil
}

func validateFirstBootHostKeyTarget(root, filename string) error {
	if !filepath.IsAbs(root) || filepath.Clean(root) != root || !filepath.IsAbs(filename) || filepath.Clean(filename) != filename || !pathIsWithin(root, filename) {
		return errors.New("first-boot host-key target escapes its private secret root")
	}
	if err := requirePrivateDirectory(root); err != nil {
		return errors.New("first-boot host-key root is not private")
	}
	relative, err := filepath.Rel(root, filename)
	if err != nil || relative == "." || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return errors.New("first-boot host-key target is invalid")
	}
	current := root
	parts := strings.Split(relative, string(filepath.Separator))
	for index, part := range parts {
		current = filepath.Join(current, part)
		info, err := os.Lstat(current)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) && index == len(parts)-1 {
				return nil
			}
			return errors.New("first-boot host-key parent is unavailable")
		}
		if info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o077 != 0 {
			return errors.New("first-boot host-key path is not private")
		}
		if index < len(parts)-1 {
			if !info.IsDir() {
				return errors.New("first-boot host-key parent is not a directory")
			}
			continue
		}
		if !info.Mode().IsRegular() {
			return errors.New("first-boot host-key target is not a regular file")
		}
	}
	return nil
}

func readExistingHostKeyPin(filename string) ([]byte, bool, error) {
	before, err := os.Lstat(filename)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil || before.Mode()&os.ModeSymlink != 0 || !before.Mode().IsRegular() || before.Mode().Perm()&0o077 != 0 {
		return nil, false, errors.New("existing host-key pin is not a private regular file")
	}
	file, err := os.Open(filename)
	if err != nil {
		return nil, false, errors.New("cannot inspect existing host-key pin")
	}
	defer file.Close()
	after, err := file.Stat()
	if err != nil || !after.Mode().IsRegular() || !os.SameFile(before, after) {
		return nil, false, errors.New("existing host-key pin changed while opening")
	}
	data, err := io.ReadAll(io.LimitReader(file, 1<<20+1))
	if err != nil || len(data) > 1<<20 {
		return nil, false, errors.New("existing host-key pin cannot be read within its size limit")
	}
	return data, true, nil
}

func writeEmptyHostKeyPin(filename string, entry []byte) error {
	before, err := os.Lstat(filename)
	if err != nil || before.Mode()&os.ModeSymlink != 0 || !before.Mode().IsRegular() || before.Mode().Perm()&0o077 != 0 || before.Size() != 0 {
		return errors.New("empty host-key target changed before enrollment")
	}
	file, err := os.OpenFile(filename, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		return errors.New("cannot open empty host-key target")
	}
	after, err := file.Stat()
	if err != nil || !after.Mode().IsRegular() || !os.SameFile(before, after) || after.Size() != 0 {
		_ = file.Close()
		return errors.New("empty host-key target changed while opening")
	}
	if _, err := file.Write(entry); err != nil {
		_ = file.Close()
		return errors.New("cannot write first-boot host-key pin")
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return errors.New("cannot sync first-boot host-key pin")
	}
	if err := file.Close(); err != nil {
		return errors.New("cannot close first-boot host-key pin")
	}
	if err := syncDirectory(filepath.Dir(filename)); err != nil {
		return errors.New("cannot persist first-boot host-key directory")
	}
	return nil
}
