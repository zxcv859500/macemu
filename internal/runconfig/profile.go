package runconfig

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// BuildBackendProfile hashes a local QEMU backend tuple and verifies every
// artifact using the same checks applied before a managed run is created.
func BuildBackendProfile(id, qemuProgram, qemuImg, qemuDataDir, firmware, runtimeLibDir, flushEvidence string) (Backend, error) {
	if !validRunID(id) {
		return Backend{}, errors.New("backend profile: invalid backend ID")
	}
	for name, path := range map[string]string{
		"QEMU": qemuProgram, "qemu-img": qemuImg, "QEMU data directory": qemuDataDir,
		"firmware": firmware,
	} {
		if !filepath.IsAbs(path) {
			return Backend{}, fmt.Errorf("backend profile: %s path must be absolute", name)
		}
	}
	if runtimeLibDir != "" && !filepath.IsAbs(runtimeLibDir) {
		return Backend{}, errors.New("backend profile: QEMU runtime library directory path must be absolute")
	}
	if !filepath.IsAbs(flushEvidence) {
		return Backend{}, errors.New("backend profile: QEMU flush evidence path must be absolute")
	}

	backend := Backend{
		ID:          id,
		QEMUProgram: qemuProgram,
		QEMUImg:     qemuImg,
		QEMUDataDir: qemuDataDir,
		Firmware:    firmware,
	}
	var err error
	if backend.QEMUProgramSHA256, err = hashFile(qemuProgram); err != nil {
		return Backend{}, fmt.Errorf("backend profile: hash QEMU: %w", err)
	}
	if backend.QEMUImgSHA256, err = hashFile(qemuImg); err != nil {
		return Backend{}, fmt.Errorf("backend profile: hash qemu-img: %w", err)
	}
	if backend.QEMUDataDirSHA256, err = hashDirectory(qemuDataDir); err != nil {
		return Backend{}, fmt.Errorf("backend profile: hash QEMU data directory: %w", err)
	}
	if backend.FirmwareSHA256, err = hashFile(firmware); err != nil {
		return Backend{}, fmt.Errorf("backend profile: hash firmware: %w", err)
	}
	if runtimeLibDir != "" {
		backend.QEMURuntimeLibDir = runtimeLibDir
		if backend.QEMURuntimeLibDirSHA256, err = hashDirectory(runtimeLibDir); err != nil {
			return Backend{}, fmt.Errorf("backend profile: hash QEMU runtime library directory: %w", err)
		}
	}
	if backend.QEMUFlushContract, err = ReadQEMUFlushContract(flushEvidence, backend.QEMUProgramSHA256); err != nil {
		return Backend{}, fmt.Errorf("backend profile: QEMU flush evidence: %w", err)
	}
	if err := verifyBackend(backend); err != nil {
		return Backend{}, err
	}
	return backend, nil
}

// WriteBackendFile creates a verified, create-only private backend profile.
func WriteBackendFile(filename string, backend Backend) error {
	if !filepath.IsAbs(filename) {
		return errors.New("backend profile: output path must be absolute")
	}
	if !validRunID(backend.ID) {
		return errors.New("backend profile: invalid backend ID")
	}
	if err := verifyBackend(backend); err != nil {
		return err
	}
	parent := filepath.Dir(filename)
	if err := requirePrivateDirectory(parent); err != nil {
		return fmt.Errorf("backend profile: output directory: %w", err)
	}
	data, err := json.MarshalIndent(backend, "", "  ")
	if err != nil {
		return fmt.Errorf("backend profile: encode: %w", err)
	}
	data = append(data, '\n')
	if len(data) == 0 || len(data) > 64<<10 {
		return errors.New("backend profile: encoded file must be at most 64 KiB")
	}
	file, err := os.OpenFile(filename, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("backend profile: create file: %w", err)
	}
	created := true
	defer func() {
		if created {
			_ = os.Remove(filename)
		}
	}()
	if n, err := file.Write(data); err != nil {
		_ = file.Close()
		return fmt.Errorf("backend profile: write: %w", err)
	} else if n != len(data) {
		_ = file.Close()
		return io.ErrShortWrite
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return fmt.Errorf("backend profile: sync file: %w", err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("backend profile: close file: %w", err)
	}
	directory, err := os.Open(parent)
	if err != nil {
		return fmt.Errorf("backend profile: open output directory: %w", err)
	}
	if err := directory.Sync(); err != nil {
		_ = directory.Close()
		return fmt.Errorf("backend profile: sync output directory: %w", err)
	}
	if err := directory.Close(); err != nil {
		return fmt.Errorf("backend profile: close output directory: %w", err)
	}
	created = false
	return nil
}

// VerifyBackendProfile loads a private profile and confirms all pinned files
// and directory trees still match their stored digests.
func VerifyBackendProfile(filename string) (Backend, error) {
	backend, err := ReadBackendFile(filename)
	if err != nil {
		return Backend{}, err
	}
	if err := verifyBackend(backend); err != nil {
		return Backend{}, err
	}
	return backend, nil
}
