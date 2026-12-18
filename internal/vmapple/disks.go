// Package vmapple builds QEMU disk arguments for Apple's vmapple machine.
package vmapple

import (
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"strings"
)

// DiskConfig names the writable normalized AUX disk, immutable root base, and
// per-run QCOW2 root overlay.
type DiskConfig struct {
	AuxPath           string
	RootBasePath      string
	RootBaseNBDURI    string
	RootBaseFormat    string
	RootOverlayPath   string
	RootOverlayNBDURI string
}

// DiskArgs returns the vmapple disk graph in the required order. The first two
// drives are pflash devices (AUX, then the read-only root base). The following
// drives are the macOS-visible virtio devices. The root virtio device receives
// the writable overlay through the regular QCOW2 driver. QEMU's compressed-
// write filter rejects partial updates to an already compressed cluster;
// macOS routinely makes repeated partial writes during first boot.
//
// QEMU's vmapple backdoor reads the pflash root only for iBoot requests; the
// upstream implementation explicitly does not implement writes on that path.
// Keeping pflash on the immutable base avoids opening one QCOW2 overlay through
// two independent writable graphs, which pinned QEMU rejects with a write-lock
// conflict. macOS receives the overlay as its writable root device.
func DiskArgs(config DiskConfig) ([]string, error) {
	for _, path := range []string{config.AuxPath} {
		if !filepath.IsAbs(path) || strings.IndexByte(path, 0) >= 0 {
			return nil, errors.New("vmapple disks: disk paths must be absolute and contain no NUL bytes")
		}
	}
	if (config.RootOverlayPath == "") == (config.RootOverlayNBDURI == "") {
		return nil, errors.New("vmapple disks: exactly one root overlay path or NBD URI is required")
	}
	if config.RootOverlayPath != "" && (!filepath.IsAbs(config.RootOverlayPath) || strings.IndexByte(config.RootOverlayPath, 0) >= 0) {
		return nil, errors.New("vmapple disks: root overlay path must be absolute and contain no NUL bytes")
	}
	if config.RootOverlayNBDURI != "" && strings.IndexByte(config.RootOverlayNBDURI, 0) >= 0 {
		return nil, errors.New("vmapple disks: root overlay NBD URI must not contain NUL bytes")
	}
	if (config.RootBasePath == "") == (config.RootBaseNBDURI == "") {
		return nil, errors.New("vmapple disks: exactly one root base path or NBD URI is required")
	}
	if config.RootBasePath != "" && (!filepath.IsAbs(config.RootBasePath) || strings.IndexByte(config.RootBasePath, 0) >= 0) {
		return nil, errors.New("vmapple disks: root base path must be absolute and contain no NUL bytes")
	}
	if config.RootBaseNBDURI != "" && (!strings.HasPrefix(config.RootBaseNBDURI, "nbd+unix:///") || strings.IndexByte(config.RootBaseNBDURI, 0) >= 0) {
		return nil, errors.New("vmapple disks: root base NBD URI must use a Unix socket")
	}
	if config.RootBaseFormat != "raw" && config.RootBaseFormat != "qcow2" {
		return nil, fmt.Errorf("vmapple disks: unsupported root base format %q", config.RootBaseFormat)
	}
	if config.RootBaseNBDURI != "" && config.RootBaseFormat != "raw" && config.RootBaseFormat != "qcow2" {
		return nil, errors.New("vmapple disks: NBD root base must use raw or QCOW2 format")
	}
	if (config.RootOverlayPath != "" && filepath.Clean(config.AuxPath) == filepath.Clean(config.RootOverlayPath)) ||
		(config.RootBasePath != "" && filepath.Clean(config.AuxPath) == filepath.Clean(config.RootBasePath)) ||
		(config.RootBasePath != "" && config.RootOverlayPath != "" && filepath.Clean(config.RootBasePath) == filepath.Clean(config.RootOverlayPath)) {
		return nil, errors.New("vmapple disks: AUX, root base, and root overlay paths must be distinct")
	}
	aux := qemuOptionValue(config.AuxPath)
	basePath := config.RootBasePath
	if config.RootBaseNBDURI != "" {
		basePath = config.RootBaseNBDURI
	}
	base := qemuOptionValue(basePath)
	overlay := ""
	if config.RootOverlayPath != "" {
		overlay = "file.driver=file,file.filename=" + qemuOptionValue(config.RootOverlayPath)
	} else {
		socketPath, err := unixSocketPath(config.RootOverlayNBDURI)
		if err != nil {
			return nil, fmt.Errorf("vmapple disks: invalid root overlay NBD URI: %w", err)
		}
		overlay = "file.driver=nbd,file.server.type=unix,file.server.path=" + qemuOptionValue(socketPath)
	}
	return []string{
		"-drive", "file=" + aux + ",if=pflash,format=raw",
		"-drive", "file=" + base + ",if=pflash,format=" + config.RootBaseFormat + ",readonly=on",
		"-drive", "file=" + aux + ",if=none,id=aux,format=raw",
		"-drive", "if=none,id=root,driver=qcow2," + overlay,
		"-device", "vmapple-virtio-blk-pci,variant=aux,drive=aux",
		"-device", "vmapple-virtio-blk-pci,variant=root,drive=root",
	}, nil
}

// RestoreConfigArgs loads the hashed cpio bundle emitted by IPSW
// personalization into VMapple's restore configuration address. Those kernel
// patches establish the personalized Apple boot-policy trust anchors.
func RestoreConfigArgs(path string) ([]string, error) {
	if !filepath.IsAbs(path) || strings.IndexByte(path, 0) >= 0 {
		return nil, errors.New("vmapple restore config: bundle path must be absolute and contain no NUL bytes")
	}
	return []string{"-device", "loader,file=" + qemuOptionValue(path) + ",addr=0x120000000,force-raw=on"}, nil
}

func unixSocketPath(value string) (string, error) {
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme != "nbd+unix" || parsed.Host != "" || parsed.Path != "/" || parsed.Fragment != "" {
		return "", errors.New("expected nbd+unix URI for the default export")
	}
	query := parsed.Query()
	if len(query) != 1 || len(query["socket"]) != 1 {
		return "", errors.New("URI must contain exactly one socket query parameter")
	}
	path := query.Get("socket")
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || strings.IndexByte(path, 0) >= 0 || len(path) >= 100 {
		return "", errors.New("socket path must be absolute, clean, and short enough for a Unix socket")
	}
	return path, nil
}

func qemuOptionValue(value string) string {
	value = strings.ReplaceAll(value, `\`, `\\`)
	return strings.ReplaceAll(value, ",", `\,`)
}
