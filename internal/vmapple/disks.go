// Package vmapple builds QEMU disk arguments for Apple's vmapple machine.
package vmapple

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
)

// DiskConfig names the writable normalized AUX disk, immutable root base, and
// per-run QCOW2 root overlay.
type DiskConfig struct {
	AuxPath         string
	RootBasePath    string
	RootBaseFormat  string
	RootOverlayPath string
}

// DiskArgs returns the vmapple disk graph in the required order. The first two
// drives are pflash devices (AUX, then the read-only root base). The following
// drives are the macOS-visible virtio devices. The root virtio device receives
// the writable overlay through QEMU's compressed-write filter.
//
// QEMU's vmapple backdoor reads the pflash root only for iBoot requests; the
// upstream implementation explicitly does not implement writes on that path.
// Keeping pflash on the immutable base avoids opening one QCOW2 overlay through
// two independent writable graphs, which pinned QEMU rejects with a write-lock
// conflict. macOS receives the overlay as its writable root device.
func DiskArgs(config DiskConfig) ([]string, error) {
	paths := []string{config.AuxPath, config.RootBasePath, config.RootOverlayPath}
	for _, path := range paths {
		if !filepath.IsAbs(path) || strings.IndexByte(path, 0) >= 0 {
			return nil, errors.New("vmapple disks: all disk paths must be absolute and contain no NUL bytes")
		}
	}
	if config.RootBaseFormat != "raw" && config.RootBaseFormat != "qcow2" {
		return nil, fmt.Errorf("vmapple disks: unsupported root base format %q", config.RootBaseFormat)
	}
	if filepath.Clean(config.AuxPath) == filepath.Clean(config.RootBasePath) ||
		filepath.Clean(config.AuxPath) == filepath.Clean(config.RootOverlayPath) ||
		filepath.Clean(config.RootBasePath) == filepath.Clean(config.RootOverlayPath) {
		return nil, errors.New("vmapple disks: AUX, root base, and root overlay paths must be distinct")
	}
	aux := qemuOptionValue(config.AuxPath)
	base := qemuOptionValue(config.RootBasePath)
	overlay := qemuOptionValue(config.RootOverlayPath)
	return []string{
		"-drive", "file=" + aux + ",if=pflash,format=raw",
		"-drive", "file=" + base + ",if=pflash,format=" + config.RootBaseFormat + ",readonly=on",
		"-drive", "file=" + aux + ",if=none,id=aux,format=raw",
		"-drive", "if=none,id=root,driver=compress,file.driver=qcow2,file.file.driver=file,file.file.filename=" + overlay,
		"-device", "vmapple-virtio-blk-pci,variant=aux,drive=aux",
		"-device", "vmapple-virtio-blk-pci,variant=root,drive=root",
	}, nil
}

func qemuOptionValue(value string) string {
	value = strings.ReplaceAll(value, `\`, `\\`)
	return strings.ReplaceAll(value, ",", `\,`)
}
