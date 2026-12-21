package qcow2overlay

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/zxcv859500/macemu/internal/storage"
)

// reserveCompactionScratch allocates real filesystem blocks so qemu-img cannot
// consume the compaction safety margin while writing its temporary output.
func reserveCompactionScratch(dir string, size uint64) (string, error) {
	if dir == "" || !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || size == 0 {
		return "", errors.New("qcow2 overlay: invalid compaction scratch reservation")
	}
	file, err := os.CreateTemp(dir, ".root-overlay-compaction-reserve-*")
	if err != nil {
		return "", err
	}
	path := file.Name()
	keep := false
	defer func() {
		if !keep {
			_ = os.Remove(path)
		}
	}()

	block := bytes.Repeat([]byte{0xa5}, 4<<20)
	remaining := size
	for remaining > 0 {
		writeBytes := uint64(len(block))
		if remaining < writeBytes {
			writeBytes = remaining
		}
		written, writeErr := file.Write(block[:int(writeBytes)])
		if writeErr != nil {
			_ = file.Close()
			return "", fmt.Errorf("write compaction scratch reservation: %w", writeErr)
		}
		if uint64(written) != writeBytes {
			_ = file.Close()
			return "", fmt.Errorf("write compaction scratch reservation: %w", io.ErrShortWrite)
		}
		remaining -= writeBytes
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return "", fmt.Errorf("sync compaction scratch reservation: %w", err)
	}
	if err := file.Close(); err != nil {
		return "", fmt.Errorf("close compaction scratch reservation: %w", err)
	}
	allocated, err := storage.AllocatedBytes(path)
	if err != nil {
		return "", fmt.Errorf("measure compaction scratch reservation: %w", err)
	}
	if allocated < size {
		return "", fmt.Errorf("qcow2 overlay: compaction scratch reservation allocated %d of %d bytes", allocated, size)
	}
	if err := syncDirectory(dir); err != nil {
		return "", fmt.Errorf("sync compaction scratch reservation directory: %w", err)
	}
	keep = true
	return path, nil
}
