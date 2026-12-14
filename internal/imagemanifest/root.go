package imagemanifest

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
)

const (
	qcow2HeaderBytes = 32
	qcow2MinCluster  = 9
	qcow2MaxCluster  = 21
)

// inspectRootImage identifies the on-disk container and returns its virtual size.
// The physical file size remains the value used for hashing and allocation accounting.
func inspectRootImage(file *os.File, fileBytes int64) (string, int64, error) {
	if file == nil {
		return "", 0, errors.New("root image reader is required")
	}
	return inspectRootImageReaderAt(file, fileBytes)
}

func inspectRootImageReaderAt(reader io.ReaderAt, fileBytes int64) (string, int64, error) {
	if reader == nil || fileBytes <= 0 {
		return "", 0, errors.New("root image must be a non-empty regular file")
	}
	if fileBytes > maxRestoreRootBytes {
		return "", 0, fmt.Errorf("root image container size %d exceeds %d bytes", fileBytes, maxRestoreRootBytes)
	}
	if fileBytes < 4 {
		return "raw", fileBytes, nil
	}
	var magic [4]byte
	n, err := reader.ReadAt(magic[:], 0)
	if n != len(magic) {
		if err != nil && !errors.Is(err, io.EOF) {
			return "", 0, fmt.Errorf("read root magic: %w", err)
		}
		return "", 0, io.ErrUnexpectedEOF
	}
	if string(magic[:]) != "QFI\xfb" {
		return "raw", fileBytes, nil
	}
	if fileBytes < qcow2HeaderBytes {
		return "", 0, errors.New("QCOW2 root header is truncated")
	}
	var header [qcow2HeaderBytes]byte
	n, err = reader.ReadAt(header[:], 0)
	if n != len(header) {
		if err != nil && !errors.Is(err, io.EOF) {
			return "", 0, fmt.Errorf("read QCOW2 root header: %w", err)
		}
		return "", 0, io.ErrUnexpectedEOF
	}
	version := binary.BigEndian.Uint32(header[4:8])
	clusterBits := binary.BigEndian.Uint32(header[20:24])
	virtualBytes := binary.BigEndian.Uint64(header[24:32])
	if (version != 2 && version != 3) || clusterBits < qcow2MinCluster || clusterBits > qcow2MaxCluster {
		return "", 0, errors.New("QCOW2 root uses an unsupported header version or cluster size")
	}
	if virtualBytes == 0 || virtualBytes%4096 != 0 || virtualBytes > uint64(maxRestoreRootBytes) {
		return "", 0, errors.New("QCOW2 root has an invalid or oversized virtual size")
	}
	return "qcow2", int64(virtualBytes), nil
}
