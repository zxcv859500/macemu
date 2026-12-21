//go:build linux

package rangebacked

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

const (
	linuxSeekData = 3
	linuxSeekHole = 4
)

func sparseDataRanges(file *os.File, offset, length uint64) ([]sparseDataRange, bool, error) {
	if file == nil || length == 0 || offset > uint64(^uint64(0)>>1) || length > uint64(^uint64(0)>>1)-offset {
		return nil, false, errors.New("invalid sparse-file range")
	}
	end := offset + length
	cursor := offset
	ranges := make([]sparseDataRange, 0)
	for cursor < end {
		data, err := syscall.Seek(int(file.Fd()), int64(cursor), linuxSeekData)
		if errors.Is(err, syscall.ENXIO) {
			return ranges, true, nil
		}
		if sparseSeekUnsupported(err) {
			return nil, false, nil
		}
		if err != nil {
			return nil, false, err
		}
		if data < 0 || uint64(data) < cursor {
			return nil, false, fmt.Errorf("SEEK_DATA returned invalid offset %d before %d", data, cursor)
		}
		if uint64(data) >= end {
			return ranges, true, nil
		}
		hole, err := syscall.Seek(int(file.Fd()), data, linuxSeekHole)
		if sparseSeekUnsupported(err) {
			return nil, false, nil
		}
		if err != nil {
			return nil, false, err
		}
		if hole <= data {
			return nil, false, fmt.Errorf("SEEK_HOLE returned invalid offset %d after %d", hole, data)
		}
		dataEnd := uint64(hole)
		if dataEnd > end {
			dataEnd = end
		}
		ranges = append(ranges, sparseDataRange{Offset: uint64(data), Length: dataEnd - uint64(data)})
		cursor = dataEnd
	}
	return ranges, true, nil
}

func sparseSeekUnsupported(err error) bool {
	return errors.Is(err, syscall.EINVAL) || errors.Is(err, syscall.ENOSYS) ||
		errors.Is(err, syscall.ENOTSUP) || errors.Is(err, syscall.EOPNOTSUPP)
}
