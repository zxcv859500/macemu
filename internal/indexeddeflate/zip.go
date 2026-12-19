package indexeddeflate

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

const maxZIPCentralDirectoryBytes = 64 << 20

var ErrZIPMemberNotFound = errors.New("ZIP member not found")

// ZIPMember describes the stored byte range and integrity fields for one ZIP
// member. The member body remains in the original archive.
type ZIPMember struct {
	Name             string
	Method           uint16
	Flags            uint16
	CRC32            uint32
	CompressedSize   uint64
	UncompressedSize uint64
	LocalHeader      uint64
	DataOffset       uint64
}

// FindZIPMember reads a named Deflate-compressed member from a ZIP directory.
// It handles ZIP64 archives without materializing the archive or its bodies.
func FindZIPMember(source io.ReaderAt, sourceSize uint64, name string) (ZIPMember, error) {
	member, err := findZIPEntry(source, sourceSize, name)
	if err != nil {
		return ZIPMember{}, err
	}
	if member.Method != 8 {
		return ZIPMember{}, fmt.Errorf("ZIP member %q is not Deflate-compressed", name)
	}
	return member, nil
}

// FindZIPEntry reads the bounded metadata for one stored or Deflate-compressed
// member, including its exact body offset and ZIP64 sizes.
func FindZIPEntry(source io.ReaderAt, sourceSize uint64, name string) (ZIPMember, error) {
	return findZIPEntry(source, sourceSize, name)
}

func findZIPEntry(source io.ReaderAt, sourceSize uint64, name string) (ZIPMember, error) {
	if source == nil || sourceSize < 22 || sourceSize > uint64(1<<63-1) || name == "" {
		return ZIPMember{}, errors.New("invalid ZIP source or member name")
	}
	tailLength := uint64(22 + 65535)
	if tailLength > sourceSize {
		tailLength = sourceSize
	}
	tailOffset := sourceSize - tailLength
	tail := make([]byte, int(tailLength))
	if err := readZIPAt(source, tail, tailOffset); err != nil {
		return ZIPMember{}, fmt.Errorf("read ZIP end directory: %w", err)
	}
	eocd := findZIPEndRecord(tail)
	if eocd < 0 {
		return ZIPMember{}, errors.New("ZIP end directory is missing or truncated")
	}
	absoluteEOCD := tailOffset + uint64(eocd)
	classic := tail[eocd : eocd+22]
	disk := binary.LittleEndian.Uint16(classic[4:6])
	centralDisk := binary.LittleEndian.Uint16(classic[6:8])
	entriesOnDisk := binary.LittleEndian.Uint16(classic[8:10])
	entries := binary.LittleEndian.Uint16(classic[10:12])
	centralSize := uint64(binary.LittleEndian.Uint32(classic[12:16]))
	centralOffset := uint64(binary.LittleEndian.Uint32(classic[16:20]))
	commentLength := int(binary.LittleEndian.Uint16(classic[20:22]))
	if eocd+22+commentLength != len(tail) || disk != 0 || centralDisk != 0 || entriesOnDisk != entries {
		return ZIPMember{}, errors.New("multi-disk or malformed ZIP archive")
	}
	if entries == 0xffff || centralSize == 0xffffffff || centralOffset == 0xffffffff {
		if absoluteEOCD < 20 {
			return ZIPMember{}, errors.New("ZIP64 locator is missing")
		}
		var locator [20]byte
		if err := readZIPAt(source, locator[:], absoluteEOCD-20); err != nil {
			return ZIPMember{}, fmt.Errorf("read ZIP64 locator: %w", err)
		}
		if string(locator[:4]) != "PK\x06\x07" || binary.LittleEndian.Uint32(locator[4:8]) != 0 || binary.LittleEndian.Uint32(locator[16:20]) != 1 {
			return ZIPMember{}, errors.New("invalid ZIP64 locator")
		}
		zip64Offset := binary.LittleEndian.Uint64(locator[8:16])
		locatorOffset := absoluteEOCD - 20
		if zip64Offset > sourceSize || sourceSize-zip64Offset < 56 || zip64Offset > locatorOffset {
			return ZIPMember{}, errors.New("ZIP64 end directory is outside the source object")
		}
		var zip64 [56]byte
		if err := readZIPAt(source, zip64[:], zip64Offset); err != nil {
			return ZIPMember{}, fmt.Errorf("read ZIP64 end directory: %w", err)
		}
		zip64RecordSize := binary.LittleEndian.Uint64(zip64[4:12])
		if string(zip64[:4]) != "PK\x06\x06" || zip64RecordSize < 44 || zip64RecordSize > sourceSize-zip64Offset-12 ||
			binary.LittleEndian.Uint32(zip64[16:20]) != 0 || binary.LittleEndian.Uint32(zip64[20:24]) != 0 {
			return ZIPMember{}, errors.New("invalid ZIP64 end directory")
		}
		entriesOnDisk64 := binary.LittleEndian.Uint64(zip64[24:32])
		entries64 := binary.LittleEndian.Uint64(zip64[32:40])
		if entriesOnDisk64 != entries64 {
			return ZIPMember{}, errors.New("multi-disk ZIP64 archive")
		}
		entries = 0xffff
		centralSize = binary.LittleEndian.Uint64(zip64[40:48])
		centralOffset = binary.LittleEndian.Uint64(zip64[48:56])
		if entries64 > uint64(^uint16(0)) {
			// The actual iteration limit is taken from the ZIP64 end directory below.
			entries = 0xffff
		} else {
			entries = uint16(entries64)
		}
	}
	if centralSize > maxZIPCentralDirectoryBytes || centralOffset > sourceSize || centralSize > sourceSize-centralOffset {
		return ZIPMember{}, errors.New("ZIP central directory exceeds its bounded source range")
	}
	central := make([]byte, int(centralSize))
	if err := readZIPAt(source, central, centralOffset); err != nil {
		return ZIPMember{}, fmt.Errorf("read ZIP central directory: %w", err)
	}
	entryCount := uint64(entries)
	if entries == 0xffff {
		// ZIP64 archives may contain more than 65,535 entries. Re-read the
		// already validated ZIP64 footer's count without relying on classic fields.
		var locator [20]byte
		if err := readZIPAt(source, locator[:], absoluteEOCD-20); err != nil {
			return ZIPMember{}, fmt.Errorf("read ZIP64 locator: %w", err)
		}
		var zip64 [56]byte
		if err := readZIPAt(source, zip64[:], binary.LittleEndian.Uint64(locator[8:16])); err != nil {
			return ZIPMember{}, fmt.Errorf("read ZIP64 end directory: %w", err)
		}
		entryCount = binary.LittleEndian.Uint64(zip64[32:40])
	}
	if entryCount > uint64(len(central)/46) {
		return ZIPMember{}, errors.New("ZIP entry count exceeds the central directory")
	}
	position := 0
	for entry := uint64(0); entry < entryCount; entry++ {
		if len(central)-position < 46 || !bytes.Equal(central[position:position+4], []byte("PK\x01\x02")) {
			return ZIPMember{}, fmt.Errorf("invalid ZIP central entry %d", entry)
		}
		fixed := central[position : position+46]
		nameLength := int(binary.LittleEndian.Uint16(fixed[28:30]))
		extraLength := int(binary.LittleEndian.Uint16(fixed[30:32]))
		commentLength := int(binary.LittleEndian.Uint16(fixed[32:34]))
		entryLength := 46 + nameLength + extraLength + commentLength
		if entryLength > len(central)-position {
			return ZIPMember{}, fmt.Errorf("truncated ZIP central entry %d", entry)
		}
		memberName := central[position+46 : position+46+nameLength]
		if string(memberName) == name {
			extra := central[position+46+nameLength : position+46+nameLength+extraLength]
			member, err := parseZIPMember(source, sourceSize, name, fixed, memberName, extra)
			if err != nil {
				return ZIPMember{}, err
			}
			return member, nil
		}
		position += entryLength
	}
	if position != len(central) {
		return ZIPMember{}, errors.New("ZIP central directory has trailing or uncounted entries")
	}
	return ZIPMember{}, fmt.Errorf("%w: %s", ErrZIPMemberNotFound, name)
}

func parseZIPMember(source io.ReaderAt, sourceSize uint64, name string, fixed, memberName, extra []byte) (ZIPMember, error) {
	flags := binary.LittleEndian.Uint16(fixed[8:10])
	method := binary.LittleEndian.Uint16(fixed[10:12])
	if (method != 0 && method != 8) || flags&(1|64) != 0 {
		return ZIPMember{}, fmt.Errorf("ZIP member %q is encrypted or uses unsupported compression method %d", name, method)
	}
	compressed := uint64(binary.LittleEndian.Uint32(fixed[20:24]))
	uncompressed := uint64(binary.LittleEndian.Uint32(fixed[24:28]))
	localOffset := uint64(binary.LittleEndian.Uint32(fixed[42:46]))
	disk := binary.LittleEndian.Uint16(fixed[34:36])
	if compressed == 0xffffffff || uncompressed == 0xffffffff || localOffset == 0xffffffff || disk == 0xffff {
		values, err := zip64ExtraValues(extra, uncompressed == 0xffffffff, compressed == 0xffffffff, localOffset == 0xffffffff, disk == 0xffff)
		if err != nil {
			return ZIPMember{}, err
		}
		index := 0
		if uncompressed == 0xffffffff {
			uncompressed = values[index]
			index++
		}
		if compressed == 0xffffffff {
			compressed = values[index]
			index++
		}
		if localOffset == 0xffffffff {
			localOffset = values[index]
			index++
		}
		if disk == 0xffff && values[index] != 0 {
			return ZIPMember{}, errors.New("multi-disk ZIP member is unsupported")
		}
	} else if disk != 0 {
		return ZIPMember{}, errors.New("multi-disk ZIP member is unsupported")
	}
	if localOffset > sourceSize || sourceSize-localOffset < 30 {
		return ZIPMember{}, errors.New("ZIP local header is outside the source object")
	}
	var local [30]byte
	if err := readZIPAt(source, local[:], localOffset); err != nil {
		return ZIPMember{}, fmt.Errorf("read ZIP local header: %w", err)
	}
	localFlags := binary.LittleEndian.Uint16(local[6:8])
	localMethod := binary.LittleEndian.Uint16(local[8:10])
	localNameLength := uint64(binary.LittleEndian.Uint16(local[26:28]))
	localExtraLength := uint64(binary.LittleEndian.Uint16(local[28:30]))
	if string(local[:4]) != "PK\x03\x04" || localFlags != flags || localMethod != method ||
		localNameLength != uint64(len(memberName)) || localNameLength+localExtraLength > sourceSize-localOffset-30 {
		return ZIPMember{}, errors.New("ZIP local header disagrees with its central directory entry")
	}
	localName := make([]byte, int(localNameLength))
	if err := readZIPAt(source, localName, localOffset+30); err != nil || !bytes.Equal(localName, memberName) {
		return ZIPMember{}, errors.New("ZIP local member name does not match its central directory entry")
	}
	dataOffset := localOffset + 30 + localNameLength + localExtraLength
	if dataOffset > sourceSize || compressed > sourceSize-dataOffset {
		return ZIPMember{}, errors.New("ZIP member body exceeds the source object")
	}
	if method == 0 && compressed != uncompressed {
		return ZIPMember{}, errors.New("stored ZIP member has different compressed and uncompressed sizes")
	}
	return ZIPMember{
		Name: name, Method: method, Flags: flags, CRC32: binary.LittleEndian.Uint32(fixed[16:20]),
		CompressedSize: compressed, UncompressedSize: uncompressed, LocalHeader: localOffset, DataOffset: dataOffset,
	}, nil
}

func zip64ExtraValues(extra []byte, needUncompressed, needCompressed, needOffset, needDisk bool) ([]uint64, error) {
	for position := 0; position+4 <= len(extra); {
		kind := binary.LittleEndian.Uint16(extra[position : position+2])
		length := int(binary.LittleEndian.Uint16(extra[position+2 : position+4]))
		position += 4
		if length > len(extra)-position {
			return nil, errors.New("truncated ZIP extra field")
		}
		if kind == 1 {
			data := extra[position : position+length]
			needed := 0
			for _, present := range []bool{needUncompressed, needCompressed, needOffset} {
				if present {
					needed += 8
				}
			}
			if needDisk {
				needed += 4
			}
			if len(data) < needed {
				return nil, errors.New("ZIP64 member metadata is incomplete")
			}
			values := make([]uint64, 0, 4)
			for _, present := range []bool{needUncompressed, needCompressed, needOffset} {
				if present {
					values = append(values, binary.LittleEndian.Uint64(data[:8]))
					data = data[8:]
				}
			}
			if needDisk {
				values = append(values, uint64(binary.LittleEndian.Uint32(data[:4])))
			}
			return values, nil
		}
		position += length
	}
	return nil, errors.New("ZIP64 member metadata is missing")
}

func findZIPEndRecord(tail []byte) int {
	for position := len(tail) - 22; position >= 0; position-- {
		if !bytes.Equal(tail[position:position+4], []byte("PK\x05\x06")) {
			continue
		}
		commentLength := int(binary.LittleEndian.Uint16(tail[position+20 : position+22]))
		if position+22+commentLength == len(tail) {
			return position
		}
	}
	return -1
}

func readZIPAt(source io.ReaderAt, destination []byte, offset uint64) error {
	if offset > uint64(1<<63-1) {
		return errors.New("ZIP source offset exceeds the supported range")
	}
	n, err := source.ReadAt(destination, int64(offset))
	if n != len(destination) {
		if err == nil {
			err = io.ErrUnexpectedEOF
		}
		return err
	}
	return nil
}
