package imagemanifest

import (
	"encoding/binary"
	"errors"
	"fmt"
	"sort"
	"strconv"
)

const (
	maxMachineIdentifierBytes   = 1 << 20
	maxMachineIdentifierObjects = 64
	binaryPlistTrailerBytes     = 32
)

// DecodeMachineIdentifierECID reads the single unsigned ECID from the binary plist emitted by
// the pinned reims-restore machine-identifier.bin writer. It returns a decimal string so JSON
// manifests preserve the full uint64 value without floating-point conversion.
func DecodeMachineIdentifierECID(data []byte) (string, error) {
	ecID, err := decodeMachineIdentifier(data)
	if err != nil {
		return "", err
	}
	return strconv.FormatUint(ecID, 10), nil
}

func decodeMachineIdentifier(data []byte) (uint64, error) {
	if len(data) > maxMachineIdentifierBytes {
		return 0, fmt.Errorf("machine identifier: exceeds %d bytes", maxMachineIdentifierBytes)
	}
	if len(data) < len("bplist00")+binaryPlistTrailerBytes || string(data[:8]) != "bplist00" {
		return 0, errors.New("machine identifier: expected a binary plist")
	}
	trailerStart := len(data) - binaryPlistTrailerBytes
	trailer := data[trailerStart:]
	if !allZeroBytes(trailer[:6]) {
		return 0, errors.New("machine identifier: binary plist trailer reserved bytes are nonzero")
	}
	offsetBytes, refBytes := int(trailer[6]), int(trailer[7])
	if !validPlistIntegerWidth(offsetBytes) || !validPlistIntegerWidth(refBytes) {
		return 0, errors.New("machine identifier: unsupported binary plist reference width")
	}
	numObjects := binary.BigEndian.Uint64(trailer[8:16])
	topObject := binary.BigEndian.Uint64(trailer[16:24])
	offsetTableOffset := binary.BigEndian.Uint64(trailer[24:32])
	if numObjects == 0 || numObjects > maxMachineIdentifierObjects || topObject >= numObjects {
		return 0, errors.New("machine identifier: invalid binary plist object count or root reference")
	}
	tableBytes := numObjects * uint64(offsetBytes)
	if offsetTableOffset < 8 || offsetTableOffset > uint64(trailerStart) ||
		tableBytes != uint64(trailerStart)-offsetTableOffset {
		return 0, errors.New("machine identifier: invalid binary plist offset table bounds")
	}
	offsets := make([]uint64, int(numObjects))
	for i := range offsets {
		at := int(offsetTableOffset) + i*offsetBytes
		offsets[i] = readPlistUnsigned(data[at : at+offsetBytes])
		if offsets[i] < 8 || offsets[i] >= offsetTableOffset {
			return 0, fmt.Errorf("machine identifier: object %d has an invalid offset", i)
		}
	}
	limits := make([]uint64, len(offsets))
	order := make([]int, len(offsets))
	for i := range order {
		order[i] = i
	}
	sort.Slice(order, func(i, j int) bool { return offsets[order[i]] < offsets[order[j]] })
	for i, objectID := range order {
		if i > 0 && offsets[objectID] == offsets[order[i-1]] {
			return 0, errors.New("machine identifier: duplicate binary plist object offsets")
		}
		limits[objectID] = offsetTableOffset
		if i+1 < len(order) {
			limits[objectID] = offsets[order[i+1]]
		}
	}

	root, err := plistObject(data, offsets, limits, topObject)
	if err != nil {
		return 0, fmt.Errorf("machine identifier: root object: %w", err)
	}
	if len(root) == 0 || root[0]>>4 != 0xd {
		return 0, errors.New("machine identifier: root value must be a dictionary")
	}
	count, cursor, err := plistObjectLength(root, 1, root[0]&0x0f)
	if err != nil {
		return 0, fmt.Errorf("machine identifier: decode root dictionary length: %w", err)
	}
	if count != 1 {
		return 0, fmt.Errorf("machine identifier: root dictionary must contain exactly one ECID key, got %d entries", count)
	}
	refDataBytes := uint64(2 * refBytes)
	if uint64(len(root)-cursor) < refDataBytes {
		return 0, errors.New("machine identifier: truncated root dictionary references")
	}
	keyRef := readPlistUnsigned(root[cursor : cursor+refBytes])
	valueRef := readPlistUnsigned(root[cursor+refBytes : cursor+2*refBytes])
	if keyRef >= numObjects || valueRef >= numObjects || keyRef == valueRef {
		return 0, errors.New("machine identifier: invalid root dictionary references")
	}
	if !allZeroBytes(root[cursor+int(refDataBytes):]) {
		return 0, errors.New("machine identifier: unexpected data after root dictionary references")
	}
	keyObject, err := plistObject(data, offsets, limits, keyRef)
	if err != nil {
		return 0, fmt.Errorf("machine identifier: read ECID key: %w", err)
	}
	key, err := plistASCIIString(keyObject)
	if err != nil {
		return 0, fmt.Errorf("machine identifier: decode dictionary key: %w", err)
	}
	if key != "ECID" {
		return 0, fmt.Errorf("machine identifier: expected only the ECID key, got %q", key)
	}
	valueObject, err := plistObject(data, offsets, limits, valueRef)
	if err != nil {
		return 0, fmt.Errorf("machine identifier: read ECID value: %w", err)
	}
	return plistUnsignedInteger(valueObject)
}

func plistObject(data []byte, offsets, limits []uint64, objectID uint64) ([]byte, error) {
	if objectID >= uint64(len(offsets)) {
		return nil, errors.New("object reference is out of range")
	}
	start, end := offsets[objectID], limits[objectID]
	if end <= start || end > uint64(len(data)) {
		return nil, errors.New("object bounds are invalid")
	}
	return data[int(start):int(end)], nil
}

func plistASCIIString(object []byte) (string, error) {
	if len(object) == 0 || object[0]>>4 != 0x5 {
		return "", errors.New("ECID key must be an ASCII string")
	}
	length, cursor, err := plistObjectLength(object, 1, object[0]&0x0f)
	if err != nil {
		return "", err
	}
	if length > uint64(len(object)-cursor) {
		return "", errors.New("ASCII string exceeds its object bounds")
	}
	value := object[cursor : cursor+int(length)]
	if !allZeroBytes(object[cursor+int(length):]) {
		return "", errors.New("unexpected data after ASCII string")
	}
	for _, char := range value {
		if char > 0x7f {
			return "", errors.New("dictionary key is not ASCII")
		}
	}
	return string(value), nil
}

func plistUnsignedInteger(object []byte) (uint64, error) {
	if len(object) == 0 || object[0]>>4 != 0x1 {
		return 0, errors.New("ECID value must be a binary plist integer")
	}
	exponent := object[0] & 0x0f
	if exponent > 4 {
		return 0, errors.New("ECID integer exceeds 128 bits")
	}
	width := 1 << exponent
	if len(object)-1 < width {
		return 0, errors.New("truncated ECID integer")
	}
	payload := object[1 : 1+width]
	if !allZeroBytes(object[1+width:]) {
		return 0, errors.New("unexpected data after ECID integer")
	}
	if width == 16 {
		if !allZeroBytes(payload[:8]) {
			return 0, errors.New("ECID integer exceeds uint64")
		}
		payload = payload[8:]
	} else if payload[0]&0x80 != 0 {
		return 0, errors.New("ECID integer is negative")
	}
	return readPlistUnsigned(payload), nil
}

func plistObjectLength(object []byte, cursor int, shortLength byte) (uint64, int, error) {
	if shortLength < 0x0f {
		return uint64(shortLength), cursor, nil
	}
	if cursor >= len(object) || object[cursor]>>4 != 0x1 {
		return 0, cursor, errors.New("extended object length is not an inline integer")
	}
	marker := object[cursor]
	exponent := marker & 0x0f
	if exponent > 3 {
		return 0, cursor, errors.New("extended object length integer is too wide")
	}
	width := 1 << exponent
	start, end := cursor+1, cursor+1+width
	if end > len(object) {
		return 0, cursor, errors.New("truncated extended object length")
	}
	lengthBytes := object[start:end]
	if lengthBytes[0]&0x80 != 0 {
		return 0, cursor, errors.New("extended object length is negative")
	}
	return readPlistUnsigned(lengthBytes), end, nil
}

func readPlistUnsigned(data []byte) uint64 {
	var value uint64
	for _, b := range data {
		value = value<<8 | uint64(b)
	}
	return value
}

func validPlistIntegerWidth(width int) bool {
	return width == 1 || width == 2 || width == 4 || width == 8
}

func allZeroBytes(data []byte) bool {
	for _, value := range data {
		if value != 0 {
			return false
		}
	}
	return true
}
