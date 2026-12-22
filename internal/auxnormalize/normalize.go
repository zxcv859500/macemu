// Package auxnormalize validates and normalizes the pinned reims-restore aux format.
package auxnormalize

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/adler32"
	"hash/crc32"
	"io"
	"os"
)

const (
	// Version identifies the exact reims-restore adapter and normalization contract.
	Version = "reims-restore-a096219de829868f33d649270a6c69d62907efa1-vz-aux-v1"

	headerBytes  = 16 << 10
	payloadBytes = 32 << 20
	sourceBytes  = headerBytes + payloadBytes
	copyChunk    = 1 << 20
	checkChunk   = 64 << 10

	nvramOffset = 0x00a00000
	nvramBank   = 0x00080000
	firstGen    = 2
	secondGen   = 1

	eanOffset = 0x01a00000
	eanBytes  = 0x00600000
	eanPage   = 0x1000
	eanCRCAt  = 0x0ffc
)

var vzMagic = [...]byte{0xa5, 0xd5, 0xb3, 0xfe, 0x97, 0xad, 0x1d, 0x27}

// ErrUnsupportedLayout classifies an input that does not match either pinned aux layout.
var ErrUnsupportedLayout = errors.New("aux normalizer: unsupported image layout")

// Result records the exact input/output digests and adapter normalization.
type Result struct {
	SourceSHA256       string
	NormalizedSHA256   string
	SourceBytes        int64
	NormalizedBytes    int64
	HeaderRemovedBytes uint64
	NormalizerVersion  string
}

// Normalize validates a reims-restore Virtualization.framework aux image and streams the
// normalized 32 MiB QEMU payload to dst. It accepts either the documented 16 KiB VZ wrapper
// plus payload, or an already-normalized payload. Structural validation is tied to
// reims-restore commit a096219de829868f33d649270a6c69d62907efa1: exact VZ header when present,
// fresh CHRP NVRAM banks and checksums, and the restore's EAN aptk slot and CRCs. It rejects
// unknown layouts instead of guessing a header offset. If Normalize returns an error after
// writing starts, the caller must discard any bytes written to dst.
func Normalize(ctx context.Context, src io.ReaderAt, size int64, dst io.Writer) (Result, error) {
	return normalize(ctx, src, size, dst)
}

// NormalizeSparse writes a validated AUX image into an empty regular file,
// seeking over sufficiently large zero runs while preserving its logical
// length and digest. The destination must be an empty file at offset zero.
func NormalizeSparse(ctx context.Context, src io.ReaderAt, size int64, dst *os.File) (Result, error) {
	if dst == nil {
		return Result{}, errors.New("aux normalizer: sparse destination is required")
	}
	info, err := dst.Stat()
	if err != nil {
		return Result{}, fmt.Errorf("aux normalizer: inspect sparse destination: %w", err)
	}
	if !info.Mode().IsRegular() || info.Size() != 0 {
		return Result{}, errors.New("aux normalizer: sparse destination must be an empty regular file")
	}
	position, err := dst.Seek(0, io.SeekCurrent)
	if err != nil {
		return Result{}, fmt.Errorf("aux normalizer: inspect sparse destination position: %w", err)
	}
	if position != 0 {
		return Result{}, errors.New("aux normalizer: sparse destination must start at offset zero")
	}
	writer := &sparseFileWriter{file: dst}
	result, err := normalize(ctx, src, size, writer)
	if err != nil {
		return Result{}, err
	}
	if err := dst.Truncate(writer.position); err != nil {
		return Result{}, fmt.Errorf("aux normalizer: set sparse destination length: %w", err)
	}
	return result, nil
}

type nvramVariable struct {
	key   string
	value []byte
}

type nvramBankState struct {
	index      int
	generation uint32
	bytes      []byte
	variables  []nvramVariable
}

// PreserveBootPolicy restores the restore-produced BootPolicy variables that
// EACS may clear while it creates the encrypted Data volume. It returns an
// unchanged copy when both variables already exist. Other NVRAM state remains
// sourced from current; the restore AUX contributes only the two policy values.
func PreserveBootPolicy(current, source []byte) ([]byte, bool, error) {
	currentBanks, err := parseNVRAMBanks(current)
	if err != nil {
		return nil, false, fmt.Errorf("aux normalizer: current NVRAM: %w", err)
	}
	sourceBanks, err := parseNVRAMBanks(source)
	if err != nil {
		return nil, false, fmt.Errorf("aux normalizer: source NVRAM: %w", err)
	}
	active := currentBanks[0]
	if currentBanks[1].generation > active.generation {
		active = currentBanks[1]
	}
	sourceActive := sourceBanks[0]
	if sourceBanks[1].generation > sourceActive.generation {
		sourceActive = sourceBanks[1]
	}

	policyKeys := []string{"boop-storage-nonces", "boop-storage-misc"}
	currentValues := nvramVariablesByKey(active.variables)
	complete := true
	missing := make(map[string]bool, len(policyKeys))
	for _, key := range policyKeys {
		if len(currentValues[key]) == 0 {
			complete = false
			missing[key] = true
		}
	}
	if complete {
		return append([]byte(nil), current...), false, nil
	}
	sourceValues := nvramVariablesByKey(sourceActive.variables)
	for _, key := range policyKeys {
		if len(sourceValues[key]) == 0 {
			return nil, false, fmt.Errorf("aux normalizer: source NVRAM is missing %s", key)
		}
	}
	if active.generation == ^uint32(0) {
		return nil, false, errors.New("aux normalizer: NVRAM generation counter is exhausted")
	}

	updatedVariables := make([]nvramVariable, 0, len(active.variables)+len(policyKeys))
	seen := make(map[string]struct{}, len(active.variables)+len(policyKeys))
	for _, variable := range active.variables {
		if replacement, ok := sourceValues[variable.key]; ok && missing[variable.key] {
			variable.value = append([]byte(nil), replacement...)
		}
		seen[variable.key] = struct{}{}
		updatedVariables = append(updatedVariables, variable)
	}
	for _, key := range policyKeys {
		if missing[key] {
			updatedVariables = append(updatedVariables, nvramVariable{key: key, value: append([]byte(nil), sourceValues[key]...)})
			continue
		}
		if _, ok := seen[key]; !ok {
			return nil, false, fmt.Errorf("aux normalizer: existing %s variable disappeared during repair", key)
		}
	}

	const systemOffset = 0x60000
	updatedSystem, err := encodeNVRAMVariables(active.bytes[systemOffset:], updatedVariables)
	if err != nil {
		return nil, false, fmt.Errorf("aux normalizer: encode repaired system partition: %w", err)
	}
	updatedBank := append([]byte(nil), active.bytes...)
	copy(updatedBank[systemOffset:], updatedSystem)
	nextGeneration := active.generation + 1
	binary.LittleEndian.PutUint32(updatedBank[0x14:0x18], nextGeneration)
	binary.LittleEndian.PutUint32(updatedBank[0x10:0x14], adler32.Checksum(updatedBank[0x14:]))
	if _, err := parseNVRAMBank(updatedBank, active.index); err != nil {
		return nil, false, fmt.Errorf("aux normalizer: validate repaired NVRAM bank: %w", err)
	}

	result := append([]byte(nil), current...)
	inactiveIndex := 1 - active.index
	bankOffset := nvramOffset + inactiveIndex*nvramBank
	copy(result[bankOffset:bankOffset+nvramBank], updatedBank)
	finalBanks, err := parseNVRAMBanks(result)
	if err != nil {
		return nil, false, fmt.Errorf("aux normalizer: validate repaired AUX: %w", err)
	}
	finalActive := finalBanks[0]
	if finalBanks[1].generation > finalActive.generation {
		finalActive = finalBanks[1]
	}
	finalValues := nvramVariablesByKey(finalActive.variables)
	for _, key := range policyKeys {
		expected := sourceValues[key]
		if !missing[key] {
			expected = currentValues[key]
		}
		if !bytes.Equal(finalValues[key], expected) {
			return nil, false, fmt.Errorf("aux normalizer: repaired %s value did not round-trip", key)
		}
	}
	return result, true, nil
}

func parseNVRAMBanks(aux []byte) ([2]nvramBankState, error) {
	var banks [2]nvramBankState
	if len(aux) != payloadBytes {
		return banks, fmt.Errorf("AUX size is %d bytes, want %d", len(aux), payloadBytes)
	}
	for index := range banks {
		start := nvramOffset + index*nvramBank
		bank, err := parseNVRAMBank(aux[start:start+nvramBank], index)
		if err != nil {
			return banks, fmt.Errorf("bank %d: %w", index, err)
		}
		banks[index] = bank
	}
	if banks[0].generation == banks[1].generation {
		return banks, errors.New("NVRAM bank generations are ambiguous")
	}
	return banks, nil
}

func parseNVRAMBank(bank []byte, index int) (nvramBankState, error) {
	state := nvramBankState{index: index, bytes: bank}
	if len(bank) != int(nvramBank) {
		return state, errors.New("bank has an unexpected size")
	}
	if err := validateCHRPHeader(bank[:16], 0x5a, 0x20, "nvram"); err != nil {
		return state, fmt.Errorf("invalid bank header: %w", err)
	}
	if got := binary.LittleEndian.Uint32(bank[0x10:0x14]); got != adler32.Checksum(bank[0x14:]) {
		return state, errors.New("bank Adler-32 mismatch")
	}
	state.generation = binary.LittleEndian.Uint32(bank[0x14:0x18])
	if state.generation == 0 {
		return state, errors.New("bank generation is zero")
	}
	const systemOffset = 0x60000
	common := bank[0x20:systemOffset]
	system := bank[systemOffset:]
	if err := validateCHRPHeader(common[:16], 0x71, len(common), "common"); err != nil {
		return state, fmt.Errorf("invalid common partition: %w", err)
	}
	if err := validateCHRPHeader(system[:16], 0x70, len(system), "system"); err != nil {
		return state, fmt.Errorf("invalid system partition: %w", err)
	}
	if _, err := parseEntries(common[16:]); err != nil {
		return state, fmt.Errorf("invalid common entries: %w", err)
	}
	variables, err := parseNVRAMVariables(system[16:])
	if err != nil {
		return state, fmt.Errorf("invalid system entries: %w", err)
	}
	state.variables = variables
	if len(state.variables) == 0 {
		return state, errors.New("system partition has no variables")
	}
	return state, nil
}

func parseNVRAMVariables(data []byte) ([]nvramVariable, error) {
	if _, err := parseEntries(data); err != nil {
		return nil, err
	}
	variables := make([]nvramVariable, 0)
	for offset := 0; offset < len(data) && data[offset] != 0; {
		end := bytes.IndexByte(data[offset:], 0)
		if end < 0 {
			return nil, errors.New("entry is not NUL-terminated")
		}
		entry := data[offset : offset+end]
		equals := bytes.IndexByte(entry, '=')
		variables = append(variables, nvramVariable{
			key: string(entry[:equals]), value: append([]byte(nil), entry[equals+1:]...),
		})
		offset += end + 1
	}
	return variables, nil
}

func nvramVariablesByKey(variables []nvramVariable) map[string][]byte {
	values := make(map[string][]byte, len(variables))
	for _, variable := range variables {
		values[variable.key] = variable.value
	}
	return values
}

func encodeNVRAMVariables(partition []byte, variables []nvramVariable) ([]byte, error) {
	if len(partition) < 16 {
		return nil, errors.New("system partition is too short")
	}
	result := make([]byte, len(partition))
	copy(result[:16], partition[:16])
	offset := 16
	for _, variable := range variables {
		entryBytes := len(variable.key) + 1 + len(variable.value) + 1
		if entryBytes > len(result)-offset-1 {
			return nil, errors.New("updated system partition is full")
		}
		copy(result[offset:], variable.key)
		offset += len(variable.key)
		result[offset] = '='
		offset++
		copy(result[offset:], variable.value)
		offset += len(variable.value)
		result[offset] = 0
		offset++
	}
	return result, nil
}

func normalize(ctx context.Context, src io.ReaderAt, size int64, dst io.Writer) (Result, error) {
	if ctx == nil {
		return Result{}, errors.New("aux normalizer: nil context")
	}
	if src == nil || dst == nil {
		return Result{}, errors.New("aux normalizer: source and destination are required")
	}
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	headerSize := int64(headerBytes)
	if size == payloadBytes {
		headerSize = 0
	} else if size != sourceBytes {
		return Result{}, fmt.Errorf("%w: source size is %d bytes, want %d (normalized) or %d (wrapped) for the pinned adapter", ErrUnsupportedLayout, size, payloadBytes, sourceBytes)
	}
	expectedSourceHash, err := digestRange(ctx, src, 0, size)
	if err != nil {
		return Result{}, fmt.Errorf("aux normalizer: hash source before validation: %w", err)
	}
	if headerSize != 0 {
		header, err := readAt(ctx, src, 0, headerBytes)
		if err != nil {
			return Result{}, fmt.Errorf("aux normalizer: read VZ header: %w", err)
		}
		if err := validateVZHeader(header); err != nil {
			return Result{}, fmt.Errorf("%w: %w", ErrUnsupportedLayout, err)
		}
	}
	if err := validatePayload(ctx, src, headerSize); err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return Result{}, err
		}
		return Result{}, fmt.Errorf("%w: %w", ErrUnsupportedLayout, err)
	}

	sourceHash := sha256.New()
	if headerSize != 0 {
		header, err := readAt(ctx, src, 0, headerBytes)
		if err != nil {
			return Result{}, fmt.Errorf("aux normalizer: read VZ header for digest: %w", err)
		}
		if _, err := sourceHash.Write(header); err != nil {
			return Result{}, fmt.Errorf("aux normalizer: hash VZ header: %w", err)
		}
	}
	normalizedHash := sha256.New()
	copyTo := io.MultiWriter(dst, normalizedHash, sourceHash)
	section := io.NewSectionReader(src, headerSize, payloadBytes)
	copied, err := io.CopyBuffer(copyTo, contextReader{ctx: ctx, r: section}, make([]byte, copyChunk))
	if err != nil {
		return Result{}, fmt.Errorf("aux normalizer: copy normalized payload: %w", err)
	}
	if copied != payloadBytes {
		return Result{}, fmt.Errorf("aux normalizer: copied %d payload bytes, want %d", copied, payloadBytes)
	}
	if !bytes.Equal(sourceHash.Sum(nil), expectedSourceHash) {
		return Result{}, errors.New("aux normalizer: source changed while it was being validated or copied")
	}
	return Result{
		SourceSHA256:       hex.EncodeToString(sourceHash.Sum(nil)),
		NormalizedSHA256:   hex.EncodeToString(normalizedHash.Sum(nil)),
		SourceBytes:        size,
		NormalizedBytes:    payloadBytes,
		HeaderRemovedBytes: uint64(headerSize),
		NormalizerVersion:  Version,
	}, nil
}

const sparseZeroRunBytes = 4096

type sparseFileWriter struct {
	file     *os.File
	position int64
}

func (w *sparseFileWriter) Write(data []byte) (int, error) {
	for offset := 0; offset < len(data); {
		if data[offset] == 0 {
			end := offset + 1
			for end < len(data) && data[end] == 0 {
				end++
			}
			if end-offset >= sparseZeroRunBytes {
				if _, err := w.file.Seek(int64(end-offset), io.SeekCurrent); err != nil {
					return offset, err
				}
				w.position += int64(end - offset)
				offset = end
				continue
			}
			written, err := w.write(data[offset:end])
			if err != nil {
				return offset + written, err
			}
			offset = end
			continue
		}
		end := offset + 1
		for end < len(data) && data[end] != 0 {
			end++
		}
		written, err := w.write(data[offset:end])
		if err != nil {
			return offset + written, err
		}
		offset = end
	}
	return len(data), nil
}

func (w *sparseFileWriter) write(data []byte) (int, error) {
	written, err := w.file.Write(data)
	w.position += int64(written)
	if err != nil {
		return written, err
	}
	if written != len(data) {
		return written, io.ErrShortWrite
	}
	return written, nil
}

func validateVZHeader(header []byte) error {
	if len(header) != headerBytes || !bytes.Equal(header[:8], vzMagic[:]) ||
		binary.LittleEndian.Uint32(header[8:12]) != 2 ||
		binary.LittleEndian.Uint32(header[0x10:0x14]) != 1 {
		return errors.New("aux normalizer: VZ header magic, version, or marker does not match the pinned adapter")
	}
	for i, value := range header {
		if i < 12 || i >= 0x10 && i < 0x14 {
			continue
		}
		if value != 0 {
			return fmt.Errorf("aux normalizer: unexpected nonzero VZ header byte at %#x", i)
		}
	}
	return nil
}

func validatePayload(ctx context.Context, src io.ReaderAt, sourceOffset int64) error {
	for _, region := range []struct {
		start int64
		end   int64
	}{
		{0, nvramOffset},
		{nvramOffset + 2*nvramBank, eanOffset},
		{eanOffset + eanBytes, payloadBytes},
	} {
		if err := requireZero(ctx, src, sourceOffset+region.start, region.end-region.start); err != nil {
			return fmt.Errorf("aux normalizer: unexpected data in reserved payload range [%#x,%#x): %w", region.start, region.end, err)
		}
	}
	var firstBank []byte
	for index, generation := range []uint32{firstGen, secondGen} {
		if err := ctx.Err(); err != nil {
			return err
		}
		at := sourceOffset + int64(nvramOffset) + int64(index)*nvramBank
		bank, err := readAt(ctx, src, at, int(nvramBank))
		if err != nil {
			return fmt.Errorf("aux normalizer: read NVRAM bank %d: %w", index, err)
		}
		if err := validateBank(bank, generation); err != nil {
			return fmt.Errorf("aux normalizer: NVRAM bank %d: %w", index, err)
		}
		if index == 0 {
			firstBank = bank
		} else if !bytes.Equal(firstBank[:0x10], bank[:0x10]) || !bytes.Equal(firstBank[0x18:], bank[0x18:]) {
			return errors.New("aux normalizer: fresh-restore NVRAM banks contain different state")
		}
	}
	if err := validateEAN(ctx, src, sourceOffset); err != nil {
		return fmt.Errorf("aux normalizer: EAN storage: %w", err)
	}
	return nil
}

func validateBank(bank []byte, generation uint32) error {
	if len(bank) != int(nvramBank) {
		return errors.New("bank has an unexpected size")
	}
	if err := validateCHRPHeader(bank[:16], 0x5a, 0x20, "nvram"); err != nil {
		return fmt.Errorf("invalid CHRP bank header: %w", err)
	}
	if got := binary.LittleEndian.Uint32(bank[0x10:0x14]); got != adler32.Checksum(bank[0x14:]) {
		return errors.New("Adler-32 mismatch")
	}
	if got := binary.LittleEndian.Uint32(bank[0x14:0x18]); got != generation {
		return fmt.Errorf("generation is %d, want %d for the pinned fresh-restore layout", got, generation)
	}
	commonLength := 0x60000 - 0x20
	systemLength := int(nvramBank) - 0x60000
	common := bank[0x20 : 0x20+commonLength]
	system := bank[0x60000:]
	if err := validatePartition(common[:16], common, 0x71, commonLength, "common"); err != nil {
		return err
	}
	if err := validatePartition(system[:16], system, 0x70, systemLength, "system"); err != nil {
		return err
	}
	commonKeys, err := parseEntries(common[16:])
	if err != nil {
		return fmt.Errorf("common partition entries: %w", err)
	}
	if err := requireKeys(commonKeys, "restore-perform-shutdown", "restore-outcome"); err != nil {
		return fmt.Errorf("common partition: %w", err)
	}
	systemKeys, err := parseEntries(system[16:])
	if err != nil {
		return fmt.Errorf("system partition entries: %w", err)
	}
	if err := requireKeys(systemKeys, "auto-boot", "boop-storage-nonces", "boop-storage-misc", "boot-volume", "boot-args", "bootdelay"); err != nil {
		return fmt.Errorf("system partition: %w", err)
	}
	return nil
}

func validatePartition(header, partition []byte, signature byte, length int, name string) error {
	if len(partition) != length {
		return fmt.Errorf("%s partition has an unexpected size", name)
	}
	return validateCHRPHeader(header, signature, length, name)
}

func validateCHRPHeader(header []byte, signature byte, length int, name string) error {
	if len(header) != 16 || header[0] != signature ||
		int(binary.LittleEndian.Uint16(header[2:4]))*16 != length {
		return fmt.Errorf("%s header signature or length is invalid", name)
	}
	expectedName := make([]byte, 12)
	copy(expectedName, name)
	if !bytes.Equal(header[4:16], expectedName) {
		return fmt.Errorf("%s header name is invalid", name)
	}
	sum := uint32(header[0])
	for _, value := range header[2:16] {
		sum += uint32(value)
		sum = (sum & 0xff) + (sum >> 8)
	}
	if byte(sum) != header[1] {
		return fmt.Errorf("%s header checksum mismatch", name)
	}
	return nil
}

func parseEntries(data []byte) (map[string]struct{}, error) {
	keys := make(map[string]struct{})
	for offset := 0; offset < len(data); {
		if data[offset] == 0 {
			if !allZero(data[offset:]) {
				return nil, errors.New("nonzero bytes follow partition padding")
			}
			return keys, nil
		}
		terminator := bytes.IndexByte(data[offset:], 0)
		if terminator < 0 {
			return nil, errors.New("entry is not NUL-terminated")
		}
		entry := data[offset : offset+terminator]
		equals := bytes.IndexByte(entry, '=')
		if equals < 1 {
			return nil, errors.New("entry does not have a nonempty name and equals sign")
		}
		key := string(entry[:equals])
		for _, char := range key {
			if !(char >= 'a' && char <= 'z') && !(char >= 'A' && char <= 'Z') &&
				!(char >= '0' && char <= '9') && char != '-' && char != '_' && char != '.' {
				return nil, fmt.Errorf("entry has an invalid key %q", key)
			}
		}
		if _, exists := keys[key]; exists {
			return nil, fmt.Errorf("duplicate entry key %q", key)
		}
		if err := validateEscapedValue(entry[equals+1:]); err != nil {
			return nil, fmt.Errorf("entry %q: %w", key, err)
		}
		keys[key] = struct{}{}
		offset += terminator + 1
	}
	return nil, errors.New("partition entries have no NUL padding")
}

func validateEscapedValue(value []byte) error {
	for i := 0; i < len(value); i++ {
		if value[i] != 0xff {
			continue
		}
		if i+1 == len(value) || value[i+1]&0x7f == 0 {
			return errors.New("invalid CHRP zero/0xff escape")
		}
		i++
	}
	return nil
}

func requireKeys(keys map[string]struct{}, required ...string) error {
	for _, key := range required {
		if _, exists := keys[key]; !exists {
			return fmt.Errorf("required key %q is absent", key)
		}
	}
	return nil
}

func validateEAN(ctx context.Context, src io.ReaderAt, sourceOffset int64) error {
	base := sourceOffset + int64(eanOffset)
	header, err := readAt(ctx, src, base, eanPage)
	if err != nil {
		return fmt.Errorf("read EAN header: %w", err)
	}
	word := func(at int) uint32 { return binary.LittleEndian.Uint32(header[at : at+4]) }
	if word(0) != 1 || word(4) != 0xeaea_eaea || word(8) != 1 || word(0x0c) != eanBytes {
		return errors.New("header version, magic, entry count, or region size does not match the restore adapter")
	}
	if !allZero(header[0x14:0x1ec]) || !allZero(header[0x204:eanCRCAt]) {
		return errors.New("unexpected EAN header data outside the pinned aptk record")
	}
	if !bytes.Equal(header[0x1ec:0x1f0], []byte("ktpa")) || word(0x1f0) != eanPage ||
		word(0x1f8) != 1 || word(0x200) != 0 {
		return errors.New("aptk entry tag, offset, flags, or reserved field is invalid")
	}
	slotBytes := word(0x1f4)
	usedEnd := word(0x10)
	if slotBytes == 0 || slotBytes%eanPage != 0 || slotBytes > eanBytes-eanPage ||
		usedEnd != word(0x1f0)+slotBytes {
		return errors.New("aptk slot size or used-end offset is invalid")
	}
	if word(eanCRCAt) != crc32.ChecksumIEEE(header[:eanCRCAt]) {
		return errors.New("header CRC-32 mismatch")
	}
	if err := requireCRC(ctx, src, base+int64(eanPage), int64(slotBytes), word(0x1fc)); err != nil {
		return fmt.Errorf("aptk slot: %w", err)
	}
	if err := requireZero(ctx, src, base+int64(usedEnd), int64(eanBytes-usedEnd)); err != nil {
		return fmt.Errorf("nonzero bytes follow aptk slot: %w", err)
	}
	return nil
}

func requireCRC(ctx context.Context, src io.ReaderAt, offset, length int64, want uint32) error {
	crc := crc32.NewIEEE()
	buf := make([]byte, checkChunk)
	for done := int64(0); done < length; {
		if err := ctx.Err(); err != nil {
			return err
		}
		amount := int64(len(buf))
		if amount > length-done {
			amount = length - done
		}
		if err := readAtInto(ctx, src, offset+done, buf[:amount]); err != nil {
			return err
		}
		if _, err := crc.Write(buf[:amount]); err != nil {
			return err
		}
		done += amount
	}
	if crc.Sum32() != want {
		return errors.New("CRC-32 mismatch")
	}
	return nil
}

func digestRange(ctx context.Context, src io.ReaderAt, offset, length int64) ([]byte, error) {
	digest := sha256.New()
	buf := make([]byte, copyChunk)
	for done := int64(0); done < length; {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		amount := int64(len(buf))
		if amount > length-done {
			amount = length - done
		}
		if err := readAtInto(ctx, src, offset+done, buf[:amount]); err != nil {
			return nil, err
		}
		if _, err := digest.Write(buf[:amount]); err != nil {
			return nil, err
		}
		done += amount
	}
	return digest.Sum(nil), nil
}

func requireZero(ctx context.Context, src io.ReaderAt, offset, length int64) error {
	buf := make([]byte, checkChunk)
	for done := int64(0); done < length; {
		if err := ctx.Err(); err != nil {
			return err
		}
		amount := int64(len(buf))
		if amount > length-done {
			amount = length - done
		}
		if err := readAtInto(ctx, src, offset+done, buf[:amount]); err != nil {
			return err
		}
		if !allZero(buf[:amount]) {
			return errors.New("range is not zero-filled")
		}
		done += amount
	}
	return nil
}

func readAt(ctx context.Context, src io.ReaderAt, offset int64, length int) ([]byte, error) {
	data := make([]byte, length)
	if err := readAtInto(ctx, src, offset, data); err != nil {
		return nil, err
	}
	return data, nil
}

func readAtInto(ctx context.Context, src io.ReaderAt, offset int64, data []byte) error {
	for len(data) > 0 {
		if err := ctx.Err(); err != nil {
			return err
		}
		n, err := src.ReadAt(data, offset)
		if n > 0 {
			offset += int64(n)
			data = data[n:]
		}
		if err != nil {
			if errors.Is(err, io.EOF) && len(data) == 0 {
				return nil
			}
			return err
		}
		if n == 0 {
			return io.ErrNoProgress
		}
	}
	return nil
}

func allZero(data []byte) bool {
	for _, value := range data {
		if value != 0 {
			return false
		}
	}
	return true
}

type contextReader struct {
	ctx context.Context
	r   io.Reader
}

func (r contextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(p)
}
