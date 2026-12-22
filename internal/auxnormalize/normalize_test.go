package auxnormalize

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"hash/adler32"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zxcv859500/macemu/internal/storage"
)

func TestNormalizeValidPinnedRestoreAux(t *testing.T) {
	source := fixture()
	var output bytes.Buffer
	result, err := Normalize(context.Background(), bytes.NewReader(source), int64(len(source)), &output)
	if err != nil {
		t.Fatal(err)
	}
	wantPayload := source[headerBytes:]
	if !bytes.Equal(output.Bytes(), wantPayload) {
		t.Fatal("normalized payload differs from the source payload")
	}
	sourceDigest := sha256.Sum256(source)
	normalizedDigest := sha256.Sum256(wantPayload)
	if result.SourceSHA256 != hex.EncodeToString(sourceDigest[:]) ||
		result.NormalizedSHA256 != hex.EncodeToString(normalizedDigest[:]) ||
		result.SourceBytes != int64(sourceBytes) || result.NormalizedBytes != int64(payloadBytes) ||
		result.HeaderRemovedBytes != headerBytes || result.NormalizerVersion != Version {
		t.Fatalf("normalization result=%+v", result)
	}
}

func TestNormalizeAlreadyNormalizedPayloadIsIdempotent(t *testing.T) {
	wrapped := fixture()
	source := wrapped[headerBytes:]
	var output bytes.Buffer
	result, err := Normalize(context.Background(), bytes.NewReader(source), int64(len(source)), &output)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(output.Bytes(), source) {
		t.Fatal("already-normalized aux payload changed")
	}
	wantHash := sha256.Sum256(source)
	if result.SourceSHA256 != hex.EncodeToString(wantHash[:]) || result.NormalizedSHA256 != hex.EncodeToString(wantHash[:]) ||
		result.SourceBytes != payloadBytes || result.NormalizedBytes != payloadBytes || result.HeaderRemovedBytes != 0 {
		t.Fatalf("already-normalized result=%+v", result)
	}
}

func TestPreserveBootPolicyRestoresOnlyMissingVariablesToNewActiveBank(t *testing.T) {
	source := fixture()[headerBytes:]
	current := bytes.Clone(source)
	writeNVRAMTestBank(current[nvramOffset:nvramOffset+nvramBank], 69,
		"auto-boot=true", "boot-volume=type:container:current", "boot-args=", "bootdelay=0", "boop-storage-misc=preserve-current")
	writeNVRAMTestBank(current[nvramOffset+nvramBank:nvramOffset+2*nvramBank], 68,
		"auto-boot=true", "boot-volume=type:container:older", "boot-args=", "bootdelay=0")
	originalActive := bytes.Clone(current[nvramOffset : nvramOffset+nvramBank])

	updated, changed, err := PreserveBootPolicy(current, source)
	if err != nil {
		t.Fatal(err)
	}
	if !changed {
		t.Fatal("missing BootPolicy variables were not restored")
	}
	banks, err := parseNVRAMBanks(updated)
	if err != nil {
		t.Fatal(err)
	}
	active := banks[0]
	if banks[1].generation > active.generation {
		active = banks[1]
	}
	if active.index != 1 || active.generation != 70 {
		t.Fatalf("active bank=%d generation=%d, want bank 1 generation 70", active.index, active.generation)
	}
	values := nvramVariablesByKey(active.variables)
	if string(values["boop-storage-nonces"]) != "12345678901234567890123456789012" || string(values["boop-storage-misc"]) != "preserve-current" {
		t.Fatalf("restored policy values are missing or incorrect")
	}
	if string(values["boot-volume"]) != "type:container:current" {
		t.Fatalf("non-policy target NVRAM state changed: boot-volume=%q", values["boot-volume"])
	}
	if !bytes.Equal(updated[nvramOffset:nvramOffset+nvramBank], originalActive) {
		t.Fatal("repair changed the previously active CHRP bank")
	}
	if !bytes.Equal(current[nvramOffset:nvramOffset+nvramBank], originalActive) {
		t.Fatal("repair modified the input AUX")
	}
	unchanged, changed, err := PreserveBootPolicy(updated, source)
	if err != nil || changed || !bytes.Equal(unchanged, updated) {
		t.Fatalf("reapplying an already complete repair changed AUX: changed=%t err=%v", changed, err)
	}
}

func TestPreserveBootPolicyRejectsMissingSourceValuesAndExhaustedGeneration(t *testing.T) {
	current := fixture()[headerBytes:]
	current = bytes.Clone(current)
	writeNVRAMTestBank(current[nvramOffset:nvramOffset+nvramBank], 69,
		"auto-boot=true", "boot-volume=type:container:current")
	writeNVRAMTestBank(current[nvramOffset+nvramBank:nvramOffset+2*nvramBank], 68,
		"auto-boot=true", "boot-volume=type:container:older")

	missingSource := bytes.Clone(fixture()[headerBytes:])
	writeNVRAMTestBank(missingSource[nvramOffset:nvramOffset+nvramBank], 2,
		"auto-boot=true", "boop-storage-misc=111", "boot-volume=type:container:source")
	writeNVRAMTestBank(missingSource[nvramOffset+nvramBank:nvramOffset+2*nvramBank], 1,
		"auto-boot=true", "boop-storage-misc=111", "boot-volume=type:container:source")
	if _, _, err := PreserveBootPolicy(current, missingSource); err == nil {
		t.Fatal("source missing boop-storage-nonces was accepted")
	}

	writeNVRAMTestBank(current[nvramOffset:nvramOffset+nvramBank], ^uint32(0),
		"auto-boot=true", "boot-volume=type:container:current")
	if _, _, err := PreserveBootPolicy(current, fixture()[headerBytes:]); err == nil {
		t.Fatal("exhausted active generation was accepted")
	}
}

func writeNVRAMTestBank(bank []byte, generation uint32, systemEntries ...string) {
	clear(bank)
	writeCHRPHeader(bank[:16], 0x5a, 0x20, "nvram")
	writeCHRPPartition(bank[0x20:0x60000], 0x71, "common",
		"restore-perform-shutdown=SHUTDOWN", "restore-outcome=initial_engine_success")
	writeCHRPPartition(bank[0x60000:], 0x70, "system", systemEntries...)
	binary.LittleEndian.PutUint32(bank[0x14:0x18], generation)
	sealBank(bank)
}

func TestNormalizeSparseFilePreservesLogicalImageAndAvoidsZeroAllocation(t *testing.T) {
	source := fixture()
	path := filepath.Join(t.TempDir(), "aux.img.trimmed")
	destination, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	result, normalizeErr := NormalizeSparse(context.Background(), bytes.NewReader(source), int64(len(source)), destination)
	closeErr := destination.Close()
	if normalizeErr != nil {
		t.Fatal(normalizeErr)
	}
	if closeErr != nil {
		t.Fatal(closeErr)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() != payloadBytes {
		t.Fatalf("sparse image logical size=%d, want %d", info.Size(), payloadBytes)
	}
	actual := sha256.New()
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(actual, file); err != nil {
		_ = file.Close()
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(actual.Sum(nil)); got != result.NormalizedSHA256 {
		t.Fatalf("sparse image SHA-256=%s, normalized digest=%s", got, result.NormalizedSHA256)
	}
	allocated, err := storage.AllocatedBytes(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("sparse AUX logical=%d allocated=%d saved=%d bytes", info.Size(), allocated, uint64(info.Size())-allocated)
	if allocated >= uint64(payloadBytes)/2 {
		t.Fatalf("sparse image allocated %d bytes for a %d-byte logical image; zero runs were not skipped", allocated, payloadBytes)
	}
}

func TestNormalizeRejectsUnknownOrCorruptLayoutsWithoutWriting(t *testing.T) {
	for _, test := range []struct {
		name   string
		mutate func([]byte)
		want   string
	}{
		{
			name: "wrong VZ magic",
			mutate: func(src []byte) {
				src[0] ^= 0xff
			},
			want: "VZ header magic",
		},
		{
			name: "wrong VZ version",
			mutate: func(src []byte) {
				binary.LittleEndian.PutUint32(src[8:12], 3)
			},
			want: "VZ header magic",
		},
		{
			name: "wrong VZ marker",
			mutate: func(src []byte) {
				binary.LittleEndian.PutUint32(src[0x10:0x14], 2)
			},
			want: "VZ header magic",
		},
		{
			name: "nonzero VZ reserved byte",
			mutate: func(src []byte) {
				src[0x24] = 1
			},
			want: "nonzero VZ header byte",
		},
		{
			name: "bad CHRP bank header checksum",
			mutate: func(src []byte) {
				src[headerBytes+nvramOffset+1] ^= 1
			},
			want: "nvram header checksum mismatch",
		},
		{
			name: "bad CHRP partition checksum",
			mutate: func(src []byte) {
				bank := src[headerBytes+nvramOffset : headerBytes+nvramOffset+nvramBank]
				bank[0x21] ^= 1
				sealBank(bank)
			},
			want: "common header checksum mismatch",
		},
		{
			name: "bad CHRP NVRAM checksum",
			mutate: func(src []byte) {
				src[headerBytes+nvramOffset+0x100] ^= 1
			},
			want: "Adler-32 mismatch",
		},
		{
			name: "bad partition bounds",
			mutate: func(src []byte) {
				binary.LittleEndian.PutUint16(src[headerBytes+nvramOffset+0x22:headerBytes+nvramOffset+0x24], 1)
				sealBank(src[headerBytes+nvramOffset : headerBytes+nvramOffset+nvramBank])
			},
			want: "common header signature or length",
		},
		{
			name: "missing required NVRAM key",
			mutate: func(src []byte) {
				bank := src[headerBytes+nvramOffset : headerBytes+nvramOffset+nvramBank]
				for i := 0x20 + 16; i < 0x60000; i++ {
					bank[i] = 0
				}
				writeCHRPPartition(bank[0x20:0x60000], 0x71, "common", "restore-outcome=initial_engine_success")
				sealBank(bank)
			},
			want: `required key "restore-perform-shutdown" is absent`,
		},
		{
			name: "invalid CHRP escaped value",
			mutate: func(src []byte) {
				bank := src[headerBytes+nvramOffset : headerBytes+nvramOffset+nvramBank]
				key := []byte("boop-storage-nonces=")
				at := bytes.Index(bank, key)
				valueStart := at + len(key)
				terminator := bytes.IndexByte(bank[valueStart:], 0) + valueStart
				bank[terminator-1] = 0xff
				sealBank(bank)
			},
			want: "invalid CHRP zero/0xff escape",
		},
		{
			name: "wrong NVRAM generation",
			mutate: func(src []byte) {
				bank := src[headerBytes+nvramOffset+nvramBank : headerBytes+nvramOffset+2*nvramBank]
				binary.LittleEndian.PutUint32(bank[0x14:0x18], 3)
				sealBank(bank)
			},
			want: "generation is 3",
		},
		{
			name: "NVRAM banks diverge",
			mutate: func(src []byte) {
				bank := src[headerBytes+nvramOffset+nvramBank : headerBytes+nvramOffset+2*nvramBank]
				at := bytes.Index(bank, []byte("initial_engine_success"))
				bank[at] ^= 1
				sealBank(bank)
			},
			want: "fresh-restore NVRAM banks contain different state",
		},
		{
			name: "bad EAN header CRC",
			mutate: func(src []byte) {
				src[headerBytes+eanOffset+eanCRCAt] ^= 1
			},
			want: "header CRC-32 mismatch",
		},
		{
			name: "bad aptk slot CRC",
			mutate: func(src []byte) {
				src[headerBytes+eanOffset+eanPage+10] ^= 1
			},
			want: "aptk slot: CRC-32 mismatch",
		},
		{
			name: "wrong EAN aptk tag",
			mutate: func(src []byte) {
				src[headerBytes+eanOffset+0x1ec] ^= 1
			},
			want: "aptk entry tag",
		},
		{
			name: "aptk slot exceeds the EAN region",
			mutate: func(src []byte) {
				ean := src[headerBytes+eanOffset : headerBytes+eanOffset+eanBytes]
				binary.LittleEndian.PutUint32(ean[0x1f4:0x1f8], eanBytes)
				binary.LittleEndian.PutUint32(ean[0x10:0x14], eanBytes+eanPage)
				binary.LittleEndian.PutUint32(ean[eanCRCAt:eanCRCAt+4], crc32.ChecksumIEEE(ean[:eanCRCAt]))
			},
			want: "aptk slot size or used-end offset is invalid",
		},
		{
			name: "nonzero unused aux region",
			mutate: func(src []byte) {
				src[headerBytes+1] = 1
			},
			want: "reserved payload range",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			source := fixture()
			test.mutate(source)
			var output bytes.Buffer
			_, err := Normalize(context.Background(), bytes.NewReader(source), int64(len(source)), &output)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("Normalize error=%v, want substring %q", err, test.want)
			}
			if output.Len() != 0 {
				t.Fatalf("invalid source wrote %d output bytes before validation", output.Len())
			}
		})
	}
}

func TestNormalizeRejectsWrongSizeAndHonorsCancellation(t *testing.T) {
	source := fixture()
	var output bytes.Buffer
	if _, err := Normalize(context.Background(), bytes.NewReader(source), int64(len(source)-1), &output); err == nil || !strings.Contains(err.Error(), "source size") {
		t.Fatalf("wrong-size source error=%v", err)
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Normalize(canceled, bytes.NewReader(source), int64(len(source)), &output); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled source error=%v", err)
	}
	if output.Len() != 0 {
		t.Fatalf("rejected source wrote %d bytes", output.Len())
	}
}

func TestNormalizeReportsDestinationWriteFailure(t *testing.T) {
	writer := shortWriter{}
	_, err := Normalize(context.Background(), bytes.NewReader(fixture()), sourceBytes, writer)
	if err == nil || !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("short destination error=%v", err)
	}
}

func TestNormalizeRejectsSourceMutationDuringCopy(t *testing.T) {
	source := fixture()
	writer := &mutatingWriter{source: source}
	_, err := Normalize(context.Background(), bytes.NewReader(source), sourceBytes, writer)
	if err == nil || !strings.Contains(err.Error(), "source changed while it was being validated or copied") {
		t.Fatalf("changed source error=%v", err)
	}
}

type shortWriter struct{}

func (shortWriter) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	return 1, nil
}

type mutatingWriter struct {
	source  []byte
	mutated bool
}

func (w *mutatingWriter) Write(p []byte) (int, error) {
	if !w.mutated {
		w.source[headerBytes+copyChunk+17] = 1
		w.mutated = true
	}
	return len(p), nil
}

func fixture() []byte {
	source := make([]byte, sourceBytes)
	header := source[:headerBytes]
	copy(header[:8], vzMagic[:])
	binary.LittleEndian.PutUint32(header[8:12], 2)
	binary.LittleEndian.PutUint32(header[0x10:0x14], 1)

	body := source[headerBytes:]
	writeBank(body[nvramOffset:nvramOffset+nvramBank], firstGen)
	writeBank(body[nvramOffset+nvramBank:nvramOffset+2*nvramBank], secondGen)
	writeEAN(body[eanOffset : eanOffset+eanBytes])
	return source
}

func writeBank(bank []byte, generation uint32) {
	writeCHRPHeader(bank[:16], 0x5a, 0x20, "nvram")
	writeCHRPPartition(bank[0x20:0x60000], 0x71, "common",
		"restore-perform-shutdown=SHUTDOWN", "restore-outcome=initial_engine_success")
	writeCHRPPartition(bank[0x60000:], 0x70, "system",
		"auto-boot=true", "boop-storage-nonces=12345678901234567890123456789012",
		"boop-storage-misc=111", "boot-volume=type:container:group", "boot-args=", "bootdelay=0")
	binary.LittleEndian.PutUint32(bank[0x14:0x18], generation)
	sealBank(bank)
}

func writeCHRPPartition(partition []byte, signature byte, name string, entries ...string) {
	writeCHRPHeader(partition[:16], signature, len(partition), name)
	offset := 16
	for _, entry := range entries {
		copy(partition[offset:], entry)
		offset += len(entry)
		partition[offset] = 0
		offset++
	}
}

func writeCHRPHeader(header []byte, signature byte, length int, name string) {
	clear(header)
	header[0] = signature
	binary.LittleEndian.PutUint16(header[2:4], uint16(length/16))
	copy(header[4:16], name)
	sum := uint32(header[0])
	for _, value := range header[2:16] {
		sum += uint32(value)
		sum = (sum & 0xff) + (sum >> 8)
	}
	header[1] = byte(sum)
}

func sealBank(bank []byte) {
	binary.LittleEndian.PutUint32(bank[0x10:0x14], adler32.Checksum(bank[0x14:]))
}

func writeEAN(ean []byte) {
	manifest := []byte("synthetic-localpolicy-manifest")
	slotBytes := eanPage
	copy(ean[eanPage:eanPage+len(manifest)], manifest)
	binary.LittleEndian.PutUint32(ean[0:4], 1)
	binary.LittleEndian.PutUint32(ean[4:8], 0xeaea_eaea)
	binary.LittleEndian.PutUint32(ean[8:12], 1)
	binary.LittleEndian.PutUint32(ean[0x0c:0x10], eanBytes)
	binary.LittleEndian.PutUint32(ean[0x10:0x14], uint32(eanPage+slotBytes))
	copy(ean[0x1ec:0x1f0], "ktpa")
	binary.LittleEndian.PutUint32(ean[0x1f0:0x1f4], eanPage)
	binary.LittleEndian.PutUint32(ean[0x1f4:0x1f8], uint32(slotBytes))
	binary.LittleEndian.PutUint32(ean[0x1f8:0x1fc], 1)
	binary.LittleEndian.PutUint32(ean[0x1fc:0x200], crc32.ChecksumIEEE(ean[eanPage:eanPage+slotBytes]))
	binary.LittleEndian.PutUint32(ean[eanCRCAt:eanCRCAt+4], crc32.ChecksumIEEE(ean[:eanCRCAt]))
}
