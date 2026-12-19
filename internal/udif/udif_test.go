package udif

import (
	"bytes"
	"compress/zlib"
	"context"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"testing"

	"github.com/ulikunitz/xz"
)

type byteSource []byte

func (source byteSource) ReadAt(destination []byte, offset int64) (int, error) {
	if offset < 0 || offset >= int64(len(source)) {
		return 0, io.EOF
	}
	n := copy(destination, source[offset:])
	if n != len(destination) {
		return n, io.EOF
	}
	return n, nil
}

func (source byteSource) Len() uint64 { return uint64(len(source)) }

func TestReaderAtDecodesUDIFChunksAndPartitionRanges(t *testing.T) {
	want := bytes.Repeat([]byte("macemu-udif-"), 256)
	if len(want) != 3072 {
		t.Fatalf("fixture payload size = %d", len(want))
	}
	image := udifFixture(t, want, 4, 6)
	reader, err := Open(byteSource(image), "Apple_APFS")
	if err != nil {
		t.Fatal(err)
	}
	if reader.Len() != uint64(len(want)) {
		t.Fatalf("partition length = %d, want %d", reader.Len(), len(want))
	}
	got := make([]byte, 901)
	for _, offset := range []int64{17, 500, 0, 17} {
		if _, err := reader.ReadAt(got, offset); err != nil {
			t.Fatalf("read at %d: %v", offset, err)
		}
		if !bytes.Equal(got, want[offset:offset+int64(len(got))]) {
			t.Fatalf("read at %d differs from the original data", offset)
		}
	}
	stats := reader.SnapshotStats()
	if stats.Decoded != 1 || stats.CacheHits == 0 || stats.CacheMisses == 0 || stats.CacheBytes != uint64(len(want)) {
		t.Fatalf("unexpected chunk-cache stats: %+v", stats)
	}
}

func TestReaderAtZeroAndRawChunks(t *testing.T) {
	payload := bytes.Repeat([]byte{0x5a}, 512)
	image := rawAndZeroUDIFFixture(t, payload)
	reader, err := Open(byteSource(image), "")
	if err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 1024)
	if _, err := reader.ReadAt(got, 0); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got[:512], payload) || !bytes.Equal(got[512:], make([]byte, 512)) {
		t.Fatal("raw and zero chunks do not match their source")
	}
}

func TestParseBlockMapRetainsSparsePartitionTailAndBoundsChunks(t *testing.T) {
	root := blockMapRoot(4, 4, 0, 1)
	_, partitions, imageBytes, err := parseBlockMap(root, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if imageBytes != 8*512 || len(partitions) != 1 || partitions[0].Offset != 4*512 || partitions[0].Length != 4*512 {
		t.Fatalf("sparse UDIF dimensions = image %d, partitions %+v", imageBytes, partitions)
	}
	if _, _, _, err := parseBlockMap(blockMapRoot(4, 4, 3, 2), 0, 0); err == nil {
		t.Fatal("accepted a blkx chunk that extends beyond its partition")
	}
}

func blockMapRoot(first, count, relative, chunkSectors uint64) map[string]any {
	table := make([]byte, 204+40)
	copy(table[:4], "mish")
	binary.BigEndian.PutUint64(table[8:16], first)
	binary.BigEndian.PutUint64(table[16:24], count)
	binary.BigEndian.PutUint32(table[200:204], 1)
	binary.BigEndian.PutUint32(table[204:208], 0)
	binary.BigEndian.PutUint64(table[212:220], relative)
	binary.BigEndian.PutUint64(table[220:228], chunkSectors)
	return map[string]any{"resource-fork": map[string]any{"blkx": []any{
		map[string]any{"Name": "Apple_APFS", "Data": table},
	}}}
}

func TestReaderAtRejectsInvalidOrUnsupportedImages(t *testing.T) {
	if _, err := Open(byteSource(make([]byte, 511)), ""); err == nil {
		t.Fatal("accepted a source shorter than the trailer")
	}
	broken := udifFixture(t, bytes.Repeat([]byte{1}, 512), 0, 1)
	broken[len(broken)-512] = 'x'
	if _, err := Open(byteSource(broken), ""); err == nil {
		t.Fatal("accepted a missing koly trailer")
	}
	if err := decodeADC([]byte{0x80, 0x41}, make([]byte, 2)); err == nil {
		t.Fatal("accepted a truncated ADC literal")
	}
}

func TestReaderAtHonorsContext(t *testing.T) {
	image := udifFixture(t, bytes.Repeat([]byte{9}, 512), 0, 1)
	reader, err := Open(byteSource(image), "")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := reader.ReadAtContext(ctx, make([]byte, 10), 0); err == nil {
		t.Fatal("read ignored cancellation")
	}
}

func TestDecodeLZFSEWithExactOutputBound(t *testing.T) {
	want := bytes.Repeat([]byte("lzfse-fixture-"), 41)
	input := make([]byte, 8+len(want)+4)
	binary.LittleEndian.PutUint32(input[:4], 0x2d787662) // bvx-
	binary.LittleEndian.PutUint32(input[4:8], uint32(len(want)))
	copy(input[8:], want)
	binary.LittleEndian.PutUint32(input[8+len(want):], 0x24787662) // bvx$
	got := make([]byte, len(want))
	if err := decodeLZFSE(input, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("LZFSE decoder returned incorrect bytes")
	}
	if err := decodeLZFSE(input, make([]byte, len(want)-1)); err == nil {
		t.Fatal("accepted LZFSE output larger than the declared UDIF chunk")
	}
}

func TestDecodeLZMAWithExactOutputBound(t *testing.T) {
	want := bytes.Repeat([]byte("xz-fixture-"), 257)
	var compressed bytes.Buffer
	encoder, err := (xz.WriterConfig{DictCap: 1 << 20}).NewWriter(&compressed)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := encoder.Write(want); err != nil {
		t.Fatal(err)
	}
	if err := encoder.Close(); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(want))
	if err := decodeLZMA(compressed.Bytes(), got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("LZMA/XZ decoder returned incorrect bytes")
	}
	if err := decodeLZMA(compressed.Bytes(), make([]byte, len(want)+1)); err == nil {
		t.Fatal("accepted LZMA/XZ output smaller than the declared UDIF chunk")
	}
}

func udifFixture(t *testing.T, payload []byte, firstSector, sectorCount uint64) []byte {
	t.Helper()
	var compressed bytes.Buffer
	w, err := zlib.NewWriterLevel(&compressed, zlib.BestSpeed)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if len(payload)%512 != 0 {
		t.Fatalf("payload size %d is not sector aligned", len(payload))
	}
	table := make([]byte, 204+40)
	copy(table[:4], "mish")
	binary.BigEndian.PutUint64(table[8:16], firstSector)
	binary.BigEndian.PutUint64(table[16:24], sectorCount)
	binary.BigEndian.PutUint32(table[200:204], 1)
	binary.BigEndian.PutUint32(table[204:208], 0x80000005)
	binary.BigEndian.PutUint64(table[212:220], 0)
	binary.BigEndian.PutUint64(table[220:228], sectorCount)
	binary.BigEndian.PutUint64(table[228:236], 0)
	binary.BigEndian.PutUint64(table[236:244], uint64(compressed.Len()))
	plist := fmt.Sprintf("<?xml version=\"1.0\"?><plist version=\"1.0\"><dict><key>resource-fork</key><dict><key>blkx</key><array><dict><key>Name</key><string>Apple_APFS : 1</string><key>Data</key><data>%s</data></dict></array></dict></dict></plist>", base64.StdEncoding.EncodeToString(table))
	image := append([]byte(nil), compressed.Bytes()...)
	xmlOffset := uint64(len(image))
	image = append(image, []byte(plist)...)
	koly := make([]byte, 512)
	copy(koly[:4], "koly")
	binary.BigEndian.PutUint64(koly[216:224], xmlOffset)
	binary.BigEndian.PutUint64(koly[224:232], uint64(len(plist)))
	image = append(image, koly...)
	return image
}

func rawAndZeroUDIFFixture(t *testing.T, payload []byte) []byte {
	t.Helper()
	if len(payload) != 512 {
		t.Fatal("raw fixture must contain one sector")
	}
	data := append([]byte(nil), payload...)
	table := make([]byte, 204+2*40)
	copy(table[:4], "mish")
	binary.BigEndian.PutUint64(table[16:24], 2)
	binary.BigEndian.PutUint32(table[200:204], 2)
	binary.BigEndian.PutUint32(table[204:208], 1)
	binary.BigEndian.PutUint64(table[220:228], 1)
	binary.BigEndian.PutUint64(table[236:244], 512)
	binary.BigEndian.PutUint32(table[244:248], 0)
	binary.BigEndian.PutUint64(table[252:260], 1)
	binary.BigEndian.PutUint64(table[260:268], 1)
	plist := fmt.Sprintf("<plist><dict><key>resource-fork</key><dict><key>blkx</key><array><dict><key>Name</key><string>Apple_APFS</string><key>Data</key><data>%s</data></dict></array></dict></dict></plist>", base64.StdEncoding.EncodeToString(table))
	xmlOffset := uint64(len(data))
	data = append(data, []byte(plist)...)
	koly := make([]byte, 512)
	copy(koly[:4], "koly")
	binary.BigEndian.PutUint64(koly[216:224], xmlOffset)
	binary.BigEndian.PutUint64(koly[224:232], uint64(len(plist)))
	return append(data, koly...)
}
