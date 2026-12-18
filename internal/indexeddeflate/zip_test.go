package indexeddeflate

import (
	"bytes"
	"compress/flate"
	"encoding/binary"
	"hash/crc32"
	"testing"
)

func TestFindZIPMemberReadsClassicAndZIP64Directories(t *testing.T) {
	for _, zip64 := range []bool{false, true} {
		t.Run(map[bool]string{false: "classic", true: "zip64"}[zip64], func(t *testing.T) {
			name := "Cryptex1,SystemOS.dmg"
			plain := bytes.Repeat([]byte("range-backed-zip64-member/"), 3000)
			var compressed bytes.Buffer
			writer, err := flate.NewWriter(&compressed, flate.BestCompression)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := writer.Write(plain); err != nil {
				t.Fatal(err)
			}
			if err := writer.Close(); err != nil {
				t.Fatal(err)
			}
			archive := makeZIPFixture(name, plain, compressed.Bytes(), zip64)
			member, err := FindZIPMember(bytes.NewReader(archive), uint64(len(archive)), name)
			if err != nil {
				t.Fatal(err)
			}
			if member.Method != 8 || member.CRC32 != crc32.ChecksumIEEE(plain) ||
				member.CompressedSize != uint64(compressed.Len()) || member.UncompressedSize != uint64(len(plain)) ||
				member.DataOffset+member.CompressedSize > uint64(len(archive)) {
				t.Fatalf("incorrect ZIP member metadata: %+v", member)
			}
			index, err := BuildIndex(bytes.NewReader(archive[member.DataOffset:member.DataOffset+member.CompressedSize]), member.CompressedSize, member.UncompressedSize, 64<<10)
			if err != nil {
				t.Fatal(err)
			}
			if index.CRC32 != member.CRC32 {
				t.Fatalf("member CRC mismatch: got %08x, want %08x", index.CRC32, member.CRC32)
			}
			reader, err := NewReaderAt(bytes.NewReader(archive[member.DataOffset:member.DataOffset+member.CompressedSize]), index)
			if err != nil {
				t.Fatal(err)
			}
			got := make([]byte, 4096)
			offset := int64(len(plain) / 2)
			if _, err := reader.ReadAt(got, offset); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, plain[offset:offset+int64(len(got))]) {
				t.Fatal("indexed random read returned incorrect member bytes")
			}
		})
	}
}

func makeZIPFixture(name string, plain, compressed []byte, zip64 bool) []byte {
	nameBytes := []byte(name)
	crc := crc32.ChecksumIEEE(plain)
	local := make([]byte, 30+len(nameBytes)+len(compressed))
	copy(local[:4], "PK\x03\x04")
	binary.LittleEndian.PutUint16(local[4:6], 20)
	binary.LittleEndian.PutUint16(local[8:10], 8)
	binary.LittleEndian.PutUint32(local[14:18], crc)
	binary.LittleEndian.PutUint32(local[18:22], uint32(len(compressed)))
	binary.LittleEndian.PutUint32(local[22:26], uint32(len(plain)))
	binary.LittleEndian.PutUint16(local[26:28], uint16(len(nameBytes)))
	copy(local[30:], nameBytes)
	copy(local[30+len(nameBytes):], compressed)

	centralOffset := uint32(len(local))
	central := make([]byte, 46+len(nameBytes))
	copy(central[:4], "PK\x01\x02")
	binary.LittleEndian.PutUint16(central[6:8], 20)
	binary.LittleEndian.PutUint16(central[10:12], 8)
	binary.LittleEndian.PutUint32(central[16:20], crc)
	binary.LittleEndian.PutUint32(central[20:24], uint32(len(compressed)))
	binary.LittleEndian.PutUint32(central[24:28], uint32(len(plain)))
	binary.LittleEndian.PutUint16(central[28:30], uint16(len(nameBytes)))
	copy(central[46:], nameBytes)

	archive := append(local, central...)
	if zip64 {
		zip64Offset := uint64(len(archive))
		var end [56]byte
		copy(end[:4], "PK\x06\x06")
		binary.LittleEndian.PutUint64(end[4:12], 44)
		binary.LittleEndian.PutUint16(end[12:14], 45)
		binary.LittleEndian.PutUint16(end[14:16], 45)
		binary.LittleEndian.PutUint64(end[24:32], 1)
		binary.LittleEndian.PutUint64(end[32:40], 1)
		binary.LittleEndian.PutUint64(end[40:48], uint64(len(central)))
		binary.LittleEndian.PutUint64(end[48:56], uint64(centralOffset))
		archive = append(archive, end[:]...)
		var locator [20]byte
		copy(locator[:4], "PK\x06\x07")
		binary.LittleEndian.PutUint64(locator[8:16], zip64Offset)
		binary.LittleEndian.PutUint32(locator[16:20], 1)
		archive = append(archive, locator[:]...)
	}
	var end [22]byte
	copy(end[:4], "PK\x05\x06")
	if zip64 {
		binary.LittleEndian.PutUint16(end[8:10], 0xffff)
		binary.LittleEndian.PutUint16(end[10:12], 0xffff)
		binary.LittleEndian.PutUint32(end[12:16], 0xffffffff)
		binary.LittleEndian.PutUint32(end[16:20], 0xffffffff)
	} else {
		binary.LittleEndian.PutUint16(end[8:10], 1)
		binary.LittleEndian.PutUint16(end[10:12], 1)
		binary.LittleEndian.PutUint32(end[12:16], uint32(len(central)))
		binary.LittleEndian.PutUint32(end[16:20], centralOffset)
	}
	return append(archive, end[:]...)
}
