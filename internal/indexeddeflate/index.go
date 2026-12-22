// Package indexeddeflate provides bounded random reads from a raw DEFLATE stream.
package indexeddeflate

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

const (
	// DefaultStride bounds the distance inflated for a random uncompressed read.
	DefaultStride     = 1 << 20
	MinStride         = 64 << 10
	MaxStride         = 64 << 20
	MaxRegionBytes    = 64 << 20
	DefaultCacheBytes = 64 << 20
	MaxCacheBytes     = 768 << 20
	MaxIndexBytes     = 384 << 20
	windowBytes       = 32 << 10
	indexVersion      = 2
)

var (
	ErrInvalidIndex       = errors.New("invalid indexed DEFLATE index")
	ErrIndexBuildRequires = errors.New("building a DEFLATE index requires cgo and zlib")
)

var indexMagic = [8]byte{'M', 'Z', 'D', 'F', 'I', 'D', 'X', '2'}

// Checkpoint is a raw-DEFLATE block boundary. CompressedOffset points to the
// byte containing Bits low-order bits that continue the stream; Dictionary is
// the up-to-32 KiB output window immediately before UncompressedOffset.
type Checkpoint struct {
	UncompressedOffset uint64
	CompressedOffset   uint64
	Bits               uint8
	Dictionary         []byte
}

// Index describes a raw DEFLATE member and checkpoints emitted by BuildIndex.
// The compressed member itself is never retained in this value.
type Index struct {
	CRC32            uint32
	CompressedSize   uint64
	UncompressedSize uint64
	Stride           uint64
	Checkpoints      []Checkpoint
}

// BuildIndex reads exactly compressedSize bytes from r and creates block-boundary
// checkpoints without keeping the compressed member in memory. It uses zlib's
// inflate state only while building; range reads use Go's pure-Go flate decoder.
func BuildIndex(r io.Reader, compressedSize, uncompressedSize, stride uint64) (Index, error) {
	if r == nil {
		return Index{}, errors.New("nil compressed DEFLATE reader")
	}
	if stride == 0 {
		stride = DefaultStride
	}
	if stride < MinStride || stride > MaxStride {
		return Index{}, fmt.Errorf("DEFLATE index stride must be between %d and %d bytes", MinStride, MaxStride)
	}
	if compressedSize == 0 {
		return Index{}, errors.New("empty raw DEFLATE member")
	}
	if compressedSize > uint64(^uint64(0)>>1) || uncompressedSize > uint64(^uint64(0)>>1) {
		return Index{}, errors.New("DEFLATE member exceeds the supported signed offset range")
	}
	checkpointEstimate := uncompressedSize/stride + 2
	if checkpointEstimate > uint64(MaxIndexBytes/(windowBytes+32)) {
		return Index{}, fmt.Errorf("estimated DEFLATE index exceeds %d bytes", MaxIndexBytes)
	}

	indexer, err := newZlibIndexer(stride)
	if err != nil {
		return Index{}, err
	}
	defer indexer.Close()

	reader := bufio.NewReaderSize(r, 1<<20)
	buffer := make([]byte, 64<<10)
	remaining := compressedSize
	for remaining > 0 {
		n := uint64(len(buffer))
		if remaining < n {
			n = remaining
		}
		if _, err := io.ReadFull(reader, buffer[:int(n)]); err != nil {
			return Index{}, fmt.Errorf("read compressed DEFLATE member: %w", err)
		}
		if err := indexer.Feed(buffer[:int(n)]); err != nil {
			return Index{}, err
		}
		remaining -= n
	}
	if err := indexer.Finish(compressedSize, uncompressedSize); err != nil {
		return Index{}, err
	}

	checkpoints, err := indexer.Checkpoints()
	if err != nil {
		return Index{}, err
	}
	// A block boundary can be reported before zlib returns Z_STREAM_END on a
	// subsequent call. Its output offset is EOF, so it cannot serve any read
	// and its compressed offset may include terminal padding bits. Keep the
	// preceding restart point to bound the final decode region instead.
	if len(checkpoints) > 1 && checkpoints[len(checkpoints)-1].UncompressedOffset == uncompressedSize {
		checkpoints = checkpoints[:len(checkpoints)-1]
	}
	index := Index{
		CRC32:            indexer.CRC32(),
		CompressedSize:   compressedSize,
		UncompressedSize: uncompressedSize,
		Stride:           stride,
		Checkpoints:      checkpoints,
	}
	if err := index.Validate(); err != nil {
		return Index{}, err
	}
	return index, nil
}

// ReStride derives a coarser index from existing checkpoints without reading
// the compressed member again. It is useful when a verified index is already
// available and a larger random-read window is an acceptable storage tradeoff.
// The requested stride must be at least the input stride; denser checkpoints
// can only be created by BuildIndex.
func (index Index) ReStride(stride uint64) (Index, error) {
	if err := index.Validate(); err != nil {
		return Index{}, err
	}
	if stride == 0 {
		stride = DefaultStride
	}
	if stride < index.Stride {
		return Index{}, fmt.Errorf("DEFLATE re-stride must be at least the existing stride of %d bytes", index.Stride)
	}
	if stride < MinStride || stride > MaxStride {
		return Index{}, fmt.Errorf("DEFLATE index stride must be between %d and %d bytes", MinStride, MaxStride)
	}
	if stride == index.Stride {
		return index, nil
	}

	coarse := Index{
		CRC32:            index.CRC32,
		CompressedSize:   index.CompressedSize,
		UncompressedSize: index.UncompressedSize,
		Stride:           stride,
		Checkpoints:      make([]Checkpoint, 0, len(index.Checkpoints)),
	}
	nextOffset := stride
	for n, point := range index.Checkpoints {
		if point.UncompressedOffset >= index.UncompressedSize {
			continue
		}
		if n != 0 && point.UncompressedOffset < nextOffset {
			continue
		}
		point.Dictionary = append([]byte(nil), point.Dictionary...)
		coarse.Checkpoints = append(coarse.Checkpoints, point)
		if n != 0 {
			nextOffset = point.UncompressedOffset + stride
		}
	}
	if err := coarse.Validate(); err != nil {
		return Index{}, fmt.Errorf("DEFLATE re-stride produced an invalid index: %w", err)
	}
	return coarse, nil
}

// Validate checks index ordering, bounds, and a conservative serialized-size cap.
func (index Index) Validate() error {
	invalid := func(reason string) error {
		return fmt.Errorf("%w: %s", ErrInvalidIndex, reason)
	}
	if index.Stride < MinStride || index.Stride > MaxStride || index.CompressedSize == 0 {
		return invalid("invalid stride or empty compressed stream")
	}
	if index.CompressedSize > uint64(^uint64(0)>>1) || index.UncompressedSize > uint64(^uint64(0)>>1) {
		return invalid("member exceeds the supported signed offset range")
	}
	if len(index.Checkpoints) == 0 || len(index.Checkpoints) > MaxIndexBytes/(windowBytes+32) {
		return invalid("checkpoint count exceeds the index limit")
	}
	first := index.Checkpoints[0]
	if first.UncompressedOffset != 0 || first.CompressedOffset != 0 || first.Bits != 0 || len(first.Dictionary) != 0 {
		return invalid("first checkpoint is not the stream origin")
	}
	var previousOut, previousIn uint64
	serialized := uint64(48)
	for n, point := range index.Checkpoints {
		if point.Bits > 7 || len(point.Dictionary) > windowBytes || point.UncompressedOffset > index.UncompressedSize || point.CompressedOffset >= index.CompressedSize {
			return invalid(fmt.Sprintf("checkpoint %d is out of member bounds", n))
		}
		if n > 0 && (point.UncompressedOffset <= previousOut || point.CompressedOffset < previousIn) {
			return invalid(fmt.Sprintf("checkpoint %d is not ordered", n))
		}
		if n > 0 && point.UncompressedOffset-previousOut > MaxRegionBytes {
			return invalid(fmt.Sprintf("checkpoint %d leaves a region larger than %d bytes", n, MaxRegionBytes))
		}
		if point.Bits > 0 && point.CompressedOffset+1 >= index.CompressedSize {
			return invalid(fmt.Sprintf("checkpoint %d bit offset reaches the end of the member", n))
		}
		previousOut, previousIn = point.UncompressedOffset, point.CompressedOffset
		serialized += 24 + uint64(len(point.Dictionary))
		if serialized > MaxIndexBytes {
			return invalid("serialized checkpoint data exceeds the index limit")
		}
	}
	if index.UncompressedSize-previousOut > MaxRegionBytes {
		return invalid("final region exceeds the maximum decode size")
	}
	return nil
}

// WriteTo writes the compact binary index format. Checkpoint dictionaries are
// stored verbatim, avoiding the expansion of JSON/base64 for a large index.
func (index Index) WriteTo(w io.Writer) (int64, error) {
	if err := index.Validate(); err != nil {
		return 0, err
	}
	writer := bufio.NewWriterSize(w, 64<<10)
	var written int64
	write := func(data []byte) error {
		n, err := writer.Write(data)
		written += int64(n)
		return err
	}
	writeU32 := func(value uint32) error {
		var b [4]byte
		binary.LittleEndian.PutUint32(b[:], value)
		return write(b[:])
	}
	writeU64 := func(value uint64) error {
		var b [8]byte
		binary.LittleEndian.PutUint64(b[:], value)
		return write(b[:])
	}
	if err := write(indexMagic[:]); err != nil {
		return written, err
	}
	if err := writeU32(indexVersion); err != nil {
		return written, err
	}
	if err := writeU32(index.CRC32); err != nil {
		return written, err
	}
	for _, value := range []uint64{index.Stride, index.CompressedSize, index.UncompressedSize, uint64(len(index.Checkpoints))} {
		if err := writeU64(value); err != nil {
			return written, err
		}
	}
	for _, point := range index.Checkpoints {
		if err := writeU64(point.UncompressedOffset); err != nil {
			return written, err
		}
		if err := writeU64(point.CompressedOffset); err != nil {
			return written, err
		}
		if err := write([]byte{point.Bits, 0, 0, 0}); err != nil {
			return written, err
		}
		if err := writeU32(uint32(len(point.Dictionary))); err != nil {
			return written, err
		}
		if err := write(point.Dictionary); err != nil {
			return written, err
		}
	}
	if err := writer.Flush(); err != nil {
		return written, err
	}
	return written, nil
}

// ReadIndex reads and validates one binary index, rejecting trailing bytes.
func ReadIndex(r io.Reader) (Index, error) {
	if r == nil {
		return Index{}, errors.New("nil DEFLATE index reader")
	}
	reader := bufio.NewReaderSize(r, 64<<10)
	header := make([]byte, 48)
	if _, err := io.ReadFull(reader, header); err != nil {
		return Index{}, fmt.Errorf("read DEFLATE index header: %w", err)
	}
	if string(header[:8]) != string(indexMagic[:]) || binary.LittleEndian.Uint32(header[8:12]) != indexVersion {
		return Index{}, ErrInvalidIndex
	}
	index := Index{
		CRC32:            binary.LittleEndian.Uint32(header[12:16]),
		Stride:           binary.LittleEndian.Uint64(header[16:24]),
		CompressedSize:   binary.LittleEndian.Uint64(header[24:32]),
		UncompressedSize: binary.LittleEndian.Uint64(header[32:40]),
	}
	count := binary.LittleEndian.Uint64(header[40:48])
	if count == 0 || count > uint64(MaxIndexBytes/(windowBytes+32)) {
		return Index{}, ErrInvalidIndex
	}
	index.Checkpoints = make([]Checkpoint, 0, int(count))
	for n := uint64(0); n < count; n++ {
		var fixed [24]byte
		if _, err := io.ReadFull(reader, fixed[:]); err != nil {
			return Index{}, fmt.Errorf("read DEFLATE checkpoint %d: %w", n, err)
		}
		if fixed[17] != 0 || fixed[18] != 0 || fixed[19] != 0 {
			return Index{}, ErrInvalidIndex
		}
		dictionaryLen := binary.LittleEndian.Uint32(fixed[20:24])
		if dictionaryLen > windowBytes {
			return Index{}, ErrInvalidIndex
		}
		point := Checkpoint{
			UncompressedOffset: binary.LittleEndian.Uint64(fixed[:8]),
			CompressedOffset:   binary.LittleEndian.Uint64(fixed[8:16]),
			Bits:               fixed[16],
			Dictionary:         make([]byte, int(dictionaryLen)),
		}
		if _, err := io.ReadFull(reader, point.Dictionary); err != nil {
			return Index{}, fmt.Errorf("read DEFLATE checkpoint dictionary %d: %w", n, err)
		}
		index.Checkpoints = append(index.Checkpoints, point)
	}
	if _, err := reader.ReadByte(); err != io.EOF {
		if err == nil {
			return Index{}, fmt.Errorf("%w: trailing data", ErrInvalidIndex)
		}
		return Index{}, err
	}
	if err := index.Validate(); err != nil {
		return Index{}, err
	}
	return index, nil
}
