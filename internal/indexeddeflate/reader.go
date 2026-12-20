package indexeddeflate

import (
	"compress/flate"
	"container/list"
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"
)

var ErrCacheTooSmall = errors.New("indexed DEFLATE cache is too small for one decoded region")

// Stats reports decoded-region cache behavior. RegionLoadNanos includes source
// range I/O and inflate time for successful cache fills.
type Stats struct {
	CacheHits       uint64
	CacheMisses     uint64
	CoalescedReads  uint64
	DecodedRegions  uint64
	DecodedBytes    uint64
	RegionLoadNanos uint64
	CacheBytes      uint64
}

type cachedRegion struct {
	checkpoint int
	data       []byte
}

type regionCall struct {
	done   chan struct{}
	region *cachedRegion
	err    error
}

type contextReaderAt interface {
	ReadAtContext(context.Context, []byte, int64) (int, error)
}

// ReaderAt serves random uncompressed reads from an indexed raw DEFLATE member.
// The compressed source must return the member's bytes at offsets starting at 0.
type ReaderAt struct {
	source io.ReaderAt
	index  Index

	cacheLimit      uint64
	mu              sync.Mutex
	cache           *list.List
	entries         map[int]*list.Element
	inflight        map[int]*regionCall
	cacheBytes      uint64
	decodeSlots     chan struct{}
	cacheHits       uint64
	cacheMisses     uint64
	sharedReads     uint64
	decodedRegions  uint64
	decodedBytes    uint64
	regionLoadNanos uint64
}

// NewReaderAt validates the index and uses a bounded 16 MiB decoded-region cache.
func NewReaderAt(source io.ReaderAt, index Index) (*ReaderAt, error) {
	return NewReaderAtWithCache(source, index, DefaultCacheBytes)
}

// NewReaderAtWithCache selects the maximum decoded bytes retained between reads.
func NewReaderAtWithCache(source io.ReaderAt, index Index, cacheBytes uint64) (*ReaderAt, error) {
	if source == nil {
		return nil, errors.New("nil compressed DEFLATE source")
	}
	if err := index.Validate(); err != nil {
		return nil, err
	}
	if cacheBytes == 0 {
		cacheBytes = DefaultCacheBytes
	}
	if cacheBytes > MaxCacheBytes {
		return nil, fmt.Errorf("DEFLATE cache exceeds %d bytes", MaxCacheBytes)
	}
	if largestRegion(index) > cacheBytes {
		return nil, ErrCacheTooSmall
	}
	regionBytes := largestRegion(index)
	concurrentDecodes := int(cacheBytes / max(regionBytes, uint64(1)))
	if concurrentDecodes > 4 {
		concurrentDecodes = 4
	}
	return &ReaderAt{
		source: source, index: index, cacheLimit: cacheBytes,
		cache: list.New(), entries: make(map[int]*list.Element), inflight: make(map[int]*regionCall),
		decodeSlots: make(chan struct{}, concurrentDecodes),
	}, nil
}

func largestRegion(index Index) uint64 {
	var largest uint64
	for n, point := range index.Checkpoints {
		end := index.UncompressedSize
		if n+1 < len(index.Checkpoints) {
			end = index.Checkpoints[n+1].UncompressedOffset
		}
		if end-point.UncompressedOffset > largest {
			largest = end - point.UncompressedOffset
		}
	}
	return largest
}

func (reader *ReaderAt) Len() uint64 { return reader.index.UncompressedSize }

// SnapshotStats returns decoded-region cache counters and current occupancy.
func (reader *ReaderAt) SnapshotStats() Stats {
	reader.mu.Lock()
	defer reader.mu.Unlock()
	return Stats{
		CacheHits: reader.cacheHits, CacheMisses: reader.cacheMisses, CoalescedReads: reader.sharedReads,
		DecodedRegions: reader.decodedRegions, DecodedBytes: reader.decodedBytes,
		RegionLoadNanos: reader.regionLoadNanos, CacheBytes: reader.cacheBytes,
	}
}

// ReadAt decodes one checkpoint region and caches it for later reads. A random
// disk read therefore fetches and inflates at most one indexed region per cache
// miss, while concurrent misses for the same region share one decode.
func (reader *ReaderAt) ReadAt(p []byte, offset int64) (int, error) {
	return reader.ReadAtContext(context.Background(), p, offset)
}

// ReadAtContext is ReadAt with cancellation propagated to range-source reads.
func (reader *ReaderAt) ReadAtContext(ctx context.Context, p []byte, offset int64) (int, error) {
	if ctx == nil {
		return 0, errors.New("nil DEFLATE read context")
	}
	if offset < 0 {
		return 0, errors.New("negative DEFLATE read offset")
	}
	if len(p) == 0 {
		return 0, nil
	}
	if uint64(offset) >= reader.index.UncompressedSize {
		return 0, io.EOF
	}
	done := 0
	for done < len(p) && uint64(offset)+uint64(done) < reader.index.UncompressedSize {
		current := uint64(offset) + uint64(done)
		checkpoint := reader.checkpointIndex(current)
		region, err := reader.loadRegion(ctx, checkpoint)
		if err != nil {
			return done, err
		}
		within := current - reader.index.Checkpoints[region.checkpoint].UncompressedOffset
		if within > uint64(len(region.data)) {
			return done, fmt.Errorf("%w: requested bytes exceed an indexed region", ErrInvalidIndex)
		}
		n := copy(p[done:], region.data[within:])
		if n == 0 {
			return done, fmt.Errorf("%w: empty indexed region", ErrInvalidIndex)
		}
		done += n
	}
	if done != len(p) {
		return done, io.EOF
	}
	return done, nil
}

func (reader *ReaderAt) checkpointIndex(offset uint64) int {
	points := reader.index.Checkpoints
	lo, hi := 0, len(points)
	for lo+1 < hi {
		mid := lo + (hi-lo)/2
		if points[mid].UncompressedOffset <= offset {
			lo = mid
		} else {
			hi = mid
		}
	}
	return lo
}

func (reader *ReaderAt) loadRegion(ctx context.Context, checkpoint int) (*cachedRegion, error) {
	for {
		reader.mu.Lock()
		if element := reader.entries[checkpoint]; element != nil {
			reader.cacheHits++
			reader.cache.MoveToFront(element)
			region := element.Value.(*cachedRegion)
			reader.mu.Unlock()
			return region, nil
		}
		if call := reader.inflight[checkpoint]; call != nil {
			reader.sharedReads++
			reader.mu.Unlock()
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-call.done:
			}
			if call.err != nil {
				if ctx.Err() == nil {
					continue
				}
				return nil, call.err
			}
			return call.region, nil
		}
		call := &regionCall{done: make(chan struct{})}
		reader.cacheMisses++
		reader.inflight[checkpoint] = call
		reader.mu.Unlock()

		loadStarted := time.Now()
		var region *cachedRegion
		var err error
		select {
		case reader.decodeSlots <- struct{}{}:
			region, err = reader.decodeRegion(ctx, checkpoint)
			<-reader.decodeSlots
		case <-ctx.Done():
			err = ctx.Err()
		}
		reader.mu.Lock()
		delete(reader.inflight, checkpoint)
		call.region, call.err = region, err
		if err == nil {
			reader.decodedRegions++
			reader.decodedBytes += uint64(len(region.data))
			reader.regionLoadNanos += uint64(time.Since(loadStarted).Nanoseconds())
			reader.entries[checkpoint] = reader.cache.PushFront(region)
			reader.cacheBytes += uint64(len(region.data))
			for reader.cacheBytes > reader.cacheLimit {
				last := reader.cache.Back()
				if last == nil {
					break
				}
				old := last.Value.(*cachedRegion)
				delete(reader.entries, old.checkpoint)
				reader.cacheBytes -= uint64(len(old.data))
				reader.cache.Remove(last)
			}
		}
		close(call.done)
		reader.mu.Unlock()
		if err != nil {
			return nil, err
		}
		return region, nil
	}
}

func (reader *ReaderAt) decodeRegion(ctx context.Context, checkpoint int) (*cachedRegion, error) {
	point := reader.index.Checkpoints[checkpoint]
	end := reader.index.UncompressedSize
	if checkpoint+1 < len(reader.index.Checkpoints) {
		end = reader.index.Checkpoints[checkpoint+1].UncompressedOffset
	}
	regionBytes := end - point.UncompressedOffset
	if regionBytes > reader.cacheLimit || regionBytes > MaxRegionBytes {
		return nil, ErrCacheTooSmall
	}
	if data, err := decodeCheckpointRegion(ctx, reader.source, point, reader.index.CompressedSize, regionBytes); !errors.Is(err, ErrIndexBuildRequires) {
		if err != nil {
			return nil, fmt.Errorf("inflate indexed DEFLATE region: %w", err)
		}
		return &cachedRegion{checkpoint: checkpoint, data: data}, nil
	}
	data, err := decodePureGoRegion(ctx, reader.source, point, reader.index.CompressedSize, regionBytes)
	if err != nil {
		return nil, fmt.Errorf("inflate indexed DEFLATE region: %w", err)
	}
	return &cachedRegion{checkpoint: checkpoint, data: data}, nil
}

func decodePureGoRegion(ctx context.Context, source io.ReaderAt, point Checkpoint, compressedSize, regionBytes uint64) ([]byte, error) {
	compressedBytes := compressedSize - point.CompressedOffset
	section := &sourceSection{ctx: ctx, source: source, offset: int64(point.CompressedOffset), length: int64(compressedBytes)}
	shifted, err := newShiftedReader(section, point)
	if err != nil {
		return nil, err
	}
	var decoderInput io.Reader = shifted
	if point.Bits != 0 {
		prefix, prefixBits := emptyBlockPrefix(uint8(8 - point.Bits))
		decoderInput = &bitPrefixReader{
			source: shifted, prefix: prefix, prefixBits: prefixBits, prefixBytes: prefixBits / 8,
		}
	}
	decoder := flate.NewReaderDict(decoderInput, point.Dictionary)
	defer decoder.Close()
	region := make([]byte, int(regionBytes))
	if _, err := io.ReadFull(decoder, region); err != nil {
		return nil, err
	}
	return region, nil
}

type deflateBitWriter struct {
	data []byte
	bits uint8
}

func (writer *deflateBitWriter) write(value uint32, count uint8) {
	for bit := uint8(0); bit < count; bit++ {
		if writer.bits == 0 {
			writer.data = append(writer.data, 0)
		}
		if value&(1<<bit) != 0 {
			writer.data[len(writer.data)-1] |= 1 << writer.bits
		}
		writer.bits = (writer.bits + 1) & 7
	}
}

// emptyBlockPrefix creates valid zero-output DEFLATE blocks whose bit length
// leaves the following checkpoint at its original byte alignment. The dynamic
// block's code-length runs are selected to provide an odd or even length; empty
// fixed blocks add two bits modulo one byte. No output is added to the preset
// history dictionary.
func emptyBlockPrefix(alignBits uint8) ([]byte, int) {
	var writer deflateBitWriter
	odd := alignBits&1 != 0
	writer.write(0, 1)  // BFINAL
	writer.write(2, 2)  // BTYPE=dynamic Huffman
	writer.write(0, 5)  // HLIT=257 codes
	writer.write(0, 5)  // HDIST=1 code
	writer.write(14, 4) // HCLEN=18 code-length codes
	codeLengths := [18]uint32{}
	if odd {
		codeLengths[2], codeLengths[3], codeLengths[17] = 2, 2, 1 // symbols 18, 0, 1
	} else {
		codeLengths[2], codeLengths[3], codeLengths[17] = 1, 2, 2
	}
	for _, length := range codeLengths {
		writer.write(length, 3)
	}
	if odd {
		writer.write(3, 2)   // code-length symbol 18
		writer.write(127, 7) // repeat 138 zero lengths
		for range 118 {
			writer.write(1, 2) // code-length symbol 0
		}
		writer.write(0, 1) // code-length symbol 1: EOB length
		writer.write(0, 1) // code-length symbol 1: sole distance code
	} else {
		writer.write(0, 1)   // code-length symbol 18
		writer.write(127, 7) // repeat 138 zero lengths
		writer.write(0, 1)   // code-length symbol 18
		writer.write(107, 7) // repeat 118 zero lengths
		writer.write(3, 2)   // code-length symbol 1: EOB length
		writer.write(3, 2)   // code-length symbol 1: sole distance code
	}
	writer.write(0, 1) // EOB code in the one-symbol literal/length tree
	dynamicBits := len(writer.data)*8 - int((8-writer.bits)&7)
	base := uint8(7)
	if !odd {
		base = 4
	}
	fixedBlocks := int(((alignBits + 8 - base) & 7) / 2)
	for range fixedBlocks {
		writer.write(0, 1) // BFINAL
		writer.write(1, 2) // BTYPE=fixed Huffman
		writer.write(0, 7) // empty block EOB
	}
	return writer.data, dynamicBits + fixedBlocks*10
}

// bitPrefixReader concatenates a finite LSB-first prefix with a byte stream.
// It avoids materializing or shifting the potentially large compressed source.
type bitPrefixReader struct {
	source      io.Reader
	prefix      []byte
	prefixBits  int
	prefixBytes int
	prefixPos   int
	shift       uint8
	carry       byte
	merged      bool
	tailEmitted bool
	buffer      []byte
	pendingErr  error
}

func (reader *bitPrefixReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if reader.prefixBits == 0 {
		return reader.source.Read(p)
	}
	n := copy(p, reader.prefix[reader.prefixPos:reader.prefixBytes])
	reader.prefixPos += n
	if n == len(p) {
		return n, nil
	}
	if !reader.merged {
		reader.shift = uint8(reader.prefixBits & 7)
		reader.merged = true
		if reader.shift != 0 {
			reader.carry = reader.prefix[reader.prefixBytes] & byte((1<<reader.shift)-1)
		}
	}
	if reader.pendingErr != nil {
		if errors.Is(reader.pendingErr, io.EOF) && reader.shift != 0 && !reader.tailEmitted {
			p[0] = reader.carry
			reader.tailEmitted = true
			return 1, nil
		}
		if n != 0 {
			return n, nil
		}
		return 0, reader.pendingErr
	}
	if reader.shift == 0 {
		m, err := reader.source.Read(p[n:])
		if err != nil {
			reader.pendingErr = err
		}
		if n != 0 && err != nil {
			return n + m, nil
		}
		return n + m, err
	}
	if len(reader.buffer) < len(p)-n {
		reader.buffer = make([]byte, len(p)-n)
	}
	read, err := reader.source.Read(reader.buffer[:len(p)-n])
	if err != nil {
		reader.pendingErr = err
	}
	for i := 0; i < read; i++ {
		raw := reader.buffer[i]
		p[n+i] = reader.carry | raw<<reader.shift
		reader.carry = raw >> (8 - reader.shift)
	}
	if read == 0 && errors.Is(err, io.EOF) && reader.shift != 0 && !reader.tailEmitted && n < len(p) {
		p[n] = reader.carry
		reader.tailEmitted = true
		return n + 1, nil
	}
	if n+read != 0 && err != nil {
		return n + read, nil
	}
	return n + read, err
}

type sourceSection struct {
	ctx    context.Context
	source io.ReaderAt
	offset int64
	length int64
	read   int64
}

func (section *sourceSection) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if section.read >= section.length {
		return 0, io.EOF
	}
	want := len(p)
	if int64(want) > section.length-section.read {
		want = int(section.length - section.read)
	}
	var n int
	var err error
	if source, ok := section.source.(contextReaderAt); ok {
		n, err = source.ReadAtContext(section.ctx, p[:want], section.offset+section.read)
	} else {
		n, err = section.source.ReadAt(p[:want], section.offset+section.read)
	}
	section.read += int64(n)
	if n == want {
		return n, nil
	}
	if err == nil {
		err = io.ErrUnexpectedEOF
	}
	return n, err
}

type shiftedReader struct {
	source    io.Reader
	carry     byte
	carryBits uint8
	tailRead  bool
}

func newShiftedReader(source io.Reader, point Checkpoint) (*shiftedReader, error) {
	reader := &shiftedReader{source: source, carryBits: point.Bits}
	if point.Bits == 0 {
		return reader, nil
	}
	var first [1]byte
	if _, err := io.ReadFull(source, first[:]); err != nil {
		return nil, fmt.Errorf("read partial DEFLATE checkpoint byte: %w", err)
	}
	reader.carry = first[0] >> (8 - point.Bits)
	return reader, nil
}

func (reader *shiftedReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	n, err := reader.source.Read(p)
	if n == 0 && errors.Is(err, io.EOF) && reader.carryBits != 0 && !reader.tailRead {
		p[0] = reader.carry
		reader.tailRead = true
		return 1, nil
	}
	if n > 0 && reader.carryBits > 0 {
		carry := reader.carry
		for i := 0; i < n; i++ {
			raw := p[i]
			p[i] = carry | raw<<reader.carryBits
			carry = raw >> (8 - reader.carryBits)
		}
		reader.carry = carry
	}
	return n, err
}
