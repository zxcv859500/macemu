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
		within := current - reader.index.Checkpoints[checkpoint].UncompressedOffset
		if within > uint64(len(region)) {
			return done, fmt.Errorf("%w: requested bytes exceed an indexed region", ErrInvalidIndex)
		}
		n := copy(p[done:], region[within:])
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

func (reader *ReaderAt) loadRegion(ctx context.Context, checkpoint int) ([]byte, error) {
	for {
		reader.mu.Lock()
		if element := reader.entries[checkpoint]; element != nil {
			reader.cacheHits++
			reader.cache.MoveToFront(element)
			region := element.Value.(*cachedRegion)
			reader.mu.Unlock()
			return region.data, nil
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
			return call.region.data, nil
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
		return region.data, nil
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
	compressedBytes := reader.index.CompressedSize - point.CompressedOffset
	section := &sourceSection{ctx: ctx, source: reader.source, offset: int64(point.CompressedOffset), length: int64(compressedBytes)}
	shifted, err := newShiftedReader(section, point)
	if err != nil {
		return nil, err
	}
	decoder := flate.NewReaderDict(shifted, point.Dictionary)
	defer decoder.Close()
	region := &cachedRegion{checkpoint: checkpoint, data: make([]byte, int(regionBytes))}
	if _, err := io.ReadFull(decoder, region.data); err != nil {
		return nil, fmt.Errorf("inflate indexed DEFLATE region: %w", err)
	}
	return region, nil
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
