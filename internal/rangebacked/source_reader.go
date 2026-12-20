package rangebacked

import (
	"container/list"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"sync"
)

const (
	defaultSourcePageBytes  = uint64(1 << 20)
	defaultSourceCacheBytes = uint64(16 << 20)
	maxSourceCacheBytes     = uint64(128 << 20)
)

type sourcePage struct {
	index uint64
	data  []byte
}

type sourceFlight struct {
	done chan struct{}
	data []byte
	err  error
}

// SourceReaderStats separates compressed-source page-cache behavior from the
// guest-extent cache statistics on Device.
type SourceReaderStats struct {
	CacheHits      uint64
	CacheMisses    uint64
	CoalescedReads uint64
	CacheBytes     uint64
}

// HTTPSourceReaderAt reads the original pinned HTTP object in aligned ranges.
// It is used under indexed transforms such as ZIP Deflate, where the final
// guest extent is not a raw HTTP byte range.
type HTTPSourceReaderAt struct {
	device    *Device
	source    Source
	pageBytes uint64
	cacheMax  uint64

	mu       sync.Mutex
	cache    *list.List
	entries  map[uint64]*list.Element
	inflight map[uint64]*sourceFlight
	used     uint64
	hits     uint64
	misses   uint64
	shared   uint64
}

// OpenHTTPSourceReaderAt returns a bounded page-cached reader for one source.
// A strong ETag is required so every page is conditionally tied to the same
// upstream object.
func (device *Device) OpenHTTPSourceReaderAt(sourceID string, pageBytes, cacheBytes uint64) (*HTTPSourceReaderAt, error) {
	source, exists := device.sources[sourceID]
	if !exists || source.ETag == "" {
		return nil, errors.New("range-backed disk: source reader requires a known source and strong ETag")
	}
	if pageBytes == 0 {
		pageBytes = defaultSourcePageBytes
	}
	if cacheBytes == 0 {
		cacheBytes = defaultSourceCacheBytes
	}
	if pageBytes > maxExtentBytes || pageBytes%device.manifest.BlockBytes != 0 || cacheBytes < pageBytes || cacheBytes > maxSourceCacheBytes {
		return nil, ErrInvalidManifest
	}
	reader := &HTTPSourceReaderAt{
		device: device, source: source, pageBytes: pageBytes, cacheMax: cacheBytes,
		cache: list.New(), entries: make(map[uint64]*list.Element), inflight: make(map[uint64]*sourceFlight),
	}
	device.mu.Lock()
	device.sourceReaders = append(device.sourceReaders, reader)
	device.mu.Unlock()
	return reader, nil
}

// SnapshotStats returns page-cache counters and current cached bytes.
func (reader *HTTPSourceReaderAt) SnapshotStats() SourceReaderStats {
	reader.mu.Lock()
	defer reader.mu.Unlock()
	return SourceReaderStats{CacheHits: reader.hits, CacheMisses: reader.misses, CoalescedReads: reader.shared, CacheBytes: reader.used}
}

// Len is the pinned source object's byte length.
func (reader *HTTPSourceReaderAt) Len() uint64 { return reader.source.SizeBytes }

// ReadAt reads from the object by one or more cached conditional HTTP ranges.
func (reader *HTTPSourceReaderAt) ReadAt(buffer []byte, offset int64) (int, error) {
	return reader.ReadAtContext(context.Background(), buffer, offset)
}

// ReadAtContext propagates cancellation to source-range requests.
func (reader *HTTPSourceReaderAt) ReadAtContext(ctx context.Context, buffer []byte, offset int64) (int, error) {
	if ctx == nil {
		return 0, errors.New("range-backed disk: nil source read context")
	}
	if offset < 0 {
		return 0, errors.New("range-backed disk: negative source offset")
	}
	if len(buffer) == 0 {
		return 0, nil
	}
	if uint64(offset) >= reader.source.SizeBytes {
		return 0, io.EOF
	}
	wanted := len(buffer)
	if uint64(wanted) > reader.source.SizeBytes-uint64(offset) {
		wanted = int(reader.source.SizeBytes - uint64(offset))
	}
	done := 0
	for done < wanted {
		current := uint64(offset) + uint64(done)
		pageIndex := current / reader.pageBytes
		page, err := reader.loadPage(ctx, pageIndex)
		if err != nil {
			return done, err
		}
		within := current - pageIndex*reader.pageBytes
		if within >= uint64(len(page)) {
			return done, io.ErrUnexpectedEOF
		}
		count := copy(buffer[done:wanted], page[within:])
		if count == 0 {
			return done, io.ErrUnexpectedEOF
		}
		done += count
	}
	if wanted != len(buffer) {
		return done, io.EOF
	}
	return done, nil
}

func (reader *HTTPSourceReaderAt) loadPage(ctx context.Context, pageIndex uint64) ([]byte, error) {
	reader.mu.Lock()
	if item := reader.entries[pageIndex]; item != nil {
		reader.hits++
		reader.cache.MoveToFront(item)
		data := item.Value.(*sourcePage).data
		reader.mu.Unlock()
		return data, nil
	}
	if flight := reader.inflight[pageIndex]; flight != nil {
		reader.shared++
		reader.mu.Unlock()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-flight.done:
		}
		if flight.err != nil {
			if ctx.Err() == nil && (errors.Is(flight.err, context.Canceled) || errors.Is(flight.err, context.DeadlineExceeded)) {
				return reader.loadPage(ctx, pageIndex)
			}
			return nil, flight.err
		}
		return flight.data, nil
	}
	flight := &sourceFlight{done: make(chan struct{})}
	reader.misses++
	reader.inflight[pageIndex] = flight
	reader.mu.Unlock()

	var data []byte
	var err error
	fromPersistentCache := false
	if reader.device.sourcePageCache != nil {
		pageStart := pageIndex * reader.pageBytes
		pageLength := reader.pageBytes
		if pageLength > reader.source.SizeBytes-pageStart {
			pageLength = reader.source.SizeBytes - pageStart
		}
		data, fromPersistentCache = reader.device.sourcePageCache.read(
			sourcePageCacheKey(reader.source, reader.pageBytes, pageIndex), pageIndex, pageLength,
		)
	}
	if !fromPersistentCache {
		data, err = reader.fetchPage(ctx, pageIndex)
		if err == nil && reader.device.sourcePageCache != nil {
			// The page is persisted only after fetchRange has checked the HTTP
			// status, conditional ETag and exact Content-Range.
			_ = reader.device.sourcePageCache.write(
				sourcePageCacheKey(reader.source, reader.pageBytes, pageIndex), pageIndex, data,
			)
		}
	}
	reader.mu.Lock()
	delete(reader.inflight, pageIndex)
	flight.data, flight.err = data, err
	if err == nil {
		for reader.used+uint64(len(data)) > reader.cacheMax {
			oldest := reader.cache.Back()
			if oldest == nil {
				break
			}
			old := oldest.Value.(*sourcePage)
			delete(reader.entries, old.index)
			reader.used -= uint64(len(old.data))
			reader.cache.Remove(oldest)
		}
		reader.entries[pageIndex] = reader.cache.PushFront(&sourcePage{index: pageIndex, data: data})
		reader.used += uint64(len(data))
	}
	close(flight.done)
	reader.mu.Unlock()
	return data, err
}

func (reader *HTTPSourceReaderAt) fetchPage(ctx context.Context, pageIndex uint64) ([]byte, error) {
	if pageIndex > math.MaxUint64/reader.pageBytes {
		return nil, ErrOutOfBounds
	}
	start := pageIndex * reader.pageBytes
	if start >= reader.source.SizeBytes {
		return nil, io.EOF
	}
	length := reader.pageBytes
	if length > reader.source.SizeBytes-start {
		length = reader.source.SizeBytes - start
	}
	if length > uint64(math.MaxInt) {
		return nil, ErrOutOfBounds
	}
	data := make([]byte, int(length))
	extent := Extent{Length: length, SourceID: reader.source.ID, SourceOffset: start}
	select {
	case reader.device.fetchSlots <- struct{}{}:
		defer func() { <-reader.device.fetchSlots }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if err := reader.device.fetchRange(ctx, reader.source, extent, data); err != nil {
		return nil, fmt.Errorf("range-backed disk: fetch source page: %w", err)
	}
	return data, nil
}
