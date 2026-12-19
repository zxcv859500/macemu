// Package udif reads UDIF disk images at virtual-disk offsets without expanding
// the image to a local file.
package udif

import (
	"bytes"
	"compress/bzip2"
	"compress/zlib"
	"container/list"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"sort"
	"sync"

	"github.com/ulikunitz/xz"
	"github.com/zxcv859500/macemu/internal/lzfse"
)

const (
	sectorBytes       = uint64(512)
	maxPlistBytes     = uint64(64 << 20)
	maxChunkBytes     = uint64(64 << 20)
	maxChunkEntries   = uint64(1 << 20)
	defaultCacheBytes = uint64(64 << 20)
)

var (
	ErrInvalidImage = errors.New("invalid UDIF image")
	ErrUnsupported  = errors.New("unsupported UDIF compression")
)

// Source supports random reads; context-aware sources let cancellation reach
// the conditional HTTP range request beneath the image transforms.
type Source interface {
	io.ReaderAt
	Len() uint64
}

type contextSource interface {
	ReadAtContext(context.Context, []byte, int64) (int, error)
}

type chunkKind uint8

const (
	kindZero chunkKind = iota
	kindRaw
	kindADC
	kindZlib
	kindBzip2
	kindLZFSE
	kindLZMA
)

type chunk struct {
	kind        chunkKind
	startSector uint64
	sectorCount uint64
	sourceStart uint64
	sourceLen   uint64
}

// Partition describes a named UDIF partition in virtual-disk coordinates.
type Partition struct {
	Name   string
	Offset uint64
	Length uint64
}

type cachedChunk struct {
	index int
	data  []byte
}

// Stats describes the bounded decoded-chunk cache.
type Stats struct {
	CacheHits   uint64
	CacheMisses uint64
	CacheBytes  uint64
	Decoded     uint64
}

// ReaderAt serves either the complete virtual disk or one named partition.
// Compressed chunks are expanded only when read; zero and raw chunks stay
// range-backed. One expanded chunk is capped at 64 MiB.
type ReaderAt struct {
	source        Source
	chunks        []chunk
	partitions    []Partition
	imageLen      uint64
	viewOffset    uint64
	viewLen       uint64
	cacheMax      uint64
	mu            sync.Mutex
	cache         *list.List
	entries       map[int]*list.Element
	cacheUsed     uint64
	cacheHits     uint64
	cacheMisses   uint64
	decodedChunks uint64
}

// Open reads the UDIF trailer and bounded resource-fork plist from source.
// partitionName selects the unique partition containing that text; an empty
// name exposes the complete virtual disk.
func Open(source Source, partitionName string) (*ReaderAt, error) {
	return OpenWithCache(source, partitionName, defaultCacheBytes)
}

// OpenWithCache opens an image and sets the maximum decompressed chunk bytes
// retained between reads. A zero value selects the 64 MiB default.
func OpenWithCache(source Source, partitionName string, cacheBytes uint64) (*ReaderAt, error) {
	if source == nil || source.Len() < 512 {
		return nil, fmt.Errorf("%w: source is shorter than a UDIF trailer", ErrInvalidImage)
	}
	if cacheBytes == 0 {
		cacheBytes = defaultCacheBytes
	}
	if cacheBytes > 1<<30 {
		return nil, fmt.Errorf("%w: decoded cache exceeds 1 GiB", ErrInvalidImage)
	}
	var koly [512]byte
	if err := readExactAt(context.Background(), source, koly[:], source.Len()-512); err != nil {
		return nil, fmt.Errorf("read UDIF trailer: %w", err)
	}
	if string(koly[:4]) != "koly" {
		return nil, fmt.Errorf("%w: missing koly trailer", ErrInvalidImage)
	}
	dataFork := binary.BigEndian.Uint64(koly[24:32])
	xmlOffset := binary.BigEndian.Uint64(koly[216:224])
	xmlLength := binary.BigEndian.Uint64(koly[224:232])
	if xmlLength == 0 || xmlLength > maxPlistBytes || xmlOffset > source.Len() || xmlLength > source.Len()-xmlOffset || xmlLength > uint64(math.MaxInt) {
		return nil, fmt.Errorf("%w: resource-fork plist has invalid bounds", ErrInvalidImage)
	}
	plistBytes := make([]byte, int(xmlLength))
	if err := readExactAt(context.Background(), source, plistBytes, xmlOffset); err != nil {
		return nil, fmt.Errorf("read UDIF resource-fork plist: %w", err)
	}
	root, err := parsePlist(plistBytes)
	if err != nil {
		return nil, fmt.Errorf("parse UDIF resource-fork plist: %w", err)
	}
	chunks, partitions, imageLen, err := parseBlockMap(root, dataFork, source.Len())
	if err != nil {
		return nil, err
	}
	if imageLen > math.MaxInt64 {
		return nil, fmt.Errorf("%w: virtual disk exceeds the supported signed offset range", ErrInvalidImage)
	}
	viewOffset, viewLen := uint64(0), imageLen
	if partitionName != "" {
		matches := make([]Partition, 0, 1)
		for _, partition := range partitions {
			if bytes.Contains([]byte(partition.Name), []byte(partitionName)) {
				matches = append(matches, partition)
			}
		}
		if len(matches) != 1 {
			return nil, fmt.Errorf("%w: expected one %q partition, found %d", ErrInvalidImage, partitionName, len(matches))
		}
		viewOffset, viewLen = matches[0].Offset, matches[0].Length
	}
	return &ReaderAt{
		source: source, chunks: chunks, partitions: partitions, imageLen: imageLen,
		viewOffset: viewOffset, viewLen: viewLen, cacheMax: cacheBytes,
		cache: list.New(), entries: make(map[int]*list.Element),
	}, nil
}

// Len is the byte length of the selected virtual-disk view.
func (reader *ReaderAt) Len() uint64 { return reader.viewLen }

// Partitions returns the image's named partitions.
func (reader *ReaderAt) Partitions() []Partition {
	return append([]Partition(nil), reader.partitions...)
}

// SnapshotStats returns cache counters and current decoded bytes.
func (reader *ReaderAt) SnapshotStats() Stats {
	reader.mu.Lock()
	defer reader.mu.Unlock()
	return Stats{CacheHits: reader.cacheHits, CacheMisses: reader.cacheMisses, CacheBytes: reader.cacheUsed, Decoded: reader.decodedChunks}
}

// ReadAtContext reads virtual-disk bytes and carries cancellation through
// transformed sources that support it.
func (reader *ReaderAt) ReadAtContext(ctx context.Context, destination []byte, offset int64) (int, error) {
	if ctx == nil {
		return 0, errors.New("UDIF read context is nil")
	}
	if offset < 0 {
		return 0, errors.New("negative UDIF read offset")
	}
	if len(destination) == 0 {
		return 0, nil
	}
	if uint64(offset) >= reader.viewLen {
		return 0, io.EOF
	}
	wanted := len(destination)
	if uint64(wanted) > reader.viewLen-uint64(offset) {
		wanted = int(reader.viewLen - uint64(offset))
	}
	absolute := reader.viewOffset + uint64(offset)
	done := 0
	for done < wanted {
		if err := ctx.Err(); err != nil {
			return done, err
		}
		current := absolute + uint64(done)
		sector := current / sectorBytes
		index := sort.Search(len(reader.chunks), func(i int) bool {
			return reader.chunks[i].startSector+reader.chunks[i].sectorCount > sector
		})
		var currentChunk *chunk
		if index < len(reader.chunks) {
			currentChunk = &reader.chunks[index]
		}
		if currentChunk == nil || sector < currentChunk.startSector {
			boundary := reader.imageLen
			if currentChunk != nil {
				boundary = currentChunk.startSector * sectorBytes
			}
			n := wanted - done
			if available := boundary - current; uint64(n) > available {
				n = int(available)
			}
			clear(destination[done : done+n])
			done += n
			continue
		}
		within := current - currentChunk.startSector*sectorBytes
		chunkBytes := currentChunk.sectorCount * sectorBytes
		n := wanted - done
		if available := chunkBytes - within; uint64(n) > available {
			n = int(available)
		}
		switch currentChunk.kind {
		case kindZero:
			clear(destination[done : done+n])
		case kindRaw:
			available := currentChunk.sourceLen
			if within >= available {
				clear(destination[done : done+n])
			} else {
				have := n
				if uint64(have) > available-within {
					have = int(available - within)
				}
				if err := readExactAt(ctx, reader.source, destination[done:done+have], currentChunk.sourceStart+within); err != nil {
					return done, err
				}
				clear(destination[done+have : done+n])
			}
		default:
			data, err := reader.loadChunk(ctx, index)
			if err != nil {
				return done, err
			}
			copy(destination[done:done+n], data[int(within):int(within)+n])
		}
		done += n
	}
	if wanted != len(destination) {
		return done, io.EOF
	}
	return done, nil
}

func (reader *ReaderAt) ReadAt(destination []byte, offset int64) (int, error) {
	return reader.ReadAtContext(context.Background(), destination, offset)
}

func (reader *ReaderAt) loadChunk(ctx context.Context, index int) ([]byte, error) {
	reader.mu.Lock()
	if element := reader.entries[index]; element != nil {
		reader.cacheHits++
		reader.cache.MoveToFront(element)
		data := element.Value.(*cachedChunk).data
		reader.mu.Unlock()
		return data, nil
	}
	reader.cacheMisses++
	reader.mu.Unlock()
	entry := reader.chunks[index]
	wantBytes := entry.sectorCount * sectorBytes
	if wantBytes > maxChunkBytes || entry.sourceLen > maxChunkBytes || wantBytes > uint64(math.MaxInt) || entry.sourceLen > uint64(math.MaxInt) {
		return nil, fmt.Errorf("%w: chunk exceeds the 64 MiB working bound", ErrInvalidImage)
	}
	packed := make([]byte, int(entry.sourceLen))
	if err := readExactAt(ctx, reader.source, packed, entry.sourceStart); err != nil {
		return nil, fmt.Errorf("read compressed UDIF chunk: %w", err)
	}
	want := int(wantBytes)
	decoded := make([]byte, want)
	switch entry.kind {
	case kindZlib:
		decoder, err := zlib.NewReader(bytes.NewReader(packed))
		if err != nil {
			return nil, fmt.Errorf("decode UDIF zlib chunk: %w", err)
		}
		_, readErr := io.ReadFull(decoder, decoded)
		var extra [1]byte
		extraN, extraErr := decoder.Read(extra[:])
		closeErr := decoder.Close()
		if readErr != nil || extraN != 0 || !errors.Is(extraErr, io.EOF) || closeErr != nil {
			return nil, fmt.Errorf("decode UDIF zlib chunk: expected exactly %d bytes (read %d; %v)", want, len(decoded), errors.Join(readErr, extraErr, closeErr))
		}
	case kindBzip2:
		decoder := bzip2.NewReader(bytes.NewReader(packed))
		if _, err := io.ReadFull(decoder, decoded); err != nil {
			return nil, fmt.Errorf("decode UDIF bzip2 chunk: %w", err)
		}
		var extra [1]byte
		if n, err := decoder.Read(extra[:]); n != 0 || !errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("decode UDIF bzip2 chunk: expected exactly %d bytes", want)
		}
	case kindADC:
		if err := decodeADC(packed, decoded); err != nil {
			return nil, fmt.Errorf("decode UDIF ADC chunk: %w", err)
		}
	case kindLZFSE:
		if err := decodeLZFSE(packed, decoded); err != nil {
			return nil, fmt.Errorf("decode UDIF LZFSE chunk: %w", err)
		}
	case kindLZMA:
		if err := decodeLZMA(packed, decoded); err != nil {
			return nil, fmt.Errorf("decode UDIF LZMA/XZ chunk: %w", err)
		}
	default:
		return nil, fmt.Errorf("%w: invalid compressed chunk kind", ErrInvalidImage)
	}
	reader.mu.Lock()
	reader.decodedChunks++
	if uint64(len(decoded)) <= reader.cacheMax {
		if existing := reader.entries[index]; existing != nil {
			reader.cache.MoveToFront(existing)
			decoded = existing.Value.(*cachedChunk).data
		} else {
			for reader.cacheUsed+uint64(len(decoded)) > reader.cacheMax {
				oldest := reader.cache.Back()
				if oldest == nil {
					break
				}
				old := oldest.Value.(*cachedChunk)
				delete(reader.entries, old.index)
				reader.cacheUsed -= uint64(len(old.data))
				reader.cache.Remove(oldest)
			}
			cached := &cachedChunk{index: index, data: decoded}
			reader.entries[index] = reader.cache.PushFront(cached)
			reader.cacheUsed += uint64(len(decoded))
		}
	}
	reader.mu.Unlock()
	return decoded, nil
}

func parseBlockMap(root any, dataFork, sourceLength uint64) ([]chunk, []Partition, uint64, error) {
	dictionary, ok := root.(map[string]any)
	if !ok {
		return nil, nil, 0, fmt.Errorf("%w: plist root is not a dictionary", ErrInvalidImage)
	}
	resource, ok := dictionary["resource-fork"].(map[string]any)
	if !ok {
		return nil, nil, 0, fmt.Errorf("%w: plist has no resource-fork dictionary", ErrInvalidImage)
	}
	entries, ok := resource["blkx"].([]any)
	if !ok || len(entries) == 0 || len(entries) > 1<<16 {
		return nil, nil, 0, fmt.Errorf("%w: plist has no bounded blkx array", ErrInvalidImage)
	}
	chunks := make([]chunk, 0)
	partitions := make([]Partition, 0, len(entries))
	var totalChunkEntries uint64
	var imageSectors uint64
	for _, rawEntry := range entries {
		entry, ok := rawEntry.(map[string]any)
		if !ok {
			return nil, nil, 0, fmt.Errorf("%w: blkx entry is not a dictionary", ErrInvalidImage)
		}
		name, _ := entry["Name"].(string)
		if name == "" {
			name, _ = entry["CFName"].(string)
		}
		table, ok := entry["Data"].([]byte)
		if !ok || len(table) < 204 || string(table[:4]) != "mish" {
			return nil, nil, 0, fmt.Errorf("%w: blkx %q has no valid mish data", ErrInvalidImage, name)
		}
		first := binary.BigEndian.Uint64(table[8:16])
		count := binary.BigEndian.Uint64(table[16:24])
		baseRelative := binary.BigEndian.Uint64(table[24:32])
		if dataFork > math.MaxUint64-baseRelative || first > math.MaxUint64/sectorBytes || count > math.MaxUint64/sectorBytes {
			return nil, nil, 0, fmt.Errorf("%w: blkx %q has overflowing bounds", ErrInvalidImage, name)
		}
		base := dataFork + baseRelative
		chunkCount := uint64(binary.BigEndian.Uint32(table[200:204]))
		if chunkCount > uint64((len(table)-204)/40) {
			return nil, nil, 0, fmt.Errorf("%w: blkx %q is shorter than its chunk table", ErrInvalidImage, name)
		}
		if chunkCount > maxChunkEntries-totalChunkEntries {
			return nil, nil, 0, fmt.Errorf("%w: total blkx chunk entries exceed the configured bound", ErrInvalidImage)
		}
		totalChunkEntries += chunkCount
		if first+count < first {
			return nil, nil, 0, fmt.Errorf("%w: blkx %q partition overflows", ErrInvalidImage, name)
		}
		if first+count > imageSectors {
			imageSectors = first + count
		}
		partitions = append(partitions, Partition{Name: name, Offset: first * sectorBytes, Length: count * sectorBytes})
		for n := uint64(0); n < chunkCount; n++ {
			item := table[204+int(n)*40 : 204+(int(n)+1)*40]
			typeCode := binary.BigEndian.Uint32(item[:4])
			kind, include := mapChunkKind(typeCode)
			if !include {
				if isTerminalChunk(typeCode) {
					continue
				}
				return nil, nil, 0, fmt.Errorf("%w: blkx %q has unknown chunk type %#x", ErrInvalidImage, name, typeCode)
			}
			startRelative := binary.BigEndian.Uint64(item[8:16])
			sectorCount := binary.BigEndian.Uint64(item[16:24])
			sourceRelative := binary.BigEndian.Uint64(item[24:32])
			sourceBytes := binary.BigEndian.Uint64(item[32:40])
			if startRelative > math.MaxUint64-first || sectorCount > math.MaxUint64/sectorBytes {
				return nil, nil, 0, fmt.Errorf("%w: blkx %q chunk %d overflows", ErrInvalidImage, name, n)
			}
			start := first + startRelative
			if start > math.MaxUint64-sectorCount {
				return nil, nil, 0, fmt.Errorf("%w: blkx %q chunk %d sector range overflows", ErrInvalidImage, name, n)
			}
			if startRelative > count || sectorCount > count-startRelative {
				return nil, nil, 0, fmt.Errorf("%w: blkx %q chunk %d lies outside its declared partition", ErrInvalidImage, name, n)
			}
			if base > math.MaxUint64-sourceRelative {
				return nil, nil, 0, fmt.Errorf("%w: blkx %q chunk %d source offset overflows", ErrInvalidImage, name, n)
			}
			sourceStart := base + sourceRelative
			if sourceStart > sourceLength || sourceBytes > sourceLength-sourceStart {
				return nil, nil, 0, fmt.Errorf("%w: blkx %q chunk %d lies past image end", ErrInvalidImage, name, n)
			}
			if sectorCount != 0 {
				if kind != kindRaw && kind != kindZero && (sectorCount*sectorBytes > maxChunkBytes || sourceBytes > maxChunkBytes) {
					return nil, nil, 0, fmt.Errorf("%w: blkx %q chunk %d exceeds the 64 MiB decode bound", ErrInvalidImage, name, n)
				}
				chunks = append(chunks, chunk{kind: kind, startSector: start, sectorCount: sectorCount, sourceStart: sourceStart, sourceLen: sourceBytes})
			}
		}
	}
	sort.Slice(chunks, func(i, j int) bool { return chunks[i].startSector < chunks[j].startSector })
	if imageSectors > math.MaxUint64/sectorBytes {
		return nil, nil, 0, fmt.Errorf("%w: UDIF virtual disk is too large", ErrInvalidImage)
	}
	imageLen := imageSectors * sectorBytes
	for i, current := range chunks {
		end := current.startSector + current.sectorCount
		if i > 0 {
			previous := chunks[i-1]
			if previous.startSector+previous.sectorCount > current.startSector {
				return nil, nil, 0, fmt.Errorf("%w: UDIF block chunks overlap", ErrInvalidImage)
			}
		}
		if end > imageSectors {
			return nil, nil, 0, fmt.Errorf("%w: UDIF chunk lies outside the declared virtual disk", ErrInvalidImage)
		}
	}
	for _, partition := range partitions {
		if partition.Offset > imageLen || partition.Length > imageLen-partition.Offset {
			return nil, nil, 0, fmt.Errorf("%w: partition %q lies outside the virtual disk", ErrInvalidImage, partition.Name)
		}
	}
	return chunks, partitions, imageLen, nil
}

func mapChunkKind(code uint32) (chunkKind, bool) {
	switch code {
	case 0x00000000, 0x00000002:
		return kindZero, true
	case 0x00000001:
		return kindRaw, true
	case 0x80000004:
		return kindADC, true
	case 0x80000005:
		return kindZlib, true
	case 0x80000006:
		return kindBzip2, true
	case 0x80000007:
		return kindLZFSE, true
	case 0x80000008:
		return kindLZMA, true
	default:
		return 0, false
	}
}

func isTerminalChunk(code uint32) bool {
	return code == 0x7ffffffe || code == 0xffffffff
}

func readExactAt(ctx context.Context, source Source, destination []byte, offset uint64) error {
	if offset > math.MaxInt64 {
		return fmt.Errorf("source offset exceeds signed ReaderAt range")
	}
	var n int
	var err error
	if contextual, ok := source.(contextSource); ok {
		n, err = contextual.ReadAtContext(ctx, destination, int64(offset))
	} else {
		n, err = source.ReadAt(destination, int64(offset))
	}
	if err != nil && !(errors.Is(err, io.EOF) && n == len(destination)) {
		return err
	}
	if n != len(destination) {
		return io.ErrUnexpectedEOF
	}
	return nil
}

func decodeADC(input, output []byte) error {
	read, written := 0, 0
	for read < len(input) && written < len(output) {
		control := input[read]
		read++
		var count, distance int
		switch {
		case control&0x80 != 0:
			count = int(control&0x7f) + 1
			if count > len(input)-read || count > len(output)-written {
				return io.ErrUnexpectedEOF
			}
			copy(output[written:written+count], input[read:read+count])
			read += count
			written += count
			continue
		case control&0x40 != 0:
			count = int(control&0x3f) + 4
			if len(input)-read < 2 {
				return io.ErrUnexpectedEOF
			}
			distance = int(binary.BigEndian.Uint16(input[read:read+2])) + 1
			read += 2
		default:
			count = int((control&0x3c)>>2) + 3
			if read >= len(input) {
				return io.ErrUnexpectedEOF
			}
			distance = (int(control&0x03)<<8 | int(input[read])) + 1
			read++
		}
		if distance > written || count > len(output)-written {
			return fmt.Errorf("invalid ADC back-reference")
		}
		for i := 0; i < count; i++ {
			output[written+i] = output[written-distance+i]
		}
		written += count
	}
	if written != len(output) {
		return io.ErrUnexpectedEOF
	}
	return nil
}

func decodeLZFSE(input, output []byte) error {
	decoder := lzfse.NewReader(bytes.NewReader(input))
	if _, err := io.ReadFull(decoder, output); err != nil {
		return err
	}
	var extra [1]byte
	n, err := decoder.Read(extra[:])
	if n != 0 || !errors.Is(err, io.EOF) {
		return fmt.Errorf("decoded LZFSE output does not have the declared length %d", len(output))
	}
	return nil
}

func decodeLZMA(input, output []byte) error {
	decoder, err := (xz.ReaderConfig{DictCap: int(maxChunkBytes), SingleStream: true}).NewReader(bytes.NewReader(input))
	if err != nil {
		return err
	}
	if _, err := io.ReadFull(decoder, output); err != nil {
		return err
	}
	var extra [1]byte
	if n, err := decoder.Read(extra[:]); n != 0 || !errors.Is(err, io.EOF) {
		return fmt.Errorf("decoded LZMA/XZ output does not have the declared length %d", len(output))
	}
	return nil
}
