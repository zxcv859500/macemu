// Package qcow2stream writes arbitrary-offset data to QEMU's compressed QCOW2 filter through
// a private userspace NBD export. Writes are coalesced into whole QCOW2 clusters because a
// compressed cluster cannot be updated in place.
package qcow2stream

import (
	"container/list"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"sync"
	"syscall"
	"time"
)

const (
	nbdHandshakeFixedNewstyle = uint16(1 << 0)
	nbdHandshakeNoZeroes      = uint16(1 << 1)
	nbdClientFixedNewstyle    = uint32(1 << 0)
	nbdClientNoZeroes         = uint32(1 << 1)
	nbdServerFlush            = uint16(1 << 2)
	nbdServerTrim             = uint16(1 << 5)
	nbdOptionExportName       = uint32(1)
	nbdCommandRead            = uint16(0)
	nbdCommandWrite           = uint16(1)
	nbdCommandDisconnect      = uint16(2)
	nbdCommandFlush           = uint16(3)
	nbdCommandTrim            = uint16(4)
	nbdRequestMagic           = uint32(0x25609513)
	nbdReplyMagic             = uint32(0x67446698)
	maxClusterBytes           = 2 << 20
	maxCacheBytes             = 64 << 20
	maxCachedClusters         = 8192
)

var (
	ErrInvalidConfig = errors.New("qcow2 stream: invalid NBD configuration")
	ErrOutOfBounds   = errors.New("qcow2 stream: request exceeds export size")
)

// Config describes an already-running QEMU NBD export whose block graph applies the "compress"
// filter to a QCOW2 image. ClusterSize must match the underlying QCOW2 cluster size, and
// ExportSize must be a multiple of ClusterSize. Cached cluster data is limited to 64 MiB across
// at most 8192 entries. The NBD export must support FLUSH and TRIM; qemu-nbd should use
// --discard=unmap.
type Config struct {
	SocketPath       string
	ExportSize       uint64
	ClusterSize      uint32
	CachedClusters   int
	OperationTimeout time.Duration
}

// Disk provides concurrent-safe ReaderAt/WriterAt access to a fixed-size NBD export. Partial
// writes are buffered and later committed as complete clusters using TRIM followed by WRITE.
type Disk struct {
	mu             sync.Mutex
	conn           *net.UnixConn
	size           uint64
	clusterSize    uint64
	cacheLimit     int
	operationLimit time.Duration
	nextHandle     uint64
	cache          map[uint64]*clusterEntry
	lru            *list.List
	closed         bool
	closeErr       error
}

type clusterEntry struct {
	index uint64
	data  []byte
	dirty bool
	elem  *list.Element
}

// Dial connects to a QEMU userspace NBD export using the fixed-newstyle protocol.
func Dial(ctx context.Context, config Config) (*Disk, error) {
	if ctx == nil || config.SocketPath == "" || config.ExportSize == 0 || config.ClusterSize < 512 ||
		config.ClusterSize > maxClusterBytes || config.ClusterSize&(config.ClusterSize-1) != 0 ||
		config.ExportSize%uint64(config.ClusterSize) != 0 || config.ExportSize > math.MaxInt64 || config.CachedClusters <= 0 || config.CachedClusters > maxCachedClusters ||
		uint64(config.CachedClusters) > maxCacheBytes/uint64(config.ClusterSize) {
		return nil, ErrInvalidConfig
	}
	if config.OperationTimeout <= 0 {
		config.OperationTimeout = 30 * time.Second
	}
	dialer := &net.Dialer{Timeout: config.OperationTimeout}
	conn, err := dialer.DialContext(ctx, "unix", config.SocketPath)
	if err != nil {
		return nil, fmt.Errorf("qcow2 stream: connect NBD socket: %w", err)
	}
	unixConn, ok := conn.(*net.UnixConn)
	if !ok {
		_ = conn.Close()
		return nil, fmt.Errorf("%w: Unix-domain socket required", ErrInvalidConfig)
	}
	disk := &Disk{
		conn:           unixConn,
		size:           config.ExportSize,
		clusterSize:    uint64(config.ClusterSize),
		cacheLimit:     config.CachedClusters,
		operationLimit: config.OperationTimeout,
		cache:          make(map[uint64]*clusterEntry, config.CachedClusters),
		lru:            list.New(),
	}
	if err := disk.negotiate(ctx); err != nil {
		_ = unixConn.Close()
		return nil, err
	}
	return disk, nil
}

func (d *Disk) negotiate(ctx context.Context) error {
	deadline := time.Now().Add(d.operationLimit)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	if err := d.conn.SetDeadline(deadline); err != nil {
		return err
	}
	var greeting [18]byte
	if _, err := io.ReadFull(d.conn, greeting[:]); err != nil {
		return fmt.Errorf("qcow2 stream: read NBD greeting: %w", err)
	}
	if string(greeting[:8]) != "NBDMAGIC" || string(greeting[8:16]) != "IHAVEOPT" {
		return errors.New("qcow2 stream: unsupported NBD greeting")
	}
	serverFlags := binary.BigEndian.Uint16(greeting[16:18])
	if serverFlags&nbdHandshakeFixedNewstyle == 0 {
		return errors.New("qcow2 stream: NBD server does not support fixed-newstyle negotiation")
	}
	clientFlags := nbdClientFixedNewstyle
	if serverFlags&nbdHandshakeNoZeroes != 0 {
		clientFlags |= nbdClientNoZeroes
	}
	var flags [4]byte
	binary.BigEndian.PutUint32(flags[:], clientFlags)
	if err := writeFull(d.conn, flags[:]); err != nil {
		return fmt.Errorf("qcow2 stream: send NBD client flags: %w", err)
	}
	var option [16]byte
	copy(option[:8], "IHAVEOPT")
	binary.BigEndian.PutUint32(option[8:12], nbdOptionExportName)
	if err := writeFull(d.conn, option[:]); err != nil {
		return fmt.Errorf("qcow2 stream: request NBD export: %w", err)
	}
	var exportInfo [10]byte
	if _, err := io.ReadFull(d.conn, exportInfo[:]); err != nil {
		return fmt.Errorf("qcow2 stream: read NBD export info: %w", err)
	}
	if got := binary.BigEndian.Uint64(exportInfo[:8]); got != d.size {
		return fmt.Errorf("%w: NBD export has %d bytes; expected %d", ErrInvalidConfig, got, d.size)
	}
	transmissionFlags := binary.BigEndian.Uint16(exportInfo[8:10])
	if transmissionFlags&nbdServerFlush == 0 || transmissionFlags&nbdServerTrim == 0 {
		return fmt.Errorf("%w: NBD export must support FLUSH and TRIM (flags %#x)", ErrInvalidConfig, transmissionFlags)
	}
	if clientFlags&nbdClientNoZeroes == 0 {
		var padding [124]byte
		if _, err := io.ReadFull(d.conn, padding[:]); err != nil {
			return fmt.Errorf("qcow2 stream: read NBD export padding: %w", err)
		}
	}
	return d.conn.SetDeadline(time.Time{})
}

// ReadAt reads from the export. Reads see buffered writes that have not yet been synced.
func (d *Disk) ReadAt(p []byte, offset int64) (int, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return 0, net.ErrClosed
	}
	if offset < 0 {
		return 0, ErrOutOfBounds
	}
	if len(p) == 0 {
		return 0, nil
	}
	start := uint64(offset)
	if start >= d.size {
		return 0, io.EOF
	}
	want := uint64(len(p))
	truncated := false
	if want > d.size-start {
		want = d.size - start
		truncated = true
	}
	read := uint64(0)
	for read < want {
		position := start + read
		index := position / d.clusterSize
		within := position % d.clusterSize
		count := min(want-read, d.clusterSize-within)
		entry, err := d.getClusterLocked(index, false)
		if err != nil {
			return int(read), err
		}
		copy(p[read:read+count], entry.data[within:within+count])
		read += count
	}
	if truncated {
		return int(read), io.EOF
	}
	return int(read), nil
}

// WriteAt writes arbitrary byte ranges. Changed clusters remain in the bounded cache until
// eviction or Sync; each NBD write replaces a complete compressed cluster.
func (d *Disk) WriteAt(p []byte, offset int64) (int, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return 0, net.ErrClosed
	}
	if offset < 0 {
		return 0, ErrOutOfBounds
	}
	if len(p) == 0 {
		return 0, nil
	}
	start := uint64(offset)
	if start > d.size || uint64(len(p)) > d.size-start {
		return 0, ErrOutOfBounds
	}
	written := uint64(0)
	for written < uint64(len(p)) {
		position := start + written
		index := position / d.clusterSize
		within := position % d.clusterSize
		count := min(uint64(len(p))-written, d.clusterSize-within)
		wholeCluster := within == 0 && count == d.clusterSize
		entry, err := d.getClusterLocked(index, wholeCluster)
		if err != nil {
			return int(written), err
		}
		copy(entry.data[within:within+count], p[written:written+count])
		entry.dirty = true
		written += count
	}
	return int(written), nil
}

// Sync commits every dirty cluster and asks the NBD server to flush the QCOW2 image.
func (d *Disk) Sync() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return net.ErrClosed
	}
	return d.syncLocked()
}

func (d *Disk) syncLocked() error {
	for element := d.lru.Back(); element != nil; element = element.Prev() {
		entry := element.Value.(*clusterEntry)
		if err := d.flushClusterLocked(entry); err != nil {
			return err
		}
	}
	_, err := d.requestLocked(nbdCommandFlush, 0, 0, nil)
	if err != nil {
		return fmt.Errorf("qcow2 stream: flush NBD export: %w", err)
	}
	return nil
}

// Close flushes dirty clusters, sends NBD_CMD_DISC, and closes the socket. The qemu-nbd process
// is owned by the caller and remains separate from this client.
func (d *Disk) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return d.closeErr
	}
	flushErr := d.syncLocked()
	_, disconnectErr := d.requestLocked(nbdCommandDisconnect, 0, 0, nil)
	closeErr := d.conn.Close()
	d.closed = true
	d.closeErr = errors.Join(flushErr, disconnectErr, closeErr)
	return d.closeErr
}

func (d *Disk) getClusterLocked(index uint64, wholeOverwrite bool) (*clusterEntry, error) {
	if entry, ok := d.cache[index]; ok {
		d.lru.MoveToFront(entry.elem)
		return entry, nil
	}
	if uint64(len(d.cache)) >= uint64(d.cacheLimit) {
		if err := d.evictOldestLocked(); err != nil {
			return nil, err
		}
	}
	data := make([]byte, d.clusterSize)
	if !wholeOverwrite {
		read, err := d.requestLocked(nbdCommandRead, index*d.clusterSize, uint32(d.clusterSize), nil)
		if err != nil {
			return nil, fmt.Errorf("qcow2 stream: read cluster %d: %w", index, err)
		}
		copy(data, read)
	}
	entry := &clusterEntry{index: index, data: data}
	entry.elem = d.lru.PushFront(entry)
	d.cache[index] = entry
	return entry, nil
}

func (d *Disk) evictOldestLocked() error {
	element := d.lru.Back()
	if element == nil {
		return nil
	}
	entry := element.Value.(*clusterEntry)
	if err := d.flushClusterLocked(entry); err != nil {
		return err
	}
	delete(d.cache, entry.index)
	d.lru.Remove(element)
	return nil
}

func (d *Disk) flushClusterLocked(entry *clusterEntry) error {
	if !entry.dirty {
		return nil
	}
	offset := entry.index * d.clusterSize
	if _, err := d.requestLocked(nbdCommandTrim, offset, uint32(d.clusterSize), nil); err != nil {
		return fmt.Errorf("qcow2 stream: trim cluster %d before replacement: %w", entry.index, err)
	}
	if _, err := d.requestLocked(nbdCommandWrite, offset, uint32(d.clusterSize), entry.data); err != nil {
		return fmt.Errorf("qcow2 stream: replace compressed cluster %d: %w", entry.index, err)
	}
	entry.dirty = false
	return nil
}

func (d *Disk) requestLocked(command uint16, offset uint64, length uint32, payload []byte) ([]byte, error) {
	if command == nbdCommandWrite && uint64(len(payload)) != uint64(length) {
		return nil, errors.New("qcow2 stream: NBD write payload length mismatch")
	}
	if command != nbdCommandDisconnect && d.nextHandle == math.MaxUint64 {
		return nil, errors.New("qcow2 stream: NBD handle exhausted")
	}
	handle := d.nextHandle
	d.nextHandle++
	var request [28]byte
	binary.BigEndian.PutUint32(request[0:4], nbdRequestMagic)
	binary.BigEndian.PutUint16(request[4:6], 0)
	binary.BigEndian.PutUint16(request[6:8], command)
	binary.BigEndian.PutUint64(request[8:16], handle)
	binary.BigEndian.PutUint64(request[16:24], offset)
	binary.BigEndian.PutUint32(request[24:28], length)
	if err := d.conn.SetDeadline(time.Now().Add(d.operationLimit)); err != nil {
		return nil, err
	}
	if err := writeFull(d.conn, request[:]); err != nil {
		return nil, fmt.Errorf("send NBD request: %w", err)
	}
	if command == nbdCommandWrite {
		if err := writeFull(d.conn, payload); err != nil {
			return nil, fmt.Errorf("send NBD write payload: %w", err)
		}
	}
	if command == nbdCommandDisconnect {
		return nil, nil
	}
	var reply [16]byte
	if _, err := io.ReadFull(d.conn, reply[:]); err != nil {
		return nil, fmt.Errorf("read NBD reply: %w", err)
	}
	if binary.BigEndian.Uint32(reply[0:4]) != nbdReplyMagic || binary.BigEndian.Uint64(reply[8:16]) != handle {
		return nil, errors.New("qcow2 stream: malformed NBD reply")
	}
	if code := binary.BigEndian.Uint32(reply[4:8]); code != 0 {
		return nil, fmt.Errorf("NBD command %d failed: %w", command, syscall.Errno(code))
	}
	if command != nbdCommandRead {
		return nil, nil
	}
	data := make([]byte, length)
	if _, err := io.ReadFull(d.conn, data); err != nil {
		return nil, fmt.Errorf("read NBD data: %w", err)
	}
	return data, nil
}

func writeFull(writer io.Writer, data []byte) error {
	for len(data) != 0 {
		written, err := writer.Write(data)
		if err != nil {
			return err
		}
		if written == 0 {
			return io.ErrShortWrite
		}
		data = data[written:]
	}
	return nil
}
