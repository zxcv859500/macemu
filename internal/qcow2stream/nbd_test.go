package qcow2stream

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

const testClusterSize = 64 << 10

func TestDiskCoalescesPartialWritesAndReplacesCompressedClusters(t *testing.T) {
	server := startFakeNBD(t, 2*testClusterSize, testClusterSize)
	disk := dialFakeNBD(t, server, 2*testClusterSize, testClusterSize, 2)
	first := bytes.Repeat([]byte{'A'}, 4096)
	second := bytes.Repeat([]byte{'B'}, 4096)
	if n, err := disk.WriteAt(first, 0); err != nil || n != len(first) {
		t.Fatalf("first partial write: n=%d err=%v", n, err)
	}
	if n, err := disk.WriteAt(second, 4096); err != nil || n != len(second) {
		t.Fatalf("second partial write: n=%d err=%v", n, err)
	}
	if err := disk.Sync(); err != nil {
		t.Fatal(err)
	}
	observed := make([]byte, 8192)
	if n, err := disk.ReadAt(observed, 0); err != nil || n != len(observed) {
		t.Fatalf("read buffered cluster: n=%d err=%v", n, err)
	}
	if !bytes.Equal(observed[:4096], first) || !bytes.Equal(observed[4096:], second) {
		t.Fatal("partial writes were not merged into the full cluster")
	}
	third := bytes.Repeat([]byte{'C'}, 4096)
	if n, err := disk.WriteAt(third, 0); err != nil || n != len(third) {
		t.Fatalf("replace compressed cluster: n=%d err=%v", n, err)
	}
	if err := disk.Sync(); err != nil {
		t.Fatal(err)
	}
	if n, err := disk.ReadAt(observed, 0); err != nil || n != len(observed) {
		t.Fatalf("read replaced cluster: n=%d err=%v", n, err)
	}
	if !bytes.Equal(observed[:4096], third) || !bytes.Equal(observed[4096:], second) {
		t.Fatal("read/trim/rewrite did not preserve cluster contents")
	}
	if err := disk.Close(); err != nil {
		t.Fatal(err)
	}
	stats := server.wait(t)
	if stats.writes != 2 || stats.trims != 2 || stats.flushes != 3 {
		t.Fatalf("NBD operations=%+v; want two whole-cluster replacements and three flushes", stats)
	}
}

func TestDiskCacheIsBoundedAndEvictsDirtyClusters(t *testing.T) {
	server := startFakeNBD(t, 3*testClusterSize, testClusterSize)
	disk := dialFakeNBD(t, server, 3*testClusterSize, testClusterSize, 1)
	first := bytes.Repeat([]byte{'1'}, testClusterSize)
	second := bytes.Repeat([]byte{'2'}, testClusterSize)
	if _, err := disk.WriteAt(first, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := disk.WriteAt(second, testClusterSize); err != nil {
		t.Fatal(err)
	}
	if len(disk.cache) != 1 {
		t.Fatalf("cache contains %d clusters, want 1", len(disk.cache))
	}
	if err := disk.Sync(); err != nil {
		t.Fatal(err)
	}
	observed := make([]byte, testClusterSize)
	if n, err := disk.ReadAt(observed, 0); err != nil || n != len(observed) {
		t.Fatalf("read evicted cluster: n=%d err=%v", n, err)
	}
	if !bytes.Equal(observed, first) {
		t.Fatal("evicted dirty cluster was not written")
	}
	if err := disk.Close(); err != nil {
		t.Fatal(err)
	}
	stats := server.wait(t)
	if stats.writes != 2 || stats.trims != 2 {
		t.Fatalf("NBD operations=%+v; want two writes and trims", stats)
	}
}

func TestDialRejectsCacheLargerThanBudget(t *testing.T) {
	_, err := Dial(context.Background(), Config{
		SocketPath:     filepath.Join(t.TempDir(), "unused.sock"),
		ExportSize:     2 << 20,
		ClusterSize:    2 << 20,
		CachedClusters: 33,
	})
	if !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("oversized cache config error=%v, want ErrInvalidConfig", err)
	}
}

func TestDialRejectsTooManyCachedClusters(t *testing.T) {
	_, err := Dial(context.Background(), Config{
		SocketPath:     filepath.Join(t.TempDir(), "unused.sock"),
		ExportSize:     512,
		ClusterSize:    512,
		CachedClusters: maxCachedClusters + 1,
	})
	if !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("oversized cache entry config error=%v, want ErrInvalidConfig", err)
	}
}

func TestDialRejectsUnalignedExportSize(t *testing.T) {
	_, err := Dial(context.Background(), Config{
		SocketPath:     filepath.Join(t.TempDir(), "unused.sock"),
		ExportSize:     testClusterSize + 1,
		ClusterSize:    testClusterSize,
		CachedClusters: 1,
	})
	if !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("unaligned export config error=%v, want ErrInvalidConfig", err)
	}
}

func TestDiskBoundsAndShortReadBehavior(t *testing.T) {
	server := startFakeNBD(t, testClusterSize, testClusterSize)
	disk := dialFakeNBD(t, server, testClusterSize, testClusterSize, 1)
	if n, err := disk.WriteAt([]byte{1}, int64(testClusterSize)); n != 0 || !errors.Is(err, ErrOutOfBounds) {
		t.Fatalf("write at end: n=%d err=%v", n, err)
	}
	short := make([]byte, 3)
	if n, err := disk.ReadAt(short, int64(testClusterSize-1)); n != 1 || !errors.Is(err, io.EOF) {
		t.Fatalf("short read: n=%d err=%v", n, err)
	}
	if err := disk.Close(); err != nil {
		t.Fatal(err)
	}
	server.wait(t)
}

type fakeNBD struct {
	listener net.Listener
	done     chan fakeNBDResult
}

type fakeNBDResult struct {
	writes  int
	trims   int
	flushes int
	err     error
}

func startFakeNBD(t *testing.T, size, clusterSize uint64) *fakeNBD {
	t.Helper()
	socketPath := filepath.Join(t.TempDir(), "nbd.sock")
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatal(err)
	}
	server := &fakeNBD{listener: listener, done: make(chan fakeNBDResult, 1)}
	go func() { server.done <- serveFakeNBD(listener, size, clusterSize) }()
	t.Cleanup(func() { _ = listener.Close() })
	return server
}

func dialFakeNBD(t *testing.T, server *fakeNBD, size uint64, clusterSize uint32, cache int) *Disk {
	t.Helper()
	socketPath := server.listener.Addr().String()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	disk, err := Dial(ctx, Config{SocketPath: socketPath, ExportSize: size, ClusterSize: clusterSize, CachedClusters: cache})
	if err != nil {
		t.Fatal(err)
	}
	return disk
}

func (s *fakeNBD) wait(t *testing.T) fakeNBDResult {
	t.Helper()
	select {
	case result := <-s.done:
		if result.err != nil {
			t.Fatal(result.err)
		}
		return result
	case <-time.After(2 * time.Second):
		t.Fatal("NBD server did not finish")
		return fakeNBDResult{}
	}
}

func serveFakeNBD(listener net.Listener, size, clusterSize uint64) fakeNBDResult {
	conn, err := listener.Accept()
	if err != nil {
		return fakeNBDResult{err: err}
	}
	defer conn.Close()
	var greeting [18]byte
	copy(greeting[:8], "NBDMAGIC")
	copy(greeting[8:16], "IHAVEOPT")
	binary.BigEndian.PutUint16(greeting[16:18], nbdHandshakeFixedNewstyle|nbdHandshakeNoZeroes)
	if err := writeFull(conn, greeting[:]); err != nil {
		return fakeNBDResult{err: err}
	}
	var clientFlags [4]byte
	if _, err := io.ReadFull(conn, clientFlags[:]); err != nil {
		return fakeNBDResult{err: err}
	}
	var option [16]byte
	if _, err := io.ReadFull(conn, option[:]); err != nil {
		return fakeNBDResult{err: err}
	}
	if string(option[:8]) != "IHAVEOPT" || binary.BigEndian.Uint32(option[8:12]) != nbdOptionExportName || binary.BigEndian.Uint32(option[12:16]) != 0 {
		return fakeNBDResult{err: errors.New("fake NBD: unexpected export negotiation")}
	}
	var exportInfo [10]byte
	binary.BigEndian.PutUint64(exportInfo[:8], size)
	binary.BigEndian.PutUint16(exportInfo[8:10], nbdServerFlush|nbdServerTrim)
	if err := writeFull(conn, exportInfo[:]); err != nil {
		return fakeNBDResult{err: err}
	}

	data := make([]byte, size)
	allocated := make(map[uint64]bool)
	trimmed := make(map[uint64]bool)
	stats := fakeNBDResult{}
	for {
		var request [28]byte
		if _, err := io.ReadFull(conn, request[:]); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
				return stats
			}
			stats.err = err
			return stats
		}
		if binary.BigEndian.Uint32(request[:4]) != nbdRequestMagic {
			stats.err = errors.New("fake NBD: invalid request magic")
			return stats
		}
		command := binary.BigEndian.Uint16(request[6:8])
		handle := binary.BigEndian.Uint64(request[8:16])
		offset := binary.BigEndian.Uint64(request[16:24])
		length := binary.BigEndian.Uint32(request[24:28])
		if command == nbdCommandDisconnect {
			return stats
		}
		var payload []byte
		if command == nbdCommandWrite {
			payload = make([]byte, length)
			if _, err := io.ReadFull(conn, payload); err != nil {
				stats.err = err
				return stats
			}
		}
		var code uint32
		cluster := offset / clusterSize
		if offset > size || uint64(length) > size-offset {
			code = uint32(syscall.EINVAL)
		} else {
			switch command {
			case nbdCommandRead:
				payload = append([]byte(nil), data[offset:offset+uint64(length)]...)
			case nbdCommandWrite:
				if offset%clusterSize != 0 || uint64(length) != clusterSize {
					code = uint32(syscall.EINVAL)
				} else if allocated[cluster] && !trimmed[cluster] {
					code = uint32(syscall.EIO)
				} else {
					copy(data[offset:offset+uint64(length)], payload)
					allocated[cluster] = true
					trimmed[cluster] = false
					stats.writes++
				}
			case nbdCommandTrim:
				if offset%clusterSize != 0 || uint64(length) != clusterSize {
					code = uint32(syscall.EINVAL)
				} else {
					clear(data[offset : offset+clusterSize])
					allocated[cluster] = false
					trimmed[cluster] = true
					stats.trims++
				}
			case nbdCommandFlush:
				stats.flushes++
			default:
				code = uint32(syscall.EINVAL)
			}
		}
		var reply [16]byte
		binary.BigEndian.PutUint32(reply[:4], nbdReplyMagic)
		binary.BigEndian.PutUint32(reply[4:8], code)
		binary.BigEndian.PutUint64(reply[8:16], handle)
		if err := writeFull(conn, reply[:]); err != nil {
			stats.err = err
			return stats
		}
		if command == nbdCommandRead && code == 0 {
			if err := writeFull(conn, payload); err != nil {
				stats.err = err
				return stats
			}
		}
	}
}

var _ interface {
	io.ReaderAt
	io.WriterAt
	Sync() error
	Close() error
} = (*Disk)(nil)
