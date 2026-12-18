package stripenbd

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

func TestServerClosePreservesBackingWriteFailure(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	store, err := CreateShards([]Shard{{Path: filepath.Join(dir, "disk"), SizeBytes: 4096, MinFreeBytes: ^uint64(0)}}, 4096)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	socket := filepath.Join(dir, "nbd.sock")
	server, err := Start(socket, store)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.DialTimeout("unix", socket, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	greeting := make([]byte, 18)
	if _, err := io.ReadFull(conn, greeting); err != nil {
		t.Fatal(err)
	}
	if string(greeting[:8]) != "NBDMAGIC" || string(greeting[8:16]) != "IHAVEOPT" {
		t.Fatalf("NBD greeting = %q", greeting)
	}
	var clientFlags [4]byte
	binary.BigEndian.PutUint32(clientFlags[:], nbdClientFixedNewstyle|nbdClientNoZeroes)
	if _, err := conn.Write(clientFlags[:]); err != nil {
		t.Fatal(err)
	}
	var exportOption [16]byte
	copy(exportOption[:8], "IHAVEOPT")
	binary.BigEndian.PutUint32(exportOption[8:12], nbdOptionExportName)
	if _, err := conn.Write(exportOption[:]); err != nil {
		t.Fatal(err)
	}
	var exportInfo [10]byte
	if _, err := io.ReadFull(conn, exportInfo[:]); err != nil {
		t.Fatal(err)
	}
	var request [28]byte
	binary.BigEndian.PutUint32(request[:4], nbdRequestMagic)
	binary.BigEndian.PutUint16(request[6:8], nbdCommandWrite)
	binary.BigEndian.PutUint64(request[8:16], 1)
	binary.BigEndian.PutUint32(request[24:28], 512)
	if _, err := conn.Write(request[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write(make([]byte, 512)); err != nil {
		t.Fatal(err)
	}
	var reply [16]byte
	if _, err := io.ReadFull(conn, reply[:]); err != nil {
		t.Fatal(err)
	}
	if got := binary.BigEndian.Uint32(reply[4:8]); got == 0 {
		t.Fatal("NBD write unexpectedly succeeded despite the configured reserve")
	}
	if err := server.Close(); !errors.Is(err, ErrCapacityReserve) {
		t.Fatalf("server close error = %v, want the backing reserve error", err)
	}
}

func TestOutOfBoundsWriteReturnsCapacityDetails(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	store, err := CreateShards([]Shard{{Path: filepath.Join(dir, "disk"), SizeBytes: 4096}}, 4096)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	server := &Server{store: store}
	errno, err := server.execute(nbdCommandWrite, 0, 4096, 512, make([]byte, 512))
	if errno != uint32(syscall.EINVAL) || err == nil || !strings.Contains(err.Error(), "request range [4096,4608) exceeds 4096-byte export") {
		t.Fatalf("out-of-bounds write errno=%d err=%v", errno, err)
	}
}

func TestReadOnlyServerCompletesPipelinedReadsOutOfOrder(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	device := &parallelReadTestDevice{firstStarted: make(chan struct{}), firstRelease: make(chan struct{})}
	server, err := StartReadOnly(filepath.Join(dir, "parallel.sock"), device)
	if err != nil {
		t.Fatal(err)
	}
	serverClosed := false
	defer func() {
		if !serverClosed {
			_ = server.Close()
		}
	}()
	conn, err := net.DialTimeout("unix", filepath.Join(dir, "parallel.sock"), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	defer device.release()
	if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var greeting [18]byte
	if _, err := io.ReadFull(conn, greeting[:]); err != nil {
		t.Fatal(err)
	}
	var clientFlags [4]byte
	binary.BigEndian.PutUint32(clientFlags[:], nbdClientFixedNewstyle|nbdClientNoZeroes)
	if err := writeFull(conn, clientFlags[:]); err != nil {
		t.Fatal(err)
	}
	var exportOption [16]byte
	copy(exportOption[:8], "IHAVEOPT")
	binary.BigEndian.PutUint32(exportOption[8:12], nbdOptionExportName)
	if err := writeFull(conn, exportOption[:]); err != nil {
		t.Fatal(err)
	}
	var exportInfo [10]byte
	if _, err := io.ReadFull(conn, exportInfo[:]); err != nil {
		t.Fatal(err)
	}
	if flags := binary.BigEndian.Uint16(exportInfo[8:10]); flags&nbdServerReadOnly == 0 {
		t.Fatalf("export flags %#x do not advertise read-only", flags)
	}

	writeRequest := func(handle, offset uint64, command uint16, payload []byte) error {
		request := make([]byte, 28)
		binary.BigEndian.PutUint32(request[:4], nbdRequestMagic)
		binary.BigEndian.PutUint16(request[6:8], command)
		binary.BigEndian.PutUint64(request[8:16], handle)
		binary.BigEndian.PutUint64(request[16:24], offset)
		binary.BigEndian.PutUint32(request[24:28], 512)
		if err := writeFull(conn, request); err != nil {
			return err
		}
		if len(payload) != 0 {
			return writeFull(conn, payload)
		}
		return nil
	}
	if err := writeRequest(1, 0, nbdCommandRead, nil); err != nil {
		t.Fatal(err)
	}
	select {
	case <-device.firstStarted:
	case <-time.After(time.Second):
		t.Fatal("first read did not start")
	}
	if err := writeRequest(2, 512, nbdCommandRead, nil); err != nil {
		t.Fatal(err)
	}

	readReply := func(wantHandle uint64, wantErrno uint32, wantByte byte) {
		t.Helper()
		var reply [16]byte
		if _, err := io.ReadFull(conn, reply[:]); err != nil {
			t.Fatal(err)
		}
		if got := binary.BigEndian.Uint64(reply[8:16]); got != wantHandle {
			t.Fatalf("reply handle=%d, want %d", got, wantHandle)
		}
		if got := binary.BigEndian.Uint32(reply[4:8]); got != wantErrno {
			t.Fatalf("reply errno=%d, want %d", got, wantErrno)
		}
		if wantErrno == 0 {
			data := make([]byte, 512)
			if _, err := io.ReadFull(conn, data); err != nil {
				t.Fatal(err)
			}
			for index, value := range data {
				if value != wantByte {
					t.Fatalf("read payload byte %d=%#x, want %#x", index, value, wantByte)
				}
			}
		}
	}
	readReply(2, 0, 0x22)
	device.release()
	readReply(1, 0, 0x11)

	if err := writeRequest(3, 1024, nbdCommandWrite, make([]byte, 512)); err != nil {
		t.Fatal(err)
	}
	readReply(3, uint32(syscall.EROFS), 0)
	if err := server.Close(); !errors.Is(err, syscall.EROFS) {
		t.Fatalf("read-only write rejection = %v, want EROFS", err)
	}
	serverClosed = true
}

type parallelReadTestDevice struct {
	firstStarted chan struct{}
	firstRelease chan struct{}
	startedOnce  sync.Once
	releaseOnce  sync.Once
}

func (device *parallelReadTestDevice) Size() uint64 { return 4096 }

func (device *parallelReadTestDevice) ReadAt(buffer []byte, offset int64) (int, error) {
	value := byte(0x22)
	if offset == 0 {
		value = 0x11
		device.startedOnce.Do(func() { close(device.firstStarted) })
		<-device.firstRelease
	}
	for index := range buffer {
		buffer[index] = value
	}
	return len(buffer), nil
}

func (*parallelReadTestDevice) WriteAt([]byte, int64) (int, error) { return 0, nil }

func (*parallelReadTestDevice) TrimAt(uint64, uint64) error { return nil }

func (*parallelReadTestDevice) Sync() error { return nil }

func (device *parallelReadTestDevice) release() {
	device.releaseOnce.Do(func() { close(device.firstRelease) })
}
