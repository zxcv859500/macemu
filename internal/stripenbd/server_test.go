package stripenbd

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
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
