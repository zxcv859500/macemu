package stripenbd

import (
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
)

func TestNBDProxyRecordsDecodedGuestOffsets(t *testing.T) {
	root := t.TempDir()
	socketPath := filepath.Join(root, "upstream.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: socketPath, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	const diskSize = uint64(1 << 20)
	want := make([]byte, diskSize)
	for index := range want {
		want[index] = byte(index*31 + 7)
	}
	serverDone := make(chan error, 1)
	go func() {
		conn, err := listener.AcceptUnix()
		if err != nil {
			serverDone <- err
			return
		}
		defer conn.Close()
		var greeting [18]byte
		copy(greeting[:8], "NBDMAGIC")
		copy(greeting[8:16], "IHAVEOPT")
		binary.BigEndian.PutUint16(greeting[16:18], nbdHandshakeFixedNewstyle|nbdHandshakeNoZeroes)
		if _, err := conn.Write(greeting[:]); err != nil {
			serverDone <- err
			return
		}
		var clientFlags [4]byte
		if _, err := io.ReadFull(conn, clientFlags[:]); err != nil {
			serverDone <- err
			return
		}
		var option [16]byte
		if _, err := io.ReadFull(conn, option[:]); err != nil {
			serverDone <- err
			return
		}
		if binary.BigEndian.Uint32(option[8:12]) != nbdProxyOptionExportName || binary.BigEndian.Uint32(option[12:16]) != 0 {
			serverDone <- io.ErrUnexpectedEOF
			return
		}
		var export [10]byte
		binary.BigEndian.PutUint64(export[:8], diskSize)
		binary.BigEndian.PutUint16(export[8:10], nbdProxyServerReadOnly)
		if _, err := conn.Write(export[:]); err != nil {
			serverDone <- err
			return
		}
		var request [28]byte
		for {
			if _, err := io.ReadFull(conn, request[:]); err != nil {
				serverDone <- err
				return
			}
			command := binary.BigEndian.Uint16(request[6:8])
			if command == nbdProxyCommandDisconnect {
				serverDone <- nil
				return
			}
			offset := binary.BigEndian.Uint64(request[16:24])
			length := binary.BigEndian.Uint32(request[24:28])
			if binary.BigEndian.Uint32(request[:4]) != nbdProxyRequestMagic || command != nbdProxyCommandRead ||
				offset > diskSize || uint64(length) > diskSize-offset {
				serverDone <- io.ErrUnexpectedEOF
				return
			}
			var reply [16]byte
			binary.BigEndian.PutUint32(reply[:4], nbdProxyReplyMagic)
			binary.BigEndian.PutUint64(reply[8:16], binary.BigEndian.Uint64(request[8:16]))
			if _, err := conn.Write(reply[:]); err != nil {
				serverDone <- err
				return
			}
			if _, err := conn.Write(want[offset : offset+uint64(length)]); err != nil {
				serverDone <- err
				return
			}
		}
	}()

	proxy, err := ConnectNBDProxy(socketPath)
	if err != nil {
		t.Fatal(err)
	}
	if proxy.Size() != diskSize || !proxy.ReadOnly() {
		t.Fatalf("proxy size=%d readonly=%t", proxy.Size(), proxy.ReadOnly())
	}
	profilePath := filepath.Join(root, "guest-access.json")
	if err := proxy.EnableAccessProfile(profilePath); err != nil {
		t.Fatal(err)
	}
	const offset = int64(8193)
	got := make([]byte, 4096)
	if n, err := proxy.ReadAt(got, offset); err != nil || n != len(got) {
		t.Fatalf("ReadAt = %d, %v", n, err)
	}
	if string(got) != string(want[offset:offset+int64(len(got))]) {
		t.Fatal("proxy returned different guest bytes")
	}
	if n, err := proxy.WriteAt([]byte{1}, 0); err == nil || n != 0 {
		t.Fatalf("read-only WriteAt = %d, %v", n, err)
	}
	if err := proxy.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-serverDone; err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(profilePath)
	if err != nil {
		t.Fatal(err)
	}
	var profile AccessProfileSnapshot
	if err := json.Unmarshal(data, &profile); err != nil {
		t.Fatal(err)
	}
	if profile.SchemaVersion != accessProfileSchemaVersion || profile.AddressSpace != "guest_disk_bytes" ||
		profile.ReadRequests != 1 || profile.ReadBytes != uint64(len(got)) ||
		!accessProfileHasBlock(profile.ReadBlocks4K, 2) || !accessProfileHasBlock(profile.ReadBlocks4K, 3) {
		t.Fatalf("guest access profile does not identify the forwarded LBA range: %+v", profile)
	}
}
