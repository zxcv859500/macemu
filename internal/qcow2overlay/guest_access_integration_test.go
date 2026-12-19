package qcow2overlay

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/zxcv859500/macemu/internal/stripenbd"
)

func TestDecodedQCOW2NBDProxyProfilesGuestLBAs(t *testing.T) {
	qemuImg := os.Getenv("MACEMU_QEMU_IMG")
	qemuIO := os.Getenv("MACEMU_QEMU_IO")
	libraryPath := os.Getenv("MACEMU_QEMU_LIBRARY_PATH")
	if qemuImg == "" || qemuIO == "" {
		t.Skip("set MACEMU_QEMU_IMG and MACEMU_QEMU_IO to run the decoded-NBD integration")
	}
	for _, path := range []string{qemuImg, qemuIO, filepath.Join(filepath.Dir(qemuImg), "qemu-nbd")} {
		if info, err := os.Stat(path); err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
			t.Fatalf("QEMU tool %q is unavailable: %v", path, err)
		}
	}

	root := t.TempDir()
	shardDir := filepath.Join(root, "shard")
	if err := os.Mkdir(shardDir, 0o700); err != nil {
		t.Fatal(err)
	}
	store, err := stripenbd.CreateShards([]stripenbd.Shard{{Path: filepath.Join(shardDir, "base.qcow2"), SizeBytes: 16 << 20}}, 64<<10)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	rawSocketDir, err := stripenbd.CreatePrivateSocketDir()
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(rawSocketDir)
	rawSocket := filepath.Join(rawSocketDir, "b.sock")
	server, err := stripenbd.Start(rawSocket, store)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	rawURI, err := stripenbd.UnixSocketURI(rawSocket)
	if err != nil {
		t.Fatal(err)
	}
	const diskBytes = int64(4 << 20)
	if _, err := runQEMUImg(context.Background(), qemuImg, root, libraryPath,
		"create", "-f", "qcow2", "-o", "cluster_size=4096,compression_type=zstd", rawURI, fmt.Sprint(diskBytes)); err != nil {
		t.Fatal(err)
	}
	if output, err := exec.Command(qemuIO, "-f", "qcow2", "-c", "write -P 0x5a 8192 4096", rawURI).CombinedOutput(); err != nil {
		t.Fatalf("write QCOW2 guest block: %v: %s", err, output)
	}
	profilePath := filepath.Join(root, "root-guest.access.json")
	endpoint, err := startGuestAccessEndpoint(qemuImg, root, libraryPath, rawSocket, diskBytes, profilePath)
	if err != nil {
		t.Fatal(err)
	}
	guestURI := endpoint.uri
	if output, err := exec.Command(qemuIO, "-r", "-f", "raw", "-c", "read -P 0x5a 8192 4096", guestURI).CombinedOutput(); err != nil {
		_ = endpoint.close()
		t.Fatalf("read decoded guest LBA through profile proxy: %v: %s", err, output)
	}
	if err := endpoint.close(); err != nil {
		t.Fatalf("close decoded guest endpoint: %v", err)
	}
	data, err := os.ReadFile(profilePath)
	if err != nil {
		t.Fatal(err)
	}
	var profile stripenbd.AccessProfileSnapshot
	if err := json.Unmarshal(data, &profile); err != nil {
		t.Fatal(err)
	}
	if profile.AddressSpace != "guest_disk_bytes" || profile.ReadBytes < 4096 ||
		!accessProfileHas(profile.ReadBlocks4K, 2) || accessProfileHas(profile.ReadBlocks4K, 3) {
		t.Fatalf("guest profile did not record the QCOW2 guest offsets: %+v", profile)
	}
}

func TestRawNBDProxyProfilesGuestLBAs(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	shardDir := filepath.Join(root, "shard")
	if err := os.Mkdir(shardDir, 0o700); err != nil {
		t.Fatal(err)
	}
	const diskBytes = 4 << 20
	store, err := stripenbd.CreateShards([]stripenbd.Shard{{Path: filepath.Join(shardDir, "base.raw"), SizeBytes: diskBytes}}, 64<<10)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	const offset = int64(8193)
	want := make([]byte, 4096)
	for index := range want {
		want[index] = byte(index*17 + 3)
	}
	if n, err := store.WriteAt(want, offset); err != nil || n != len(want) {
		t.Fatalf("write raw guest bytes: n=%d err=%v", n, err)
	}

	socketDir, err := stripenbd.CreatePrivateSocketDir()
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(socketDir)
	rawSocket := filepath.Join(socketDir, "b.sock")
	server, err := stripenbd.StartReadOnly(rawSocket, store)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	profilePath := filepath.Join(root, "root-guest.access.json")
	endpoint, err := startRawGuestAccessEndpoint(root, rawSocket, diskBytes, profilePath)
	if err != nil {
		t.Fatal(err)
	}
	readback := make([]byte, len(want))
	if n, err := endpoint.proxy.ReadAt(readback, offset); err != nil || n != len(readback) {
		_ = endpoint.close()
		t.Fatalf("read raw guest bytes through profiler: n=%d err=%v", n, err)
	}
	if string(readback) != string(want) {
		_ = endpoint.close()
		t.Fatal("raw guest profiler returned different bytes")
	}
	if err := endpoint.close(); err != nil {
		t.Fatalf("close raw guest profiler: %v", err)
	}
	data, err := os.ReadFile(profilePath)
	if err != nil {
		t.Fatal(err)
	}
	var profile stripenbd.AccessProfileSnapshot
	if err := json.Unmarshal(data, &profile); err != nil {
		t.Fatal(err)
	}
	if profile.AddressSpace != "guest_disk_bytes" || profile.ReadBytes != uint64(len(readback)) ||
		!accessProfileHas(profile.ReadBlocks4K, 2) || !accessProfileHas(profile.ReadBlocks4K, 3) {
		t.Fatalf("raw guest profile did not record guest LBAs: %+v", profile)
	}
}

func accessProfileHas(bitmap []byte, block uint64) bool {
	return block/8 < uint64(len(bitmap)) && bitmap[block/8]&(1<<(block%8)) != 0
}
