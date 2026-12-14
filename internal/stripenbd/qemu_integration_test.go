package stripenbd

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/zxcv859500/macemu/internal/qcow2stream"
)

func TestQEMUCompressedQCOW2OnStripedNBDBacking(t *testing.T) {
	qemuImg := os.Getenv("MACEMU_QEMU_IMG")
	qemuNBD := os.Getenv("MACEMU_QEMU_NBD")
	if qemuImg == "" || qemuNBD == "" {
		t.Skip("set MACEMU_QEMU_IMG and MACEMU_QEMU_NBD to run the QEMU storage integration")
	}
	for _, path := range []string{qemuImg, qemuNBD} {
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("QEMU tool %q: %v", path, err)
		}
	}

	root := t.TempDir()
	shardDirs := makeQEMUShardDirs(t, root)
	paths := []string{filepath.Join(shardDirs[0], "root.0"), filepath.Join(shardDirs[1], "root.1")}
	const backingSize = uint64(16 << 20)
	const guestDiskSize = uint64(4 << 20)
	const backingStripe = uint64(64 << 10)
	store, err := Create(paths, backingSize, backingStripe)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })

	seedPath := filepath.Join(root, "seed.qcow2")
	output, err := exec.Command(qemuImg, "create", "-f", "qcow2", "-o", "cluster_size=4096,compression_type=zstd", seedPath, fmt.Sprint(guestDiskSize)).CombinedOutput()
	if err != nil {
		t.Fatalf("qemu-img create: %v: %s", err, output)
	}
	seed, err := os.ReadFile(seedPath)
	if err != nil {
		t.Fatal(err)
	}
	seed = append(seed, make([]byte, (512-len(seed)%512)%512)...)
	if _, err := store.WriteAt(seed, 0); err != nil {
		t.Fatalf("seed QCOW2 container on striped backing: %v", err)
	}
	beforeShardHashes := make([][32]byte, len(paths))
	for i, path := range paths {
		beforeShardHashes[i] = hashFile(t, path)
	}

	backingSocket := filepath.Join(root, "stripe.sock")
	stripeServer, err := Start(backingSocket, store)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = stripeServer.Close() })

	outputSocket := filepath.Join(root, "qcow2.sock")
	serverLogPath := filepath.Join(root, "qemu-nbd.log")
	serverLog, err := os.Create(serverLogPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = serverLog.Close() })
	graph := "driver=compress,file.driver=qcow2,file.file.driver=nbd,file.file.server.type=unix,file.file.server.path=" + backingSocket
	server := exec.Command(qemuNBD, "--persistent", "--discard=unmap", "--socket", outputSocket, "--shared=1", "--image-opts", graph)
	server.Stdout = io.Discard
	server.Stderr = serverLog
	if err := server.Start(); err != nil {
		t.Fatalf("start QEMU compressed NBD graph: %v", err)
	}
	serverDone := make(chan error, 1)
	go func() { serverDone <- server.Wait() }()
	serverStopped := false
	t.Cleanup(func() {
		if server.Process != nil && !serverStopped {
			_ = server.Process.Signal(syscall.SIGINT)
			select {
			case <-serverDone:
			case <-time.After(5 * time.Second):
				_ = server.Process.Kill()
				<-serverDone
			}
		}
	})
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := os.Lstat(outputSocket); err == nil {
			break
		}
		select {
		case processErr := <-serverDone:
			serverStopped = true
			log, _ := os.ReadFile(serverLogPath)
			t.Fatalf("QEMU NBD graph exited before creating a socket: %v: %s", processErr, log)
		default:
		}
		if time.Now().After(deadline) {
			_ = server.Process.Signal(syscall.SIGINT)
			<-serverDone
			serverStopped = true
			log, _ := os.ReadFile(serverLogPath)
			t.Fatalf("QEMU NBD graph did not create its socket: %s", log)
		}
		time.Sleep(10 * time.Millisecond)
	}

	var disk *qcow2stream.Disk
	dialDeadline := time.Now().Add(5 * time.Second)
	for disk == nil {
		disk, err = qcow2stream.Dial(context.Background(), qcow2stream.Config{
			SocketPath: outputSocket, ExportSize: guestDiskSize, ClusterSize: 4096,
			CachedClusters: 64, OperationTimeout: 250 * time.Millisecond,
		})
		if err == nil {
			break
		}
		select {
		case processErr := <-serverDone:
			serverStopped = true
			log, _ := os.ReadFile(serverLogPath)
			t.Fatalf("connect to compressed QEMU export: %v; server exited: %v; log: %s; striped server: %v", err, processErr, log, stripeServer.Err())
		default:
		}
		if time.Now().After(dialDeadline) {
			_ = server.Process.Signal(syscall.SIGINT)
			<-serverDone
			serverStopped = true
			log, _ := os.ReadFile(serverLogPath)
			t.Fatalf("connect to compressed QEMU export: %v; log: %s; striped server: %v", err, log, stripeServer.Err())
		}
		time.Sleep(10 * time.Millisecond)
	}
	pattern := make([]byte, 512<<10)
	if _, err := rand.Read(pattern); err != nil {
		t.Fatal(err)
	}
	if n, err := disk.WriteAt(pattern, 0); err != nil || n != len(pattern) {
		t.Fatalf("write compressed QCOW2: %d, %v", n, err)
	}
	if err := disk.Sync(); err != nil {
		t.Fatalf("flush compressed QCOW2: %v", err)
	}
	readback := make([]byte, len(pattern))
	if n, err := disk.ReadAt(readback, 0); err != nil || n != len(readback) {
		t.Fatalf("read compressed QCOW2: %d, %v", n, err)
	}
	if !bytes.Equal(readback, pattern) {
		t.Fatal("compressed QCOW2 readback differs from written bytes")
	}
	if err := disk.Close(); err != nil {
		t.Fatal(err)
	}

	if err := server.Process.Signal(syscall.SIGINT); err != nil {
		t.Fatalf("stop QEMU NBD graph: %v", err)
	}
	select {
	case err := <-serverDone:
		serverStopped = true
		if err != nil && !strings.Contains(err.Error(), "interrupt") {
			log, _ := os.ReadFile(serverLogPath)
			t.Fatalf("QEMU NBD graph stop: %v: %s", err, log)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("QEMU NBD graph did not stop")
	}
	serverStopped = true
	if err := stripeServer.Close(); err != nil {
		t.Fatal(err)
	}
	if err := store.Sync(); err != nil {
		t.Fatal(err)
	}
	for i, path := range paths {
		if after := hashFile(t, path); after == beforeShardHashes[i] {
			t.Fatalf("QEMU writes did not change striped shard %d", i)
		}
	}

	containerPath := filepath.Join(root, "assembled-container.qcow2")
	container, err := os.OpenFile(containerPath, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := container.Truncate(int64(backingSize)); err != nil {
		t.Fatal(err)
	}
	copyBuffer := make([]byte, 256<<10)
	if _, err := io.CopyBuffer(container, io.NewSectionReader(store, 0, int64(backingSize)), copyBuffer); err != nil {
		t.Fatal(err)
	}
	if err := container.Close(); err != nil {
		t.Fatal(err)
	}
	check, err := exec.Command(qemuImg, "check", "-f", "qcow2", containerPath).CombinedOutput()
	if err != nil {
		t.Fatalf("qemu-img check on striped output: %v: %s", err, check)
	}
	if !bytes.Contains(check, []byte("No errors were found")) {
		t.Fatalf("qemu-img check output was unexpected: %s", check)
	}
}

func hashFile(t *testing.T, path string) [32]byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return sha256.Sum256(data)
}

func makeQEMUShardDirs(t *testing.T, workDir string) []string {
	t.Helper()
	configured := os.Getenv("MACEMU_STRIPE_TEST_ROOTS")
	if configured == "" {
		shardDirs := []string{filepath.Join(workDir, "shard-a"), filepath.Join(workDir, "shard-b")}
		for _, dir := range shardDirs {
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		return shardDirs
	}
	roots := filepath.SplitList(configured)
	if len(roots) != 2 {
		t.Fatalf("MACEMU_STRIPE_TEST_ROOTS must name exactly two directories, got %q", configured)
	}
	shardDirs := make([]string, 0, len(roots))
	devices := make([]uint64, 0, len(roots))
	for _, root := range roots {
		dir, err := os.MkdirTemp(root, "macemu-stripe-qemu-")
		if err != nil {
			t.Fatalf("create private shard directory under %s: %v", root, err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(dir) })
		info, err := os.Stat(dir)
		if err != nil {
			t.Fatal(err)
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			t.Fatalf("filesystem identity is unavailable for %s", dir)
		}
		shardDirs = append(shardDirs, dir)
		devices = append(devices, uint64(stat.Dev))
	}
	if devices[0] == devices[1] {
		t.Fatalf("configured shard roots are on the same filesystem: %v", roots)
	}
	return shardDirs
}
