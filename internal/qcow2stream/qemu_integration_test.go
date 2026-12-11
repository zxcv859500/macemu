//go:build linux

package qcow2stream

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestQEMUNBDCompressedStreamIntegration(t *testing.T) {
	qemuImg := os.Getenv("MACEMU_QEMU_IMG")
	qemuNBD := os.Getenv("MACEMU_QEMU_NBD")
	if qemuImg == "" || qemuNBD == "" {
		t.Skip("set MACEMU_QEMU_IMG and MACEMU_QEMU_NBD to run the pinned-QEMU integration")
	}
	directory := t.TempDir()
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	image := filepath.Join(directory, "stream.qcow2")
	exportSize := uint64((64 << 20) + 4096)
	if output, err := exec.Command(qemuImg, "create", "-f", "qcow2", "-o", "cluster_size=4096,compression_type=zstd", image, fmt.Sprint(exportSize)).CombinedOutput(); err != nil {
		t.Fatalf("create QCOW2: %v: %s", err, output)
	}
	socketPath := filepath.Join(directory, "nbd.sock")
	imageOptions := fmt.Sprintf("driver=compress,file.driver=qcow2,file.file.driver=file,file.file.filename=%s", image)
	server := exec.Command(qemuNBD, "--persistent", "--discard=unmap", "--socket", socketPath, "--shared=1", "--image-opts", imageOptions)
	server.Env = []string{"PATH=/usr/bin:/bin"}
	var stdout, stderr synchronizedBuffer
	server.Stdout = &stdout
	server.Stderr = &stderr
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	serverDone := make(chan error, 1)
	go func() { serverDone <- server.Wait() }()
	serverStopped := false
	t.Cleanup(func() {
		if !serverStopped {
			_ = server.Process.Kill()
			<-serverDone
		}
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var disk *Disk
	for {
		var err error
		disk, err = Dial(ctx, Config{SocketPath: socketPath, ExportSize: exportSize, ClusterSize: 4 << 10, CachedClusters: 4})
		if err == nil {
			break
		}
		select {
		case processErr := <-serverDone:
			serverStopped = true
			t.Fatalf("qemu-nbd exited before accepting clients: %v; stdout=%s stderr=%s", processErr, stdout.String(), stderr.String())
		case <-ctx.Done():
			t.Fatalf("connect to qemu-nbd: %v; stdout=%s stderr=%s", err, stdout.String(), stderr.String())
		case <-time.After(10 * time.Millisecond):
		}
	}

	first := bytes.Repeat([]byte{'A'}, 4096)
	second := bytes.Repeat([]byte{'B'}, 4096)
	if _, err := disk.WriteAt(first, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := disk.WriteAt(second, 4096); err != nil {
		t.Fatal(err)
	}
	if err := disk.Sync(); err != nil {
		t.Fatal(err)
	}
	if _, err := disk.WriteAt(bytes.Repeat([]byte{'C'}, 4096), 0); err != nil {
		t.Fatal(err)
	}
	if err := disk.Sync(); err != nil {
		t.Fatal(err)
	}
	pattern := bytes.Repeat([]byte{'Z'}, 16<<20)
	if n, err := disk.WriteAt(pattern, 0); err != nil || n != len(pattern) {
		t.Fatalf("write streamed pattern: n=%d err=%v", n, err)
	}
	if err := disk.Sync(); err != nil {
		t.Fatal(err)
	}
	readback := make([]byte, len(pattern))
	if n, err := disk.ReadAt(readback, 0); err != nil || n != len(pattern) {
		t.Fatalf("read streamed pattern: n=%d err=%v", n, err)
	}
	if !bytes.Equal(readback, pattern) {
		t.Fatal("compressed NBD readback differs from source")
	}
	tail := bytes.Repeat([]byte{'T'}, 1024)
	if n, err := disk.WriteAt(tail, int64(exportSize-2048)); err != nil || n != len(tail) {
		t.Fatalf("write partial final cluster: n=%d err=%v", n, err)
	}
	if err := disk.Sync(); err != nil {
		t.Fatal(err)
	}
	tailReadback := make([]byte, 4096)
	if n, err := disk.ReadAt(tailReadback, int64(exportSize-4096)); err != nil || n != len(tailReadback) {
		t.Fatalf("read partial final cluster: n=%d err=%v", n, err)
	}
	if !bytes.Equal(tailReadback[:2048], make([]byte, 2048)) || !bytes.Equal(tailReadback[2048:3072], tail) || !bytes.Equal(tailReadback[3072:], make([]byte, 1024)) {
		t.Fatal("partial final-cluster update did not preserve surrounding bytes")
	}
	if err := disk.Close(); err != nil {
		t.Fatal(err)
	}
	if err := server.Process.Signal(os.Interrupt); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-serverDone:
		serverStopped = true
		if err != nil && !strings.Contains(err.Error(), "signal: interrupt") {
			t.Fatalf("stop qemu-nbd: %v; stderr=%s", err, stderr.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("qemu-nbd did not stop after SIGINT")
	}

	checkOutput, err := exec.Command(qemuImg, "check", "--output=json", image).Output()
	if err != nil {
		t.Fatalf("qemu-img check: %v: %s", err, checkOutput)
	}
	var check struct {
		CompressedClusters uint64 `json:"compressed-clusters"`
		CheckErrors        uint64 `json:"check-errors"`
	}
	if err := json.Unmarshal(checkOutput, &check); err != nil {
		t.Fatalf("decode qemu-img check: %v: %s", err, checkOutput)
	}
	if check.CheckErrors != 0 || check.CompressedClusters == 0 {
		t.Fatalf("unexpected QCOW2 check result: %+v", check)
	}
	info, err := os.Stat(image)
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() >= 1<<20 {
		t.Fatalf("16 MiB repetitive stream unexpectedly occupies %d logical bytes", info.Size())
	}
}

type synchronizedBuffer struct {
	mu     sync.Mutex
	buffer bytes.Buffer
}

func (b *synchronizedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buffer.Write(p)
}

func (b *synchronizedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buffer.String()
}
