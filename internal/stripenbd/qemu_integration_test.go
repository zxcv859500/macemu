package stripenbd

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"io"
	"net/url"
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
	qemuIO := os.Getenv("MACEMU_QEMU_IO")
	if qemuImg == "" || qemuNBD == "" || qemuIO == "" {
		t.Skip("set MACEMU_QEMU_IMG, MACEMU_QEMU_NBD, and MACEMU_QEMU_IO to run the QEMU storage integration")
	}
	for _, path := range []string{qemuImg, qemuNBD, qemuIO} {
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("QEMU tool %q: %v", path, err)
		}
	}

	root := t.TempDir()
	shardDirs := makeQEMUShardDirs(t, root)
	paths := []string{filepath.Join(shardDirs[0], "root.0"), filepath.Join(shardDirs[1], "root.1")}
	const backingSize = uint64(16 << 20)
	const smallerShardSize = uint64(15 << 20)
	const guestDiskSize = uint64(4 << 20)
	const backingStripe = uint64(64 << 10)
	store, err := CreateShards([]Shard{
		{Path: paths[0], SizeBytes: backingSize},
		{Path: paths[1], SizeBytes: smallerShardSize},
	}, backingStripe)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	backingSocket := filepath.Join(root, "stripe.sock")
	stripeServer, err := Start(backingSocket, store)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = stripeServer.Close() })
	stripeURI := "nbd+unix:///?socket=" + url.QueryEscape(backingSocket)
	output, err := exec.Command(qemuImg, "create", "-f", "qcow2", "-o", "cluster_size=4096,compression_type=zstd", stripeURI, fmt.Sprint(guestDiskSize)).CombinedOutput()
	if err != nil {
		t.Fatalf("qemu-img create QCOW2 directly on striped NBD: %v: %s", err, output)
	}
	info, err := exec.Command(qemuImg, "info", "--output=json", "-f", "qcow2", stripeURI).CombinedOutput()
	if err != nil {
		t.Fatalf("qemu-img info on striped QCOW2 output: %v: %s", err, info)
	}
	if !bytes.Contains(info, []byte(`"virtual-size": 4194304`)) {
		t.Fatalf("qemu-img info returned unexpected striped output: %s", info)
	}
	initialCheck, err := exec.Command(qemuImg, "check", "-f", "qcow2", stripeURI).CombinedOutput()
	if err != nil || !bytes.Contains(initialCheck, []byte("No errors were found")) {
		t.Fatalf("qemu-img check on directly created striped QCOW2: %v: %s", err, initialCheck)
	}
	beforeShardHashes := make([][32]byte, len(paths))
	for i, path := range paths {
		beforeShardHashes[i] = hashFile(t, path)
	}
	descriptorPath := filepath.Join(root, "disk.layout.json")
	if err := WriteDescriptor(descriptorPath, store.Descriptor()); err != nil {
		t.Fatal(err)
	}
	if err := stripeServer.Close(); err != nil {
		t.Fatalf("stop striped NBD before descriptor reopen: %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatalf("close striped store before descriptor reopen: %v", err)
	}
	store, err = OpenDescriptor(descriptorPath)
	if err != nil {
		t.Fatalf("reopen striped store from persistent descriptor: %v", err)
	}
	stripeServer, err = Start(backingSocket, store)
	if err != nil {
		t.Fatal(err)
	}
	tailOffset := store.Size() - 512
	tailIO := exec.Command(qemuIO, "-f", "raw", "-c", fmt.Sprintf("write -P 0xa5 %d 512", tailOffset), "-c", fmt.Sprintf("read -P 0xa5 %d 512", tailOffset), stripeURI)
	if output, err := tailIO.CombinedOutput(); err != nil {
		t.Fatalf("QEMU read/write against uneven striped tail: %v: %s", err, output)
	}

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
	for i := 0; i < 512; i++ {
		pattern[i] = 0x5a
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
	baseSocket := filepath.Join(root, "base.sock")
	baseLogPath := filepath.Join(root, "base-qemu-nbd.log")
	baseLog, err := os.Create(baseLogPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = baseLog.Close() })
	baseGraph := "driver=qcow2,file.driver=nbd,file.server.type=unix,file.server.path=" + backingSocket
	baseServer := exec.Command(qemuNBD, "--persistent", "--read-only", "--socket", baseSocket, "--shared=4", "--image-opts", baseGraph)
	baseServer.Stdout = io.Discard
	baseServer.Stderr = baseLog
	if err := baseServer.Start(); err != nil {
		t.Fatalf("start read-only QCOW2 export from striped backing: %v", err)
	}
	baseDone := make(chan error, 1)
	go func() { baseDone <- baseServer.Wait() }()
	baseStopped := false
	t.Cleanup(func() {
		if !baseStopped {
			_ = baseServer.Process.Signal(syscall.SIGINT)
			select {
			case <-baseDone:
			case <-time.After(5 * time.Second):
				_ = baseServer.Process.Kill()
				<-baseDone
			}
		}
	})
	baseDeadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := os.Lstat(baseSocket); err == nil {
			break
		}
		select {
		case processErr := <-baseDone:
			baseStopped = true
			log, _ := os.ReadFile(baseLogPath)
			t.Fatalf("read-only QCOW2 export exited before creating a socket: %v: %s; striped server: %v", processErr, log, stripeServer.Err())
		default:
		}
		if time.Now().After(baseDeadline) {
			_ = baseServer.Process.Signal(syscall.SIGINT)
			<-baseDone
			baseStopped = true
			log, _ := os.ReadFile(baseLogPath)
			t.Fatalf("read-only QCOW2 export did not create its socket: %s", log)
		}
		time.Sleep(10 * time.Millisecond)
	}
	backingURI := "nbd+unix:///?socket=" + url.QueryEscape(baseSocket)
	overlayPath := filepath.Join(root, "run-overlay.qcow2")
	createOverlay, err := exec.Command(qemuImg, "create", "-f", "qcow2", "-o", "cluster_size=4096", "-b", backingURI, "-B", "raw", overlayPath, fmt.Sprint(guestDiskSize)).CombinedOutput()
	if err != nil {
		log, _ := os.ReadFile(baseLogPath)
		t.Fatalf("create a per-run QCOW2 overlay backed by the striped guest export: %v: %s; NBD log: %s", err, createOverlay, log)
	}
	readOverlay, err := exec.Command(qemuIO, "-f", "qcow2", "-c", "read -P 0x5a 0 512", overlayPath).CombinedOutput()
	if err != nil {
		log, _ := os.ReadFile(baseLogPath)
		t.Fatalf("read striped base data through a QCOW2 run overlay: %v: %s; NBD log: %s", err, readOverlay, log)
	}
	readRawExport, err := exec.Command(qemuIO, "-r", "-f", "raw", "-c", "read -P 0x5a 0 512", backingURI).CombinedOutput()
	if err != nil {
		log, _ := os.ReadFile(baseLogPath)
		t.Fatalf("read striped base through its raw NBD URI: %v: %s; NBD log: %s", err, readRawExport, log)
	}
	if _, err := exec.Command(qemuImg, "check", "-f", "qcow2", overlayPath).CombinedOutput(); err != nil {
		t.Fatalf("qemu-img check on per-run overlay: %v", err)
	}
	if err := baseServer.Process.Signal(syscall.SIGINT); err != nil {
		t.Fatalf("stop read-only QCOW2 export: %v", err)
	}
	select {
	case err := <-baseDone:
		baseStopped = true
		if err != nil && !strings.Contains(err.Error(), "interrupt") {
			log, _ := os.ReadFile(baseLogPath)
			t.Fatalf("read-only QCOW2 export stop: %v: %s", err, log)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("read-only QCOW2 export did not stop")
	}
	baseStopped = true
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

func TestQEMUInitializesQCOW2OnOneDurableShard(t *testing.T) {
	qemuImg := os.Getenv("MACEMU_QEMU_IMG")
	if qemuImg == "" {
		t.Skip("set MACEMU_QEMU_IMG to run the single-shard QCOW2 integration")
	}
	if _, err := os.Stat(qemuImg); err != nil {
		t.Fatalf("QEMU tool %q: %v", qemuImg, err)
	}

	root := t.TempDir()
	store, err := CreateShards([]Shard{{Path: filepath.Join(root, "root.shard"), SizeBytes: 16 << 20}}, 64<<10)
	if err != nil {
		t.Fatal(err)
	}
	socketPath := filepath.Join(root, "stripe.sock")
	server, err := Start(socketPath, store)
	if err != nil {
		_ = store.Close()
		t.Fatal(err)
	}
	uri := "nbd+unix:///?socket=" + url.QueryEscape(socketPath)
	create, err := exec.Command(qemuImg, "create", "-f", "qcow2", "-o", "cluster_size=4096,compression_type=zstd", uri, "4M").CombinedOutput()
	if err != nil {
		_ = server.Close()
		_ = store.Close()
		t.Fatalf("qemu-img create on one-shard NBD: %v: %s", err, create)
	}
	descriptorPath := filepath.Join(root, "disk.stripes.json")
	if err := WriteDescriptor(descriptorPath, store.Descriptor()); err != nil {
		_ = server.Close()
		_ = store.Close()
		t.Fatal(err)
	}
	if err := server.Close(); err != nil {
		_ = store.Close()
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store, err = OpenDescriptor(descriptorPath)
	if err != nil {
		t.Fatalf("reopen one-shard descriptor: %v", err)
	}
	server, err = Start(socketPath, store)
	if err != nil {
		_ = store.Close()
		t.Fatal(err)
	}
	defer server.Close()
	defer store.Close()
	check, err := exec.Command(qemuImg, "check", "-f", "qcow2", uri).CombinedOutput()
	if err != nil || !bytes.Contains(check, []byte("No errors were found")) {
		t.Fatalf("qemu-img check after descriptor reopen: %v: %s", err, check)
	}
}

func TestQEMUCreatesWritableQCOW2OverlayOnNBDBackedByNBD(t *testing.T) {
	qemuImg := os.Getenv("MACEMU_QEMU_IMG")
	qemuIO := os.Getenv("MACEMU_QEMU_IO")
	if qemuImg == "" || qemuIO == "" {
		t.Skip("set MACEMU_QEMU_IMG and MACEMU_QEMU_IO to run the QEMU storage integration")
	}
	for _, path := range []string{qemuImg, qemuIO} {
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("QEMU tool %q: %v", path, err)
		}
	}

	root := t.TempDir()
	baseDir := filepath.Join(root, "base")
	overlayDir := filepath.Join(root, "overlay")
	for _, dir := range []string{baseDir, overlayDir} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	const stripeSize = uint64(64 << 10)
	const containerSize = uint64(16 << 20)
	baseStore, err := CreateShards([]Shard{{Path: filepath.Join(baseDir, "base.shard"), SizeBytes: containerSize}}, stripeSize)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = baseStore.Close() })
	overlayStore, err := CreateShards([]Shard{{Path: filepath.Join(overlayDir, "overlay.shard"), SizeBytes: containerSize}}, stripeSize)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = overlayStore.Close() })
	baseSocket := filepath.Join(root, "base.sock")
	overlaySocket := filepath.Join(root, "overlay.sock")
	baseServer, err := Start(baseSocket, baseStore)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = baseServer.Close() })
	overlayServer, err := Start(overlaySocket, overlayStore)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = overlayServer.Close() })
	baseURI := "nbd+unix:///?socket=" + url.QueryEscape(baseSocket)
	overlayURI := "nbd+unix:///?socket=" + url.QueryEscape(overlaySocket)

	baseOutput, err := exec.Command(qemuImg, "create", "-f", "qcow2", "-o", "cluster_size=4096,compression_type=zstd", baseURI, "4M").CombinedOutput()
	if err != nil {
		t.Fatalf("create QCOW2 base on NBD: %v: %s", err, baseOutput)
	}
	overlayOutput, err := exec.Command(qemuImg, "create", "-f", "qcow2", "-F", "qcow2", "-b", baseURI,
		"-o", "cluster_size=4096,compression_type=zstd", overlayURI, "4M").CombinedOutput()
	if err != nil {
		t.Fatalf("create NBD-backed QCOW2 overlay on NBD: %v: %s", err, overlayOutput)
	}
	info, err := exec.Command(qemuImg, "info", "--output=json", "-f", "qcow2", overlayURI).CombinedOutput()
	if err != nil || !bytes.Contains(info, []byte(`"virtual-size": 4194304`)) || !bytes.Contains(info, []byte(baseURI)) {
		t.Fatalf("inspect QCOW2 overlay on NBD: %v: %s", err, info)
	}
	io := exec.Command(qemuIO, "-f", "qcow2", "-c", "write -P 0xa5 4096 4096", "-c", "read -P 0xa5 4096 4096", overlayURI)
	if output, err := io.CombinedOutput(); err != nil {
		t.Fatalf("write/read NBD-backed QCOW2 overlay: %v: %s", err, output)
	}
	discardOffset := uint64(1 << 20)
	discardLength := uint64(64 << 10)
	discardWrite := exec.Command(qemuIO, "-f", "qcow2", "-c",
		fmt.Sprintf("write -P 0x5a %d %d", discardOffset, discardLength), overlayURI)
	if output, err := discardWrite.CombinedOutput(); err != nil {
		t.Fatalf("write discardable QCOW2 clusters: %v: %s", err, output)
	}
	allocated := func() uint64 {
		t.Helper()
		var total uint64
		for _, path := range overlayStore.Paths() {
			info, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			stat, ok := info.Sys().(*syscall.Stat_t)
			if !ok {
				t.Fatal("shard stat does not expose allocated blocks")
			}
			total += uint64(stat.Blocks) * 512
		}
		return total
	}
	beforeDiscard := allocated()
	discard := exec.Command(qemuIO, "-f", "qcow2", "-c",
		fmt.Sprintf("discard %d %d", discardOffset, discardLength), overlayURI)
	if output, err := discard.CombinedOutput(); err != nil {
		t.Fatalf("discard QCOW2 clusters through QEMU and striped NBD: %v: %s", err, output)
	}
	readDiscarded := exec.Command(qemuIO, "-f", "qcow2", "-c",
		fmt.Sprintf("read -P 0x00 %d %d", discardOffset, discardLength), overlayURI)
	if output, err := readDiscarded.CombinedOutput(); err != nil {
		t.Fatalf("verify discarded QCOW2 clusters read as zeros: %v: %s", err, output)
	}
	afterDiscard := allocated()
	var reclaimed uint64
	if beforeDiscard > afterDiscard {
		reclaimed = beforeDiscard - afterDiscard
	}
	t.Logf("QEMU discard reclaimed %d physical bytes from %d discarded bytes (%d -> %d)", reclaimed, discardLength, beforeDiscard, afterDiscard)
	if afterDiscard >= beforeDiscard {
		t.Fatalf("QEMU discard reclaimed no physical shard blocks: before=%d after=%d", beforeDiscard, afterDiscard)
	}
	baseRead := exec.Command(qemuIO, "-f", "qcow2", "-c", "read -P 0x00 4096 4096", baseURI)
	if output, err := baseRead.CombinedOutput(); err != nil {
		t.Fatalf("verify immutable QCOW2 base: %v: %s", err, output)
	}
	check, err := exec.Command(qemuImg, "check", "-f", "qcow2", overlayURI).CombinedOutput()
	if err != nil || !bytes.Contains(check, []byte("No errors were found")) {
		t.Fatalf("check NBD-backed QCOW2 overlay: %v: %s", err, check)
	}
}

func TestCloudCapacityPlannerCombinesDistinctFilesystems(t *testing.T) {
	configured := os.Getenv("MACEMU_STRIPE_TEST_ROOTS")
	if configured == "" {
		t.Skip("set MACEMU_STRIPE_TEST_ROOTS to private directories on distinct filesystems")
	}
	roots := filepath.SplitList(configured)
	if len(roots) != 2 {
		t.Fatalf("MACEMU_STRIPE_TEST_ROOTS must name exactly two directories, got %q", configured)
	}
	shardDirs := makeQEMUShardDirs(t, t.TempDir())
	const qcow2LowerBound = uint64(3_288_334_336)
	plan, err := PlanCapacity(shardDirs, 64<<10, qcow2LowerBound, 1<<30)
	if err != nil {
		t.Fatal(err)
	}
	if plan.CapacityBytes < qcow2LowerBound || plan.RetainedBytes < 1<<30 {
		t.Fatalf("capacity plan is below requested bounds: %+v", plan)
	}
	t.Logf("distinct-filesystem capacity plan: available=%d capacity=%d retained=%d minimum_qcow2=%d", plan.AvailableBytes[0]+plan.AvailableBytes[1], plan.CapacityBytes, plan.RetainedBytes, qcow2LowerBound)
	var total uint64
	for i, shard := range plan.Shards {
		if shard.SizeBytes == 0 || shard.SizeBytes%512 != 0 || shard.MinFreeBytes != plan.AvailableBytes[i]-shard.SizeBytes {
			t.Fatalf("invalid shard plan at index %d: %+v", i, shard)
		}
		t.Logf("filesystem[%d]: available=%d shard=%d retained=%d", i, plan.AvailableBytes[i], shard.SizeBytes, shard.MinFreeBytes)
		total += shard.SizeBytes
	}
	if total != plan.CapacityBytes {
		t.Fatalf("shard total = %d, planned capacity = %d", total, plan.CapacityBytes)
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
