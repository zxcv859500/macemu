package restoreorchestrator

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zxcv859500/macemu/internal/imagemanifest"
	"github.com/zxcv859500/macemu/internal/storage"
	"github.com/zxcv859500/macemu/internal/stripenbd"
)

func TestRestoreArgsPinRangeAndNBDOutput(t *testing.T) {
	ecid := uint64(0x1234)
	request := Request{
		RestoreProgram: "/tools/reims-restore", IPSWURL: "https://example.invalid/restore.ipsw",
		IPSWLength: 14790601661, IPSWETag: `"strong-etag"`, DiskGiB: 32, ECID: &ecid,
		RestoreOutputFreeFloor: 256 << 20,
	}
	args := restoreArgs(request, "/private/restore", "/private/sock/b.sock")
	joined := strings.Join(args, " ")
	for _, value := range []string{
		"restore", request.IPSWURL, "/private/restore", "--disk-gib 32", "--disk-format qcow2",
		"--disk-nbd-socket /private/sock/b.sock", "--ipsw-length 14790601661", `--ipsw-etag "strong-etag"`, "--ecid 1234",
	} {
		if !strings.Contains(joined, value) {
			t.Fatalf("restore arguments %q omit %q", joined, value)
		}
	}
}

func TestRunKeepsStripedNBDAliveThroughRestoreThenImports(t *testing.T) {
	request, cleanup := newTestRequest(t)
	defer cleanup()
	request.Timeout = time.Minute
	request.ShardRoots = request.ShardRoots[:1]
	program, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	request.RestoreProgram = program
	var socketPath string
	var executeCalled, importCalled bool
	execute := func(ctx context.Context, gotProgram string, args []string, retainedFloor uint64, stdout, stderr *os.File) error {
		executeCalled = true
		if retainedFloor != request.RestoreOutputFreeFloor {
			t.Fatalf("restore output retained floor=%d", retainedFloor)
		}
		if gotProgram != program || len(args) < 10 || args[0] != "restore" {
			t.Fatalf("restore execution: program=%q args=%q", gotProgram, args)
		}
		for i := 0; i+1 < len(args); i++ {
			if args[i] == "--disk-nbd-socket" {
				socketPath = args[i+1]
			}
		}
		if socketPath == "" {
			t.Fatal("restore command has no NBD socket")
		}
		connection, err := net.DialTimeout("unix", socketPath, time.Second)
		if err != nil {
			t.Fatalf("NBD endpoint was not live while restore ran: %v", err)
		}
		_ = connection.Close()
		descriptor, err := stripenbd.ReadDescriptor(filepath.Join(args[2], "disk.stripes.json"))
		if err != nil || descriptor.SizeBytes != 1<<30 {
			t.Fatalf("restore-visible descriptor=%+v error=%v", descriptor, err)
		}
		if err := os.WriteFile(filepath.Join(args[2], "disk.img"), []byte("MACEMU-STRIPED-QCOW2\n1073741824\n"), 0o600); err != nil {
			return err
		}
		_, _ = stdout.Write([]byte("restore output\n"))
		_, _ = stderr.Write([]byte("restore diagnostics\n"))
		return ctx.Err()
	}
	fakeImporter := func(_ context.Context, request imagemanifest.ImportRequest) (imagemanifest.ImportResult, error) {
		importCalled = true
		if !request.ConsumeRestoreOutput || request.ImageID != "candidate" || request.StorageMonitor == nil {
			t.Fatalf("import request was not connected: %+v", request)
		}
		store, err := stripenbd.OpenDescriptor(filepath.Join(request.RestoreOutputDir, "disk.stripes.json"))
		if err != nil {
			t.Fatalf("descriptor could not reopen after restore endpoint closed: %v", err)
		}
		if err := store.Close(); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(socketPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("NBD socket still exists before import: %v", err)
		}
		return imagemanifest.ImportResult{
			Directory:    filepath.Join(request.ImageStoreDir, request.ImageID),
			ManifestPath: filepath.Join(request.ImageStoreDir, request.ImageID, "manifest.json"),
			Manifest:     imagemanifest.Manifest{ImageID: request.ImageID, Status: "unverified", Guest: imagemanifest.Guest{Version: request.GuestVersion, Build: request.GuestBuild}},
		}, nil
	}
	monitorFactory := func(directory string, retained uint64) (*storage.Monitor, error) {
		if directory != request.ImageStoreDir || retained != request.ImageFreeFloor {
			t.Fatalf("monitor directory=%q retained=%d", directory, retained)
		}
		return &storage.Monitor{}, nil
	}
	result, err := run(context.Background(), request, execute, fakeImporter, monitorFactory)
	if err != nil {
		t.Fatal(err)
	}
	if !executeCalled || !importCalled || result.Image.Manifest.Status != "unverified" || result.DiskBytes != 1<<30 {
		t.Fatalf("restore result=%+v execute=%v import=%v", result, executeCalled, importCalled)
	}
	if _, err := os.Stat(result.RestoreStdoutLog); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(result.RestoreStderrLog); err != nil {
		t.Fatal(err)
	}
}

func TestRunResumesPinnedRestoreOnExistingStripedShards(t *testing.T) {
	request, cleanup := newTestRequest(t)
	defer cleanup()
	request.Timeout = time.Minute
	request.RestoreProgram, _ = os.Executable()
	request.ReplanResumeReserves = true
	oldShardRoots := request.ShardRoots
	request.ShardRoots = nil
	request.ResumeDescriptorPath = filepath.Join(filepath.Dir(request.RestoreOutputDir), "resume-disk.stripes.json")
	shards := []stripenbd.Shard{
		{Path: filepath.Join(oldShardRoots[0], "macemu-disk-00.shard"), SizeBytes: 1 << 29, MinFreeBytes: 1 << 20, StripeWeight: 1},
		{Path: filepath.Join(oldShardRoots[1], "macemu-disk-01.shard"), SizeBytes: 1 << 29, MinFreeBytes: 1 << 20, StripeWeight: 1},
	}
	store, err := stripenbd.CreateShards(shards, qcow2StripeBytes)
	if err != nil {
		t.Fatal(err)
	}
	if err := stripenbd.WriteDescriptor(request.ResumeDescriptorPath, store.Descriptor()); err != nil {
		_ = store.Close()
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	program := request.RestoreProgram
	var socketPath string
	execute := func(ctx context.Context, gotProgram string, args []string, _ uint64, _, _ *os.File) error {
		if gotProgram != program || len(args) < 10 || args[0] != "restore" {
			t.Fatalf("restore execution: program=%q args=%q", gotProgram, args)
		}
		for i := 0; i+1 < len(args); i++ {
			if args[i] == "--disk-nbd-socket" {
				socketPath = args[i+1]
			}
		}
		if socketPath == "" {
			t.Fatal("resumed restore command has no NBD socket")
		}
		connection, err := net.DialTimeout("unix", socketPath, time.Second)
		if err != nil {
			t.Fatalf("resumed NBD endpoint was not live: %v", err)
		}
		_ = connection.Close()
		if _, err := lockResumeDescriptor(request.ResumeDescriptorPath); err == nil {
			t.Fatal("a second restore acquired the same descriptor while the first was active")
		}
		newDescriptorPath := filepath.Join(args[2], "disk.stripes.json")
		descriptor, err := stripenbd.ReadDescriptor(newDescriptorPath)
		if err != nil || descriptor.Shards[0].Path != shards[0].Path || descriptor.Shards[1].Path != shards[1].Path {
			t.Fatalf("resumed descriptor=%+v error=%v", descriptor, err)
		}
		if descriptor.Shards[0].StripeWeight != shards[0].StripeWeight ||
			descriptor.Shards[1].StripeWeight != shards[1].StripeWeight {
			t.Fatalf("replanned descriptor changed the shard map: %+v", descriptor)
		}
		if err := os.WriteFile(filepath.Join(args[2], "disk.img"), []byte("MACEMU-STRIPED-QCOW2\n1073741824\n"), 0o600); err != nil {
			return err
		}
		return ctx.Err()
	}
	fakeImporter := func(_ context.Context, got imagemanifest.ImportRequest) (imagemanifest.ImportResult, error) {
		if !got.ConsumeRestoreOutput || got.ImageID != "candidate" || got.StorageMonitor == nil {
			t.Fatalf("import request was not connected: %+v", got)
		}
		store, err := stripenbd.OpenDescriptor(filepath.Join(got.RestoreOutputDir, "disk.stripes.json"))
		if err != nil {
			return imagemanifest.ImportResult{}, err
		}
		defer store.Close()
		if store.Size() != 1<<30 {
			t.Fatalf("reopened disk size=%d", store.Size())
		}
		if _, err := os.Stat(socketPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("NBD socket still exists before import: %v", err)
		}
		return imagemanifest.ImportResult{
			Directory:    filepath.Join(got.ImageStoreDir, got.ImageID),
			ManifestPath: filepath.Join(got.ImageStoreDir, got.ImageID, "manifest.json"),
			Manifest:     imagemanifest.Manifest{ImageID: got.ImageID, Status: "unverified", Guest: imagemanifest.Guest{Version: got.GuestVersion, Build: got.GuestBuild}},
		}, nil
	}
	monitorFactory := func(directory string, retained uint64) (*storage.Monitor, error) {
		if directory != request.ImageStoreDir || retained != request.ImageFreeFloor {
			t.Fatalf("monitor directory=%q retained=%d", directory, retained)
		}
		return &storage.Monitor{}, nil
	}
	result, err := run(context.Background(), request, execute, fakeImporter, monitorFactory)
	if err != nil {
		t.Fatal(err)
	}
	if result.StoragePlan.CapacityBytes != 1<<30 || result.StoragePlan.RetainedBytes < request.RetainedFreeBytes || result.Image.Manifest.Status != "unverified" {
		t.Fatalf("resumed restore result=%+v", result)
	}
}

func newTestRequest(t *testing.T) (Request, func()) {
	t.Helper()
	base := t.TempDir()
	left, err := os.MkdirTemp("/tmp", "macemu-restore-test-a-")
	if err != nil {
		t.Fatal(err)
	}
	right, err := os.MkdirTemp("/dev/shm", "macemu-restore-test-b-")
	if err != nil {
		_ = os.RemoveAll(left)
		t.Fatal(err)
	}
	cleanup := func() { _ = os.RemoveAll(left); _ = os.RemoveAll(right) }
	build := "23G93"
	return Request{
		RestoreProgram: "/unused/reims-restore", IPSWURL: "https://example.invalid/restore.ipsw",
		IPSWLength: 14790601661, IPSWETag: `"strong-etag"`,
		RestoreOutputDir: filepath.Join(base, "restore"), ImageStoreDir: filepath.Join(base, "images"),
		ImageID: "candidate", GuestVersion: "14.6.1", GuestBuild: &build,
		ShardRoots: []string{left, right}, DiskGiB: 1, RetainedFreeBytes: 1 << 20, ImageFreeFloor: 1 << 20,
		RestoreOutputFreeFloor: 256 << 20,
	}, cleanup
}
