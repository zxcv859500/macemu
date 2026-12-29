package runconfig

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/zxcv859500/macemu/internal/guestprobe"
	"github.com/zxcv859500/macemu/internal/imagemanifest"
	"github.com/zxcv859500/macemu/internal/job"
	"github.com/zxcv859500/macemu/internal/rangebacked"
	"github.com/zxcv859500/macemu/internal/readiness"
	"github.com/zxcv859500/macemu/internal/runevidence"
	"github.com/zxcv859500/macemu/internal/runtimeconfig"
	"github.com/zxcv859500/macemu/internal/stripenbd"
	"github.com/zxcv859500/macemu/internal/supervisor"
)

const testBackendID = "ambrosia-vmapple-tcg-candidate"

func TestReadBackendFileStrictPrivateAndDuplicateFree(t *testing.T) {
	fixture := newResolveFixture(t, "qualified")
	data, err := json.Marshal(fixture.request.Backend)
	if err != nil {
		t.Fatal(err)
	}
	filename := filepath.Join(t.TempDir(), "backend.json")
	if err := os.WriteFile(filename, data, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := ReadBackendFile(filename)
	if err != nil {
		t.Fatal(err)
	}
	if got != fixture.request.Backend {
		t.Fatalf("profile=%+v, want %+v", got, fixture.request.Backend)
	}
	for name, mutate := range map[string]func([]byte) []byte{
		"unknown field": func(value []byte) []byte {
			return []byte(strings.Replace(string(value), `"id":`, `"extra":true,"id":`, 1))
		},
		"duplicate field": func(value []byte) []byte {
			return []byte(strings.Replace(string(value), `"id":`, `"id":"ignored","id":`, 1))
		},
		"trailing JSON": func(value []byte) []byte { return append(value, []byte("{}")...) },
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "backend.json")
			if err := os.WriteFile(path, mutate(data), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := ReadBackendFile(path); err == nil {
				t.Fatal("ReadBackendFile accepted invalid JSON")
			}
		})
	}
	t.Run("group readable", func(t *testing.T) {
		if err := os.Chmod(filename, 0o640); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadBackendFile(filename); err == nil {
			t.Fatal("ReadBackendFile accepted a non-private profile")
		}
	})
	t.Run("symlink", func(t *testing.T) {
		link := filepath.Join(t.TempDir(), "backend-link.json")
		if err := os.Symlink(filename, link); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadBackendFile(link); err == nil {
			t.Fatal("ReadBackendFile accepted a symlink")
		}
	})
}

func TestResolveBuildsPinnedManagedDaemonConfig(t *testing.T) {
	fixture := newResolveFixture(t, "qualified")
	resolved, err := Resolve(context.Background(), fixture.request)
	if err != nil {
		t.Fatal(err)
	}
	config := resolved.DaemonConfig
	if config.Version != supervisor.DaemonConfigVersion || config.RunID != fixture.request.RunID {
		t.Fatalf("daemon identity version=%d run_id=%q", config.Version, config.RunID)
	}
	if config.Resources != fixture.request.Runtime.Resources {
		t.Fatalf("resources=%+v, want %+v", config.Resources, fixture.request.Runtime.Resources)
	}
	if config.IdleTimeoutSeconds != fixture.request.Runtime.Timeouts.Idle {
		t.Fatalf("daemon idle timeout=%d, want runtime timeout %d", config.IdleTimeoutSeconds, fixture.request.Runtime.Timeouts.Idle)
	}
	wantProcessContainment := ""
	if runtime.GOOS == "linux" {
		wantProcessContainment = "linux_pid_namespace"
	}
	if config.QEMU.ProcessContainment != wantProcessContainment {
		t.Fatalf("QEMU process containment=%q, want %q", config.QEMU.ProcessContainment, wantProcessContainment)
	}
	if config.Network.Mode != supervisor.NetworkModeOfflineValidation || config.Network.SSHHostPort != fixture.request.SSHHostPort {
		t.Fatalf("network=%+v", config.Network)
	}
	if config.GuestReadiness == nil || config.GuestReadiness.SSHProgram != guestprobe.DefaultSSHProgram ||
		config.GuestReadiness.Username != fixture.request.GuestSSH.Username || config.GuestReadiness.TimeoutSeconds != fixture.request.Runtime.Timeouts.Boot {
		t.Fatalf("guest readiness config=%+v", config.GuestReadiness)
	}
	libraryPathVariable := "LD_LIBRARY_PATH"
	if runtime.GOOS == "darwin" {
		libraryPathVariable = "DYLD_LIBRARY_PATH"
	}
	if len(config.QEMU.Env) != 1 || config.QEMU.Env[0] != libraryPathVariable+"="+fixture.request.Backend.QEMURuntimeLibDir {
		t.Fatalf("QEMU runtime environment=%q", config.QEMU.Env)
	}
	if config.VMappleDisks == nil || config.VMappleDisks.ImageID != fixture.request.Runtime.ImageID || config.VMappleDisks.BackendID != testBackendID {
		t.Fatalf("vmapple disks=%+v", config.VMappleDisks)
	}
	if config.Storage.Budget.RunRootAuxCopyBytes.Bytes != minimumAuxCopyBytes ||
		config.Storage.Budget.RunWritableGrowthBytes.Bytes != 4<<20 ||
		config.Storage.Budget.JobArtifactBytes.Bytes != uint64(job.DefaultPolicy().MaxArtifactLimitMiB)<<20 ||
		config.Storage.Budget.RetainedFreeSpaceBytes.Bytes != minimumRetainedFreeSpaceBytes {
		t.Fatalf("storage budget=%+v", config.Storage.Budget)
	}
	if resolved.RootVirtualBytes != 4<<20 || resolved.ReadinessProfile != "os-probe" || resolved.ReadinessVersion != 1 {
		t.Fatalf("resolution metadata=%+v", resolved)
	}
	if resolved.BootTimeout != 900*time.Second || resolved.ReadinessTimeout != 600*time.Second || resolved.IdleTimeout != 300*time.Second {
		t.Fatalf("timeouts boot=%s readiness=%s idle=%s", resolved.BootTimeout, resolved.ReadinessTimeout, resolved.IdleTimeout)
	}
	wantManifestSHA := fileDigest(t, filepath.Join(fixture.request.ImageStoreDir, fixture.request.Runtime.ImageID, "manifest.json"))
	if resolved.RuntimeSHA256 == "" || resolved.BackendProfileSHA256 == "" || resolved.ImageManifestSHA256 != wantManifestSHA ||
		resolved.ImageRootSHA256 != fixture.rootHash || resolved.ImageAuxSHA256 != fixture.auxHash {
		t.Fatalf("missing or incorrect resolution digests: %+v", resolved)
	}
	runDir := filepath.Dir(config.QEMU.QMPPath)
	buildData, err := os.ReadFile(filepath.Join(runDir, "build-manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	buildEvidence, err := runevidence.ParseBuildManifest(buildData)
	if err != nil || buildEvidence.RunID != config.RunID || buildEvidence.BackendID != fixture.request.Backend.ID ||
		buildEvidence.BackendProfileSHA256 != resolved.BackendProfileSHA256 || buildEvidence.QEMUProgramSHA256 != fixture.request.Backend.QEMUProgramSHA256 {
		t.Fatalf("resolved build evidence=%+v err=%v", buildEvidence, err)
	}
	runtimeData, err := os.ReadFile(filepath.Join(runDir, "runtime-resolved.json"))
	if err != nil {
		t.Fatal(err)
	}
	runtimeEvidence, err := runevidence.ParseRuntimeResolved(runtimeData)
	if err != nil || runtimeEvidence.RunID != config.RunID || runtimeEvidence.RuntimeSHA256 != resolved.RuntimeSHA256 ||
		runtimeEvidence.ImageManifestSHA256 != resolved.ImageManifestSHA256 || runtimeEvidence.Runtime == nil || *runtimeEvidence.Runtime != fixture.request.Runtime {
		t.Fatalf("resolved runtime evidence=%+v err=%v", runtimeEvidence, err)
	}
	accelConfigured := false
	for i, arg := range config.QEMU.Args {
		if arg == "-accel" {
			if i+1 >= len(config.QEMU.Args) || config.QEMU.Args[i+1] != "tcg" {
				t.Fatalf("TCG accelerator args=%q, want tcg for an ordinary managed run", config.QEMU.Args[i+1:])
			}
			accelConfigured = true
		}
		if arg == "-S" {
			t.Fatal("resolved boot arguments pause QEMU before guest execution")
		}
		if arg == "-machine" && i+1 < len(config.QEMU.Args) && !strings.HasPrefix(config.QEMU.Args[i+1], "vmapple,") {
			t.Fatalf("machine argument=%q", config.QEMU.Args[i+1])
		}
	}
	if !accelConfigured {
		t.Fatalf("resolved QEMU args %q omit the TCG accelerator", config.QEMU.Args)
	}
	if err := supervisor.WriteDaemonConfig(filepath.Join(filepath.Dir(config.QEMU.QMPPath), "daemon.json"), config); err != nil {
		t.Fatalf("WriteDaemonConfig resolved config: %v", err)
	}
	loaded, err := supervisor.ReadDaemonConfig(filepath.Join(filepath.Dir(config.QEMU.QMPPath), "daemon.json"))
	if err != nil {
		t.Fatalf("ReadDaemonConfig resolved config: %v", err)
	}
	if loaded.QEMU.ProcessContainment != config.QEMU.ProcessContainment {
		t.Fatalf("loaded QEMU process containment=%q, want %q", loaded.QEMU.ProcessContainment, config.QEMU.ProcessContainment)
	}
}

func TestResolveBuildsRestrictedProvisioningNetworkWithDeferredNativeReadiness(t *testing.T) {
	fixture := newResolveFixture(t, "unverified")
	fixture.request.Qualification = true
	fixture.request.QualificationProvisioning = true
	fixture.request.QualificationWriteBudgetBytes = 2 << 20
	moveGuestSSHCredentialsIntoSecretRoot(t, &fixture)
	fixture.request.Runtime.Readiness = runtimeconfig.Readiness{Profile: "native-smoke", Version: readiness.NativeSmokeV1Version}
	fixture.request.NetworkMode = supervisor.NetworkModeProvisioning
	fixture.request.ProvisioningHosts = []string{"packages.example", "updates.example"}
	resolved, err := Resolve(context.Background(), fixture.request)
	if err != nil {
		t.Fatal(err)
	}
	config := resolved.DaemonConfig
	if config.Network.Mode != supervisor.NetworkModeProvisioning || config.Network.SSHHostPort != fixture.request.SSHHostPort ||
		len(config.Network.ProvisioningHosts) != 2 || config.Network.ProvisioningHosts[0] != "packages.example" || config.Network.ProvisioningHosts[1] != "updates.example" {
		t.Fatalf("provisioning network config=%+v", config.Network)
	}
	wantWorkflowTimeout := fixture.request.Runtime.Timeouts.Boot + fixture.request.Runtime.Timeouts.Readiness +
		int(qualificationProvisioningGrace.Seconds()) + 2*int(qualificationNativeProbeTimeout.Seconds())
	if config.GuestReadiness == nil || config.GuestReadiness.TimeoutSeconds != wantWorkflowTimeout || config.ValidationReadiness == nil ||
		config.ValidationReadiness.Profile != readiness.NativeSmokeV1ID ||
		config.ValidationReadiness.TimeoutSeconds != int(qualificationNativeProbeTimeout.Seconds()) {
		t.Fatalf("provisioning readiness config guest=%+v validation=%+v", config.GuestReadiness, config.ValidationReadiness)
	}
	if config.IdleTimeoutSeconds != int(provisioningIdleTimeout.Seconds()) ||
		config.Storage.Budget.DownloadExtractionPeakBytes.Bytes != 0 {
		t.Fatalf("provisioning timeout or download budget idle=%d budget=%+v", config.IdleTimeoutSeconds, config.Storage.Budget.DownloadExtractionPeakBytes)
	}
}

func TestResolveRejectsInvalidProvisioningNetworkRequests(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Request)
		want   string
	}{
		{name: "empty source list", mutate: func(request *Request) { request.NetworkMode = supervisor.NetworkModeProvisioning }, want: "allowed host count"},
		{name: "wildcard source", mutate: func(request *Request) {
			request.NetworkMode = supervisor.NetworkModeProvisioning
			request.ProvisioningHosts = []string{"*.example"}
		}, want: "exact DNS name"},
		{name: "hosts with offline mode", mutate: func(request *Request) { request.ProvisioningHosts = []string{"packages.example"} }, want: "does not accept provisioning hosts"},
		{name: "bytes with offline mode", mutate: func(request *Request) { request.ProvisioningInputBytes = 1 }, want: "does not accept provisioning input bytes"},
		{name: "unsupported mode", mutate: func(request *Request) { request.NetworkMode = "network-test" }, want: "unsupported network mode"},
		{name: "candidate retention", mutate: func(request *Request) {
			request.NetworkMode = supervisor.NetworkModeProvisioning
			request.ProvisioningHosts = []string{"packages.example"}
			request.Runtime.Readiness = runtimeconfig.Readiness{Profile: "native-smoke", Version: readiness.NativeSmokeV1Version}
			request.Runtime.Storage.RetainForPromotion = true
			request.Runtime.Storage.PromotionBootstrapCredentialRef = "secret://new-baseline-key"
		}, want: "cannot retain"},
		{name: "oversized provisioning budget", mutate: func(request *Request) {
			request.NetworkMode = supervisor.NetworkModeProvisioning
			request.ProvisioningHosts = []string{"packages.example"}
			request.ProvisioningInputBytes = maxProvisioningInputBytes + 1
		}, want: "exceed the bounded download budget"},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			fixture := newResolveFixture(t, "qualified")
			test.mutate(&fixture.request)
			if _, err := Resolve(context.Background(), fixture.request); err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("Resolve error=%v, want substring %q", err, test.want)
			}
		})
	}
}

func TestResolveCarriesNativeReadinessProfileAndDeadline(t *testing.T) {
	fixture := newResolveFixture(t, "qualified")
	fixture.request.Runtime.Readiness.Profile = readiness.NativeSmokeV1ID
	fixture.request.Runtime.Readiness.Version = readiness.NativeSmokeV1Version
	resolved, err := Resolve(context.Background(), fixture.request)
	if err != nil {
		t.Fatal(err)
	}
	got := resolved.DaemonConfig.ValidationReadiness
	if got == nil || got.Profile != readiness.NativeSmokeV1ID || got.Version != readiness.NativeSmokeV1Version ||
		got.TimeoutSeconds != fixture.request.Runtime.Timeouts.Readiness {
		t.Fatalf("validation readiness config=%+v, want profile v1 and configured deadline", got)
	}
}

func TestResolveQualificationStartsUnverifiedTupleWithoutSSHAndCapsDiskGrowth(t *testing.T) {
	fixture := newResolveFixture(t, "unverified")
	fixture.request.Qualification = true
	fixture.request.QualificationWriteBudgetBytes = 2 << 20
	fixture.request.NetworkMode = supervisor.NetworkModeDisabled
	fixture.request.SSHHostPort = 0
	fixture.request.GuestSSH = guestprobe.Credentials{}
	fixture.request.SecretRoot = ""
	fixture.request.SecretIndexPath = ""
	resolved, err := Resolve(context.Background(), fixture.request)
	if err != nil {
		t.Fatal(err)
	}
	config := resolved.DaemonConfig
	if config.GuestReadiness != nil || config.Network.Mode != supervisor.NetworkModeDisabled || config.VMappleDisks == nil ||
		!config.VMappleDisks.Qualification || config.Storage.Budget.RunWritableGrowthBytes.Bytes != 2<<20 ||
		config.Storage.Budget.JobArtifactBytes.Bytes != 0 ||
		config.Storage.Budget.RetainedFreeSpaceBytes.Bytes != minimumQualificationRetainedFreeSpaceBytes {
		t.Fatalf("qualification config=%+v budget=%+v; want no SSH/network, a qualification disk, a 2 MiB growth cap, and the bounded qualification storage reserve", config.VMappleDisks, config.Storage.Budget)
	}
	accelConfigured := false
	for i, arg := range config.QEMU.Args {
		if arg == "-accel" {
			if i+1 >= len(config.QEMU.Args) || config.QEMU.Args[i+1] != "tcg,thread=multi" {
				t.Fatalf("qualification TCG accelerator args=%q, want tcg,thread=multi", config.QEMU.Args[i+1:])
			}
			accelConfigured = true
		}
	}
	if !accelConfigured {
		t.Fatalf("qualification QEMU args %q omit the multi-threaded TCG accelerator", config.QEMU.Args)
	}
	args := strings.Join(config.QEMU.Args, " ")
	if !strings.Contains(args, "vmapple,graphics=off") || strings.Contains(args, "uuid=") || strings.Contains(args, "reims-graphics-pci") || strings.Contains(args, "-device VGA") {
		t.Fatalf("qualification QEMU args=%q; want headless profile with ECID binding deferred to the supervisor", config.QEMU.Args)
	}
	environment := strings.Join(config.QEMU.Env, "\n")
	if strings.Contains(environment, "VK_ICD_FILENAMES=") || strings.Contains(environment, "REIMS_VGPU_WINDOW=") {
		t.Fatalf("qualification QEMU environment=%q; headless profile must not require Lavapipe", config.QEMU.Env)
	}
}

func TestResolveQualificationReservesExplicitJobArtifactCapacity(t *testing.T) {
	fixture := newResolveFixture(t, "unverified")
	fixture.request.Qualification = true
	fixture.request.QualificationWriteBudgetBytes = 2 << 20
	fixture.request.QualificationJobArtifactBudgetBytes = 1 << 20
	fixture.request.NetworkMode = supervisor.NetworkModeDisabled
	fixture.request.SSHHostPort = 0
	fixture.request.GuestSSH = guestprobe.Credentials{}
	fixture.request.SecretRoot = ""
	fixture.request.SecretIndexPath = ""
	resolved, err := Resolve(context.Background(), fixture.request)
	if err != nil {
		t.Fatal(err)
	}
	if got := resolved.DaemonConfig.Storage.Budget.JobArtifactBytes; got.Bytes != 1<<20 || !got.Known {
		t.Fatalf("qualification job-artifact reservation=%+v, want a known 1 MiB bound", got)
	}
}

func TestResolveRejectsOutOfScopeQualificationJobArtifactBudget(t *testing.T) {
	fixture := newResolveFixture(t, "qualified")
	fixture.request.QualificationJobArtifactBudgetBytes = 1 << 20
	if _, err := Resolve(context.Background(), fixture.request); err == nil || !strings.Contains(err.Error(), "requires qualification mode") {
		t.Fatalf("non-qualification job-artifact budget error=%v", err)
	}

	fixture = newResolveFixture(t, "unverified")
	fixture.request.Qualification = true
	fixture.request.QualificationWriteBudgetBytes = 2 << 20
	fixture.request.QualificationJobArtifactBudgetBytes = uint64(job.DefaultPolicy().MaxArtifactLimitMiB+1) << 20
	if _, err := Resolve(context.Background(), fixture.request); err == nil || !strings.Contains(err.Error(), "job policy cap") {
		t.Fatalf("oversized qualification job-artifact budget error=%v", err)
	}
}

func TestResolveStrictRangeMapDoesNotReadStripedRoot(t *testing.T) {
	fixture := newResolveFixture(t, "unverified")
	imageDir := filepath.Join(fixture.request.ImageStoreDir, fixture.request.Runtime.ImageID)
	manifestPath := filepath.Join(imageDir, "manifest.json")
	manifest, err := imagemanifest.LoadPrivate(fixture.request.ImageStoreDir, fixture.request.Runtime.ImageID)
	if err != nil {
		t.Fatal(err)
	}
	root, err := os.ReadFile(filepath.Join(imageDir, "root.raw"))
	if err != nil {
		t.Fatal(err)
	}
	manifest.SchemaVersion = imagemanifest.StripedSchemaVersion
	manifest.Root = imagemanifest.Root{Path: "disk.img", Format: "qcow2", SHA256: &fixture.rootHash}
	descriptorName := "disk.stripes.json"
	manifest.Root.StorageDescriptorPath = &descriptorName
	manifestBytes, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(manifestPath, append(manifestBytes, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(imageDir, "root.raw"), filepath.Join(imageDir, "disk.img")); err != nil {
		t.Fatal(err)
	}
	shardDir := filepath.Join(filepath.Dir(imageDir), "source-shards")
	if err := os.Mkdir(shardDir, 0o700); err != nil {
		t.Fatal(err)
	}
	shardPath := filepath.Join(shardDir, "root-00.shard")
	if err := os.WriteFile(shardPath, root, 0o400); err != nil {
		t.Fatal(err)
	}
	if err := stripenbd.WriteDescriptor(filepath.Join(imageDir, descriptorName), stripenbd.Descriptor{
		Version: 2, SizeBytes: uint64(len(root)), StripeSizeBytes: 64 << 10,
		Shards: []stripenbd.DescriptorShard{{Path: shardPath, SizeBytes: uint64(len(root))}},
	}); err != nil {
		t.Fatal(err)
	}
	mapDir := t.TempDir()
	if err := os.Chmod(mapDir, 0o700); err != nil {
		t.Fatal(err)
	}
	mapDataName := "root-access.data"
	if err := os.WriteFile(filepath.Join(mapDir, mapDataName), root, 0o400); err != nil {
		t.Fatal(err)
	}
	mapManifest := rangebacked.Manifest{
		SchemaVersion: 1, SizeBytes: uint64(len(root)), BlockBytes: 4096,
		SourceRootSHA256: fixture.rootHash,
		LocalRoots:       []rangebacked.LocalRoot{{ID: "root", Path: mapDir}},
		Extents:          []rangebacked.Extent{{LogicalOffset: 0, Length: uint64(len(root)), LocalRootID: "root", LocalPath: mapDataName, SHA256: digest(root)}},
	}
	mapPath := filepath.Join(mapDir, "root-access.map.json")
	mapBytes, err := json.Marshal(mapManifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(mapPath, mapBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(imageDir, "disk.img")); err != nil {
		t.Fatal(err)
	}
	fixture.request.Qualification = true
	fixture.request.QualificationWriteBudgetBytes = 1 << 20
	fixture.request.SSHHostPort = 0
	fixture.request.RangeBackedBaseManifestPath = mapPath
	fixture.request.RangeBackedBaseStrict = true
	resolved, err := Resolve(context.Background(), fixture.request)
	if err != nil {
		t.Fatalf("Resolve without the root container: %v", err)
	}
	if resolved.RootVirtualBytes != int64(len(root)) || resolved.ImageRootSHA256 != fixture.rootHash {
		t.Fatalf("strict source identity: size=%d sha256=%q", resolved.RootVirtualBytes, resolved.ImageRootSHA256)
	}
	if _, err := os.Lstat(filepath.Join(imageDir, "disk.img")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("root container unexpectedly present after resolution: %v", err)
	}

	mapManifest.SourceRootSHA256 = digest([]byte("different root"))
	mapBytes, err = json.Marshal(mapManifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(mapPath, mapBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := verifyImageTuple(context.Background(), imageDir, manifest, mapPath, true); err == nil || !strings.Contains(err.Error(), "not bound to the pinned image root") {
		t.Fatalf("strict map lineage error=%v, want root identity rejection", err)
	}
}

func TestResolveQualificationAllowsPinnedBackendWithoutFlushContract(t *testing.T) {
	fixture := newResolveFixture(t, "unverified")
	fixture.request.Qualification = true
	fixture.request.QualificationWriteBudgetBytes = 2 << 20
	fixture.request.NetworkMode = supervisor.NetworkModeDisabled
	fixture.request.SSHHostPort = 0
	fixture.request.GuestSSH = guestprobe.Credentials{}
	fixture.request.SecretRoot = ""
	fixture.request.SecretIndexPath = ""
	fixture.request.Backend.QEMUFlushContract = QEMUFlushContract{}
	if _, err := Resolve(context.Background(), fixture.request); err != nil {
		t.Fatalf("qualification resolve rejected pinned backend without flush contract: %v", err)
	}
	ordinary := newResolveFixture(t, "unverified")
	ordinary.request.Backend.QEMUFlushContract = QEMUFlushContract{}
	if _, err := Resolve(context.Background(), ordinary.request); err == nil || !strings.Contains(err.Error(), "QEMU flush contract") {
		t.Fatalf("ordinary resolve error=%v, want missing flush contract rejection", err)
	}
}

func TestResolveQualificationSupportsREIMSDisplayMode(t *testing.T) {
	for _, test := range []struct {
		name          string
		display       string
		vncPort       int
		wantArgs      []string
		wantEnvSubstr string
	}{
		{name: "REIMS headless", display: QualificationDisplayREIMS, wantArgs: []string{"vmapple,graphics=on", "-device reims-graphics-pci"}, wantEnvSubstr: "REIMS_VGPU_WINDOW=0"},
		{name: "REIMS VNC", display: QualificationDisplayREIMSVNC, vncPort: 5902, wantArgs: []string{"vmapple,graphics=on", "-device reims-graphics-pci", "-display vnc=127.0.0.1:2"}, wantEnvSubstr: "REIMS_VGPU_WINDOW=0"},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture := newResolveFixture(t, "unverified")
			fixture.request.Qualification = true
			fixture.request.QualificationDisplay = test.display
			if err := os.WriteFile(filepath.Join(fixture.request.Backend.QEMUDataDir, "reims-config.cpio"), []byte("synthetic reims restore config"), 0o644); err != nil {
				t.Fatal(err)
			}
			fixture.request.Backend.QEMUDataDirSHA256 = directoryDigest(t, fixture.request.Backend.QEMUDataDir)
			fixture.request.QualificationVNCPort = test.vncPort
			fixture.request.QualificationWriteBudgetBytes = 2 << 20
			fixture.request.NetworkMode = supervisor.NetworkModeDisabled
			fixture.request.SSHHostPort = 0
			fixture.request.GuestSSH = guestprobe.Credentials{}
			fixture.request.SecretRoot = ""
			fixture.request.SecretIndexPath = ""
			resolved, err := Resolve(context.Background(), fixture.request)
			if err != nil {
				t.Fatal(err)
			}
			args := strings.Join(resolved.DaemonConfig.QEMU.Args, " ")
			if got := resolved.DaemonConfig.VMappleDisks.QualificationRestoreConfigPath; got != filepath.Join(fixture.request.Backend.QEMUDataDir, "reims-config.cpio") {
				t.Errorf("qualification restore config path=%q", got)
			}
			for _, want := range test.wantArgs {
				if !strings.Contains(args, want) {
					t.Errorf("qualification args=%q, want %q", args, want)
				}
			}
			environment := strings.Join(resolved.DaemonConfig.QEMU.Env, "\n")
			if test.wantEnvSubstr != "" && !strings.Contains(environment, test.wantEnvSubstr) {
				t.Errorf("qualification environment=%q, want %q", environment, test.wantEnvSubstr)
			}
		})
	}
}

func TestResolveREIMSDisplayRequiresPinnedRestoreConfig(t *testing.T) {
	fixture := newResolveFixture(t, "unverified")
	fixture.request.Qualification = true
	fixture.request.QualificationDisplay = QualificationDisplayREIMS
	fixture.request.QualificationWriteBudgetBytes = 2 << 20
	fixture.request.NetworkMode = supervisor.NetworkModeDisabled
	fixture.request.SSHHostPort = 0
	fixture.request.GuestSSH = guestprobe.Credentials{}
	fixture.request.SecretRoot = ""
	fixture.request.SecretIndexPath = ""
	if _, err := Resolve(context.Background(), fixture.request); err == nil || !strings.Contains(err.Error(), "pinned REIMS restore config") {
		t.Fatalf("Resolve without REIMS restore config error=%v", err)
	}
	path := filepath.Join(fixture.request.Backend.QEMUDataDir, "reims-config.cpio")
	if err := os.WriteFile(path, []byte("synthetic reims restore config"), 0o644); err != nil {
		t.Fatal(err)
	}
	fixture.request.Backend.QEMUDataDirSHA256 = directoryDigest(t, fixture.request.Backend.QEMUDataDir)
	if _, err := Resolve(context.Background(), fixture.request); err != nil {
		t.Fatalf("Resolve with pinned REIMS restore config: %v", err)
	}
}

func TestResolveQualificationAllowsHostRestrictedBootstrapNetworking(t *testing.T) {
	fixture := newResolveFixture(t, "unverified")
	fixture.request.Qualification = true
	fixture.request.QualificationWriteBudgetBytes = 2 << 20
	fixture.request.NetworkMode = supervisor.NetworkModeProvisioning
	fixture.request.ProvisioningHosts = []string{"swscan.apple.com", "osrecovery.apple.com"}
	fixture.request.SSHHostPort = 22222
	fixture.request.GuestSSH = guestprobe.Credentials{}
	fixture.request.SecretRoot = ""
	fixture.request.SecretIndexPath = ""
	resolved, err := Resolve(context.Background(), fixture.request)
	if err != nil {
		t.Fatal(err)
	}
	config := resolved.DaemonConfig
	if config.Network.Mode != supervisor.NetworkModeProvisioning || config.Network.SSHHostPort != 22222 ||
		!reflect.DeepEqual(config.Network.ProvisioningHosts, fixture.request.ProvisioningHosts) ||
		config.GuestReadiness != nil || config.VMappleDisks == nil || !config.VMappleDisks.Qualification {
		t.Fatalf("headless bootstrap config=%+v; want host-restricted networking without SSH readiness credentials", config)
	}
	if config.IdleTimeoutSeconds != int(provisioningIdleTimeout.Seconds()) {
		t.Fatalf("provisioning idle timeout=%d, want %d", config.IdleTimeoutSeconds, int(provisioningIdleTimeout.Seconds()))
	}
}

func TestResolveQualificationProvisioningKeepsStrictSSHAndNativeReadiness(t *testing.T) {
	fixture := newResolveFixture(t, "unverified")
	moveGuestSSHCredentialsIntoSecretRoot(t, &fixture)
	fixture.request.Qualification = true
	fixture.request.QualificationProvisioning = true
	fixture.request.QualificationFirstBootHostKeyEnrollment = true
	fixture.request.QualificationWriteBudgetBytes = 2 << 20
	fixture.request.Runtime.Readiness = runtimeconfig.Readiness{Profile: readiness.NativeSmokeV1ID, Version: readiness.NativeSmokeV1Version}
	fixture.request.NetworkMode = supervisor.NetworkModeProvisioning
	fixture.request.ProvisioningHosts = []string{"swcdn.apple.com"}
	fixture.request.SSHHostPort = 22222
	fixture.request.GuestSSH.Username = "root"
	if err := os.Remove(fixture.request.GuestSSH.KnownHostsFile); err != nil {
		t.Fatal(err)
	}
	resolved, err := Resolve(context.Background(), fixture.request)
	if err != nil {
		t.Fatal(err)
	}
	config := resolved.DaemonConfig
	if config.VMappleDisks == nil || !config.VMappleDisks.Qualification || !config.VMappleDisks.QualificationProvisioning ||
		config.Network.Mode != supervisor.NetworkModeProvisioning || config.Network.SSHHostPort != 22222 ||
		!reflect.DeepEqual(config.Network.ProvisioningHosts, fixture.request.ProvisioningHosts) ||
		config.GuestReadiness == nil || config.GuestReadiness.Username != "root" ||
		!config.GuestReadiness.FirstBootHostKeyEnrollment || config.GuestReadiness.FirstBootHostKeyEnrollmentRoot != fixture.request.SecretRoot ||
		config.ValidationReadiness == nil || config.ValidationReadiness.Profile != readiness.NativeSmokeV1ID ||
		config.JobSecretStore != nil || config.PromotionBootstrap != nil ||
		config.Storage.Budget.RunWritableGrowthBytes.Bytes != 2<<20 {
		t.Fatalf("candidate provisioning config=%+v; want private SSH, pinned native readiness, restricted networking, and a bounded non-promotable disk", config)
	}
}

func TestResolveQualificationGuestReadinessUsesOfflineSSHOnlyNetwork(t *testing.T) {
	fixture := newResolveFixture(t, "unverified")
	moveGuestSSHCredentialsIntoSecretRoot(t, &fixture)
	fixture.request.Qualification = true
	fixture.request.QualificationGuestReadiness = true
	fixture.request.QualificationWriteBudgetBytes = 4 << 20
	fixture.request.Runtime.Readiness = runtimeconfig.Readiness{Profile: readiness.NativeSmokeV1ID, Version: readiness.NativeSmokeV1Version}
	fixture.request.NetworkMode = supervisor.NetworkModeOfflineValidation
	fixture.request.SSHHostPort = 22222
	fixture.request.GuestSSH.Username = "root"
	resolved, err := Resolve(context.Background(), fixture.request)
	if err != nil {
		t.Fatal(err)
	}
	config := resolved.DaemonConfig
	if config.VMappleDisks == nil || !config.VMappleDisks.Qualification || config.VMappleDisks.QualificationProvisioning || !config.VMappleDisks.QualificationGuestReadiness ||
		config.Network.Mode != supervisor.NetworkModeOfflineValidation || config.Network.SSHHostPort != 22222 ||
		config.GuestReadiness == nil || config.GuestReadiness.Username != "root" ||
		config.GuestReadiness.TimeoutSeconds != int(qualificationGuestReadinessTimeout.Seconds()) ||
		config.ValidationReadiness == nil || config.ValidationReadiness.Profile != readiness.NativeSmokeV1ID ||
		config.ValidationReadiness.TimeoutSeconds != int(qualificationNativeProbeTimeout.Seconds()) ||
		config.JobSecretStore != nil || config.PromotionBootstrap != nil || config.Storage.Budget.RunWritableGrowthBytes.Bytes != 4<<20 {
		t.Fatalf("offline qualification readiness config=%+v; want private SSH, native validation, and a bounded non-promotable disk", config)
	}
}

func TestResolveQualificationProvisioningRejectsUnsafeInputs(t *testing.T) {
	t.Run("ordinary mode", func(t *testing.T) {
		fixture := newResolveFixture(t, "unverified")
		fixture.request.QualificationProvisioning = true
		fixture.request.NetworkMode = supervisor.NetworkModeProvisioning
		fixture.request.ProvisioningHosts = []string{"swcdn.apple.com"}
		if _, err := Resolve(context.Background(), fixture.request); err == nil || !strings.Contains(err.Error(), "qualification provisioning requires an unverified candidate") {
			t.Fatalf("qualification provisioning outside candidate mode error=%v", err)
		}
	})
	t.Run("unrestricted network shape", func(t *testing.T) {
		fixture := newResolveFixture(t, "unverified")
		fixture.request.Qualification = true
		fixture.request.QualificationProvisioning = true
		fixture.request.QualificationWriteBudgetBytes = 2 << 20
		fixture.request.NetworkMode = supervisor.NetworkModeDisabled
		fixture.request.GuestSSH = guestprobe.Credentials{}
		fixture.request.SecretRoot = ""
		fixture.request.SecretIndexPath = ""
		if _, err := Resolve(context.Background(), fixture.request); err == nil || !strings.Contains(err.Error(), "qualification provisioning requires an unverified candidate") {
			t.Fatalf("qualification provisioning without restricted networking error=%v", err)
		}
	})
}

func TestResolveRetentionReservesAFullBaselineCopy(t *testing.T) {
	fixture := newResolveFixture(t, "qualified")
	fixture.request.Runtime.Storage.RetainForPromotion = true
	fixture.request.Runtime.Storage.PromotionBootstrapCredentialRef = "secret://fixture/replacement-bootstrap"
	fixture.request.Runtime.Readiness.Profile = readiness.NativeSmokeV1ID
	fixture.request.Runtime.Readiness.Version = readiness.NativeSmokeV1Version
	fixture.request.PromotionBootstrap = guestprobe.Credentials{
		Username:       fixture.request.GuestSSH.Username,
		IdentityFile:   filepath.Join(fixture.request.SecretRoot, "replacement_id_ed25519"),
		KnownHostsFile: fixture.request.GuestSSH.KnownHostsFile,
		HostKeyAlias:   fixture.request.GuestSSH.HostKeyAlias,
	}
	resolved, err := Resolve(context.Background(), fixture.request)
	if err != nil {
		t.Fatal(err)
	}
	config := resolved.DaemonConfig
	wantCopyBytes := uint64(resolved.RootVirtualBytes) + minimumAuxCopyBytes
	if config.VMappleDisks == nil || !config.VMappleDisks.RetainForPromotion || config.ValidationReadiness == nil ||
		config.ValidationReadiness.Profile != readiness.NativeSmokeV1ID ||
		config.PromotionBootstrap == nil || config.PromotionBootstrap.CredentialRef != fixture.request.Runtime.Storage.PromotionBootstrapCredentialRef ||
		config.JobSecretStore == nil || config.JobSecretStore.Root != fixture.request.SecretRoot ||
		!config.Storage.Budget.BaseImageDataBytes.Known || config.Storage.Budget.BaseImageDataBytes.Bytes != wantCopyBytes {
		t.Fatalf("retention config=%+v budget=%+v; want native-smoke and %d-byte promotion copy reserve", config.VMappleDisks, config.Storage.Budget, wantCopyBytes)
	}
}

func TestResolveRejectsUnqualifiedOrMismatchedInputsBeforeRunCreation(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*resolveFixture)
		want   string
	}{
		{
			name: "unqualified image",
			mutate: func(f *resolveFixture) {
				other := newResolveFixture(t, "unverified")
				f.request.ImageStoreDir = other.request.ImageStoreDir
			},
			want: "not qualified",
		},
		{
			name:   "backend ID mismatch",
			mutate: func(f *resolveFixture) { f.request.Backend.ID = "other-backend" },
			want:   "does not match resolved backend",
		},
		{
			name: "image backend mismatch",
			mutate: func(f *resolveFixture) {
				f.request.Runtime.BackendID = "other-backend"
				f.request.Backend.ID = "other-backend"
			},
			want: "not qualified for backend",
		},
		{
			name:   "bad QEMU digest",
			mutate: func(f *resolveFixture) { f.request.Backend.QEMUProgramSHA256 = strings.Repeat("0", 64) },
			want:   "does not match pinned digest",
		},
		{
			name:   "bad QEMU data digest",
			mutate: func(f *resolveFixture) { f.request.Backend.QEMUDataDirSHA256 = strings.Repeat("0", 64) },
			want:   "QEMU data directory SHA-256",
		},
		{
			name:   "bad QEMU runtime library digest",
			mutate: func(f *resolveFixture) { f.request.Backend.QEMURuntimeLibDirSHA256 = strings.Repeat("0", 64) },
			want:   "QEMU runtime library directory SHA-256",
		},
		{
			name: "QEMU runtime library path list injection",
			mutate: func(f *resolveFixture) {
				f.request.Backend.QEMURuntimeLibDir += string(os.PathListSeparator) + "/unpinned"
			},
			want: "QEMU runtime library directory path",
		},
		{
			name:   "retry cannot share a run",
			mutate: func(f *resolveFixture) { f.request.Runtime.RetryCount = 1 },
			want:   "retry_count is unsupported",
		},
		{
			name:   "unsafe run ID",
			mutate: func(f *resolveFixture) { f.request.RunID = "../escape" },
			want:   "invalid run ID",
		},
		{
			name:   "invalid SSH port",
			mutate: func(f *resolveFixture) { f.request.SSHHostPort = 22 },
			want:   "SSH host port",
		},
		{
			name: "missing guest readiness credential",
			mutate: func(f *resolveFixture) {
				f.request.GuestSSH.IdentityFile = ""
			},
			want: "guest readiness credentials",
		},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			fixture := newResolveFixture(t, "qualified")
			test.mutate(&fixture)
			_, err := Resolve(context.Background(), fixture.request)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("Resolve error=%v, want substring %q", err, test.want)
			}
			if _, statErr := os.Lstat(filepath.Join(fixture.request.RunRoot, fixture.request.RunID)); statErr == nil {
				t.Fatal("Resolve created a run directory for rejected inputs")
			} else if !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("inspect rejected run directory: %v", statErr)
			}
		})
	}
}

func TestResolveRejectsBackendSymlinkAndImageDigestMismatch(t *testing.T) {
	t.Run("backend executable symlink", func(t *testing.T) {
		fixture := newResolveFixture(t, "qualified")
		target := fixture.request.Backend.QEMUProgram
		link := filepath.Join(t.TempDir(), "qemu")
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		fixture.request.Backend.QEMUProgram = link
		_, err := Resolve(context.Background(), fixture.request)
		if err == nil || !strings.Contains(err.Error(), "non-symlink") {
			t.Fatalf("Resolve error=%v, want symlink rejection", err)
		}
	})
	t.Run("image content tampered", func(t *testing.T) {
		fixture := newResolveFixture(t, "qualified")
		root := filepath.Join(fixture.request.ImageStoreDir, fixture.request.Runtime.ImageID, "root.raw")
		if err := os.Chmod(root, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(root, []byte("tampered"), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := Resolve(context.Background(), fixture.request)
		if err == nil || !strings.Contains(err.Error(), "SHA-256 mismatch") {
			t.Fatalf("Resolve error=%v, want tuple digest failure", err)
		}
	})
	t.Run("QEMU data directory tampered", func(t *testing.T) {
		fixture := newResolveFixture(t, "qualified")
		biosPath := filepath.Join(fixture.request.Backend.QEMUDataDir, "bios.bin")
		if err := os.WriteFile(biosPath, []byte("changed BIOS asset"), 0o644); err != nil {
			t.Fatal(err)
		}
		_, err := Resolve(context.Background(), fixture.request)
		if err == nil || !strings.Contains(err.Error(), "QEMU data directory SHA-256") {
			t.Fatalf("Resolve error=%v, want data-directory digest failure", err)
		}
	})
	t.Run("QEMU data directory is group writable", func(t *testing.T) {
		fixture := newResolveFixture(t, "qualified")
		if err := os.Chmod(fixture.request.Backend.QEMUDataDir, 0o770); err != nil {
			t.Fatal(err)
		}
		_, err := Resolve(context.Background(), fixture.request)
		if err == nil || !strings.Contains(err.Error(), "not writable by group or others") {
			t.Fatalf("Resolve error=%v, want writable data-directory rejection", err)
		}
	})
	t.Run("QEMU data asset is world writable", func(t *testing.T) {
		fixture := newResolveFixture(t, "qualified")
		assetPath := filepath.Join(fixture.request.Backend.QEMUDataDir, "bios.bin")
		if err := os.Chmod(assetPath, 0o606); err != nil {
			t.Fatal(err)
		}
		_, err := Resolve(context.Background(), fixture.request)
		if err == nil || !strings.Contains(err.Error(), "writable by group or others") {
			t.Fatalf("Resolve error=%v, want writable data-file rejection", err)
		}
	})
	t.Run("runtime libraries directory is group writable", func(t *testing.T) {
		fixture := newResolveFixture(t, "qualified")
		if err := os.Chmod(fixture.request.Backend.QEMURuntimeLibDir, 0o770); err != nil {
			t.Fatal(err)
		}
		_, err := Resolve(context.Background(), fixture.request)
		if err == nil || !strings.Contains(err.Error(), "not writable by group or others") {
			t.Fatalf("Resolve error=%v, want writable runtime directory rejection", err)
		}
	})
	t.Run("runtime library file is world writable", func(t *testing.T) {
		fixture := newResolveFixture(t, "qualified")
		libraryPath := filepath.Join(fixture.request.Backend.QEMURuntimeLibDir, "libfdt.so.1")
		if err := os.Chmod(libraryPath, 0o606); err != nil {
			t.Fatal(err)
		}
		_, err := Resolve(context.Background(), fixture.request)
		if err == nil || !strings.Contains(err.Error(), "writable by group or others") {
			t.Fatalf("Resolve error=%v, want writable runtime file rejection", err)
		}
	})
}

func TestReadBackendFileRequiresRuntimeLibraryPathAndDigestTogether(t *testing.T) {
	fixture := newResolveFixture(t, "qualified")
	fixture.request.Backend.QEMURuntimeLibDirSHA256 = ""
	data, err := json.Marshal(fixture.request.Backend)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "backend.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadBackendFile(path); err == nil || !strings.Contains(err.Error(), "path and digest must be supplied together") {
		t.Fatalf("ReadBackendFile error=%v, want paired runtime library fields", err)
	}
}

func TestPinnedBackendProfileFromEnvironment(t *testing.T) {
	path := os.Getenv("MACEMU_TEST_BACKEND_PROFILE")
	if path == "" {
		t.Skip("set MACEMU_TEST_BACKEND_PROFILE to validate a private backend profile")
	}
	backend, err := ReadBackendFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if backend.ID != testBackendID {
		t.Fatalf("profile backend ID=%q, want %q", backend.ID, testBackendID)
	}
	fixture := newResolveFixture(t, "qualified")
	fixture.request.Backend = backend
	resolved, err := Resolve(context.Background(), fixture.request)
	if err != nil {
		t.Fatal(err)
	}
	libraryPathVariable := "LD_LIBRARY_PATH"
	if runtime.GOOS == "darwin" {
		libraryPathVariable = "DYLD_LIBRARY_PATH"
	}
	if len(resolved.DaemonConfig.QEMU.Env) != 1 || resolved.DaemonConfig.QEMU.Env[0] != libraryPathVariable+"="+backend.QEMURuntimeLibDir {
		t.Fatalf("resolved QEMU environment=%q", resolved.DaemonConfig.QEMU.Env)
	}
}

type resolveFixture struct {
	request  Request
	rootHash string
	auxHash  string
}

func moveGuestSSHCredentialsIntoSecretRoot(t *testing.T, fixture *resolveFixture) {
	t.Helper()
	identity, err := os.ReadFile(fixture.request.GuestSSH.IdentityFile)
	if err != nil {
		t.Fatal(err)
	}
	hostKeys, err := os.ReadFile(fixture.request.GuestSSH.KnownHostsFile)
	if err != nil {
		t.Fatal(err)
	}
	fixture.request.GuestSSH.IdentityFile = filepath.Join(fixture.request.SecretRoot, "qualification-bootstrap")
	fixture.request.GuestSSH.KnownHostsFile = filepath.Join(fixture.request.SecretRoot, "qualification-hostkeys")
	if err := os.WriteFile(fixture.request.GuestSSH.IdentityFile, identity, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fixture.request.GuestSSH.KnownHostsFile, hostKeys, 0o600); err != nil {
		t.Fatal(err)
	}
}

func newResolveFixture(t *testing.T, status string) resolveFixture {
	t.Helper()
	base := t.TempDir()
	imageStore := filepath.Join(base, "images")
	if err := os.Mkdir(imageStore, 0o700); err != nil {
		t.Fatal(err)
	}
	imageID := "test-qualified-image"
	root := []byte(strings.Repeat("r", 4<<20))
	aux := make([]byte, minimumAuxCopyBytes)
	rootHash := digest(root)
	auxHash := digest(aux)
	sourceHash := "sha256:" + digest([]byte("source"))
	build := "23G93FIXTURE"
	sshEnabled := true
	credentialRef := "secret://fixture/bootstrap"
	hostKey := "hostkey://macemu/baseline"
	zero := uint64(0)
	normalizer := "auxnormalize-v1"
	manifest := imagemanifest.Manifest{
		SchemaVersion: imagemanifest.SchemaVersion,
		ImageID:       imageID,
		Status:        status,
		Source:        imagemanifest.Source{Digest: &sourceHash},
		Guest:         imagemanifest.Guest{OS: "macos", Version: "14.6.1", Build: &build, Arch: "arm64"},
		Root:          imagemanifest.Root{Path: "root.raw", Format: "raw", SHA256: &rootHash},
		Aux: imagemanifest.Aux{Path: "aux.img.trimmed", Format: "normalized-chrp-nvram", SHA256: &auxHash,
			SourceSHA256: &auxHash, HeaderRemovedBytes: &zero, NormalizerVersion: &normalizer},
		Machine:      imagemanifest.Machine{ECIDDecimal: stringPtr("123"), CompatibleBackendIDs: []string{testBackendID}},
		Bootstrap:    imagemanifest.Bootstrap{SSHEnabled: &sshEnabled, CredentialRef: &credentialRef, HostKeyEnrollment: &hostKey},
		Capabilities: imagemanifest.Capabilities{NativeToolchain: "unknown", GUISession: "unknown"},
	}
	if manifest.Status == "qualified" {
		fixtureQualification(&manifest, testBackendID)
	}
	manifestPath, err := imagemanifest.SavePrivate(imageStore, manifest)
	if err != nil {
		t.Fatal(err)
	}
	imageDir := filepath.Dir(manifestPath)
	if err := os.WriteFile(filepath.Join(imageDir, "root.raw"), root, 0o400); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(imageDir, "aux.img.trimmed"), aux, 0o400); err != nil {
		t.Fatal(err)
	}
	qemu := writeBackendFile(t, filepath.Join(base, "qemu"), []byte("pinned qemu"), 0o700)
	qemuImg := writeBackendFile(t, filepath.Join(base, "qemu-img"), []byte("pinned qemu-img"), 0o700)
	firmware := writeBackendFile(t, filepath.Join(base, "firmware.bin"), []byte("pinned firmware"), 0o600)
	dataDir := filepath.Join(base, "qemu-data")
	if err := os.Mkdir(dataDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, "bios.bin"), []byte("pinned BIOS asset"), 0o644); err != nil {
		t.Fatal(err)
	}
	runtimeLibDir := filepath.Join(base, "qemu-runtime-libs")
	if err := os.Mkdir(runtimeLibDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(runtimeLibDir, "libfdt.so.1"), []byte("synthetic libfdt"), 0o600); err != nil {
		t.Fatal(err)
	}
	vulkanDir := filepath.Join(runtimeLibDir, "vulkan")
	if err := os.Mkdir(vulkanDir, 0o700); err != nil {
		t.Fatal(err)
	}
	vulkanDriver := filepath.Join(vulkanDir, "libvulkan_lvp.so")
	if err := os.WriteFile(vulkanDriver, []byte("synthetic lavapipe"), 0o600); err != nil {
		t.Fatal(err)
	}
	vulkanManifest := `{"file_format_version":"1.0.0","ICD":{"api_version":"1.4.305","library_path":"` + vulkanDriver + `"}}`
	if err := os.WriteFile(filepath.Join(vulkanDir, "lvp_icd.json"), []byte(vulkanManifest), 0o600); err != nil {
		t.Fatal(err)
	}
	runRoot := filepath.Join(base, "runs")
	if err := os.Mkdir(runRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	secretRoot := filepath.Join(base, "secrets")
	if err := os.Mkdir(secretRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	secretIndex := filepath.Join(secretRoot, "index.json")
	if err := os.WriteFile(secretIndex, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	replacementIdentity := writeBackendFile(t, filepath.Join(secretRoot, "replacement_id_ed25519"), []byte("synthetic replacement identity"), 0o600)
	identity := writeBackendFile(t, filepath.Join(base, "bootstrap_id_ed25519"), []byte("synthetic private identity"), 0o600)
	knownHostEntry := guestprobe.HostKeyAlias("hostkey://macemu/baseline") + " ssh-ed25519 c3ludGhldGlj\n"
	knownHosts := writeBackendFile(t, filepath.Join(base, "bootstrap_known_hosts"), []byte(knownHostEntry), 0o600)
	return resolveFixture{
		request: Request{
			Runtime: runtimeconfig.Runtime{
				SchemaVersion: runtimeconfig.SchemaVersion,
				BackendID:     testBackendID,
				ImageID:       imageID,
				Resources:     runtimeconfig.Resources{VCPUs: 2, GuestMemoryMiB: 2048},
				Graphics:      "none",
				Network:       runtimeconfig.Network{GuestEgress: "deny", SSHBind: "127.0.0.1"},
				Storage:       runtimeconfig.Storage{ResetPolicy: "fresh-root-and-aux", CopyMode: "qualified-backend-default"},
				Readiness:     runtimeconfig.Readiness{Profile: "os-probe", Version: 1},
				Timeouts:      runtimeconfig.Timeouts{Boot: 900, Readiness: 600, Idle: 300, Shutdown: 30},
			},
			RunID: "run-resolver-test-001", RunRoot: runRoot, ImageStoreDir: imageStore,
			SecretRoot: secretRoot, SecretIndexPath: secretIndex, SSHHostPort: 10022,
			GuestSSH:           guestprobe.Credentials{Username: "macemu", IdentityFile: identity, KnownHostsFile: knownHosts, HostKeyAlias: guestprobe.HostKeyAlias("hostkey://macemu/baseline")},
			PromotionBootstrap: guestprobe.Credentials{Username: "macemu", IdentityFile: replacementIdentity, KnownHostsFile: knownHosts, HostKeyAlias: guestprobe.HostKeyAlias("hostkey://macemu/baseline")},
			Backend: Backend{
				ID:          testBackendID,
				QEMUProgram: qemu, QEMUProgramSHA256: fileDigest(t, qemu),
				QEMUImg: qemuImg, QEMUImgSHA256: fileDigest(t, qemuImg),
				QEMUDataDir: dataDir, QEMUDataDirSHA256: directoryDigest(t, dataDir),
				QEMURuntimeLibDir: runtimeLibDir, QEMURuntimeLibDirSHA256: directoryDigest(t, runtimeLibDir),
				Firmware: firmware, FirmwareSHA256: fileDigest(t, firmware),
				QEMUFlushContract: validTestQEMUFlushContract(t, fileDigest(t, qemu)),
			},
		},
		rootHash: rootHash,
		auxHash:  auxHash,
	}
}

func fixtureQualification(manifest *imagemanifest.Manifest, backendID string) {
	const digest = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	manifest.Qualification = &imagemanifest.Qualification{
		Kind: "baseline-seal-v1", ParentImageID: "fixture-parent-image", ParentManifestSHA256: digest,
		RunID: "fixture-seal-run-001", RunResultSHA256: digest, BackendID: backendID,
		BackendProfileSHA256: digest, BackendFlushReportSHA256: digest, GuestValidationSHA256: digest,
		SupplierAuthenticationAuditSHA256: digest, BootstrapIdentitySHA256: digest,
		RootSHA256: *manifest.Root.SHA256, AuxSHA256: *manifest.Aux.SHA256,
		GuestOSVersion: manifest.Guest.Version, GuestOSBuild: *manifest.Guest.Build,
		GuestArchitecture: manifest.Guest.Arch, SupplierAuthenticationRemoved: true,
		BootstrapIdentityRotated: true, RootAuxFlushConfirmed: true, GuestInitiatedShutdown: true, QEMUExitCode: 0,
	}
}

func writeBackendFile(t *testing.T, path string, data []byte, mode os.FileMode) string {
	t.Helper()
	if err := os.WriteFile(path, data, mode); err != nil {
		t.Fatal(err)
	}
	return path
}

func fileDigest(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return digest(data)
}

func directoryDigest(t *testing.T, path string) string {
	t.Helper()
	digest, err := hashDirectory(path)
	if err != nil {
		t.Fatal(err)
	}
	return digest
}

func digest(data []byte) string {
	hash := sha256.Sum256(data)
	return hex.EncodeToString(hash[:])
}

func stringPtr(value string) *string { return &value }
