package supervisor

import (
	"context"
	"strings"
	"testing"

	"github.com/zxcv859500/macemu/internal/storage"
)

func TestValidateVMappleDiskArgs(t *testing.T) {
	cases := []struct {
		name    string
		args    []string
		wantErr string
	}{
		{name: "machine short form", args: []string{"-M", "vmapple,uuid=1", "-device", "virtio-net-pci"}},
		{name: "machine equals form", args: []string{"-machine=vmapple,uuid=1"}},
		{name: "missing machine", args: []string{"-S"}, wantErr: "exactly one"},
		{name: "wrong machine", args: []string{"-machine", "virt,accel=tcg"}, wantErr: "require the vmapple machine"},
		{name: "duplicate machine", args: []string{"-machine", "vmapple", "-M", "vmapple"}, wantErr: "exactly one"},
		{name: "existing drive", args: []string{"-machine", "vmapple", "-drive", "file=disk.img"}, wantErr: "conflicts"},
		{name: "existing blockdev", args: []string{"-machine", "vmapple", "-blockdev=node-name=disk"}, wantErr: "conflicts"},
		{name: "external UUID", args: []string{"-machine", "vmapple", "-uuid", "00000000-0000-0000-0000-000000000001"}, wantErr: "conflicts"},
		{name: "existing managed device", args: []string{"-machine", "vmapple", "-device", "vmapple-virtio-blk-pci,variant=root"}, wantErr: "managed vmapple disk devices"},
		{name: "missing machine value", args: []string{"-machine"}, wantErr: "requires a value"},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			err := validateVMappleDiskArgs(test.args)
			if test.wantErr == "" {
				if err != nil {
					t.Fatalf("validateVMappleDiskArgs(%q): %v", test.args, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), test.wantErr) {
				t.Fatalf("validateVMappleDiskArgs(%q)=%v, want error containing %q", test.args, err, test.wantErr)
			}
		})
	}
}

func TestPrepareVMappleDisksWithoutOptInIsNoop(t *testing.T) {
	overlay, args, err := prepareVMappleDisks(context.Background(), DaemonConfig{})
	if err != nil || overlay != nil || args != nil {
		t.Fatalf("prepareVMappleDisks without disk config = (%v, %v, %v), want nil result", overlay, args, err)
	}
}

func TestVMappleStorageBudgetsCoverStagingAndFullRootGrowth(t *testing.T) {
	input := storage.Inputs{
		RunRootAuxCopyBytes:    storage.Bound{Known: true},
		RunWritableGrowthBytes: storage.Bound{Bytes: 96 << 20, Known: true},
		RetainedFreeSpaceBytes: storage.Bound{Bytes: 8 << 20, Known: true},
	}
	prepared := vmapplePreparationBudget(input)
	if prepared.RunRootAuxCopyBytes.Bytes != 32<<20 || !prepared.RunRootAuxCopyBytes.Known {
		t.Fatalf("vmapple preparation AUX budget=%+v, want at least 32 MiB", prepared.RunRootAuxCopyBytes)
	}
	rootBudget, err := vmappleRootGrowthBudget(prepared, 64<<20)
	if err != nil {
		t.Fatal(err)
	}
	if rootBudget.RunWritableGrowthBytes.Bytes != 96<<20 || rootBudget.RetainedFreeSpaceBytes.Bytes != 8<<20 {
		t.Fatalf("runtime root budget=%+v, want preserved larger growth bound and reserve", rootBudget)
	}
	rootBudget, err = vmappleRootGrowthBudget(prepared, 128<<20)
	if err != nil {
		t.Fatal(err)
	}
	if rootBudget.RunWritableGrowthBytes.Bytes != 128<<20 || rootBudget.RunRootAuxCopyBytes.Bytes != 0 {
		t.Fatalf("runtime root budget=%+v, want full root virtual size without re-counting staged AUX", rootBudget)
	}
}
