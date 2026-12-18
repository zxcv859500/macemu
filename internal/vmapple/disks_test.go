package vmapple

import (
	"reflect"
	"strings"
	"testing"
)

func TestDiskArgsUsesReadOnlyBaseAndWritableQCOW2Overlay(t *testing.T) {
	args, err := DiskArgs(DiskConfig{
		AuxPath:         "/private/run/aux.img.trimmed",
		RootBasePath:    "/private/images/fixture/disk.qcow2",
		RootBaseFormat:  "qcow2",
		RootOverlayPath: "/private/run/root-overlay.qcow2",
	})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"-drive", "file=/private/run/aux.img.trimmed,if=pflash,format=raw",
		"-drive", "file=/private/images/fixture/disk.qcow2,if=pflash,format=qcow2,readonly=on",
		"-drive", "file=/private/run/aux.img.trimmed,if=none,id=aux,format=raw",
		"-drive", "if=none,id=root,driver=qcow2,file.driver=file,file.filename=/private/run/root-overlay.qcow2",
		"-device", "vmapple-virtio-blk-pci,variant=aux,drive=aux",
		"-device", "vmapple-virtio-blk-pci,variant=root,drive=root",
	}
	if !reflect.DeepEqual(args, want) {
		t.Fatalf("DiskArgs() = %#v, want %#v", args, want)
	}
}

func TestDiskArgsAcceptsQCOW2RootBaseOverUnixNBD(t *testing.T) {
	uri := "nbd+unix:///?socket=%2Fprivate%2Frun%2Froot-base-nbd.sock"
	args, err := DiskArgs(DiskConfig{
		AuxPath: "/private/run/aux.img.trimmed", RootBaseNBDURI: uri,
		RootBaseFormat: "qcow2", RootOverlayPath: "/private/run/root-overlay.qcow2",
	})
	if err != nil {
		t.Fatal(err)
	}
	if args[3] != "file="+uri+",if=pflash,format=qcow2,readonly=on" {
		t.Fatalf("pflash root drive=%q, want the read-only NBD base", args[3])
	}
}

func TestDiskArgsAcceptsRawRangeMappedPflashBaseOverUnixNBD(t *testing.T) {
	uri := "nbd+unix:///?socket=%2Fprivate%2Frun%2Frange-map.sock"
	args, err := DiskArgs(DiskConfig{
		AuxPath: "/private/run/aux.img.trimmed", RootBaseNBDURI: uri,
		RootBaseFormat: "raw", RootOverlayPath: "/private/run/root-overlay.qcow2",
	})
	if err != nil {
		t.Fatal(err)
	}
	if args[3] != "file="+uri+",if=pflash,format=raw,readonly=on" {
		t.Fatalf("pflash root drive=%q, want the read-only raw NBD map", args[3])
	}
}

func TestDiskArgsUsesNBDForWritableRootOverlay(t *testing.T) {
	uri := "nbd+unix:///?socket=%2Fprivate%2Frun%2Froot-overlay.sock"
	args, err := DiskArgs(DiskConfig{
		AuxPath: "/private/run/aux.img.trimmed", RootBaseNBDURI: "nbd+unix:///?socket=%2Fprivate%2Frun%2Froot-base.sock",
		RootBaseFormat: "qcow2", RootOverlayNBDURI: uri,
	})
	if err != nil {
		t.Fatal(err)
	}
	want := "if=none,id=root,driver=qcow2,file.driver=nbd,file.server.type=unix,file.server.path=/private/run/root-overlay.sock"
	if args[7] != want {
		t.Fatalf("root virtio drive=%q, want %q", args[7], want)
	}
}

func TestRestoreConfigArgsLoadsPersonalizedKernelPatchBundle(t *testing.T) {
	args, err := RestoreConfigArgs("/private/images/config.cpio")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"-device", "loader,file=/private/images/config.cpio,addr=0x120000000,force-raw=on"}
	if !reflect.DeepEqual(args, want) {
		t.Fatalf("RestoreConfigArgs() = %#v, want %#v", args, want)
	}
	for _, invalid := range []string{"config.cpio", "/private/config\x00.cpio"} {
		if _, err := RestoreConfigArgs(invalid); err == nil {
			t.Errorf("RestoreConfigArgs(%q) unexpectedly succeeded", invalid)
		}
	}
}

func TestDiskArgsEscapesQEMUOptionDelimiters(t *testing.T) {
	args, err := DiskArgs(DiskConfig{
		AuxPath:         "/private/run/aux,one.img",
		RootBasePath:    "/private/images/root\\base.raw",
		RootBaseFormat:  "raw",
		RootOverlayPath: "/private/run/root,overlay.qcow2",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(args[1], `aux\,one.img`) || !strings.Contains(args[3], `root\\base.raw`) || !strings.Contains(args[7], `root\,overlay.qcow2`) {
		t.Fatalf("DiskArgs() did not escape QEMU keyval delimiters: %#v", args)
	}
}

func TestDiskArgsRejectsInvalidFormatsAndPathAliases(t *testing.T) {
	valid := DiskConfig{
		AuxPath:         "/private/run/disk.raw",
		RootBasePath:    "/private/images/root.raw",
		RootBaseFormat:  "raw",
		RootOverlayPath: "/private/run/root-overlay.qcow2",
	}
	for _, test := range []struct {
		name   string
		mutate func(*DiskConfig)
		want   string
	}{
		{name: "relative path", mutate: func(c *DiskConfig) { c.AuxPath = "aux.raw" }, want: "absolute"},
		{name: "unsupported root format", mutate: func(c *DiskConfig) { c.RootBaseFormat = "vmdk" }, want: "unsupported root base format"},
		{name: "aliased root and overlay", mutate: func(c *DiskConfig) { c.RootOverlayPath = c.RootBasePath }, want: "must be distinct"},
		{name: "NUL path", mutate: func(c *DiskConfig) { c.AuxPath = "/tmp/aux\x00raw" }, want: "NUL"},
		{name: "both overlay transports", mutate: func(c *DiskConfig) { c.RootOverlayNBDURI = "nbd+unix:///?socket=%2Ftmp%2Fx.sock" }, want: "exactly one root overlay"},
		{name: "NBD query alias", mutate: func(c *DiskConfig) {
			c.RootOverlayPath = ""
			c.RootOverlayNBDURI = "nbd+unix:///?socket=%2Ftmp%2Fx.sock&export=other"
		}, want: "exactly one socket"},
	} {
		t.Run(test.name, func(t *testing.T) {
			config := valid
			test.mutate(&config)
			if _, err := DiskArgs(config); err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("DiskArgs error=%v, want substring %q", err, test.want)
			}
		})
	}
}
