package vmapple

import (
	"reflect"
	"strings"
	"testing"
)

func TestBindMachineECID(t *testing.T) {
	cases := []struct {
		name     string
		args     []string
		ecid     string
		wantArgs []string
		wantErr  string
	}{
		{
			name:     "inject from image tuple",
			args:     []string{"-machine", "vmapple,graphics=off", "-S"},
			ecid:     "18446744073709551615",
			wantArgs: []string{"-machine", "vmapple,graphics=off,uuid=18446744073709551615", "-S"},
		},
		{
			name:     "preserve matching short form",
			args:     []string{"-M", "vmapple,uuid=42,graphics=off"},
			ecid:     "42",
			wantArgs: []string{"-M", "vmapple,uuid=42,graphics=off"},
		},
		{
			name:     "preserve matching equals form",
			args:     []string{"-machine=vmapple,uuid=42"},
			ecid:     "42",
			wantArgs: []string{"-machine=vmapple,uuid=42"},
		},
		{name: "reject mismatched identity", args: []string{"-machine", "vmapple,uuid=1"}, ecid: "2", wantErr: "does not match"},
		{name: "reject duplicate identity", args: []string{"-machine", "vmapple,uuid=2,uuid=2"}, ecid: "2", wantErr: "duplicate uuid"},
		{name: "reject empty identity", args: []string{"-machine", "vmapple,uuid"}, ecid: "2", wantErr: "requires a value"},
		{name: "reject duplicate machine", args: []string{"-machine", "vmapple", "-M", "vmapple"}, ecid: "2", wantErr: "exactly one machine"},
		{name: "reject different machine", args: []string{"-machine", "virt"}, ecid: "2", wantErr: "expected machine type"},
		{name: "reject missing machine", args: []string{"-S"}, ecid: "2", wantErr: "exactly one machine"},
		{name: "reject invalid ECID", args: []string{"-machine", "vmapple"}, ecid: "18446744073709551616", wantErr: "invalid manifest ECID"},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			original := append([]string(nil), test.args...)
			got, err := BindMachineECID(test.args, test.ecid)
			if test.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), test.wantErr) {
					t.Fatalf("BindMachineECID(%q, %q) error=%v, want %q", test.args, test.ecid, err, test.wantErr)
				}
				return
			}
			if err != nil || !reflect.DeepEqual(got, test.wantArgs) {
				t.Fatalf("BindMachineECID(%q, %q)=(%q, %v), want (%q, nil)", test.args, test.ecid, got, err, test.wantArgs)
			}
			if !reflect.DeepEqual(test.args, original) {
				t.Fatalf("BindMachineECID mutated caller args: got %q, want %q", test.args, original)
			}
		})
	}
}
