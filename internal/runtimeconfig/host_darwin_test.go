//go:build darwin

package runtimeconfig

import "testing"

func TestParseVMStatAvailable(t *testing.T) {
	output := `Mach Virtual Memory Statistics: (page size of 16384 bytes)
Pages free:                             100.
Pages active:                           200.
Pages inactive:                         300.
Pages speculative:                     50.
Pages wired down:                       400.
`
	got, err := parseVMStatAvailable(output)
	if err != nil {
		t.Fatal(err)
	}
	if want := uint64(450 * 16384); got != want {
		t.Fatalf("parseVMStatAvailable()=%d, want %d", got, want)
	}
}
