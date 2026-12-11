package imagemanifest

import (
	"encoding/binary"
	"encoding/hex"
	"math"
	"strconv"
	"strings"
	"testing"
)

func TestDecodeMachineIdentifierECIDPreservesUint64(t *testing.T) {
	for _, test := range []struct {
		name  string
		value uint64
		width int
	}{
		{name: "one byte", value: 42, width: 1},
		{name: "two bytes", value: 0x1234, width: 2},
		{name: "four bytes", value: 0x12345678, width: 4},
		{name: "eight bytes", value: 0x123456789abcdef0, width: 8},
		{name: "maximum uint64", value: math.MaxUint64, width: 16},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := DecodeMachineIdentifierECID(machineIdentifierPlist(test.value, test.width))
			if err != nil {
				t.Fatal(err)
			}
			if want := strconv.FormatUint(test.value, 10); got != want {
				t.Fatalf("ECID=%q, want %q", got, want)
			}
		})
	}
}

func TestDecodeMachineIdentifierECIDReadsStandardBinaryPlistFixtures(t *testing.T) {
	for _, test := range []struct {
		name string
		hex  string
		want string
	}{
		{
			name: "standard 64-bit integer",
			hex:  "62706c6973743030d10102544543494413123456789abcdef0080b100000000000000101000000000000000300000000000000000000000000000019",
			want: "1311768467463790320",
		},
		{
			name: "standard maximum unsigned integer",
			hex:  "62706c6973743030d101025445434944140000000000000000ffffffffffffffff080b100000000000000101000000000000000300000000000000000000000000000021",
			want: "18446744073709551615",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			data, err := hex.DecodeString(test.hex)
			if err != nil {
				t.Fatal(err)
			}
			got, err := DecodeMachineIdentifierECID(data)
			if err != nil {
				t.Fatal(err)
			}
			if got != test.want {
				t.Fatalf("ECID=%q, want %q", got, test.want)
			}
		})
	}
}

func TestDecodeMachineIdentifierECIDRejectsMalformedPlists(t *testing.T) {
	for _, test := range []struct {
		name   string
		mutate func([]byte)
		want   string
	}{
		{
			name: "wrong magic",
			mutate: func(data []byte) {
				data[0] = 'x'
			},
			want: "expected a binary plist",
		},
		{
			name: "nonzero trailer reserved byte",
			mutate: func(data []byte) {
				data[len(data)-32] = 1
			},
			want: "trailer reserved bytes",
		},
		{
			name: "extra dictionary key",
			mutate: func(data []byte) {
				data[8] = 0xd2
			},
			want: "exactly one ECID key",
		},
		{
			name: "wrong property key",
			mutate: func(data []byte) {
				copy(data[12:16], "UUID")
			},
			want: "expected only the ECID key",
		},
		{
			name: "non-integer ECID",
			mutate: func(data []byte) {
				data[16] = 0x09
			},
			want: "binary plist integer",
		},
		{
			name: "negative ECID",
			mutate: func(data []byte) {
				data[17] = 0x80
			},
			want: "ECID integer is negative",
		},
		{
			name: "out-of-range dictionary reference",
			mutate: func(data []byte) {
				data[9] = 0xff
			},
			want: "invalid root dictionary references",
		},
		{
			name: "duplicate object offset",
			mutate: func(data []byte) {
				offsetTable := len(data) - 32 - 3
				data[offsetTable+2] = 11
			},
			want: "duplicate binary plist object offsets",
		},
		{
			name: "invalid offset table width",
			mutate: func(data []byte) {
				data[len(data)-26] = 3
			},
			want: "unsupported binary plist reference width",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			data := machineIdentifierPlist(0x12345678, 4)
			test.mutate(data)
			if _, err := DecodeMachineIdentifierECID(data); err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("DecodeMachineIdentifierECID error=%v, want substring %q", err, test.want)
			}
		})
	}
	overflow := machineIdentifierPlist(math.MaxUint64, 16)
	overflow[17] = 1
	if _, err := DecodeMachineIdentifierECID(overflow); err == nil || !strings.Contains(err.Error(), "ECID integer exceeds uint64") {
		t.Fatalf("128-bit overflow error=%v", err)
	}
	if _, err := DecodeMachineIdentifierECID([]byte("<?xml version=\"1.0\"?><plist/>")); err == nil {
		t.Fatal("XML plist unexpectedly succeeded")
	}
}

func machineIdentifierPlist(ecid uint64, integerWidth int) []byte {
	data := []byte("bplist00")
	data = append(data, 0xd1, 0x01, 0x02) // One key and one value reference.
	data = append(data, 0x54, 'E', 'C', 'I', 'D')
	exponent := byte(0)
	for 1<<exponent < integerWidth {
		exponent++
	}
	data = append(data, 0x10|exponent)
	integer := make([]byte, integerWidth)
	if integerWidth == 16 {
		binary.BigEndian.PutUint64(integer[8:], ecid)
	} else {
		for i := range integer {
			shift := uint((len(integer) - i - 1) * 8)
			integer[i] = byte(ecid >> shift)
		}
	}
	data = append(data, integer...)
	offsetTable := len(data)
	data = append(data, 8, 11, 16)
	trailer := make([]byte, 32)
	trailer[6], trailer[7] = 1, 1
	binary.BigEndian.PutUint64(trailer[8:16], 3)
	binary.BigEndian.PutUint64(trailer[16:24], 0)
	binary.BigEndian.PutUint64(trailer[24:32], uint64(offsetTable))
	return append(data, trailer...)
}
