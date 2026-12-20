package qcow2overlay

import (
	"encoding/json"
	"reflect"
	"testing"
)

func TestRootOwnedRangesMergesAllocatedAndSkipsBackingExtents(t *testing.T) {
	var extents []qcow2MapExtent
	if err := json.Unmarshal([]byte(`[
		{"start":0,"length":4096,"depth":1},
		{"start":4096,"length":4096,"depth":0},
		{"start":8192,"length":4096,"depth":0},
		{"start":12288,"length":4096,"depth":2}
	]`), &extents); err != nil {
		t.Fatal(err)
	}
	ranges, err := rootOwnedRanges(extents, 16<<10)
	if err != nil {
		t.Fatal(err)
	}
	want := []compactionRange{{start: 4096, end: 12288}}
	if !reflect.DeepEqual(ranges, want) {
		t.Fatalf("root-owned ranges = %+v, want %+v", ranges, want)
	}
}

func TestRootOwnedRangesRejectsIncompleteOrMalformedMaps(t *testing.T) {
	tests := []struct {
		name string
		data string
	}{
		{name: "gap", data: `[{"start":0,"length":4096,"depth":0},{"start":8192,"length":8192,"depth":1}]`},
		{name: "overlap", data: `[{"start":0,"length":8192,"depth":0},{"start":4096,"length":12288,"depth":1}]`},
		{name: "missing depth", data: `[{"start":0,"length":16384}]`},
		{name: "zero length", data: `[{"start":0,"length":0,"depth":0}]`},
		{name: "out of bounds", data: `[{"start":0,"length":16385,"depth":0}]`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var extents []qcow2MapExtent
			if err := json.Unmarshal([]byte(test.data), &extents); err != nil {
				t.Fatal(err)
			}
			if _, err := rootOwnedRanges(extents, 16<<10); err == nil {
				t.Fatal("malformed QCOW2 map was accepted")
			}
		})
	}
}

func TestUnionCompactionRangesMergesOverlapAndAdjacency(t *testing.T) {
	got := unionCompactionRanges(
		[]compactionRange{{start: 4096, end: 8192}, {start: 16384, end: 20480}},
		[]compactionRange{{start: 0, end: 4096}, {start: 6144, end: 10240}},
	)
	want := []compactionRange{{start: 0, end: 10240}, {start: 16384, end: 20480}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("union = %+v, want %+v", got, want)
	}
}
