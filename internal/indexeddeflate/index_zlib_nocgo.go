//go:build !cgo

package indexeddeflate

import (
	"context"
	"io"
)

type zlibIndexer struct{}

func newZlibIndexer(uint64) (*zlibIndexer, error) { return nil, ErrIndexBuildRequires }
func (*zlibIndexer) Feed([]byte) error            { return ErrIndexBuildRequires }
func (*zlibIndexer) Finish(uint64, uint64) error  { return ErrIndexBuildRequires }
func (*zlibIndexer) Checkpoints() ([]Checkpoint, error) {
	return nil, ErrIndexBuildRequires
}
func (*zlibIndexer) CRC32() uint32 { return 0 }
func (*zlibIndexer) Close()        {}

func decodeCheckpointRegion(context.Context, io.ReaderAt, Checkpoint, uint64, uint64) ([]byte, error) {
	return nil, ErrIndexBuildRequires
}
