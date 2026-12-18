//go:build !cgo

package indexeddeflate

type zlibIndexer struct{}

func newZlibIndexer(uint64) (*zlibIndexer, error) { return nil, ErrIndexBuildRequires }
func (*zlibIndexer) Feed([]byte) error            { return ErrIndexBuildRequires }
func (*zlibIndexer) Finish(uint64, uint64) error  { return ErrIndexBuildRequires }
func (*zlibIndexer) Checkpoints() ([]Checkpoint, error) {
	return nil, ErrIndexBuildRequires
}
func (*zlibIndexer) CRC32() uint32 { return 0 }
func (*zlibIndexer) Close()        {}
