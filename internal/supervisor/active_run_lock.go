package supervisor

import "os"

// ErrVMAlreadyActive indicates that this private run root already owns a VM.
var ErrVMAlreadyActive = errVMAlreadyActive

type activeRunLock struct {
	file *os.File
}
