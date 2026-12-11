package supervisor

import (
	"errors"
	"io"
	"os"
	"sync"
)

type outputCapture struct {
	mu sync.Mutex

	limit      int64
	used       int64
	discarded  int64
	stdout     *os.File
	stderr     *os.File
	stdoutUsed int64
	stderrUsed int64
	writeErr   error
}

type outputStream struct {
	capture *outputCapture
	name    string
	file    *os.File
}

type outputCaptureStats struct {
	StdoutBytes    int64
	StderrBytes    int64
	DiscardedBytes int64
	Truncated      bool
	Error          error
}

func newOutputCapture(stdout, stderr *os.File, limit int64) *outputCapture {
	return &outputCapture{stdout: stdout, stderr: stderr, limit: limit}
}

func (c *outputCapture) writers() (io.Writer, io.Writer) {
	return &outputStream{capture: c, name: "stdout", file: c.stdout},
		&outputStream{capture: c, name: "stderr", file: c.stderr}
}

func (w *outputStream) Write(data []byte) (int, error) {
	c := w.capture
	c.mu.Lock()
	defer c.mu.Unlock()
	requested := int64(len(data))
	if c.writeErr != nil || c.used >= c.limit {
		c.discarded += requested
		return len(data), nil
	}
	allowed := requested
	if remaining := c.limit - c.used; allowed > remaining {
		allowed = remaining
	}
	written := int64(0)
	if allowed > 0 {
		n, err := w.file.Write(data[:int(allowed)])
		written = int64(n)
		c.used += written
		if w.name == "stdout" {
			c.stdoutUsed += written
		} else {
			c.stderrUsed += written
		}
		if err != nil {
			c.writeErr = err
		} else if written != allowed {
			c.writeErr = io.ErrShortWrite
		}
	}
	c.discarded += requested - written
	return len(data), nil
}

func (c *outputCapture) close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	var closeErr error
	for _, file := range []*os.File{c.stdout, c.stderr} {
		if err := file.Sync(); err != nil {
			closeErr = errors.Join(closeErr, err)
		}
		if err := file.Close(); err != nil {
			closeErr = errors.Join(closeErr, err)
		}
	}
	c.writeErr = errors.Join(c.writeErr, closeErr)
	return c.writeErr
}

func (c *outputCapture) stats() outputCaptureStats {
	c.mu.Lock()
	defer c.mu.Unlock()
	return outputCaptureStats{
		StdoutBytes:    c.stdoutUsed,
		StderrBytes:    c.stderrUsed,
		DiscardedBytes: c.discarded,
		Truncated:      c.discarded > 0,
		Error:          c.writeErr,
	}
}
