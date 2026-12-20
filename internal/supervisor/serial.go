package supervisor

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const serialSocketName = "serial-chardev.sock"

type serialCapture struct {
	mu        sync.Mutex
	writeMu   sync.Mutex
	listener  *net.UnixListener
	conn      *net.UnixConn
	file      *os.File
	limit     int64
	used      int64
	discarded int64
	writeErr  error
	closing   bool
	done      chan struct{}
	closeOnce sync.Once
	closeErr  error
}

type serialCaptureStats struct {
	Bytes          int64
	DiscardedBytes int64
	Truncated      bool
	Error          error
}

func serialSocketPath(qmpPath string) string {
	return filepath.Join(filepath.Dir(qmpPath), serialSocketName)
}

func escapeQEMUKeyval(value string) string {
	return strings.NewReplacer(`\`, `\\`, `,`, `\,`).Replace(value)
}

func serialQEMUArgs(socketPath string) []string {
	return []string{
		"-chardev", "socket,id=macemu_serial,path=" + escapeQEMUKeyval(socketPath) + ",server=off",
		"-serial", "chardev:macemu_serial",
	}
}

func newSerialCapture(filePath, socketPath string, limit int64) (*serialCapture, error) {
	file, err := createLog(filePath)
	if err != nil {
		return nil, err
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: socketPath, Net: "unix"})
	if err != nil {
		_ = file.Close()
		return nil, err
	}
	listener.SetUnlinkOnClose(true)
	if err := os.Chmod(socketPath, 0o600); err != nil {
		_ = listener.Close()
		_ = file.Close()
		return nil, err
	}
	capture := &serialCapture{
		listener: listener,
		file:     file,
		limit:    limit,
		done:     make(chan struct{}),
	}
	go capture.read()
	return capture, nil
}

func (c *serialCapture) read() {
	defer close(c.done)
	conn, err := c.listener.AcceptUnix()
	if err != nil {
		c.mu.Lock()
		if !c.closing {
			c.writeErr = fmt.Errorf("accept serial chardev connection: %w", err)
		}
		c.mu.Unlock()
		return
	}
	c.mu.Lock()
	if c.closing {
		c.mu.Unlock()
		_ = conn.Close()
		return
	}
	c.conn = conn
	c.mu.Unlock()
	defer func() {
		_ = conn.Close()
		c.mu.Lock()
		if c.conn == conn {
			c.conn = nil
		}
		c.mu.Unlock()
	}()

	buffer := make([]byte, 32*1024)
	for {
		n, readErr := conn.Read(buffer)
		if n > 0 {
			c.record(buffer[:n])
		}
		if readErr != nil {
			if !errors.Is(readErr, io.EOF) {
				c.mu.Lock()
				if !c.closing && c.writeErr == nil {
					c.writeErr = fmt.Errorf("read serial chardev: %w", readErr)
				}
				c.mu.Unlock()
			}
			return
		}
	}
}

func (c *serialCapture) record(data []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	requested := int64(len(data))
	if c.writeErr != nil || c.used >= c.limit {
		c.discarded += requested
		return
	}
	allowed := requested
	if remaining := c.limit - c.used; allowed > remaining {
		allowed = remaining
	}
	written, err := c.file.Write(data[:int(allowed)])
	c.used += int64(written)
	c.discarded += requested - int64(written)
	if err != nil {
		c.writeErr = err
	} else if int64(written) != allowed {
		c.writeErr = io.ErrShortWrite
	}
}

func (c *serialCapture) write(ctx context.Context, data []byte) (int, error) {
	if ctx == nil {
		return 0, errors.New("serial input: nil context")
	}
	if err := validateSerialInput(string(data)); err != nil {
		return 0, err
	}
	return c.writeBytes(ctx, data)
}

// interrupt sends the single terminal interrupt byte. It is intentionally a
// separate operation so general serial input can remain printable-only.
func (c *serialCapture) interrupt(ctx context.Context) (int, error) {
	return c.writeBytes(ctx, []byte{0x03})
}

func (c *serialCapture) writeBytes(ctx context.Context, data []byte) (int, error) {
	if ctx == nil {
		return 0, errors.New("serial input: nil context")
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	c.mu.Lock()
	if c.closing {
		c.mu.Unlock()
		return 0, errors.New("serial input: capture is closing")
	}
	conn := c.conn
	c.mu.Unlock()
	if conn == nil {
		return 0, errors.New("serial input: QEMU serial connection is not ready")
	}
	deadline := time.Now().Add(5 * time.Second)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	if err := conn.SetWriteDeadline(deadline); err != nil {
		return 0, fmt.Errorf("serial input: set write deadline: %w", err)
	}
	defer conn.SetWriteDeadline(time.Time{})
	sent := 0
	for sent < len(data) {
		written, err := conn.Write(data[sent:])
		sent += written
		if err != nil {
			return sent, fmt.Errorf("serial input: write: %w", err)
		}
		if written == 0 {
			return sent, io.ErrShortWrite
		}
	}
	return sent, nil
}

func (c *serialCapture) close() error {
	c.closeOnce.Do(func() {
		c.writeMu.Lock()
		defer c.writeMu.Unlock()
		c.mu.Lock()
		c.closing = true
		listener, conn := c.listener, c.conn
		c.mu.Unlock()
		if conn != nil {
			_ = conn.Close()
		}
		if listener != nil {
			_ = listener.Close()
		}
		<-c.done

		c.mu.Lock()
		if c.file != nil {
			if err := c.file.Sync(); err != nil {
				c.closeErr = errors.Join(c.closeErr, err)
			}
			if err := c.file.Close(); err != nil {
				c.closeErr = errors.Join(c.closeErr, err)
			}
			c.file = nil
		}
		c.closeErr = errors.Join(c.closeErr, c.writeErr)
		c.mu.Unlock()
	})
	return c.closeErr
}

func (c *serialCapture) stats() serialCaptureStats {
	c.mu.Lock()
	defer c.mu.Unlock()
	return serialCaptureStats{
		Bytes:          c.used,
		DiscardedBytes: c.discarded,
		Truncated:      c.discarded > 0,
		Error:          errors.Join(c.writeErr, c.closeErr),
	}
}
