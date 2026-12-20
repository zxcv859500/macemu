package stripenbd

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

const (
	nbdProxyClientFixedNewstyle = uint32(1 << 0)
	nbdProxyClientNoZeroes      = uint32(1 << 1)
	nbdProxyServerFixedNewstyle = uint16(1 << 0)
	nbdProxyServerNoZeroes      = uint16(1 << 1)
	nbdProxyServerReadOnly      = uint16(1 << 1)
	nbdProxyOptionExportName    = uint32(1)
	nbdProxyCommandRead         = uint16(0)
	nbdProxyCommandDisconnect   = uint16(2)
	nbdProxyRequestMagic        = uint32(0x25609513)
	nbdProxyReplyMagic          = uint32(0x67446698)
	nbdProxyMaxTransferBytes    = uint32(32 << 20)
)

// NBDProxy forwards a read-only decoded NBD export while recording its exported
// byte offsets. It is used above the QCOW2 container layer so qualification
// profiles describe guest disk LBAs rather than QCOW2 file offsets.
type NBDProxy struct {
	mu     sync.Mutex
	stream *net.UnixConn
	size   uint64
	next   uint64
	access *accessProfile
	closed bool
}

// ConnectNBDProxy connects to a private fixed-newstyle Unix-socket export.
// The upstream export must be read-only and its size must be block aligned.
func ConnectNBDProxy(socketPath string) (*NBDProxy, error) {
	if !filepath.IsAbs(socketPath) || filepath.Clean(socketPath) != socketPath || len(socketPath) >= 100 {
		return nil, ErrInvalidStore
	}
	info, err := os.Lstat(socketPath)
	if err != nil {
		return nil, fmt.Errorf("striped NBD: inspect upstream socket: %w", err)
	}
	if info.Mode()&os.ModeSocket == 0 || info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("striped NBD: upstream path is not a Unix socket")
	}
	conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: socketPath, Net: "unix"})
	if err != nil {
		return nil, fmt.Errorf("striped NBD: connect upstream export: %w", err)
	}
	proxy := &NBDProxy{stream: conn}
	if err := proxy.negotiate(); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("striped NBD: negotiate upstream export: %w", err)
	}
	return proxy, nil
}

func (proxy *NBDProxy) negotiate() error {
	var greeting [18]byte
	if _, err := io.ReadFull(proxy.stream, greeting[:]); err != nil {
		return err
	}
	if string(greeting[:8]) != "NBDMAGIC" || string(greeting[8:16]) != "IHAVEOPT" {
		return errors.New("unsupported NBD greeting")
	}
	serverFlags := binary.BigEndian.Uint16(greeting[16:18])
	if serverFlags&nbdProxyServerFixedNewstyle == 0 {
		return errors.New("upstream export does not support fixed-newstyle")
	}
	if serverFlags&nbdProxyServerReadOnly == 0 {
		return errors.New("upstream export is not read-only")
	}
	clientFlags := nbdProxyClientFixedNewstyle
	if serverFlags&nbdProxyServerNoZeroes != 0 {
		clientFlags |= nbdProxyClientNoZeroes
	}
	var flags [4]byte
	binary.BigEndian.PutUint32(flags[:], clientFlags)
	if _, err := proxy.stream.Write(flags[:]); err != nil {
		return err
	}
	var option [16]byte
	copy(option[:8], "IHAVEOPT")
	binary.BigEndian.PutUint32(option[8:12], nbdProxyOptionExportName)
	if _, err := proxy.stream.Write(option[:]); err != nil {
		return err
	}
	var export [10]byte
	if _, err := io.ReadFull(proxy.stream, export[:]); err != nil {
		return err
	}
	proxy.size = binary.BigEndian.Uint64(export[:8])
	if proxy.size == 0 || proxy.size > math.MaxInt64 || proxy.size%512 != 0 {
		return errors.New("upstream export has invalid size")
	}
	if clientFlags&nbdProxyClientNoZeroes == 0 {
		var padding [124]byte
		if _, err := io.ReadFull(proxy.stream, padding[:]); err != nil {
			return err
		}
	}
	return nil
}

func (proxy *NBDProxy) Size() uint64 { return proxy.size }

// SetReadDeadline bounds a blocked NBD read and is safe to call while ReadAt
// is waiting for a server response.
func (proxy *NBDProxy) SetReadDeadline(deadline time.Time) error {
	if proxy == nil || proxy.stream == nil {
		return ErrClosed
	}
	return proxy.stream.SetReadDeadline(deadline)
}

// ReadOnly reports that all modifying operations are rejected by this device.
func (proxy *NBDProxy) ReadOnly() bool { return true }

// EnableAccessProfile records decoded guest-disk byte offsets in a private
// profile file. It must be enabled before the proxy is served.
func (proxy *NBDProxy) EnableAccessProfile(path string) error {
	proxy.mu.Lock()
	defer proxy.mu.Unlock()
	if proxy.closed {
		return ErrClosed
	}
	if proxy.access != nil {
		return errors.New("striped NBD: access profile is already enabled")
	}
	profile, err := newAccessProfile(path, proxy.size, "guest_disk_bytes")
	if err != nil {
		return err
	}
	proxy.access = profile
	go profile.run()
	return nil
}

func (proxy *NBDProxy) ReadAt(p []byte, offset int64) (int, error) {
	if offset < 0 {
		return 0, os.ErrInvalid
	}
	if len(p) == 0 {
		return 0, nil
	}
	proxy.mu.Lock()
	defer proxy.mu.Unlock()
	if proxy.closed {
		return 0, ErrClosed
	}
	start := uint64(offset)
	if start >= proxy.size {
		return 0, io.EOF
	}
	want := min(uint64(len(p)), proxy.size-start)
	var transferred uint64
	for transferred < want {
		length := min(want-transferred, uint64(nbdProxyMaxTransferBytes))
		if err := proxy.readRequest(start+transferred, p[transferred:transferred+length]); err != nil {
			return int(transferred), err
		}
		transferred += length
	}
	if proxy.access != nil && transferred > 0 {
		proxy.access.record(start, transferred, accessRead)
	}
	if transferred < uint64(len(p)) {
		return int(transferred), io.EOF
	}
	return int(transferred), nil
}

func (proxy *NBDProxy) readRequest(offset uint64, target []byte) error {
	if len(target) == 0 || uint64(len(target)) > uint64(nbdProxyMaxTransferBytes) || offset > proxy.size || uint64(len(target)) > proxy.size-offset {
		return ErrOutOfBounds
	}
	if proxy.next == math.MaxUint64 {
		return errors.New("striped NBD: proxy request handle exhausted")
	}
	handle := proxy.next
	proxy.next++
	var request [28]byte
	binary.BigEndian.PutUint32(request[:4], nbdProxyRequestMagic)
	binary.BigEndian.PutUint16(request[6:8], nbdProxyCommandRead)
	binary.BigEndian.PutUint64(request[8:16], handle)
	binary.BigEndian.PutUint64(request[16:24], offset)
	binary.BigEndian.PutUint32(request[24:28], uint32(len(target)))
	if _, err := proxy.stream.Write(request[:]); err != nil {
		return err
	}
	var reply [16]byte
	if _, err := io.ReadFull(proxy.stream, reply[:]); err != nil {
		return err
	}
	if binary.BigEndian.Uint32(reply[:4]) != nbdProxyReplyMagic || binary.BigEndian.Uint64(reply[8:16]) != handle {
		return errors.New("malformed upstream NBD reply")
	}
	errno := binary.BigEndian.Uint32(reply[4:8])
	if errno != 0 {
		return syscall.Errno(errno)
	}
	_, err := io.ReadFull(proxy.stream, target)
	return err
}

func (proxy *NBDProxy) WriteAt(_ []byte, _ int64) (int, error) {
	return 0, syscall.EROFS
}

func (proxy *NBDProxy) TrimAt(_, _ uint64) error { return syscall.EROFS }
func (proxy *NBDProxy) Sync() error              { return nil }

// Close stops the access profile and disconnects from the upstream export.
func (proxy *NBDProxy) Close() error {
	proxy.mu.Lock()
	if proxy.closed {
		proxy.mu.Unlock()
		return nil
	}
	proxy.closed = true
	profile := proxy.access
	proxy.access = nil
	var disconnectErr error
	if proxy.stream != nil {
		var request [28]byte
		binary.BigEndian.PutUint32(request[:4], nbdProxyRequestMagic)
		binary.BigEndian.PutUint16(request[6:8], nbdProxyCommandDisconnect)
		if _, err := proxy.stream.Write(request[:]); err != nil && !errors.Is(err, net.ErrClosed) {
			disconnectErr = err
		}
		disconnectErr = errors.Join(disconnectErr, proxy.stream.Close())
		proxy.stream = nil
	}
	proxy.mu.Unlock()
	if profile != nil {
		disconnectErr = errors.Join(disconnectErr, profile.close())
	}
	return disconnectErr
}

var _ Device = (*NBDProxy)(nil)
