package stripenbd

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"syscall"
)

const (
	nbdHandshakeFixedNewstyle = uint16(1 << 0)
	nbdHandshakeNoZeroes      = uint16(1 << 1)
	nbdClientFixedNewstyle    = uint32(1 << 0)
	nbdClientNoZeroes         = uint32(1 << 1)
	nbdServerHasFlags         = uint16(1 << 0)
	nbdServerReadOnly         = uint16(1 << 1)
	nbdServerFlush            = uint16(1 << 2)
	nbdServerTrim             = uint16(1 << 5)
	nbdOptionExportName       = uint32(1)
	nbdOptionInfo             = uint32(6)
	nbdOptionGo               = uint32(7)
	nbdOptionReplyMagic       = uint64(0x0003e889045565a9)
	nbdOptionReplyAck         = uint32(1)
	nbdOptionReplyInfo        = uint32(3)
	nbdOptionReplyErrUnsup    = uint32(0x80000001)
	nbdInfoExport             = uint16(0)
	nbdInfoName               = uint16(1)
	nbdInfoDescription        = uint16(2)
	nbdInfoBlockSize          = uint16(3)
	nbdCommandRead            = uint16(0)
	nbdCommandWrite           = uint16(1)
	nbdCommandDisconnect      = uint16(2)
	nbdCommandFlush           = uint16(3)
	nbdCommandTrim            = uint16(4)
	nbdCommandFlagFUA         = uint16(1)
	nbdRequestMagic           = uint32(0x25609513)
	nbdReplyMagic             = uint32(0x67446698)
	nbdTransmissionMask       = uint16(1 << 15)
	nbdMaxRequestBytes        = 32 << 20
	nbdParallelReadLimit      = 1 << 20
	nbdMaxParallelReads       = 16
)

// Device is the block I/O surface exposed by the fixed-newstyle NBD server.
type Device interface {
	Size() uint64
	ReadAt([]byte, int64) (int, error)
	WriteAt([]byte, int64) (int, error)
	TrimAt(uint64, uint64) error
	Sync() error
}

// Server exposes one block device through QEMU's fixed-newstyle NBD protocol on a Unix socket.
type Server struct {
	listener   *net.UnixListener
	store      Device
	mu         sync.Mutex
	conns      map[*net.UnixConn]struct{}
	closing    bool
	requestErr error
	readSlots  chan struct{}
	clients    sync.WaitGroup
	accept     chan error
	done       chan struct{}
}

// Start creates a private Unix socket and starts accepting NBD clients.
func Start(socketPath string, store Device) (*Server, error) {
	if store == nil || !filepath.IsAbs(socketPath) || filepath.Clean(socketPath) != socketPath || len(socketPath) >= 100 {
		return nil, ErrInvalidStore
	}
	if err := requirePrivateDirectory(filepath.Dir(socketPath)); err != nil {
		return nil, err
	}
	if _, err := os.Lstat(socketPath); err == nil {
		return nil, fmt.Errorf("striped NBD: socket path already exists")
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	address := &net.UnixAddr{Name: socketPath, Net: "unix"}
	listener, err := net.ListenUnix("unix", address)
	if err != nil {
		return nil, fmt.Errorf("striped NBD: listen: %w", err)
	}
	listener.SetUnlinkOnClose(true)
	if err := os.Chmod(socketPath, 0o600); err != nil {
		_ = listener.Close()
		return nil, fmt.Errorf("striped NBD: set socket permissions: %w", err)
	}
	server := &Server{
		listener:  listener,
		store:     store,
		conns:     make(map[*net.UnixConn]struct{}),
		readSlots: make(chan struct{}, nbdMaxParallelReads),
		accept:    make(chan error, 1),
		done:      make(chan struct{}),
	}
	go server.acceptLoop()
	return server, nil
}

// StartReadOnly exposes a Device as an immutable NBD export. The wrapper
// advertises read-only flags and rejects writes and trims before they can
// reach the underlying device.
func StartReadOnly(socketPath string, device Device) (*Server, error) {
	if device == nil {
		return nil, ErrInvalidStore
	}
	return Start(socketPath, readOnlyDevice{Device: device})
}

type readOnlyDevice struct{ Device }

func (readOnlyDevice) ReadOnly() bool { return true }

func (readOnlyDevice) WriteAt([]byte, int64) (int, error) { return 0, syscall.EROFS }

func (readOnlyDevice) TrimAt(uint64, uint64) error { return syscall.EROFS }

func requirePrivateDirectory(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("striped NBD: inspect socket directory: %w", err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("striped NBD: socket directory must be private and not a symlink")
	}
	return nil
}

func (s *Server) acceptLoop() {
	defer close(s.done)
	for {
		conn, err := s.listener.AcceptUnix()
		if err != nil {
			s.mu.Lock()
			closing := s.closing
			s.mu.Unlock()
			if !closing && !errors.Is(err, net.ErrClosed) {
				s.accept <- err
			}
			return
		}
		s.mu.Lock()
		if s.closing {
			s.mu.Unlock()
			_ = conn.Close()
			continue
		}
		s.conns[conn] = struct{}{}
		s.clients.Add(1)
		s.mu.Unlock()
		go func() {
			defer s.clients.Done()
			defer func() {
				s.mu.Lock()
				delete(s.conns, conn)
				s.mu.Unlock()
				_ = conn.Close()
			}()
			if err := s.serveClient(conn); err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
				s.mu.Lock()
				if !s.closing {
					select {
					case s.accept <- err:
					default:
					}
				}
				s.mu.Unlock()
			}
		}()
	}
}

// Err reports the first asynchronous server or client protocol error, if any.
func (s *Server) Err() error {
	s.mu.Lock()
	requestErr := s.requestErr
	s.mu.Unlock()
	if requestErr != nil {
		return requestErr
	}
	select {
	case err := <-s.accept:
		return err
	default:
		return nil
	}
}

// Close stops accepting clients, closes active connections, and waits for handlers.
func (s *Server) Close() error {
	s.mu.Lock()
	if s.closing {
		s.mu.Unlock()
		return nil
	}
	s.closing = true
	for conn := range s.conns {
		_ = conn.Close()
	}
	s.mu.Unlock()
	err := s.listener.Close()
	<-s.done
	s.clients.Wait()
	if errors.Is(err, net.ErrClosed) {
		err = nil
	}
	s.mu.Lock()
	requestErr := s.requestErr
	s.mu.Unlock()
	return errors.Join(err, requestErr)
}

func (s *Server) serveClient(conn *net.UnixConn) error {
	var pendingReads sync.WaitGroup
	var responseMu sync.Mutex
	defer pendingReads.Wait()
	readOnly := false
	if readOnlyStore, ok := s.store.(interface{ ReadOnly() bool }); ok {
		readOnly = readOnlyStore.ReadOnly()
	}
	var greeting [18]byte
	copy(greeting[:8], "NBDMAGIC")
	copy(greeting[8:16], "IHAVEOPT")
	binary.BigEndian.PutUint16(greeting[16:18], nbdHandshakeFixedNewstyle|nbdHandshakeNoZeroes)
	if err := writeFull(conn, greeting[:]); err != nil {
		return err
	}
	var clientFlags [4]byte
	if _, err := io.ReadFull(conn, clientFlags[:]); err != nil {
		return err
	}
	flags := binary.BigEndian.Uint32(clientFlags[:])
	if flags&nbdClientFixedNewstyle == 0 || flags&^(nbdClientFixedNewstyle|nbdClientNoZeroes) != 0 {
		return errors.New("striped NBD: invalid client handshake flags")
	}
	for {
		var option [16]byte
		if _, err := io.ReadFull(conn, option[:]); err != nil {
			return err
		}
		if string(option[:8]) != "IHAVEOPT" {
			return errors.New("striped NBD: malformed option magic")
		}
		kind := binary.BigEndian.Uint32(option[8:12])
		length := binary.BigEndian.Uint32(option[12:16])
		if length > 4096 {
			return errors.New("striped NBD: oversized option payload")
		}
		payload := make([]byte, length)
		if _, err := io.ReadFull(conn, payload); err != nil {
			return err
		}
		switch kind {
		case nbdOptionExportName:
			if length != 0 {
				return errors.New("striped NBD: only the default export is supported")
			}
			if err := s.writeExportInfo(conn, flags); err != nil {
				return err
			}
			goto transmission
		case nbdOptionInfo, nbdOptionGo:
			name, requested, err := parseInfoRequest(payload)
			if err != nil {
				return err
			}
			if name != "" {
				if err := writeOptionReply(conn, kind, nbdOptionReplyErrUnsup, nil); err != nil {
					return err
				}
				continue
			}
			if err := s.writeNegotiatedInfo(conn, kind, requested); err != nil {
				return err
			}
			if kind == nbdOptionGo {
				goto transmission
			}
		default:
			if err := writeOptionReply(conn, kind, nbdOptionReplyErrUnsup, nil); err != nil {
				return err
			}
		}
	}

transmission:
	var header [28]byte
	for {
		if _, err := io.ReadFull(conn, header[:]); err != nil {
			return err
		}
		if binary.BigEndian.Uint32(header[:4]) != nbdRequestMagic || binary.BigEndian.Uint16(header[6:8])&nbdTransmissionMask != 0 {
			return errors.New("striped NBD: malformed request header")
		}
		flags := binary.BigEndian.Uint16(header[4:6])
		command := binary.BigEndian.Uint16(header[6:8])
		handle := binary.BigEndian.Uint64(header[8:16])
		offset := binary.BigEndian.Uint64(header[16:24])
		length := binary.BigEndian.Uint32(header[24:28])
		if command == nbdCommandDisconnect {
			return nil
		}
		if length > nbdMaxRequestBytes {
			return errors.New("striped NBD: request exceeds transfer limit")
		}
		var payload []byte
		if command == nbdCommandWrite {
			payload = make([]byte, length)
			if _, err := io.ReadFull(conn, payload); err != nil {
				return err
			}
		}
		errno, requestErr := s.execute(command, flags, offset, length, payload)
		if requestErr != nil {
			s.recordRequestError(fmt.Errorf("NBD command %d offset %d length %d: %w", command, offset, length, requestErr))
		}
		if command == nbdCommandRead && errno == 0 && readOnly && length <= nbdParallelReadLimit {
			s.readSlots <- struct{}{}
			pendingReads.Add(1)
			go func(handle, offset uint64, length uint32) {
				defer pendingReads.Done()
				defer func() { <-s.readSlots }()
				buffer := make([]byte, length)
				if _, err := s.store.ReadAt(buffer, int64(offset)); err != nil {
					s.recordRequestError(fmt.Errorf("NBD read offset %d length %d: %w", offset, length, err))
					responseMu.Lock()
					writeErr := writeReply(conn, handle, errnoCode(err))
					responseMu.Unlock()
					if writeErr != nil {
						s.recordRequestError(fmt.Errorf("NBD read reply handle %d: %w", handle, writeErr))
					}
					return
				}
				responseMu.Lock()
				writeErr := writeReply(conn, handle, 0)
				if writeErr == nil {
					writeErr = writeFull(conn, buffer)
				}
				responseMu.Unlock()
				if writeErr != nil {
					s.recordRequestError(fmt.Errorf("NBD read reply handle %d: %w", handle, writeErr))
				}
			}(handle, offset, length)
			continue
		}
		if command == nbdCommandRead && errno == 0 {
			buffer := make([]byte, length)
			if _, err := s.store.ReadAt(buffer, int64(offset)); err != nil {
				s.recordRequestError(fmt.Errorf("NBD read offset %d length %d: %w", offset, length, err))
				errno = errnoCode(err)
			}
			responseMu.Lock()
			writeErr := writeReply(conn, handle, errno)
			if writeErr == nil && errno == 0 {
				writeErr = writeFull(conn, buffer)
			}
			responseMu.Unlock()
			if writeErr != nil {
				return writeErr
			}
			continue
		}
		responseMu.Lock()
		replyErr := writeReply(conn, handle, errno)
		responseMu.Unlock()
		if replyErr != nil {
			return replyErr
		}
	}
}

func (s *Server) writeExportInfo(conn net.Conn, clientFlags uint32) error {
	var export [10]byte
	binary.BigEndian.PutUint64(export[:8], s.store.Size())
	binary.BigEndian.PutUint16(export[8:10], s.transmissionFlags())
	if err := writeFull(conn, export[:]); err != nil {
		return err
	}
	if clientFlags&nbdClientNoZeroes == 0 {
		var padding [124]byte
		return writeFull(conn, padding[:])
	}
	return nil
}

func (s *Server) writeNegotiatedInfo(conn net.Conn, option uint32, requested []uint16) error {
	export := make([]byte, 12)
	binary.BigEndian.PutUint16(export[:2], nbdInfoExport)
	binary.BigEndian.PutUint64(export[2:10], s.store.Size())
	binary.BigEndian.PutUint16(export[10:12], s.transmissionFlags())
	if err := writeOptionReply(conn, option, nbdOptionReplyInfo, export); err != nil {
		return err
	}
	for _, infoType := range requested {
		switch infoType {
		case nbdInfoExport:
			continue
		case nbdInfoName:
			data := []byte{0, byte(nbdInfoName)}
			if err := writeOptionReply(conn, option, nbdOptionReplyInfo, data); err != nil {
				return err
			}
		case nbdInfoDescription:
			data := []byte{0, byte(nbdInfoDescription)}
			data = append(data, []byte("MacEmu striped QCOW2 backing")...)
			if err := writeOptionReply(conn, option, nbdOptionReplyInfo, data); err != nil {
				return err
			}
		case nbdInfoBlockSize:
			data := make([]byte, 14)
			binary.BigEndian.PutUint16(data[:2], nbdInfoBlockSize)
			binary.BigEndian.PutUint32(data[2:6], 512)
			binary.BigEndian.PutUint32(data[6:10], 4096)
			binary.BigEndian.PutUint32(data[10:14], nbdMaxRequestBytes)
			if err := writeOptionReply(conn, option, nbdOptionReplyInfo, data); err != nil {
				return err
			}
		default:
			// Unknown information types are optional and may be omitted.
		}
	}
	return writeOptionReply(conn, option, nbdOptionReplyAck, nil)
}

func (s *Server) transmissionFlags() uint16 {
	flags := nbdServerHasFlags
	if readOnly, ok := s.store.(interface{ ReadOnly() bool }); ok && readOnly.ReadOnly() {
		return flags | nbdServerReadOnly
	}
	return flags | nbdServerFlush | nbdServerTrim
}

func parseInfoRequest(payload []byte) (string, []uint16, error) {
	if len(payload) < 6 {
		return "", nil, errors.New("striped NBD: malformed INFO/GO request")
	}
	nameLength := uint64(binary.BigEndian.Uint32(payload[:4]))
	if nameLength > uint64(len(payload)-6) {
		return "", nil, errors.New("striped NBD: malformed INFO/GO export name")
	}
	nameEnd := 4 + int(nameLength)
	infoCount := int(binary.BigEndian.Uint16(payload[nameEnd : nameEnd+2]))
	if len(payload) != nameEnd+2+2*infoCount {
		return "", nil, errors.New("striped NBD: malformed INFO/GO information list")
	}
	requested := make([]uint16, infoCount)
	for i := range requested {
		requested[i] = binary.BigEndian.Uint16(payload[nameEnd+2+2*i : nameEnd+4+2*i])
	}
	return string(payload[4:nameEnd]), requested, nil
}

func writeOptionReply(conn net.Conn, option, replyType uint32, payload []byte) error {
	var header [20]byte
	binary.BigEndian.PutUint64(header[:8], nbdOptionReplyMagic)
	binary.BigEndian.PutUint32(header[8:12], option)
	binary.BigEndian.PutUint32(header[12:16], replyType)
	binary.BigEndian.PutUint32(header[16:20], uint32(len(payload)))
	if err := writeFull(conn, header[:]); err != nil {
		return err
	}
	return writeFull(conn, payload)
}

func (s *Server) execute(command, flags uint16, offset uint64, length uint32, payload []byte) (uint32, error) {
	if length == 0 && command != nbdCommandFlush {
		return uint32(syscall.EINVAL), nil
	}
	if offset > s.store.Size() || uint64(length) > s.store.Size()-offset {
		return uint32(syscall.EINVAL), fmt.Errorf("request range [%d,%d) exceeds %d-byte export", offset, offset+uint64(length), s.store.Size())
	}
	switch command {
	case nbdCommandRead:
		if flags != 0 {
			return uint32(syscall.EINVAL), nil
		}
		return 0, nil
	case nbdCommandWrite:
		if flags&^nbdCommandFlagFUA != 0 || uint32(len(payload)) != length {
			return uint32(syscall.EINVAL), nil
		}
		if readOnly, ok := s.store.(interface{ ReadOnly() bool }); ok && readOnly.ReadOnly() {
			return uint32(syscall.EROFS), syscall.EROFS
		}
		if _, err := s.store.WriteAt(payload, int64(offset)); err != nil {
			return errnoCode(err), err
		}
		if flags&nbdCommandFlagFUA != 0 {
			if err := s.store.Sync(); err != nil {
				return errnoCode(err), err
			}
		}
		return 0, nil
	case nbdCommandFlush:
		if flags != 0 || length != 0 {
			return uint32(syscall.EINVAL), nil
		}
		err := s.store.Sync()
		return errnoCode(err), err
	case nbdCommandTrim:
		if flags != 0 {
			return uint32(syscall.EINVAL), nil
		}
		if readOnly, ok := s.store.(interface{ ReadOnly() bool }); ok && readOnly.ReadOnly() {
			return uint32(syscall.EROFS), syscall.EROFS
		}
		err := s.store.TrimAt(offset, uint64(length))
		return errnoCode(err), err
	default:
		return uint32(syscall.EOPNOTSUPP), nil
	}
}

func (s *Server) recordRequestError(err error) {
	if err == nil {
		return
	}
	s.mu.Lock()
	if s.requestErr == nil {
		s.requestErr = err
	}
	s.mu.Unlock()
}

func errnoCode(err error) uint32 {
	if err == nil {
		return 0
	}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		return uint32(errno)
	}
	return uint32(syscall.EIO)
}

func writeReply(w io.Writer, handle uint64, errno uint32) error {
	var reply [16]byte
	binary.BigEndian.PutUint32(reply[:4], nbdReplyMagic)
	binary.BigEndian.PutUint32(reply[4:8], errno)
	binary.BigEndian.PutUint64(reply[8:16], handle)
	return writeFull(w, reply[:])
}

func writeFull(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}
