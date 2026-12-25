package qcow2overlay

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/zxcv859500/macemu/internal/stripenbd"
)

type guestAccessEndpoint struct {
	proxy            *stripenbd.NBDProxy
	server           *stripenbd.Server
	process          *exec.Cmd
	processDone      chan struct{}
	processErr       error
	decodedDir       string
	profiledDir      string
	temporaryLogPath string
	uri              string
	once             sync.Once
	err              error
}

func guestAccessProfilePath(runDir string) (string, error) {
	if !filepath.IsAbs(runDir) || filepath.Clean(runDir) != runDir {
		return "", errors.New("QCOW2 guest access profile directory must be absolute and clean")
	}
	for index := 0; index < 1000; index++ {
		name := "root-guest.access.json"
		if index != 0 {
			name = fmt.Sprintf("root-guest.access-%03d.json", index)
		}
		path := filepath.Join(runDir, name)
		occupied := false
		for _, candidate := range []string{path, path + ".gz"} {
			if _, err := os.Lstat(candidate); errors.Is(err, os.ErrNotExist) {
				continue
			} else if err != nil {
				return "", fmt.Errorf("inspect guest access profile path: %w", err)
			} else {
				occupied = true
				break
			}
		}
		if !occupied {
			return path, nil
		}
	}
	return "", errors.New("QCOW2 guest access profile names are exhausted")
}

func startGuestAccessEndpoint(qemuImg, runDir, libraryPath, rawSocket string, virtualBytes int64, profilePath string) (*guestAccessEndpoint, error) {
	endpoint, err := startDecodedRawEndpoint(qemuImg, runDir, libraryPath, rawSocket, virtualBytes)
	if err != nil {
		return nil, err
	}
	return profileGuestAccessEndpoint(endpoint, runDir, profilePath)
}

// startRawGuestAccessEndpoint profiles an already-raw read-only NBD export.
// Range-backed roots expose guest LBAs directly, so they must not be passed
// through qemu-nbd's QCOW2 decoder.
func startRawGuestAccessEndpoint(runDir, rawSocket string, virtualBytes int64, profilePath string) (*guestAccessEndpoint, error) {
	if !filepath.IsAbs(runDir) || filepath.Clean(runDir) != runDir ||
		!filepath.IsAbs(rawSocket) || filepath.Clean(rawSocket) != rawSocket || virtualBytes <= 0 {
		return nil, errors.New("invalid raw guest access profiler configuration")
	}
	proxy, err := stripenbd.ConnectNBDProxy(rawSocket)
	if err != nil {
		return nil, fmt.Errorf("connect raw guest disk export: %w", err)
	}
	endpoint := &guestAccessEndpoint{proxy: proxy}
	if proxy.Size() != uint64(virtualBytes) {
		return nil, errors.Join(fmt.Errorf("raw guest disk export has %d bytes, want %d", proxy.Size(), virtualBytes), endpoint.close())
	}
	return profileGuestAccessEndpoint(endpoint, runDir, profilePath)
}

func profileGuestAccessEndpoint(endpoint *guestAccessEndpoint, runDir, profilePath string) (*guestAccessEndpoint, error) {
	cleanup := func(cause error) (*guestAccessEndpoint, error) {
		return nil, errors.Join(cause, endpoint.close())
	}
	if err := endpoint.proxy.EnableAccessProfile(profilePath); err != nil {
		return cleanup(fmt.Errorf("enable guest-LBA access profile: %w", err))
	}
	profiledDir, err := stripenbd.CreatePrivateSocketDir()
	if err != nil {
		return cleanup(fmt.Errorf("create guest-profile socket directory: %w", err))
	}
	endpoint.profiledDir = profiledDir
	profiledSocket := filepath.Join(profiledDir, "g.sock")
	server, err := stripenbd.Start(profiledSocket, endpoint.proxy)
	if err != nil {
		return cleanup(fmt.Errorf("serve profiled guest disk: %w", err))
	}
	endpoint.server = server
	endpoint.uri, err = stripenbd.UnixSocketURI(profiledSocket)
	if err != nil {
		return cleanup(fmt.Errorf("build profiled guest disk NBD URI: %w", err))
	}
	return endpoint, nil
}

// startDecodedRawEndpoint exposes guest LBAs from a QCOW2 root through a
// read-only NBD proxy. Callers can use the proxy directly as an io.ReaderAt;
// startGuestAccessEndpoint adds access profiling and another export layer.
func startDecodedRawEndpoint(qemuImg, runDir, libraryPath, rawSocket string, virtualBytes int64) (*guestAccessEndpoint, error) {
	if !filepath.IsAbs(qemuImg) || !filepath.IsAbs(runDir) || !filepath.IsAbs(rawSocket) || virtualBytes <= 0 {
		return nil, errors.New("invalid QCOW2 guest access profiler configuration")
	}
	qemuNBD := filepath.Join(filepath.Dir(qemuImg), "qemu-nbd")
	if err := requireExecutable(qemuNBD); err != nil {
		return nil, fmt.Errorf("qemu-nbd is required for guest-LBA profiling: %w", err)
	}
	decodedDir, err := stripenbd.CreatePrivateSocketDir()
	if err != nil {
		return nil, fmt.Errorf("create decoded-base socket directory: %w", err)
	}
	endpoint := &guestAccessEndpoint{decodedDir: decodedDir}
	cleanup := func(cause error) (*guestAccessEndpoint, error) {
		return nil, errors.Join(cause, endpoint.close())
	}
	decodedSocket := filepath.Join(decodedDir, "d.sock")
	logPath := filepath.Join(runDir, "root-guest-nbd.log")
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return cleanup(fmt.Errorf("create qemu-nbd log: %w", err))
	}
	graph := "driver=qcow2,file.driver=nbd,file.server.type=unix,file.server.path=" + rawSocket
	command := exec.Command(qemuNBD,
		"--persistent", "--read-only", "--socket", decodedSocket, "--shared=16", "--image-opts", graph,
	)
	command.Dir = runDir
	command.Env = qemuToolEnvironment(runDir, libraryPath)
	command.Stdout = io.Discard
	command.Stderr = logFile
	if err := command.Start(); err != nil {
		_ = logFile.Close()
		return cleanup(fmt.Errorf("start qemu-nbd decoded root: %w", err))
	}
	endpoint.process = command
	endpoint.processDone = make(chan struct{})
	go func() {
		endpoint.processErr = command.Wait()
		if closeErr := logFile.Close(); closeErr != nil {
			endpoint.processErr = errors.Join(endpoint.processErr, closeErr)
		}
		close(endpoint.processDone)
	}()
	if err := waitForGuestSocket(decodedSocket, endpoint.processDone, func() error { return endpoint.processErr }, logPath); err != nil {
		return cleanup(err)
	}
	proxy, err := stripenbd.ConnectNBDProxy(decodedSocket)
	if err != nil {
		return cleanup(err)
	}
	endpoint.proxy = proxy
	if proxy.Size() != uint64(virtualBytes) {
		return cleanup(fmt.Errorf("decoded QCOW2 export has %d bytes, want %d", proxy.Size(), virtualBytes))
	}
	return endpoint, nil
}

func qemuToolEnvironment(directory, libraryPath string) []string {
	environment := []string{"PATH=/usr/bin:/bin", "HOME=" + directory, "TMPDIR=" + directory, "LC_ALL=C"}
	if libraryPath != "" {
		libraryEnvironment := "LD_LIBRARY_PATH="
		if runtime.GOOS == "darwin" {
			libraryEnvironment = "DYLD_LIBRARY_PATH="
		}
		environment = append(environment, libraryEnvironment+libraryPath)
	}
	return environment
}

func waitForGuestSocket(socketPath string, processDone <-chan struct{}, processErr func() error, logPath string) error {
	deadline := time.NewTimer(10 * time.Second)
	defer deadline.Stop()
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	for {
		if info, err := os.Lstat(socketPath); err == nil {
			if info.Mode()&os.ModeSocket != 0 && info.Mode()&os.ModeSymlink == 0 {
				return nil
			}
			return errors.New("qemu-nbd created a non-socket decoded-base path")
		} else if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("inspect decoded-base socket: %w", err)
		}
		select {
		case <-processDone:
			return fmt.Errorf("qemu-nbd exited before creating its socket: %w: %s", processErr(), tailLog(logPath))
		case <-deadline.C:
			return fmt.Errorf("timed out waiting for decoded-base socket: %s", tailLog(logPath))
		case <-ticker.C:
		}
	}
}

func tailLog(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	if len(data) > 2048 {
		data = data[len(data)-2048:]
	}
	return strings.TrimSpace(string(data))
}

func (endpoint *guestAccessEndpoint) close() error {
	if endpoint == nil {
		return nil
	}
	endpoint.once.Do(func() {
		var errs []error
		if endpoint.server != nil {
			errs = append(errs, endpoint.server.Close())
		}
		if endpoint.proxy != nil {
			errs = append(errs, endpoint.proxy.Close())
		}
		if endpoint.process != nil && endpoint.process.Process != nil {
			select {
			case <-endpoint.processDone:
				errs = append(errs, unexpectedQEMUExit(endpoint.processErr))
			default:
				if err := endpoint.process.Process.Signal(os.Interrupt); err != nil && !errors.Is(err, os.ErrProcessDone) {
					errs = append(errs, err)
				}
				select {
				case <-endpoint.processDone:
					errs = append(errs, unexpectedQEMUExit(endpoint.processErr))
				case <-time.After(5 * time.Second):
					errs = append(errs, errors.New("qemu-nbd did not stop after interrupt"))
					_ = endpoint.process.Process.Kill()
					<-endpoint.processDone
					errs = append(errs, unexpectedQEMUExit(endpoint.processErr))
				}
			}
		}
		if endpoint.temporaryLogPath != "" {
			if err := os.Remove(endpoint.temporaryLogPath); err != nil && !errors.Is(err, os.ErrNotExist) {
				errs = append(errs, err)
			}
		}
		for _, directory := range []string{endpoint.profiledDir, endpoint.decodedDir} {
			if directory == "" {
				continue
			}
			if err := os.Remove(directory); err != nil && !errors.Is(err, os.ErrNotExist) {
				errs = append(errs, err)
			}
		}
		endpoint.err = errors.Join(errs...)
	})
	return endpoint.err
}

func unexpectedQEMUExit(err error) error {
	if err == nil {
		return nil
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		if status, ok := exitErr.Sys().(syscall.WaitStatus); ok && status.Signaled() && status.Signal() == syscall.SIGINT {
			return nil
		}
	}
	return fmt.Errorf("qemu-nbd exited unexpectedly: %w", err)
}
