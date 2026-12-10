package qmp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

type testRequest struct {
	Execute string          `json:"execute"`
	ID      uint64          `json:"id"`
	Args    json.RawMessage `json:"arguments"`
}

type lockedBuffer struct {
	mu   sync.Mutex
	data bytes.Buffer
}

type writeSignalConn struct {
	net.Conn
	writes chan struct{}
}

func (c *writeSignalConn) Write(p []byte) (int, error) {
	select {
	case c.writes <- struct{}{}:
	default:
	}
	return c.Conn.Write(p)
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.data.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.data.String()
}

func serveHandshake(t *testing.T, conn net.Conn, afterCapabilities func(*json.Decoder, *json.Encoder)) {
	t.Helper()
	defer conn.Close()
	decoder := json.NewDecoder(bufio.NewReader(conn))
	encoder := json.NewEncoder(conn)
	if err := encoder.Encode(map[string]any{
		"QMP": map[string]any{
			"version": map[string]any{
				"qemu":    map[string]int{"major": 9, "minor": 1, "micro": 0},
				"package": "test",
			},
			"capabilities": []string{},
		},
	}); err != nil {
		t.Errorf("send greeting: %v", err)
		return
	}
	var request testRequest
	if err := decoder.Decode(&request); err != nil {
		t.Errorf("read capabilities request: %v", err)
		return
	}
	if request.Execute != "qmp_capabilities" || request.ID != 1 {
		t.Errorf("first request = %#v, want qmp_capabilities id 1", request)
		return
	}
	if err := encoder.Encode(map[string]any{"return": map[string]any{}, "id": request.ID}); err != nil {
		t.Errorf("send capabilities response: %v", err)
		return
	}
	if afterCapabilities != nil {
		afterCapabilities(decoder, encoder)
	}
}

func newTestClient(t *testing.T, handler func(*json.Decoder, *json.Encoder)) *Client {
	t.Helper()
	clientConn, serverConn := net.Pipe()
	go serveHandshake(t, serverConn, handler)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	t.Cleanup(cancel)
	client, err := NewClient(ctx, clientConn)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })
	return client
}

func TestExecuteCorrelatesReplyAndPreservesEvents(t *testing.T) {
	client := newTestClient(t, func(decoder *json.Decoder, encoder *json.Encoder) {
		var request testRequest
		if err := decoder.Decode(&request); err != nil {
			t.Errorf("read query request: %v", err)
			return
		}
		if request.Execute != "query-status" || request.ID != 2 {
			t.Errorf("query request = %#v", request)
			return
		}
		if err := encoder.Encode(map[string]any{
			"event": "STOP",
			"data":  map[string]any{"reason": "guest-panicked"},
		}); err != nil {
			t.Errorf("send event: %v", err)
			return
		}
		if err := encoder.Encode(map[string]any{
			"return": map[string]any{"status": "prelaunch", "running": false},
			"id":     request.ID,
		}); err != nil {
			t.Errorf("send reply: %v", err)
		}
	})

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	value, err := client.Execute(ctx, "query-status", nil)
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	var status struct {
		Status  string `json:"status"`
		Running bool   `json:"running"`
	}
	if err := json.Unmarshal(value, &status); err != nil {
		t.Fatalf("decode status: %v", err)
	}
	if status.Status != "prelaunch" || status.Running {
		t.Fatalf("status = %#v", status)
	}
	select {
	case event := <-client.Events():
		if event.Name != "STOP" || string(event.Data) != `{"reason":"guest-panicked"}` {
			t.Fatalf("event = %#v", event)
		}
	case <-ctx.Done():
		t.Fatal("event not delivered")
	}
	if got := client.Greeting().Version.QEMU; got != (QEMUVersion{Major: 9, Minor: 1}) {
		t.Fatalf("greeting version = %#v", got)
	}
}

func TestEventQueueOverflowClosesClient(t *testing.T) {
	client := newTestClient(t, func(_ *json.Decoder, encoder *json.Encoder) {
		for i := 0; i < 65; i++ {
			if err := encoder.Encode(map[string]any{"event": "STOP"}); err != nil {
				return
			}
		}
	})

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	select {
	case <-client.Done():
		if !errors.Is(client.Error(), ErrEventBufferFull) {
			t.Fatalf("terminal error = %v, want %v", client.Error(), ErrEventBufferFull)
		}
	case <-ctx.Done():
		t.Fatal("client did not close after its event queue filled")
	}
}

func TestExecuteReturnsQMPCommandError(t *testing.T) {
	client := newTestClient(t, func(decoder *json.Decoder, encoder *json.Encoder) {
		var request testRequest
		if err := decoder.Decode(&request); err != nil {
			t.Errorf("read request: %v", err)
			return
		}
		_ = encoder.Encode(map[string]any{
			"error": map[string]string{"class": "CommandNotFound", "desc": "unknown command"},
			"id":    request.ID,
		})
	})
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_, err := client.Execute(ctx, "not-a-qmp-command", nil)
	var commandError *CommandError
	if !errors.As(err, &commandError) {
		t.Fatalf("error = %v, want *CommandError", err)
	}
	if commandError.Class != "CommandNotFound" || commandError.Desc != "unknown command" {
		t.Fatalf("command error = %#v", commandError)
	}
}

func TestQuitReplyIsReturnedWhenQMPClosesImmediately(t *testing.T) {
	client := newTestClient(t, func(decoder *json.Decoder, encoder *json.Encoder) {
		var request testRequest
		if err := decoder.Decode(&request); err != nil {
			t.Errorf("read quit request: %v", err)
			return
		}
		_ = encoder.Encode(map[string]any{"return": map[string]any{}, "id": request.ID})
	})
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, err := client.Execute(ctx, "quit", nil); err != nil {
		t.Fatalf("Execute quit: %v", err)
	}
	select {
	case <-client.Done():
	case <-ctx.Done():
		t.Fatal("QMP connection did not close after quit")
	}
}

func TestTimedOutReplyDoesNotSatisfyNextCommand(t *testing.T) {
	lateReply := make(chan struct{})
	client := newTestClient(t, func(decoder *json.Decoder, encoder *json.Encoder) {
		var first testRequest
		if err := decoder.Decode(&first); err != nil {
			t.Errorf("read first request: %v", err)
			return
		}
		<-lateReply
		if err := encoder.Encode(map[string]any{"return": map[string]any{"status": "stale"}, "id": first.ID}); err != nil {
			t.Errorf("send late reply: %v", err)
			return
		}
		var second testRequest
		if err := decoder.Decode(&second); err != nil {
			t.Errorf("read second request: %v", err)
			return
		}
		_ = encoder.Encode(map[string]any{"return": map[string]any{"status": "current"}, "id": second.ID})
	})

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := client.Execute(ctx, "query-status", nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("first Execute error = %v, want deadline exceeded", err)
	}
	close(lateReply)

	ctx2, cancel2 := context.WithTimeout(context.Background(), time.Second)
	defer cancel2()
	value, err := client.Execute(ctx2, "query-status", nil)
	if err != nil {
		t.Fatalf("second Execute: %v", err)
	}
	var got struct {
		Status string `json:"status"`
	}
	if err := json.Unmarshal(value, &got); err != nil {
		t.Fatalf("decode second reply: %v", err)
	}
	if got.Status != "current" {
		t.Fatalf("second reply status = %q, want current", got.Status)
	}
}

func TestNewClientHonorsGreetingDeadline(t *testing.T) {
	clientConn, serverConn := net.Pipe()
	defer serverConn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	_, err := NewClient(ctx, clientConn)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("NewClient error = %v, want deadline exceeded", err)
	}
}

func TestCanceledContextInterruptsBlockedWrite(t *testing.T) {
	clientConn, serverConn := net.Pipe()
	writes := make(chan struct{}, 4)
	wrappedConn := &writeSignalConn{Conn: clientConn, writes: writes}
	serverReady := make(chan struct{})
	releaseServer := make(chan struct{})
	go serveHandshake(t, serverConn, func(_ *json.Decoder, _ *json.Encoder) {
		close(serverReady)
		<-releaseServer
	})
	defer close(releaseServer)

	handshakeCtx, cancelHandshake := context.WithTimeout(context.Background(), time.Second)
	defer cancelHandshake()
	client, err := NewClient(handshakeCtx, wrappedConn)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })
	<-writes // qmp_capabilities
	<-serverReady

	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan error, 1)
	go func() {
		_, err := client.Execute(ctx, "query-status", nil)
		result <- err
	}()
	<-writes // query-status entered net.Pipe.Write and is blocked until cancellation.
	cancel()
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Execute error = %v, want context canceled", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Execute did not return after context cancellation")
	}
}

func TestPinnedQMPProcess(t *testing.T) {
	qemu := os.Getenv("MACEMU_QEMU_BINARY")
	firmware := os.Getenv("MACEMU_AMBROSIA_FIRMWARE")
	if qemu == "" || firmware == "" {
		t.Skip("set MACEMU_QEMU_BINARY and MACEMU_AMBROSIA_FIRMWARE to run the no-guest QEMU integration")
	}
	if _, err := os.Stat(qemu); err != nil {
		t.Fatalf("QEMU binary: %v", err)
	}
	if _, err := os.Stat(firmware); err != nil {
		t.Fatalf("Ambrosia firmware: %v", err)
	}

	work := t.TempDir()
	auxPath := filepath.Join(work, "aux.raw")
	rootPath := filepath.Join(work, "root.raw")
	createBlankPflash(t, auxPath)
	createBlankPflash(t, rootPath)
	socketPath := filepath.Join(work, "qmp.sock")

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	args := []string{
		"-machine", "vmapple,uuid=1,graphics=off",
		"-accel", "tcg",
		"-m", "1G",
		"-smp", "1",
		"-bios", firmware,
		"-drive", fmt.Sprintf("file=%s,if=pflash,format=raw", auxPath),
		"-drive", fmt.Sprintf("file=%s,if=pflash,format=raw", rootPath),
		"-display", "none",
		"-serial", "none",
		"-monitor", "none",
		"-S",
		"-qmp", fmt.Sprintf("unix:%s,server=on,wait=off", socketPath),
	}
	if dataDir := os.Getenv("MACEMU_QEMU_DATA_DIR"); dataDir != "" {
		args = append([]string{"-L", dataDir}, args...)
	}
	cmd := exec.CommandContext(ctx, qemu, args...)
	var output lockedBuffer
	cmd.Stdout = &output
	cmd.Stderr = &output
	if err := cmd.Start(); err != nil {
		t.Fatalf("start pinned QEMU: %v", err)
	}
	waitDone := make(chan struct{})
	var waitErr error
	go func() {
		waitErr = cmd.Wait()
		close(waitDone)
	}()
	waited := false
	defer func() {
		if !waited {
			_ = cmd.Process.Kill()
			<-waitDone
		}
	}()

	client, err := dialUntilReady(ctx, socketPath, waitDone, &waitErr)
	if err != nil {
		t.Fatalf("connect QMP: %v; QEMU output: %s", err, output.String())
	}
	defer client.Close()
	statusJSON, err := client.Execute(ctx, "query-status", nil)
	if err != nil {
		t.Fatalf("query QEMU status: %v", err)
	}
	var status struct {
		Status  string `json:"status"`
		Running bool   `json:"running"`
	}
	if err := json.Unmarshal(statusJSON, &status); err != nil {
		t.Fatalf("decode QEMU status: %v", err)
	}
	if status.Status != "prelaunch" || status.Running {
		t.Fatalf("QEMU status = %#v, want prelaunch and running=false", status)
	}
	if _, err := client.Execute(ctx, "quit", nil); err != nil {
		t.Fatalf("QMP quit: %v", err)
	}
	select {
	case <-waitDone:
		waited = true
		if waitErr != nil {
			t.Fatalf("QEMU exit: %v; output: %s", waitErr, output.String())
		}
	case <-ctx.Done():
		t.Fatalf("QEMU did not exit after QMP quit: %v", ctx.Err())
	}
}

func createBlankPflash(t *testing.T, path string) {
	t.Helper()
	file, err := os.Create(path)
	if err != nil {
		t.Fatalf("create blank pflash: %v", err)
	}
	if err := file.Truncate(1 << 20); err != nil {
		_ = file.Close()
		t.Fatalf("size blank pflash: %v", err)
	}
	if err := file.Close(); err != nil {
		t.Fatalf("close blank pflash: %v", err)
	}
}

func dialUntilReady(ctx context.Context, socketPath string, processDone <-chan struct{}, processErr *error) (*Client, error) {
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	var lastErr error
	for {
		client, err := Dial(ctx, socketPath)
		if err == nil {
			return client, nil
		}
		lastErr = err
		select {
		case <-processDone:
			return nil, fmt.Errorf("QEMU exited before QMP became ready: %v; last dial error: %w", *processErr, lastErr)
		case <-ctx.Done():
			return nil, fmt.Errorf("QMP socket did not become ready: %w; last dial error: %v", ctx.Err(), lastErr)
		case <-ticker.C:
		}
	}
}
