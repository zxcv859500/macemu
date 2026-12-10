// Package qmp implements the small subset of QEMU's QMP protocol needed by
// the MacEmu backend supervisor.
package qmp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	// ErrClosed is returned when the QMP connection ends before a command reply.
	ErrClosed = errors.New("qmp connection closed")
	// ErrEventBufferFull indicates that the caller stopped draining QMP events.
	ErrEventBufferFull = errors.New("qmp event buffer full")
)

// Greeting is QEMU's initial QMP greeting.
type Greeting struct {
	Version      GreetingVersion `json:"version"`
	Capabilities []string        `json:"capabilities"`
}

// GreetingVersion identifies the QEMU version from the greeting.
type GreetingVersion struct {
	QEMU    QEMUVersion `json:"qemu"`
	Package string      `json:"package"`
}

// QEMUVersion is the version tuple from the QMP greeting.
type QEMUVersion struct {
	Major int `json:"major"`
	Minor int `json:"minor"`
	Micro int `json:"micro"`
}

// Event is an asynchronous QMP event. Data and Timestamp retain QMP's JSON
// representation so callers can decode only events they use.
type Event struct {
	Name      string
	Data      json.RawMessage
	Timestamp json.RawMessage
}

// CommandError is an error reply returned by QEMU for an executed command.
type CommandError struct {
	Class string `json:"class"`
	Desc  string `json:"desc"`
}

func (e *CommandError) Error() string {
	if e.Class == "" {
		return "qmp command failed: " + e.Desc
	}
	return fmt.Sprintf("qmp command failed (%s): %s", e.Class, e.Desc)
}

type wireMessage struct {
	QMP       *Greeting       `json:"QMP"`
	Return    json.RawMessage `json:"return"`
	Error     *CommandError   `json:"error"`
	Event     string          `json:"event"`
	Data      json.RawMessage `json:"data"`
	Timestamp json.RawMessage `json:"timestamp"`
	ID        json.RawMessage `json:"id"`
}

type commandReply struct {
	value json.RawMessage
	err   error
}

type commandRequest struct {
	Execute   string `json:"execute"`
	Arguments any    `json:"arguments,omitempty"`
	ID        uint64 `json:"id"`
}

// Client owns one QMP connection. It performs the greeting and capability
// handshake before returning. Callers must drain Events while the VM is active;
// overflowing the bounded queue closes the connection instead of dropping an
// event that may affect lifecycle decisions.
type Client struct {
	conn net.Conn

	writeMu chan struct{}
	mu      sync.Mutex
	nextID  uint64
	pending map[uint64]chan commandReply

	greeting     *Greeting
	greetingSeen bool
	events       chan Event
	ready        chan Greeting
	done         chan struct{}

	terminalErr error
	closeOnce   sync.Once
}

// Dial connects to a QMP Unix socket and completes the QMP capability
// handshake before returning.
func Dial(ctx context.Context, socketPath string) (*Client, error) {
	if ctx == nil {
		return nil, errors.New("qmp: nil context")
	}
	if strings.TrimSpace(socketPath) == "" {
		return nil, errors.New("qmp: empty socket path")
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", socketPath)
	if err != nil {
		return nil, fmt.Errorf("qmp dial: %w", err)
	}
	return NewClient(ctx, conn)
}

// NewClient completes the greeting and capability handshake on conn. It is
// useful for tests and for supervisors that already own a connected transport.
func NewClient(ctx context.Context, conn net.Conn) (*Client, error) {
	if ctx == nil {
		return nil, errors.New("qmp: nil context")
	}
	if conn == nil {
		return nil, errors.New("qmp: nil connection")
	}
	c := &Client{
		conn:    conn,
		writeMu: make(chan struct{}, 1),
		pending: make(map[uint64]chan commandReply),
		events:  make(chan Event, 64),
		ready:   make(chan Greeting, 1),
		done:    make(chan struct{}),
	}
	go c.readLoop()

	select {
	case greeting := <-c.ready:
		c.mu.Lock()
		c.greeting = &greeting
		c.mu.Unlock()
	case <-ctx.Done():
		c.fail(ctx.Err())
		return nil, ctx.Err()
	case <-c.done:
		return nil, c.Error()
	}

	if _, err := c.Execute(ctx, "qmp_capabilities", nil); err != nil {
		c.fail(err)
		return nil, fmt.Errorf("qmp capabilities: %w", err)
	}
	return c, nil
}

// Greeting returns the greeting received during the handshake.
func (c *Client) Greeting() Greeting {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.greeting == nil {
		return Greeting{}
	}
	greeting := *c.greeting
	greeting.Capabilities = append([]string(nil), c.greeting.Capabilities...)
	return greeting
}

// Events yields QMP events in receive order. The channel is not closed; callers
// should also select on Done.
func (c *Client) Events() <-chan Event { return c.events }

// Done is closed after the connection ends or Close is called.
func (c *Client) Done() <-chan struct{} { return c.done }

// Error returns the terminal transport error, or nil while the client is open.
func (c *Client) Error() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.terminalErr
}

// Execute sends one QMP command and waits for the response with the matching
// request ID. Events received while waiting remain available through Events.
func (c *Client) Execute(ctx context.Context, command string, arguments any) (json.RawMessage, error) {
	if ctx == nil {
		return nil, errors.New("qmp: nil context")
	}
	if strings.TrimSpace(command) == "" || strings.IndexByte(command, 0) >= 0 {
		return nil, errors.New("qmp: invalid command name")
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	default:
	}

	c.mu.Lock()
	if c.terminalErr != nil {
		err := c.terminalErr
		c.mu.Unlock()
		return nil, err
	}
	c.nextID++
	if c.nextID == 0 {
		c.mu.Unlock()
		return nil, errors.New("qmp: request ID space exhausted")
	}
	id := c.nextID
	response := make(chan commandReply, 1)
	c.pending[id] = response
	c.mu.Unlock()

	payload, err := json.Marshal(commandRequest{Execute: command, Arguments: arguments, ID: id})
	if err != nil {
		c.removePending(id)
		return nil, fmt.Errorf("qmp encode command: %w", err)
	}
	payload = append(payload, '\n')

	wrote, writeErr := c.writeCommand(ctx, payload)
	if writeErr != nil {
		c.removePending(id)
		if wrote {
			c.fail(fmt.Errorf("qmp write command: %w", writeErr))
		}
		return nil, fmt.Errorf("qmp write command: %w", writeErr)
	}

	select {
	case reply := <-response:
		return unpackReply(reply)
	case <-ctx.Done():
		select {
		case reply := <-response:
			return unpackReply(reply)
		default:
		}
		c.removePending(id)
		return nil, ctx.Err()
	case <-c.done:
		select {
		case reply := <-response:
			return unpackReply(reply)
		default:
		}
		return nil, c.Error()
	}
}

func (c *Client) writeCommand(ctx context.Context, payload []byte) (bool, error) {
	select {
	case c.writeMu <- struct{}{}:
	case <-ctx.Done():
		return false, ctx.Err()
	case <-c.done:
		return false, c.Error()
	}
	defer func() { <-c.writeMu }()

	if err := ctx.Err(); err != nil {
		return false, err
	}
	select {
	case <-c.done:
		return false, c.Error()
	default:
	}
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Time{}
	}
	if err := c.conn.SetWriteDeadline(deadline); err != nil {
		return false, fmt.Errorf("set QMP write deadline: %w", err)
	}

	interruptDone := make(chan struct{})
	stopInterrupt := context.AfterFunc(ctx, func() {
		_ = c.conn.SetWriteDeadline(time.Now())
		close(interruptDone)
	})
	written, err := c.conn.Write(payload)
	if !stopInterrupt() {
		<-interruptDone
	}
	_ = c.conn.SetWriteDeadline(time.Time{})
	if ctxErr := ctx.Err(); ctxErr != nil {
		return true, ctxErr
	}
	if err != nil {
		return true, err
	}
	if written != len(payload) {
		return true, io.ErrShortWrite
	}
	return true, nil
}

// Close closes the transport and wakes pending commands.
func (c *Client) Close() error {
	c.fail(ErrClosed)
	return nil
}

func (c *Client) readLoop() {
	decoder := json.NewDecoder(bufio.NewReader(c.conn))
	for {
		var message wireMessage
		if err := decoder.Decode(&message); err != nil {
			c.fail(fmt.Errorf("qmp read: %w", err))
			return
		}
		if message.QMP != nil {
			c.mu.Lock()
			if c.greetingSeen {
				c.mu.Unlock()
				c.fail(errors.New("qmp: duplicate greeting"))
				return
			}
			c.greetingSeen = true
			c.mu.Unlock()
			select {
			case c.ready <- *message.QMP:
			case <-c.done:
				return
			}
			continue
		}
		if message.Event != "" {
			event := Event{Name: message.Event, Data: message.Data, Timestamp: message.Timestamp}
			select {
			case c.events <- event:
			case <-c.done:
				return
			default:
				c.fail(ErrEventBufferFull)
				return
			}
			continue
		}
		if len(message.ID) == 0 {
			c.fail(errors.New("qmp: response has no request ID"))
			return
		}
		id, err := strconv.ParseUint(string(bytes.TrimSpace(message.ID)), 10, 64)
		if err != nil {
			c.fail(fmt.Errorf("qmp: invalid response ID: %w", err))
			return
		}

		c.mu.Lock()
		if id == 0 || id > c.nextID {
			c.mu.Unlock()
			c.fail(fmt.Errorf("qmp: response has unknown request ID %d", id))
			return
		}
		response := c.pending[id]
		delete(c.pending, id)
		c.mu.Unlock()
		if response == nil {
			// A caller may have timed out while QEMU was still handling that ID.
			continue
		}
		if message.Error != nil {
			response <- commandReply{err: message.Error}
		} else if message.Return == nil {
			response <- commandReply{err: errors.New("qmp: response has neither return nor error")}
		} else {
			response <- commandReply{value: message.Return}
		}
	}
}

func unpackReply(reply commandReply) (json.RawMessage, error) {
	if reply.err != nil {
		return nil, reply.err
	}
	return append(json.RawMessage(nil), reply.value...), nil
}

func (c *Client) removePending(id uint64) {
	c.mu.Lock()
	delete(c.pending, id)
	c.mu.Unlock()
}

func (c *Client) fail(err error) {
	if err == nil {
		err = ErrClosed
	}
	c.closeOnce.Do(func() {
		c.mu.Lock()
		c.terminalErr = err
		pending := c.pending
		c.pending = make(map[uint64]chan commandReply)
		c.mu.Unlock()
		close(c.done)
		_ = c.conn.Close()
		for _, response := range pending {
			response <- commandReply{err: err}
		}
	})
}
