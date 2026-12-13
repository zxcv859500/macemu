// Package provisionproxy provides a bounded HTTPS CONNECT proxy for an
// explicitly configured set of provisioning sources.
package provisionproxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	maxHeaderBytes   = 16 << 10
	maxAllowedHosts  = 256
	maxProxySessions = 64
	connectPort      = "443"
)

type dialContextFunc func(context.Context, string, string) (net.Conn, error)

// Proxy accepts HTTPS CONNECT requests for exact hostnames only.
type Proxy struct {
	allowed map[string]struct{}
	dial    dialContextFunc
}

// New constructs a proxy for exact DNS hostnames. IP addresses, wildcard
// suffixes, and duplicate names are rejected. Outbound connections use the
// host's configured HTTP(S) proxy, when present, so Cloud egress policy still
// applies to the host process.
func New(allowedHosts []string) (*Proxy, error) {
	return newProxy(allowedHosts, dialOutbound)
}

func newProxy(allowedHosts []string, dial dialContextFunc) (*Proxy, error) {
	if len(allowedHosts) == 0 || len(allowedHosts) > maxAllowedHosts {
		return nil, fmt.Errorf("provisioning proxy: allowed host count must be between 1 and %d", maxAllowedHosts)
	}
	if dial == nil {
		return nil, errors.New("provisioning proxy: outbound dialer is required")
	}
	allowed := make(map[string]struct{}, len(allowedHosts))
	for _, value := range allowedHosts {
		host, err := canonicalHostname(value)
		if err != nil {
			return nil, fmt.Errorf("provisioning proxy: invalid allowed host %q: %w", value, err)
		}
		if _, exists := allowed[host]; exists {
			return nil, fmt.Errorf("provisioning proxy: duplicate allowed host %q", value)
		}
		allowed[host] = struct{}{}
	}
	return &Proxy{allowed: allowed, dial: dial}, nil
}

// Serve accepts proxy connections until ctx is cancelled or the listener
// fails. Active tunnels are closed when the service stops.
func (proxy *Proxy) Serve(ctx context.Context, listener net.Listener) error {
	if ctx == nil || listener == nil {
		return errors.New("provisioning proxy: context and listener are required")
	}
	serveCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	watcherDone := make(chan struct{})
	go func() {
		select {
		case <-serveCtx.Done():
			_ = listener.Close()
		case <-watcherDone:
		}
	}()
	defer close(watcherDone)

	var workers sync.WaitGroup
	slots := make(chan struct{}, maxProxySessions)
	for {
		connection, err := listener.Accept()
		if err != nil {
			cancel()
			workers.Wait()
			if ctx.Err() != nil {
				return nil
			}
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return fmt.Errorf("provisioning proxy: accept: %w", err)
		}
		select {
		case slots <- struct{}{}:
			workers.Add(1)
			go func() {
				defer workers.Done()
				defer func() { <-slots }()
				proxy.ServeConn(serveCtx, connection)
			}()
		default:
			writeProxyError(connection, http.StatusServiceUnavailable, "Service Unavailable")
			_ = connection.Close()
		}
	}
}

// ServeConn handles one guest-side HTTP CONNECT connection.
func (proxy *Proxy) ServeConn(ctx context.Context, guest net.Conn) {
	if guest == nil {
		return
	}
	defer guest.Close()
	if ctx == nil || proxy == nil {
		writeProxyError(guest, http.StatusBadRequest, "Bad Request")
		return
	}
	closeOnCancel := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = guest.Close()
		case <-closeOnCancel:
		}
	}()
	defer close(closeOnCancel)

	_ = guest.SetReadDeadline(time.Now().Add(10 * time.Second))
	reader := bufio.NewReaderSize(guest, 4096)
	header, err := readHeader(reader)
	if err != nil {
		status, reason := http.StatusBadRequest, "Bad Request"
		if errors.Is(err, errHeaderTooLarge) {
			status, reason = http.StatusRequestHeaderFieldsTooLarge, "Request Header Fields Too Large"
		}
		writeProxyError(guest, status, reason)
		return
	}
	request, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(header)))
	if err != nil {
		writeProxyError(guest, http.StatusBadRequest, "Bad Request")
		return
	}
	if request.Method != http.MethodConnect {
		writeProxyError(guest, http.StatusMethodNotAllowed, "CONNECT Required")
		return
	}
	if request.ContentLength > 0 || len(request.TransferEncoding) != 0 {
		writeProxyError(guest, http.StatusBadRequest, "Bad Request")
		return
	}
	hostHeader, err := requestHostHeader(header)
	if err != nil || hostHeader == "" || hostHeader != request.RequestURI {
		writeProxyError(guest, http.StatusBadRequest, "Bad Request")
		return
	}
	host, port, err := parseAuthority(request.RequestURI)
	if err != nil {
		writeProxyError(guest, http.StatusBadRequest, "Bad Request")
		return
	}
	if port != connectPort {
		writeProxyError(guest, http.StatusForbidden, "Forbidden")
		return
	}
	if _, ok := proxy.allowed[host]; !ok {
		writeProxyError(guest, http.StatusForbidden, "Forbidden")
		return
	}
	if err := ctx.Err(); err != nil {
		return
	}
	remote, err := proxy.dial(ctx, "tcp", net.JoinHostPort(host, port))
	if err != nil {
		writeProxyError(guest, http.StatusBadGateway, "Bad Gateway")
		return
	}
	defer remote.Close()
	_ = guest.SetDeadline(time.Time{})
	if _, err := io.WriteString(guest, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	bridge(ctx, guest, reader, remote)
}

var errHeaderTooLarge = errors.New("provisioning proxy: request header exceeds size limit")

func readHeader(reader *bufio.Reader) ([]byte, error) {
	var header []byte
	for {
		fragment, err := reader.ReadSlice('\n')
		if len(header)+len(fragment) > maxHeaderBytes {
			return nil, errHeaderTooLarge
		}
		header = append(header, fragment...)
		if bytes.HasSuffix(header, []byte("\r\n\r\n")) {
			return header, nil
		}
		if err != nil && !errors.Is(err, bufio.ErrBufferFull) {
			return nil, err
		}
	}
}

func requestHostHeader(header []byte) (string, error) {
	lines := bytes.Split(header, []byte("\r\n"))
	if len(lines) < 3 {
		return "", errors.New("provisioning proxy: incomplete HTTP request header")
	}
	var host string
	seen := false
	for _, line := range lines[1:] {
		if len(line) == 0 {
			break
		}
		if line[0] == ' ' || line[0] == '\t' {
			return "", errors.New("provisioning proxy: folded HTTP headers are unsupported")
		}
		name, value, ok := bytes.Cut(line, []byte(":"))
		if !ok {
			return "", errors.New("provisioning proxy: malformed HTTP header")
		}
		if !strings.EqualFold(string(name), "host") {
			continue
		}
		if seen {
			return "", errors.New("provisioning proxy: duplicate Host header")
		}
		seen = true
		host = strings.TrimSpace(string(value))
	}
	if !seen {
		return "", errors.New("provisioning proxy: missing Host header")
	}
	return host, nil
}

func parseAuthority(authority string) (string, string, error) {
	host, port, err := net.SplitHostPort(authority)
	if err != nil {
		return "", "", err
	}
	canonical, err := canonicalHostname(host)
	if err != nil {
		return "", "", err
	}
	if port == "" {
		return "", "", errors.New("provisioning proxy: port is required")
	}
	if _, err := strconv.ParseUint(port, 10, 16); err != nil {
		return "", "", errors.New("provisioning proxy: invalid port")
	}
	return canonical, port, nil
}

func canonicalHostname(value string) (string, error) {
	if value == "" || strings.TrimSpace(value) != value || strings.ContainsAny(value, "*:/\\@?#[]%") {
		return "", errors.New("host must be an exact DNS name")
	}
	host := strings.ToLower(strings.TrimSuffix(value, "."))
	if net.ParseIP(host) != nil || len(host) > 253 || strings.Contains(host, "..") {
		return "", errors.New("host is not a valid DNS name")
	}
	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return "", errors.New("host must be fully qualified")
	}
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", errors.New("host is not a valid DNS name")
		}
		for _, char := range label {
			if (char >= 'a' && char <= 'z') || (char >= '0' && char <= '9') || char == '-' {
				continue
			}
			return "", errors.New("host is not a valid DNS name")
		}
	}
	return host, nil
}

func dialOutbound(ctx context.Context, network, address string) (net.Conn, error) {
	request := &http.Request{URL: &url.URL{Scheme: "https", Host: address}}
	proxyURL, err := http.ProxyFromEnvironment(request)
	if err != nil {
		return nil, fmt.Errorf("provisioning proxy: resolve host proxy: %w", err)
	}
	if proxyURL == nil {
		var dialer net.Dialer
		dialer.Timeout = 10 * time.Second
		return dialer.DialContext(ctx, network, address)
	}
	if proxyURL.Scheme != "http" && proxyURL.Scheme != "https" || proxyURL.Hostname() == "" || proxyURL.Path != "" && proxyURL.Path != "/" || proxyURL.RawQuery != "" || proxyURL.Fragment != "" {
		return nil, errors.New("provisioning proxy: unsupported host proxy URL")
	}
	proxyHost := proxyURL.Hostname()
	proxyPort := proxyURL.Port()
	if proxyPort == "" {
		if proxyURL.Scheme == "https" {
			proxyPort = "443"
		} else {
			proxyPort = "80"
		}
	}
	var dialer net.Dialer
	dialer.Timeout = 10 * time.Second
	connection, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(proxyHost, proxyPort))
	if err != nil {
		return nil, fmt.Errorf("provisioning proxy: connect to host proxy: %w", err)
	}
	deadline := time.Now().Add(10 * time.Second)
	if contextDeadline, ok := ctx.Deadline(); ok && contextDeadline.Before(deadline) {
		deadline = contextDeadline
	}
	if err := connection.SetDeadline(deadline); err != nil {
		_ = connection.Close()
		return nil, fmt.Errorf("provisioning proxy: set host proxy handshake deadline: %w", err)
	}
	if proxyURL.Scheme == "https" {
		tlsConnection := tls.Client(connection, &tls.Config{MinVersion: tls.VersionTLS12, ServerName: proxyHost})
		if err := tlsConnection.HandshakeContext(ctx); err != nil {
			_ = connection.Close()
			return nil, fmt.Errorf("provisioning proxy: secure host proxy handshake: %w", err)
		}
		connection = tlsConnection
	}
	if err := writeUpstreamConnect(connection, address, proxyURL.User); err != nil {
		_ = connection.Close()
		return nil, err
	}
	buffered := bufio.NewReader(connection)
	request.URL = &url.URL{Opaque: address}
	request.Method = http.MethodConnect
	request.Host = address
	response, err := http.ReadResponse(buffered, request)
	if err != nil {
		_ = connection.Close()
		return nil, fmt.Errorf("provisioning proxy: read host proxy response: %w", err)
	}
	if response.StatusCode != http.StatusOK {
		_ = response.Body.Close()
		_ = connection.Close()
		return nil, fmt.Errorf("provisioning proxy: host proxy returned status %d", response.StatusCode)
	}
	if err := connection.SetDeadline(time.Time{}); err != nil {
		_ = connection.Close()
		return nil, fmt.Errorf("provisioning proxy: clear host proxy handshake deadline: %w", err)
	}
	return &bufferedConn{Conn: connection, reader: buffered}, nil
}

func writeUpstreamConnect(connection net.Conn, target string, credentials *url.Userinfo) error {
	if _, err := fmt.Fprintf(connection, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n", target, target); err != nil {
		return fmt.Errorf("provisioning proxy: write host proxy CONNECT: %w", err)
	}
	if credentials != nil {
		password, _ := credentials.Password()
		value := base64.StdEncoding.EncodeToString([]byte(credentials.Username() + ":" + password))
		if _, err := fmt.Fprintf(connection, "Proxy-Authorization: Basic %s\r\n", value); err != nil {
			return fmt.Errorf("provisioning proxy: write host proxy authorization: %w", err)
		}
	}
	if _, err := io.WriteString(connection, "\r\n"); err != nil {
		return fmt.Errorf("provisioning proxy: finish host proxy CONNECT: %w", err)
	}
	return nil
}

type bufferedConn struct {
	net.Conn
	reader *bufio.Reader
}

func (connection *bufferedConn) Read(buffer []byte) (int, error) {
	return connection.reader.Read(buffer)
}

func bridge(ctx context.Context, guest net.Conn, guestReader *bufio.Reader, remote net.Conn) {
	watcherDone := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = guest.Close()
			_ = remote.Close()
		case <-watcherDone:
		}
	}()
	defer close(watcherDone)

	finished := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(remote, guestReader)
		closeWrite(remote)
		finished <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(guest, remote)
		closeWrite(guest)
		finished <- struct{}{}
	}()
	<-finished
	<-finished
}

func closeWrite(connection net.Conn) {
	if halfCloser, ok := connection.(interface{ CloseWrite() error }); ok {
		_ = halfCloser.CloseWrite()
	}
}

func writeProxyError(connection net.Conn, status int, reason string) {
	_, _ = fmt.Fprintf(connection, "HTTP/1.1 %d %s\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", status, reason)
}
