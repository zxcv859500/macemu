package provisionproxy

import (
	"bufio"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestNewRequiresExactValidSourceHosts(t *testing.T) {
	cases := []struct {
		name  string
		hosts []string
	}{
		{name: "empty", hosts: nil},
		{name: "wildcard", hosts: []string{".example.com"}},
		{name: "wildcard prefix", hosts: []string{"*.example.com"}},
		{name: "IP address", hosts: []string{"192.0.2.4"}},
		{name: "URL", hosts: []string{"https://example.com"}},
		{name: "port", hosts: []string{"example.com:443"}},
		{name: "duplicate after canonicalization", hosts: []string{"Example.com", "example.com."}},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			if _, err := New(test.hosts); err == nil {
				t.Fatalf("New(%q) accepted an invalid source list", test.hosts)
			}
		})
	}
}

func TestServeConnectAllowsExactHostAndTunnelsBytes(t *testing.T) {
	echoAddress := startEchoServer(t)
	proxy, err := newProxy([]string{"Allowed.Example."}, func(ctx context.Context, network, address string) (net.Conn, error) {
		if address != "allowed.example:443" {
			return nil, fmt.Errorf("unexpected outbound target %q", address)
		}
		return (&net.Dialer{}).DialContext(ctx, network, echoAddress)
	})
	if err != nil {
		t.Fatal(err)
	}
	client, stop := startProxyServer(t, proxy)
	defer stop()

	_ = client.SetDeadline(time.Now().Add(3 * time.Second))
	reader := bufio.NewReader(client)
	_, err = io.WriteString(client, "CONNECT allowed.example:443 HTTP/1.1\r\nHost: allowed.example:443\r\n\r\n")
	if err != nil {
		t.Fatal(err)
	}
	if got := readResponseStatus(t, reader); got != "HTTP/1.1 200 Connection Established" {
		t.Fatalf("CONNECT status=%q", got)
	}
	if _, err := io.WriteString(client, "provisioning-data"); err != nil {
		t.Fatal(err)
	}
	if err := client.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	_ = client.SetReadDeadline(time.Now().Add(3 * time.Second))
	reply, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	if got := string(reply); got != "provisioning-data" {
		t.Fatalf("tunnel reply=%q, want original payload", got)
	}
}

func TestServeRejectsUnlistedHostAndNonConnect(t *testing.T) {
	dials := 0
	proxy, err := newProxy([]string{"allowed.example"}, func(context.Context, string, string) (net.Conn, error) {
		dials++
		return nil, errorsForTest("unexpected dial")
	})
	if err != nil {
		t.Fatal(err)
	}

	for _, test := range []struct {
		name    string
		request string
		status  string
	}{
		{name: "unlisted host", request: "CONNECT other.example:443 HTTP/1.1\r\nHost: other.example:443\r\n\r\n", status: "HTTP/1.1 403 Forbidden"},
		{name: "wrong port", request: "CONNECT allowed.example:80 HTTP/1.1\r\nHost: allowed.example:80\r\n\r\n", status: "HTTP/1.1 403 Forbidden"},
		{name: "plain HTTP", request: "GET https://allowed.example/ HTTP/1.1\r\nHost: allowed.example\r\n\r\n", status: "HTTP/1.1 405 CONNECT Required"},
		{name: "host mismatch", request: "CONNECT allowed.example:443 HTTP/1.1\r\nHost: other.example:443\r\n\r\n", status: "HTTP/1.1 400 Bad Request"},
		{name: "missing host", request: "CONNECT allowed.example:443 HTTP/1.1\r\n\r\n", status: "HTTP/1.1 400 Bad Request"},
		{name: "duplicate host", request: "CONNECT allowed.example:443 HTTP/1.1\r\nHost: allowed.example:443\r\nHost: other.example:443\r\n\r\n", status: "HTTP/1.1 400 Bad Request"},
	} {
		t.Run(test.name, func(t *testing.T) {
			client, stop := startProxyServer(t, proxy)
			defer stop()
			_ = client.SetDeadline(time.Now().Add(2 * time.Second))
			reader := bufio.NewReader(client)
			if _, err := io.WriteString(client, test.request); err != nil {
				t.Fatal(err)
			}
			if got := readResponseStatus(t, reader); got != test.status {
				t.Fatalf("response status=%q, want %q", got, test.status)
			}
		})
	}
	if dials != 0 {
		t.Fatalf("denied requests called outbound dialer %d times", dials)
	}
}

func TestServeBoundsRequestHeader(t *testing.T) {
	proxy, err := New([]string{"allowed.example"})
	if err != nil {
		t.Fatal(err)
	}
	client, stop := startProxyServer(t, proxy)
	defer stop()
	_ = client.SetDeadline(time.Now().Add(2 * time.Second))
	reader := bufio.NewReader(client)
	_, err = io.WriteString(client, "CONNECT allowed.example:443 HTTP/1.1\r\nX-Large: "+strings.Repeat("x", maxHeaderBytes)+"\r\n")
	if err != nil {
		t.Fatal(err)
	}
	if got := readResponseStatus(t, reader); got != "HTTP/1.1 431 Request Header Fields Too Large" {
		t.Fatalf("response status=%q", got)
	}
}

func TestDialOutboundUsesHostProxyCredentials(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	proxyURL := &url.URL{Scheme: "http", Host: listener.Addr().String(), User: url.UserPassword("proxy-user", "proxy-secret")}
	proxyAddress := proxyURL.String()
	t.Setenv("HTTPS_PROXY", proxyAddress)
	t.Setenv("https_proxy", proxyAddress)
	t.Setenv("HTTP_PROXY", proxyAddress)
	t.Setenv("http_proxy", proxyAddress)
	t.Setenv("ALL_PROXY", proxyAddress)
	t.Setenv("all_proxy", proxyAddress)
	t.Setenv("NO_PROXY", "")
	t.Setenv("no_proxy", "")
	t.Setenv("REQUEST_METHOD", "")

	observed := make(chan error, 1)
	go func() {
		connection, err := listener.Accept()
		if err != nil {
			observed <- err
			return
		}
		defer connection.Close()
		reader := bufio.NewReader(connection)
		requestLine, err := reader.ReadString('\n')
		if err != nil {
			observed <- err
			return
		}
		if strings.TrimSpace(requestLine) != "CONNECT source.example:443 HTTP/1.1" {
			observed <- fmt.Errorf("unexpected request line %q", requestLine)
			return
		}
		authorized := false
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				observed <- err
				return
			}
			if line == "\r\n" {
				break
			}
			if strings.HasPrefix(strings.ToLower(line), "proxy-authorization:") {
				want := "Basic " + base64.StdEncoding.EncodeToString([]byte("proxy-user:proxy-secret"))
				authorized = strings.TrimSpace(strings.SplitN(line, ":", 2)[1]) == want
			}
		}
		if !authorized {
			observed <- errorsForTest("host proxy authorization missing")
			return
		}
		if _, err := io.WriteString(connection, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			observed <- err
			return
		}
		_, err = io.Copy(connection, reader)
		observed <- err
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	connection, err := dialOutbound(ctx, "tcp", "source.example:443")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(connection, "private-tunnel-payload"); err != nil {
		_ = connection.Close()
		t.Fatal(err)
	}
	if err := connection.(*bufferedConn).Conn.(*net.TCPConn).CloseWrite(); err != nil {
		_ = connection.Close()
		t.Fatal(err)
	}
	_ = connection.SetReadDeadline(time.Now().Add(2 * time.Second))
	reply, err := io.ReadAll(connection)
	_ = connection.Close()
	if err != nil {
		t.Fatal(err)
	}
	if string(reply) != "private-tunnel-payload" {
		t.Fatalf("upstream tunnel reply=%q", reply)
	}
	if err := <-observed; err != nil {
		t.Fatal(err)
	}
}

func startEchoServer(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer connection.Close()
				_, _ = io.Copy(connection, connection)
			}()
		}
	}()
	return listener.Addr().String()
}

func startProxyServer(t *testing.T, proxy *Proxy) (net.Conn, func()) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- proxy.Serve(ctx, listener) }()
	connection, err := net.DialTimeout("tcp", listener.Addr().String(), time.Second)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	stop := func() {
		_ = connection.Close()
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("proxy Serve: %v", err)
			}
		case <-time.After(time.Second):
			t.Error("proxy Serve did not stop after cancellation")
		}
	}
	return connection, stop
}

func readResponseStatus(t *testing.T, reader *bufio.Reader) string {
	t.Helper()
	status, err := reader.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if line == "\r\n" {
			break
		}
	}
	return strings.TrimRight(status, "\r\n")
}

func errorsForTest(message string) error { return fmt.Errorf("%s", message) }
