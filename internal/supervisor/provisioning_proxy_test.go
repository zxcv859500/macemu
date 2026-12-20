package supervisor

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"
)

func TestStartProvisioningProxyUsesLoopbackAndStops(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	server, port, err := startProvisioningProxy(ctx, []string{"packages.example"})
	if err != nil {
		t.Fatal(err)
	}
	address := net.JoinHostPort("127.0.0.1", fmt.Sprint(port))
	connection, err := net.DialTimeout("tcp4", address, time.Second)
	if err != nil {
		_ = server.Close()
		t.Fatalf("connect to loopback provisioning proxy: %v", err)
	}
	if _, err := connection.Write([]byte("GET / HTTP/1.1\r\nHost: packages.example\r\n\r\n")); err != nil {
		_ = connection.Close()
		_ = server.Close()
		t.Fatalf("write non-CONNECT request: %v", err)
	}
	_ = connection.SetReadDeadline(time.Now().Add(time.Second))
	response, err := bufio.NewReader(connection).ReadString('\n')
	_ = connection.Close()
	if err != nil {
		_ = server.Close()
		t.Fatalf("read proxy response: %v", err)
	}
	if !strings.HasPrefix(response, "HTTP/1.1 405 CONNECT Required") {
		_ = server.Close()
		t.Fatalf("proxy response=%q, want CONNECT-only rejection", response)
	}
	if err := server.Close(); err != nil {
		t.Fatalf("stop provisioning proxy: %v", err)
	}
	if connection, err := net.DialTimeout("tcp4", address, 100*time.Millisecond); err == nil {
		_ = connection.Close()
		t.Fatalf("provisioning proxy still accepts connections on %s after close", address)
	}
}

func TestProvisioningProxyCloseStopsActiveGuestConnection(t *testing.T) {
	ctx := context.Background()
	server, port, err := startProvisioningProxy(ctx, []string{"packages.example"})
	if err != nil {
		t.Fatal(err)
	}
	address := net.JoinHostPort("127.0.0.1", fmt.Sprint(port))
	connection, err := net.DialTimeout("tcp4", address, time.Second)
	if err != nil {
		_ = server.Close()
		t.Fatalf("connect to provisioning proxy: %v", err)
	}
	defer connection.Close()
	if _, err := connection.Write([]byte("CONNECT packages.example:443 HTTP/1.1\r\n")); err != nil {
		_ = server.Close()
		t.Fatalf("send partial CONNECT request: %v", err)
	}
	if err := server.Close(); err != nil {
		t.Fatalf("stop provisioning proxy with active guest connection: %v", err)
	}
	_ = connection.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := connection.Read(make([]byte, 1)); err == nil {
		t.Fatal("active guest connection remained open after proxy shutdown")
	}
}

func TestStartProvisioningProxyRejectsCompletedContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	server, port, err := startProvisioningProxy(ctx, []string{"packages.example"})
	if server != nil || port != 0 || err == nil || !strings.Contains(err.Error(), "already done") {
		t.Fatalf("startProvisioningProxy with canceled context=(%v,%d,%v), want rejection", server, port, err)
	}
}
