package supervisor

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/zxcv859500/macemu/internal/provisionproxy"
)

const provisioningProxyShutdownTimeout = 5 * time.Second

type provisioningProxyServer struct {
	cancel    context.CancelFunc
	done      chan error
	closeOnce sync.Once
	closeErr  error
}

func startProvisioningProxy(ctx context.Context, hosts []string) (*provisioningProxyServer, int, error) {
	if ctx == nil {
		return nil, 0, errors.New("supervisor provisioning proxy: context is required")
	}
	if err := ctx.Err(); err != nil {
		return nil, 0, fmt.Errorf("supervisor provisioning proxy: context is already done: %w", err)
	}
	proxy, err := provisionproxy.New(hosts)
	if err != nil {
		return nil, 0, fmt.Errorf("supervisor provisioning proxy: configure sources: %w", err)
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, 0, fmt.Errorf("supervisor provisioning proxy: bind loopback listener: %w", err)
	}
	address, ok := listener.Addr().(*net.TCPAddr)
	if !ok || address.IP == nil || !address.IP.Equal(net.IPv4(127, 0, 0, 1)) || address.Port < minimumUnprivilegedHostPort || address.Port > 65535 {
		_ = listener.Close()
		return nil, 0, errors.New("supervisor provisioning proxy: listener did not bind an unprivileged IPv4 loopback port")
	}

	serveCtx, cancel := context.WithCancel(ctx)
	server := &provisioningProxyServer{cancel: cancel, done: make(chan error, 1)}
	go func() {
		server.done <- proxy.Serve(serveCtx, listener)
	}()
	return server, address.Port, nil
}

func (server *provisioningProxyServer) Close() error {
	if server == nil {
		return nil
	}
	server.closeOnce.Do(func() {
		server.cancel()
		select {
		case err := <-server.done:
			if err != nil {
				server.closeErr = fmt.Errorf("supervisor provisioning proxy: stop listener: %w", err)
			}
		case <-time.After(provisioningProxyShutdownTimeout):
			server.closeErr = errors.New("supervisor provisioning proxy: listener did not stop before the shutdown deadline")
		}
	})
	return server.closeErr
}
