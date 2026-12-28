package service

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

func TestServiceDialCancelsPendingAndClosesEstablished(t *testing.T) {
	service, cancel := context.WithCancel(context.Background())
	defer cancel()
	started := make(chan struct{})
	errs := make(chan error, 1)
	go func() {
		_, err := serviceDial(service, func(ctx context.Context, _, _ string) (net.Conn, error) {
			close(started)
			<-ctx.Done()
			return nil, ctx.Err()
		})(context.Background(), "tcp", "pending")
		errs <- err
	}()
	<-started
	left, right := net.Pipe()
	defer right.Close()
	conn, err := serviceDial(service, func(context.Context, string, string) (net.Conn, error) { return left, nil })(context.Background(), "tcp", "active")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	cancel()
	select {
	case err := <-errs:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("pending dial not canceled")
	}
	_ = right.SetReadDeadline(time.Now().Add(time.Second))
	_, err = right.Read(make([]byte, 1))
	if err == nil {
		t.Fatal("managed connection remains open")
	}
	if deadline, ok := err.(net.Error); ok && deadline.Timeout() {
		t.Fatal("timed out waiting for active connection close")
	}
}

type failedServiceListener struct {
	net.Listener
	err error
}

func (l failedServiceListener) Accept() (net.Conn, error) { return nil, l.err }

func TestShadowsocksReportsTCPListenerFailure(t *testing.T) {
	failure := errors.New("listener failed")
	if err := tcpRemote(failedServiceListener{nil, failure}, nil, nil); !errors.Is(err, failure) {
		t.Fatalf("got %v, want listener failure", err)
	}
}

func TestHTTPProxyRejectsTunnelAfterClose(t *testing.T) {
	proxy := &httpProxy{tunnels: make(map[*httpTunnel]struct{})}
	proxy.closeTunnels()
	if proxy.registerTunnel(&httpTunnel{}) {
		t.Fatal("registered tunnel after shutdown")
	}
}
