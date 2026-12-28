package atrust

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

type blockingUnderlayDialer struct{}

func (blockingUnderlayDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func (blockingUnderlayDialer) ExcludeIP(net.IP) {}

func TestSetupContextCancellationReachesManifestDial(t *testing.T) {
	client := NewClient(ClientOptions{UnderlayDialer: blockingUnderlayDialer{}})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := client.SetupContext(ctx, SetupOptions{ServerAddress: "vpn.example", ServerPort: 443})
		done <- err
	}()
	time.Sleep(20 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("got %v, want context.Canceled", err)
		}
	case <-time.After(time.Second):
		t.Fatal("SetupContext did not cancel in-flight manifest dial")
	}
}

func TestClientCloseCancelsSetupContext(t *testing.T) {
	client := NewClient(ClientOptions{UnderlayDialer: blockingUnderlayDialer{}})
	done := make(chan error, 1)
	go func() {
		_, err := client.SetupContext(context.Background(), SetupOptions{ServerAddress: "vpn.example", ServerPort: 443})
		done <- err
	}()
	time.Sleep(20 * time.Millisecond)
	client.Close()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("got %v, want context.Canceled", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Client.Close did not cancel in-flight setup")
	}
}

type unavailableSetupDialer struct{}

type loopbackSetupDialer struct{ net.Dialer }

func (*loopbackSetupDialer) ExcludeIP(net.IP) {}

func TestSetupRefreshOutlivesSetupAndStopsOnClose(t *testing.T) {
	started := make(chan struct{})
	stopped := make(chan struct{})
	stopHandler := make(chan struct{})
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/public/manifest":
			_, _ = w.Write([]byte(`{"code":0}`))
		case "/passport/v1/public/authConfig":
			close(started)
			select {
			case <-r.Context().Done():
				close(stopped)
			case <-stopHandler:
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	defer close(stopHandler)
	addr := server.Listener.Addr().(*net.TCPAddr)
	c := NewClient(ClientOptions{UnderlayDialer: &loopbackSetupDialer{}, Session: SessionOptions{SID: "initial", DeviceID: "device"}})
	defer c.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	_, err := c.SetupContext(ctx, SetupOptions{
		ServerAddress: addr.IP.String(), ServerPort: addr.Port,
		TCPOnly: true, ResourceData: []byte(`{"data":{}}`), SessionRefreshInterval: 10 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("refresh did not reach gateway after setup cancellation")
	}
	c.Close()
	select {
	case <-stopped:
	case <-time.After(3 * time.Second):
		t.Fatal("close did not cancel in-flight refresh")
	}
}

func (unavailableSetupDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	return nil, errors.New("offline")
}
func (unavailableSetupDialer) ExcludeIP(net.IP) {}

func TestTCPOnlySetupWithoutVIP(t *testing.T) {
	for _, tcpOnly := range []bool{false, true} {
		c := NewClient(ClientOptions{Session: SessionOptions{SID: "sid", DeviceID: "device"}, UnderlayDialer: unavailableSetupDialer{}})
		_, err := c.Setup(SetupOptions{TCPOnly: tcpOnly, ServerAddress: "vpn.example", ServerPort: 443, ClientData: []byte(`{"server_version_host":"vpn.example","server_version_info":{"code":0}}`), ResourceData: []byte(`{"data":{}}`)})
		c.Close()
		if tcpOnly && err != nil {
			t.Fatalf("TCP-only setup: %v", err)
		}
		if !tcpOnly && (err == nil || err.Error() != "no reachable node for ip request") {
			t.Fatalf("L3 setup without node: %v", err)
		}
	}
}
