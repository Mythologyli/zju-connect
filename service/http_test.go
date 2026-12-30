package service

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	stdlog "log"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mythologyli/zju-connect/dial"
	"github.com/mythologyli/zju-connect/log"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestHTTPProxyLogsOmitRequestCredentials(t *testing.T) {
	var output bytes.Buffer
	previous := stdlog.Writer()
	enabled := log.DebugEnabled()
	stdlog.SetOutput(&output)
	log.EnableDebug()
	defer func() {
		stdlog.SetOutput(previous)
		if !enabled {
			log.DisableDebug()
		}
	}()
	proxy := &httpProxy{client: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) { return nil, errors.New("upstream unavailable") })}}
	req := httptest.NewRequest(http.MethodGet, "http://example.test/private-path?ticket=sensitive-ticket", nil)
	proxy.ServeHTTP(httptest.NewRecorder(), req)
	if strings.Contains(output.String(), "sensitive-ticket") || strings.Contains(output.String(), "private-path") || !strings.Contains(output.String(), "upstream unavailable") {
		t.Fatalf("unexpected proxy diagnostic: %s", output.String())
	}
}

type trackingBody struct {
	io.Reader
	closed atomic.Bool
}

func (b *trackingBody) Close() error {
	b.closed.Store(true)
	return nil
}

func TestHTTPProxyClosesUpstreamResponseBody(t *testing.T) {
	body := &trackingBody{Reader: bytes.NewBufferString("response")}
	proxy := newHTTPProxy(dial.NewDialer(nil, nil, nil, false, ""))
	proxy.client.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       body,
		}, nil
	})

	recorder := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	proxy.ServeHTTP(recorder, req)

	if !body.closed.Load() {
		t.Fatal("upstream response body was not closed")
	}
}

func TestHTTPProxyTransportHasBoundedPool(t *testing.T) {
	proxy := newHTTPProxy(dial.NewDialer(nil, nil, nil, false, ""))
	transport, ok := proxy.client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("transport type = %T, want *http.Transport", proxy.client.Transport)
	}
	if transport.MaxIdleConns <= 0 || transport.MaxIdleConnsPerHost <= 0 {
		t.Fatalf("idle limits = global %d, per-host %d; want positive", transport.MaxIdleConns, transport.MaxIdleConnsPerHost)
	}
	if transport.MaxConnsPerHost <= 0 {
		t.Fatalf("MaxConnsPerHost = %d, want positive", transport.MaxConnsPerHost)
	}
	if transport.IdleConnTimeout <= 0 {
		t.Fatal("IdleConnTimeout is not configured")
	}
	if transport.ResponseHeaderTimeout <= 0 {
		t.Fatal("ResponseHeaderTimeout is not configured")
	}
}

func TestHTTPServerBoundsInboundIdleConnections(t *testing.T) {
	server := newHTTPServer("127.0.0.1:0", http.NotFoundHandler())
	if server.ReadHeaderTimeout <= 0 {
		t.Fatal("ReadHeaderTimeout is not configured")
	}
	if server.IdleTimeout <= 0 {
		t.Fatal("IdleTimeout is not configured")
	}
}

func TestHTTPConnectClosesTargetWhenClientDisconnects(t *testing.T) {
	targetListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen target: %v", err)
	}
	defer targetListener.Close()

	accepted := make(chan net.Conn, 1)
	go func() {
		conn, acceptErr := targetListener.Accept()
		if acceptErr == nil {
			accepted <- conn
		}
	}()

	proxy := httptest.NewServer(newHTTPHandler(dial.NewDialer(nil, nil, nil, false, "")))
	defer proxy.Close()

	clientConn, err := net.Dial("tcp", proxy.Listener.Addr().String())
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	if _, err := fmt.Fprintf(clientConn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", targetListener.Addr(), targetListener.Addr()); err != nil {
		t.Fatalf("write CONNECT request: %v", err)
	}

	var targetConn net.Conn
	select {
	case targetConn = <-accepted:
	case <-time.After(time.Second):
		t.Fatal("proxy did not connect to target")
	}
	defer targetConn.Close()

	if err := clientConn.Close(); err != nil {
		t.Fatalf("close proxy client: %v", err)
	}
	if err := targetConn.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatalf("set target read deadline: %v", err)
	}
	var buf [1]byte
	if _, err := targetConn.Read(buf[:]); err == nil {
		t.Fatal("target connection remained readable after proxy client disconnected")
	} else if timeoutErr, ok := err.(net.Error); ok && timeoutErr.Timeout() {
		t.Fatal("target connection was not closed after proxy client disconnected")
	}
}

func TestHTTPConnectDeliversReplyAfterClientFIN(t *testing.T) {
	target, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	proxy := httptest.NewServer(newHTTPHandler(dial.NewDialer(nil, nil, nil, false, "")))
	defer proxy.Close()
	conn, err := net.Dial("tcp", proxy.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	deadline := time.Now().Add(3 * time.Second)
	conn.SetDeadline(deadline)
	target.(*net.TCPListener).SetDeadline(deadline)
	if _, err := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\nrequest", target.Addr(), target.Addr()); err != nil {
		t.Fatal(err)
	}
	up, err := target.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer up.Close()
	up.SetDeadline(deadline)
	header := make([]byte, len("HTTP/1.1 200 Connection Established\r\n\r\n"))
	if _, err := io.ReadFull(conn, header); err != nil || string(header) != "HTTP/1.1 200 Connection Established\r\n\r\n" {
		t.Fatalf("CONNECT response %q: %v", header, err)
	}
	if err := conn.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	payload, err := io.ReadAll(up)
	if err != nil || string(payload) != "request" {
		t.Fatalf("target received %q, %v", payload, err)
	}
	if _, err := io.WriteString(up, "reply"); err != nil {
		t.Fatal(err)
	}
	if err := up.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	reply, err := io.ReadAll(conn)
	if err != nil || string(reply) != "reply" {
		t.Fatalf("client received %q, %v", reply, err)
	}
}
