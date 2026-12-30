package dial

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"

	"time"

	"github.com/mythologyli/zju-connect/log"
	"github.com/things-go/go-socks5/statute"
)

const (
	maxHTTPProxyResponseHeader = 64 << 10
	httpProxyHandshakeTimeout  = 10 * time.Second
)

type bufferedProxyConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *bufferedProxyConn) CloseWrite() error {
	if w, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return w.CloseWrite()
	}
	return errors.ErrUnsupported
}

func (c *bufferedProxyConn) Read(p []byte) (int, error) {
	return c.reader.Read(p)
}

func (d *Dialer) dialDirectWithoutProxy(ctx context.Context, network, addr string) (net.Conn, error) {
	goDialer := &net.Dialer{}
	goDial := goDialer.DialContext
	log.Printf("%s -> DIRECT", addr)
	return goDial(ctx, network, addr)
}

// usedAddr maybe ip:port or hostname:port, it doesn't matter
func (d *Dialer) dialDirectWithHTTPProxy(ctx context.Context, usedAddr string) (net.Conn, error) {
	goDialer := &net.Dialer{}
	goDial := goDialer.DialContext

	log.Printf("%s -> PROXY[%s]", usedAddr, d.dialDirectHTTPProxy)
	conn, err := goDial(ctx, "tcp", d.dialDirectHTTPProxy)
	if err != nil {
		return nil, err
	}
	succeeded := false
	defer func() {
		if !succeeded {
			_ = conn.Close()
		}
	}()

	deadline := time.Now().Add(httpProxyHandshakeTimeout)
	if contextDeadline, ok := ctx.Deadline(); ok && contextDeadline.Before(deadline) {
		deadline = contextDeadline
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, err
	}
	stopCancel := context.AfterFunc(ctx, func() {
		_ = conn.SetDeadline(time.Now())
	})
	defer stopCancel()

	request := "CONNECT " + usedAddr + " HTTP/1.1\r\nHost: " + usedAddr + "\r\n\r\n"
	if n, err := io.WriteString(conn, request); err != nil {
		return nil, err
	} else if n != len(request) {
		return nil, io.ErrShortWrite
	}

	bufferedConn, err := readHTTPProxyConnectResponse(conn)
	if err != nil {
		return nil, err
	}
	if !stopCancel() {
		return nil, ctx.Err()
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return nil, err
	}
	succeeded = true
	return bufferedConn, nil
}

func readHTTPProxyConnectResponse(conn net.Conn) (net.Conn, error) {
	reader := bufio.NewReader(conn)
	var header bytes.Buffer
	for {
		fragment, err := reader.ReadSlice('\n')
		if header.Len()+len(fragment) > maxHTTPProxyResponseHeader {
			return nil, fmt.Errorf("HTTP proxy response header exceeds %d bytes", maxHTTPProxyResponseHeader)
		}
		_, _ = header.Write(fragment)
		if bytes.HasSuffix(header.Bytes(), []byte("\r\n\r\n")) {
			break
		}
		if err != nil && !errors.Is(err, bufio.ErrBufferFull) {
			return nil, fmt.Errorf("read HTTP proxy response: %w", err)
		}
	}

	request := &http.Request{Method: http.MethodConnect}
	response, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(header.Bytes())), request)
	if err != nil {
		return nil, fmt.Errorf("parse HTTP proxy response: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP proxy CONNECT failed: %s", response.Status)
	}

	return &bufferedProxyConn{Conn: conn, reader: reader}, nil
}

func (d *Dialer) dialDirectWithSocksProxy(ctx context.Context, network, address string, isIP bool) (net.Conn, error) {
	if network != "tcp" {
		return nil, fmt.Errorf("SOCKS upstream does not support %s", network)
	}
	host, p, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	port, err := strconv.ParseUint(p, 10, 16)
	if err != nil {
		return nil, fmt.Errorf("SOCKS target port: %w", err)
	}
	dst := statute.AddrSpec{Port: int(port)}
	if ip := net.ParseIP(host); ip != nil {
		dst.IP = ip
		if ip.To4() != nil {
			dst.AddrType = statute.ATYPIPv4
		} else {
			dst.AddrType = statute.ATYPIPv6
		}
	} else if isIP || host == "" || len(host) > 255 {
		return nil, fmt.Errorf("invalid SOCKS target %q", host)
	} else {
		dst.AddrType = statute.ATYPDomain
		dst.FQDN = host
	}
	deadlineCtx, cancel := context.WithTimeout(ctx, httpProxyHandshakeTimeout)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(deadlineCtx, "tcp", d.dialDirectSocksProxy)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			_ = conn.Close()
		}
	}()
	deadline, _ := deadlineCtx.Deadline()
	if err = conn.SetDeadline(deadline); err != nil {
		return nil, err
	}
	stop := context.AfterFunc(deadlineCtx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()
	write := func(data []byte) error {
		n, err := conn.Write(data)
		if err == nil && n != len(data) {
			return io.ErrShortWrite
		}
		return err
	}
	if err := write(statute.NewMethodRequest(statute.VersionSocks5, []byte{statute.MethodNoAuth}).Bytes()); err != nil {
		return nil, err
	}
	method, err := statute.ParseMethodReply(conn)
	if err != nil {
		return nil, errors.Join(err, deadlineCtx.Err())
	}
	if method.Ver != statute.VersionSocks5 || method.Method != statute.MethodNoAuth {
		return nil, fmt.Errorf("upstream SOCKS method rejected: %d", method.Method)
	}
	req := statute.Request{Version: statute.VersionSocks5, Command: statute.CommandConnect, DstAddr: dst}
	if err := write(req.Bytes()); err != nil {
		return nil, err
	}
	reply, err := statute.ParseReply(conn)
	if err != nil {
		return nil, errors.Join(err, deadlineCtx.Err())
	}
	if reply.Version != statute.VersionSocks5 || reply.Response != statute.RepSuccess {
		return nil, fmt.Errorf("upstream SOCKS CONNECT failed: %d", reply.Response)
	}
	if !stop() {
		return nil, deadlineCtx.Err()
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return nil, err
	}
	ok = true
	return conn, nil
}
