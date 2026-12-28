package service

import (
	"context"
	"github.com/shadowsocks/go-shadowsocks2/socks"
	"net"
	"testing"
	"time"
)

func TestShadowsocksUDPSamePeerDifferentTargets(t *testing.T) {
	listen := func() *net.UDPConn {
		conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		return conn
	}
	proxy, peer := listen(), listen()
	dialer := &net.Dialer{}
	life, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- udpRemote(proxy, func(c net.PacketConn) net.PacketConn { return c }, serviceDial(life, dialer.DialContext))
	}()
	defer func() { proxy.Close(); <-done }()
	for _, target := range []*net.UDPConn{listen(), listen()} {
		header := socks.ParseAddr(target.LocalAddr().String())
		wire := append(append([]byte(nil), header...), 42)
		if _, err := peer.WriteTo(wire, proxy.LocalAddr()); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 256)
		target.SetReadDeadline(time.Now().Add(time.Second))
		n, source, err := target.ReadFromUDP(buf)
		if err != nil || n != 1 || buf[0] != 42 {
			t.Fatalf("delivery to %s: n=%d err=%v", target.LocalAddr(), n, err)
		}
		if _, err = target.WriteToUDP([]byte{99}, source); err != nil {
			t.Fatal(err)
		}
		peer.SetReadDeadline(time.Now().Add(time.Second))
		n, _, err = peer.ReadFromUDP(buf)
		if err != nil || n != len(header)+1 || socks.SplitAddr(buf[:n]).String() != target.LocalAddr().String() || buf[n-1] != 99 {
			t.Fatalf("reply for %s: %x %v", target.LocalAddr(), buf[:n], err)
		}
	}
}

func TestSocksRejectsPartialCredentials(t *testing.T) {
	for _, p := range [][2]string{{"user", ""}, {"", "password"}} {
		if err := ServeSocks5("invalid-address", nil, nil, p[0], p[1]); err == nil || err.Error() != "SOCKS5 authentication requires both username and password" {
			t.Fatalf("expected credential error, got %v", err)
		}
	}
}

func TestUDPNATDelayedClosePreservesReplacement(t *testing.T) {
	m := newNATMap(time.Minute)
	defer m.closeAll()
	key := udpNATKey{"peer", "target"}
	old, next := net.Pipe()
	defer old.Close()
	defer next.Close()
	if !m.Set(key, old) || m.delIf(key, old) != old || !m.Set(key, next) {
		t.Fatal("association replacement failed")
	}
	if m.delIf(key, old) != nil || m.Get(key) != next || m.perPeer["peer"] != 1 {
		t.Fatal("stale reader removed new association")
	}
}

type observedUDPReply struct {
	net.Conn
	started, finished chan struct{}
}

func (c *observedUDPReply) Read(p []byte) (int, error) {
	close(c.started)
	defer close(c.finished)
	return c.Conn.Read(p)
}

func TestShadowsocksUDPIndependentSendersAndShutdown(t *testing.T) {
	listen := func() *net.UDPConn {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	proxy, first, second := listen(), listen(), listen()
	left, right := net.Pipe()
	defer right.Close()
	defer left.Close()
	reply := &observedUDPReply{left, make(chan struct{}), make(chan struct{})}
	started, canceled, abort := make(chan struct{}), make(chan struct{}), make(chan struct{})
	defer close(abort)
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr == "192.0.2.1:53" {
			close(started)
			select {
			case <-ctx.Done():
				close(canceled)
			case <-abort:
			}
			return nil, net.ErrClosed
		}
		return reply, nil
	}
	done := make(chan error, 1)
	go func() { done <- udpRemote(proxy, func(c net.PacketConn) net.PacketConn { return c }, dial) }()
	send := func(c *net.UDPConn, target string) {
		t.Helper()
		if _, err := c.WriteTo(append(socks.ParseAddr(target), 'x'), proxy.LocalAddr()); err != nil {
			t.Fatal(err)
		}
	}
	send(first, "192.0.2.1:53")
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("first dial not started")
	}
	send(second, "192.0.2.2:53")
	select {
	case <-reply.started:
	case <-time.After(3 * time.Second):
		t.Fatal("another peer waited behind the blocked dial")
	}
	// One dial and both I/O directions of the second association are blocked.
	proxy.Close()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("shutdown did not interrupt I/O")
	}
	select {
	case <-canceled:
	default:
		t.Fatal("shutdown did not join the pending dial")
	}
	select {
	case <-reply.finished:
	default:
		t.Fatal("shutdown did not join the reply reader")
	}
}
