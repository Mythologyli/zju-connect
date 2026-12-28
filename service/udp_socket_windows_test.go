package service

import (
	"errors"
	"net"
	"syscall"
	"testing"
	"time"

	"github.com/shadowsocks/go-shadowsocks2/socks"
	"golang.org/x/sys/windows"
)

func TestWindowsDatagramErrors(t *testing.T) {
	for _, err := range []error{windows.WSAECONNRESET, windows.WSAEMSGSIZE, windows.WSAECONNREFUSED} {
		if !recoverableUDPError(&net.OpError{Op: "read", Net: "udp", Err: err}) {
			t.Fatal(err)
		}
	}
	if recoverableUDPError(windows.WSAENOTSOCK) {
		t.Fatal("closed socket was retried")
	}
}

// Capture the first Winsock error without replacing it. Subsequent reads use the full buffer.
type observeUDPRead struct {
	net.PacketConn
	result   chan error
	truncate bool
}

func (c *observeUDPRead) ReadFrom(buf []byte) (int, net.Addr, error) {
	if c.result == nil {
		return c.PacketConn.ReadFrom(buf)
	}
	if c.truncate {
		buf = buf[:8]
	}
	n, peer, err := c.PacketConn.ReadFrom(buf)
	c.result <- err
	c.result = nil
	return n, peer, err
}

func TestWindowsUDPContinuesAfterReadError(t *testing.T) {
	t.Run("truncated", func(t *testing.T) { checkWindowsUDPRecovery(t, windows.WSAEMSGSIZE) })
	t.Run("closedPort", func(t *testing.T) { checkWindowsUDPRecovery(t, windows.WSAECONNRESET) })
}

func checkWindowsUDPRecovery(t *testing.T, want error) {
	listen := func() *net.UDPConn {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	proxy, sender, target := listen(), listen(), listen()
	if want == windows.WSAECONNRESET {
		// Go disables UDP port-unreachable notifications by default. Opt in
		// exclusively on this test socket to exercise the reported error.
		raw, err := proxy.SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		var optErr error
		if err = raw.Control(func(fd uintptr) {
			on := [4]byte{1}
			var n uint32
			optErr = syscall.WSAIoctl(syscall.Handle(fd), syscall.SIO_UDP_CONNRESET, &on[0], 4, nil, 0, &n, nil, 0)
		}); err != nil || optErr != nil {
			t.Fatal(errors.Join(err, optErr))
		}
	}
	read := make(chan error, 1)
	done := make(chan error, 1)
	go func() {
		done <- udpRemote(proxy, func(c net.PacketConn) net.PacketConn {
			return &observeUDPRead{PacketConn: c, result: read, truncate: want == windows.WSAEMSGSIZE}
		}, (&net.Dialer{}).DialContext)
	}()
	t.Cleanup(func() {
		proxy.Close()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("listener stopped: %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Error("listener did not stop")
		}
	})
	if want == windows.WSAECONNRESET {
		closed := listen()
		addr := closed.LocalAddr()
		if err := closed.Close(); err != nil {
			t.Fatal(err)
		}
		if _, err := proxy.WriteTo([]byte("probe"), addr); err != nil {
			t.Fatal(err)
		}
	} else if _, err := sender.WriteTo(make([]byte, 64), proxy.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-read:
		if !errors.Is(err, want) {
			t.Fatalf("expected Winsock %v, got %v", want, err)
		}
	case <-time.After(3 * time.Second):
		if want == windows.WSAECONNRESET {
			t.Skip("Windows did not report a loopback port-unreachable error")
		}
		t.Fatal("first datagram not read")
	}
	message := append(socks.ParseAddr(target.LocalAddr().String()), []byte("received")...)
	if _, err := sender.WriteTo(message, proxy.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	if err := target.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var buf [64]byte
	n, _, err := target.ReadFromUDP(buf[:])
	if err != nil || string(buf[:n]) != "received" {
		t.Fatalf("second datagram was not forwarded: n=%d err=%v", n, err)
	}
}
