//go:build windows || (linux && !android) || (darwin && !ios)

package tun

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mythologyli/zju-connect/client"
	"github.com/mythologyli/zju-connect/internal/zctcpip"
	"github.com/mythologyli/zju-connect/resolve"
)

type nativeTCPRegistry struct{ nativeUDPRegistry }

func (*nativeTCPRegistry) CanUseTCPTunnel() bool { return true }

func TestTUNTrackedTCP(t *testing.T) {
	for _, tc := range []struct{ network, host string }{{"tcp4", "127.0.0.1"}, {"tcp6", "::1"}} {
		t.Run(tc.network, func(t *testing.T) {
			ip := net.ParseIP(tc.host)
			listener, err := net.ListenTCP(tc.network, &net.TCPAddr{IP: ip})
			if err != nil {
				if tc.network == "tcp6" {
					t.Skip(err)
				}
				t.Fatal(err)
			}
			defer listener.Close()
			dst := listener.Addr().(*net.TCPAddr)
			reg := &nativeTCPRegistry{}
			s := &Stack{endpoint: &Endpoint{client: reg, ip: ip, ip6: ip}}
			ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
			defer cancel()
			ctx = context.WithValue(ctx, resolve.ContextKeyResolveHost, "origin.example")
			ctx = context.WithValue(ctx, resolve.ContextKeyDomainResource, client.DomainResource{EnableTCPPrefL3: true, AppID: "original"})
			var released atomic.Int32
			seen := make(chan uint16, 1)
			allow := make(chan struct{})
			reg.record = func(got context.Context, proto int, src, target net.IP, sport, dport uint16) func() {
				if got.Value(resolve.ContextKeyResolveHost) != "origin.example" || proto != int(zctcpip.TCP) || !ip.Equal(src) || !ip.Equal(target) || int(dport) != dst.Port || sport == 0 {
					t.Error("invalid binding")
				}
				seen <- sport
				select {
				case <-allow:
				case <-ctx.Done():
				}
				return func() { released.Add(1) }
			}
			type result struct {
				conn net.Conn
				err  error
			}
			done := make(chan result, 1)
			go func() { conn, err := s.DialTCP(ctx, dst); done <- result{conn, err} }()
			var port uint16
			select {
			case port = <-seen:
			case r := <-done:
				t.Fatalf("returned before registration: %v", r.err)
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			// While the callback is blocked no SYN may have reached the listener.
			listener.SetDeadline(time.Now().Add(30 * time.Millisecond))
			if premature, err := listener.AcceptTCP(); err == nil {
				premature.Close()
				t.Fatal("TCP connected before registration")
			} else if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
				t.Fatal(err)
			}
			close(allow)
			r := <-done
			if r.err != nil {
				t.Fatal(r.err)
			}
			defer r.conn.Close()
			listener.SetDeadline(time.Now().Add(2 * time.Second))
			peer, err := listener.AcceptTCP()
			if err != nil {
				t.Fatal(err)
			}
			defer peer.Close()
			if int(port) != peer.RemoteAddr().(*net.TCPAddr).Port || int(port) != r.conn.LocalAddr().(*net.TCPAddr).Port || s.nativeFlows.Load() != 1 {
				t.Fatal("registered a different socket")
			}
			if _, err = r.conn.Write([]byte{42}); err != nil {
				t.Fatal(err)
			}
			peer.SetReadDeadline(time.Now().Add(2 * time.Second))
			var b [1]byte
			if _, err = io.ReadFull(peer, b[:]); err != nil || b[0] != 42 {
				t.Fatal(err, b)
			}
			if err = r.conn.Close(); err != nil {
				t.Fatal(err)
			}
			_ = r.conn.Close()
			if released.Load() != 1 || s.nativeFlows.Load() != 0 {
				t.Fatal("registration leaked or released twice")
			}
			if _, err = peer.Read(b[:]); !errors.Is(err, io.EOF) {
				t.Fatalf("peer close: %v", err)
			}
		})
	}
}

func TestTUNTrackedTCPFailure(t *testing.T) {
	ip := net.ParseIP("127.0.0.1")
	reg := &nativeTCPRegistry{}
	s := &Stack{endpoint: &Endpoint{client: reg, ip: ip}}
	dst := &net.TCPAddr{IP: ip, Port: 443}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var calls, releases int
	var reserved uint16
	reg.record = func(_ context.Context, _ int, _, _ net.IP, sport, _ uint16) func() {
		reserved = sport
		calls++
		cancel()
		return func() { releases++ }
	}
	masked := context.WithValue(ctx, resolve.ContextKeyDomainResource, client.DomainResource{EnableTCPPrefL3: true, AddrPretend: true})
	if _, err := s.DialTCP(masked, dst); !errors.Is(err, client.ErrResourceNotFound) || calls != 0 {
		t.Fatalf("masked TCP was dialed: %v", err)
	}
	literal := context.WithValue(ctx, resolve.ContextKeyIPResource, client.IPResource{EnableTCPPrefL3: true})
	if _, err := s.DialTCP(literal, dst); !errors.Is(err, context.Canceled) {
		t.Fatalf("dial cancel: %v", err)
	}
	if calls != 1 || releases != 1 || s.nativeFlows.Load() != 0 {
		t.Fatal("failed dial leaked flow", calls, releases)
	}
	// Cancellation inside the registration callback must release the actual
	// socket, including Windows' runtime port reservation.
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: ip, Port: int(reserved)})
	if err != nil {
		t.Fatalf("port %d still reserved after canceled dial: %v", reserved, err)
	}
	listener.Close()

}

type registeredQueue struct {
	domainQueue
	handled bool
	err     error
}

func (q *registeredQueue) EnqueueRegisteredPacket([]byte) (bool, error) {
	q.handled = true
	return true, q.err
}

func TestTUNRegisteredFlowPrecedesDNSCache(t *testing.T) {
	for _, address := range []string{"198.51.100.8", "2001:db8::8"} {
		t.Run(address, func(t *testing.T) {
			ip := net.ParseIP(address)
			q := &registeredQueue{}
			r := resolve.NewResolver(nil, "", "", 60, nil, nil, false)
			defer r.Close()
			cached := client.DomainResource{Protocol: "udp", PortMin: 443, PortMax: 443, AppID: "cached", NodeGroupID: "other"}
			if err := r.IPPool.SetIPDomain(ip, "unrelated.example", []client.DomainResource{cached}); err != nil {
				t.Fatal(err)
			}
			s := &Stack{endpoint: &Endpoint{client: &nativeTCPRegistry{}}, ipPool: r.IPPool, l3Conn: q}
			dispatch := func() error {
				if v4 := ip.To4(); v4 != nil {
					packet := make([]byte, 28)
					packet[0], packet[9] = 0x45, 17
					binary.BigEndian.PutUint16(packet[2:], 28)
					copy(packet[16:20], v4)
					binary.BigEndian.PutUint16(packet[22:], 443)
					binary.BigEndian.PutUint16(packet[24:], 8)
					return s.processIPV4(packet)
				}
				packet := make([]byte, 48)
				packet[0], packet[6] = 0x60, 17
				binary.BigEndian.PutUint16(packet[4:], 8)
				copy(packet[24:40], ip)
				binary.BigEndian.PutUint16(packet[42:], 443)
				binary.BigEndian.PutUint16(packet[44:], 8)
				return s.processIPv6(packet)
			}
			release := s.trackFlow(func() {})
			for _, err := range []error{nil, client.ErrResourceNotFound} {
				q.handled = false
				q.err = err
				if got := dispatch(); got != err || !q.handled || q.rule.AppID != "" {
					t.Fatalf("registered path: %v, handled=%t, cached=%q", got, q.handled, q.rule.AppID)
				}
			}
			release()
			q.handled = false
			if err := dispatch(); err != nil || q.handled || q.rule.AppID != "cached" {
				t.Fatal("raw packet did not resume DNS policy", err)
			}
		})
	}
}

func TestTUNTrackedTCPConnectError(t *testing.T) {
	ip := net.ParseIP("127.0.0.1")
	l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: ip})
	if err != nil {
		t.Fatal(err)
	}
	dst := l.Addr().(*net.TCPAddr)
	l.Close()
	reg := &nativeTCPRegistry{}
	s := &Stack{endpoint: &Endpoint{client: reg, ip: ip}}
	var registrations, releases atomic.Int32
	reg.record = func(context.Context, int, net.IP, net.IP, uint16, uint16) func() {
		registrations.Add(1)
		return func() { releases.Add(1) }
	}
	ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
	defer cancel()
	ctx = context.WithValue(ctx, resolve.ContextKeyIPResource, client.IPResource{EnableTCPPrefL3: true})
	conn, err := s.DialTCP(ctx, dst)
	if err == nil {
		conn.Close()
		t.Fatal("connected to closed port")
	}
	if registrations.Load() == 0 || registrations.Load() != releases.Load() || s.nativeFlows.Load() != 0 {
		t.Fatal("connection failure leaked a registration")
	}
}

type noTunnelTCP struct{ client.Client }

func (*noTunnelTCP) CanUseTCPTunnel() bool { return false }

func TestTUNDialRequiresVIP(t *testing.T) {
	// A route may not have been installed yet. Never silently use the host
	// network when the VPN stack cannot provide a source address.
	s := &Stack{endpoint: &Endpoint{client: &noTunnelTCP{}}}
	ip := net.ParseIP("127.0.0.1")
	l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: ip})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	dst := l.Addr().(*net.TCPAddr)
	if conn, err := s.DialTCP(t.Context(), dst); err == nil {
		conn.Close()
		t.Fatal("missing VIP allowed host TCP dial")
	}
	if conn, err := s.DialUDP(t.Context(), &net.UDPAddr{IP: ip, Port: dst.Port}); err == nil {
		conn.Close()
		t.Fatal("missing VIP allowed host UDP dial")
	}
}
