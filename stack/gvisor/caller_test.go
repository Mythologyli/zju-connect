package gvisor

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
	"github.com/mythologyli/zju-connect/resolve"
	"gvisor.dev/gvisor/pkg/tcpip"
)

type callerLink struct {
	io.ReadWriteCloser
	port atomic.Uint32
	syn  chan bool
}

func (l *callerLink) RegisterL3Flow(ctx context.Context, proto int, src, dst net.IP, sport, dport uint16) func() {
	if proto == 6 && src.String() == "192.0.2.1" && dst.String() == "192.0.2.2" && dport == 443 {
		l.port.Store(uint32(sport))
	}
	return func() { l.port.Store(0) }
}

func (l *callerLink) Write(b []byte) (int, error) {
	if len(b) >= 40 && b[0]>>4 == 4 && b[9] == 6 {
		p := l.port.Load()
		select {
		case l.syn <- p != 0 && p == uint32(binary.BigEndian.Uint16(b[20:22])):
		default:
		}
	}
	return len(b), nil
}

func TestMasqueradedDomainCannotStartL3UDP(t *testing.T) {
	ctx := context.WithValue(t.Context(), resolve.ContextKeyDomainResource, client.DomainResource{AddrPretend: true})
	for _, dst := range []string{"192.0.2.80", "2001:db8::80"} {
		if _, err := new(Stack).DialUDP(ctx, &net.UDPAddr{IP: net.ParseIP(dst), Port: 18083}); !errors.Is(err, client.ErrResourceNotFound) {
			t.Fatal("expected unsupported domain L3", err)
		}
	}
}

func TestCallerBoundBeforeSYNAndReleasedOnCancel(t *testing.T) {
	s, err := NewStack(ipv6TestClient{})
	if err != nil {
		t.Fatal(err)
	}
	defer s.gvisorStack.Close()
	link := &callerLink{syn: make(chan bool, 1)}
	s.endpoint.linkMu.Lock()
	s.endpoint.l3Conn = link
	s.endpoint.linkMu.Unlock()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		target, proto := networkAddress(net.IPv4(192, 0, 2, 2))
		_, err := s.dialTrackedTCP(ctx, link, tcpip.FullAddress{NIC: NICID, Addr: target, Port: 443}, proto)
		done <- err
	}()
	select {
	case ok := <-link.syn:
		if !ok {
			t.Error("SYN before registration or wrong port")
		}
	case err := <-done:
		t.Fatalf("connect failed before SYN: %v", err)
	case <-ctx.Done():
		t.Fatal("no SYN")
	}
	cancel()
	if err := <-done; err != context.Canceled || link.port.Load() != 0 {
		t.Fatalf("cleanup after cancel: %v", err)
	}
}
