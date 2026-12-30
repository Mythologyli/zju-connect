package gvisor

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	clientpkg "github.com/mythologyli/zju-connect/client"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

var joinedPacketSink []byte

func TestJoinPacketSlicesPreservesContent(t *testing.T) {
	slices := [][]byte{{0x45, 0x00}, {}, {0x12, 0x34, 0x56}, {0x78}}
	want := []byte{0x45, 0x00, 0x12, 0x34, 0x56, 0x78}
	if got := joinPacketSlices(slices); !bytes.Equal(got, want) {
		t.Fatalf("joinPacketSlices() = % X, want % X", got, want)
	}
}

func TestInboundPacketBufferPreservesReadBytes(t *testing.T) {
	buf := []byte{0x45, 0x00, 0x12, 0x34, 0x00, 0x00}
	const bytesRead = 4
	packet := makeInboundPacketBuffer(buf, bytesRead)
	defer packet.DecRef()
	got := joinPacketSlices(packet.AsSlices())
	if !bytes.Equal(got[:bytesRead], buf[:bytesRead]) {
		t.Fatalf("packet prefix = % X, want % X", got[:bytesRead], buf[:bytesRead])
	}
}

func TestInboundPacketBufferExcludesUnreadCapacity(t *testing.T) {
	buf := []byte{0x45, 0x00, 0x12, 0x34, 0xde, 0xad}
	const bytesRead = 4
	packet := makeInboundPacketBuffer(buf, bytesRead)
	defer packet.DecRef()

	got := joinPacketSlices(packet.AsSlices())
	if !bytes.Equal(got, buf[:bytesRead]) {
		t.Fatalf("packet = % X, want only read bytes % X", got, buf[:bytesRead])
	}
}

func TestJoinPacketSlicesAllocatesOnce(t *testing.T) {
	slices := [][]byte{make([]byte, 20), make([]byte, 20), make([]byte, 1160)}
	if allocs := testing.AllocsPerRun(1000, func() { joinedPacketSink = joinPacketSlices(slices) }); allocs != 1 {
		t.Fatalf("joinPacketSlices allocations = %v, want 1", allocs)
	}
}

func BenchmarkJoinPacketSlices(b *testing.B) {
	slices := [][]byte{make([]byte, 20), make([]byte, 20), make([]byte, 1160)}
	b.ReportAllocs()
	b.SetBytes(1200)
	for i := 0; i < b.N; i++ {
		joinedPacketSink = joinPacketSlices(slices)
	}
}

type ipv6TestClient struct{ clientpkg.Client }

func (ipv6TestClient) IP() (net.IP, error) { return net.ParseIP("192.0.2.1").To4(), nil }
func (ipv6TestClient) IPv6() net.IP        { return net.ParseIP("2001:db8::1") }

type startupClient struct {
	ipv6TestClient
	link io.ReadWriteCloser
	err  error
}

func (c startupClient) NewL3Conn() (io.ReadWriteCloser, error) { return c.link, c.err }

func TestStartPublishesLinkBeforeFirstDatagram(t *testing.T) {
	local, remote := net.Pipe()
	defer remote.Close()
	defer local.Close()
	link := ipv6TestLink{ReadWriteCloser: local, packets: make(chan []byte, 1)}
	s, err := NewStack(startupClient{link: link})
	if err != nil {
		t.Fatal(err)
	}
	defer s.gvisorStack.Close()
	if err = s.Start(); err != nil {
		t.Fatal(err)
	}
	conn, err := s.DialUDP(t.Context(), &net.UDPAddr{IP: net.ParseIP("2001:db8::2"), Port: 8000})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err = conn.Write([]byte("first")); err != nil {
		t.Fatal(err)
	}
	select {
	case p := <-link.packets:
		if string(p[48:]) != "first" {
			t.Fatal("unexpected payload")
		}
	case <-time.After(time.Second):
		t.Fatal("missing first datagram")
	}
}

func TestStartFailureDoesNotAcknowledgeUnsentPacket(t *testing.T) {
	s, err := NewStack(startupClient{err: net.ErrClosed})
	if err != nil {
		t.Fatal(err)
	}
	defer s.gvisorStack.Close()
	if err = s.Start(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Start error = %v", err)
	}
	var packets stack.PacketBufferList
	p := makeInboundPacketBuffer([]byte{0x45}, 1)
	defer p.DecRef()
	packets.PushBack(p)
	if n, err := s.endpoint.WritePackets(packets); n != 0 || err == nil {
		t.Fatal("acknowledged an unwritten packet")
	}
}

type ipv6TestLink struct {
	io.ReadWriteCloser
	packets chan []byte
}

func (l ipv6TestLink) Write(p []byte) (int, error) {
	if len(p) >= 48 && p[0]>>4 == 6 && p[6] == 17 {
		l.packets <- append([]byte(nil), p...)
	}
	return len(p), nil
}

func TestIPv6UDPUsesAssignedAddressAndReceivesReply(t *testing.T) {
	s, err := NewStack(ipv6TestClient{})
	if err != nil {
		t.Fatal(err)
	}
	defer s.gvisorStack.Close()
	link := ipv6TestLink{packets: make(chan []byte, 4)}
	s.endpoint.linkMu.Lock()
	s.endpoint.l3Conn = link
	s.endpoint.linkMu.Unlock()
	conn, err := s.DialUDP(context.Background(), &net.UDPAddr{IP: net.ParseIP("2001:db8::2"), Port: 8000})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	select {
	case pkt := <-link.packets:
		if !net.IP(pkt[8:24]).Equal(net.ParseIP("2001:db8::1")) || !net.IP(pkt[24:40]).Equal(net.ParseIP("2001:db8::2")) || binary.BigEndian.Uint16(pkt[42:44]) != 8000 {
			t.Fatalf("unexpected outgoing tuple %x", pkt)
		}
		src := append([]byte(nil), pkt[8:24]...)
		copy(pkt[8:24], pkt[24:40])
		copy(pkt[24:40], src)
		port := binary.BigEndian.Uint16(pkt[40:42])
		copy(pkt[40:42], pkt[42:44])
		binary.BigEndian.PutUint16(pkt[42:44], port)
		s.deliverInbound(pkt)
	case <-time.After(2 * time.Second):
		t.Fatal("no IPv6 UDP packet on L3 link")
	}
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 5)
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "hello" {
		t.Fatalf("UDP reply %q %v", buf, err)
	}
}
