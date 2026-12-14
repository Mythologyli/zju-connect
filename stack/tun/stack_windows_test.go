package tun

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
	gvchecksum "gvisor.dev/gvisor/pkg/tcpip/checksum"
)

const adapterIP = "10.254.253.254"

var networkPrefixes = []string{"10.9.8.16/28", "10.9.8.252/31", "10.0.0.0/8", "198.18.0.0/16"}

// nextHopRecorder stands in for the route to the next hop and keeps the adapter addresses it was asked to route.
// No test other than TestAddRouteReachesTheLastAddress runs a command.
type nextHopRecorder struct {
	mu      sync.Mutex
	through []string
	err     error
}

func recordNextHop(t *testing.T, err error) *nextHopRecorder {
	t.Helper()

	r := &nextHopRecorder{err: err}
	previous := addNextHopRoute
	addNextHopRoute = func(adapterIP string) error {
		// Slow enough for other routes to arrive while the first one is still being added.
		time.Sleep(20 * time.Millisecond)
		r.mu.Lock()
		defer r.mu.Unlock()
		r.through = append(r.through, adapterIP)
		return r.err
	}
	t.Cleanup(func() { addNextHopRoute = previous })
	return r
}

func (r *nextHopRecorder) routedThrough() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string{}, r.through...)
}

func testStack() *Stack {
	return &Stack{endpoint: &Endpoint{ip: net.ParseIP(adapterIP).To4()}}
}

func gatewayFor(t *testing.T, s *Stack, target string) string {
	t.Helper()

	_, ipv4Net, err := net.ParseCIDR(target)
	if err != nil {
		t.Fatalf("parse %s: %v", target, err)
	}
	return s.gateway(ipv4Net)
}

func TestGatewayTakesNetworkRoutesThroughNextHop(t *testing.T) {
	rec := recordNextHop(t, nil)
	s := testStack()

	for _, prefix := range networkPrefixes {
		if got := gatewayFor(t, s, prefix); got != nextHop {
			t.Errorf("gateway for %s = %s, want %s", prefix, got, nextHop)
		}
	}

	// One route to the next hop serves every network route.
	if through := rec.routedThrough(); !slices.Equal(through, []string{adapterIP}) {
		t.Errorf("routes to the next hop asked for: %q, want one through %s", through, adapterIP)
	}
}

func TestGatewayKeepsHostRoutesOnTheAdapter(t *testing.T) {
	rec := recordNextHop(t, nil)
	s := testStack()

	// A host route has no last address to lose, so it needs no next hop.
	for _, prefix := range []string{"1.2.3.4/32", "10.9.8.253/32"} {
		if got := gatewayFor(t, s, prefix); got != adapterIP {
			t.Errorf("gateway for %s = %s, want %s", prefix, got, adapterIP)
		}
	}
	if through := rec.routedThrough(); len(through) != 0 {
		t.Errorf("routes to the next hop asked for: %q, want none", through)
	}
}

func TestGatewayFallsBackToTheAdapterWithoutNextHop(t *testing.T) {
	rec := recordNextHop(t, errors.New("Access is denied."))
	s := testStack()

	// Without a route to the next hop, network routes are what they used to be: usable except for their last
	// address, and never bound to a physical interface by a gateway that nothing reaches.
	for _, prefix := range networkPrefixes {
		if got := gatewayFor(t, s, prefix); got != adapterIP {
			t.Errorf("gateway for %s = %s, want %s", prefix, got, adapterIP)
		}
	}
	if through := rec.routedThrough(); len(through) != 1 {
		t.Errorf("routes to the next hop asked for: %q, want one attempt", through)
	}
}

func TestGatewayRoutesNextHopOnceWhileRoutesAreAddedTogether(t *testing.T) {
	rec := recordNextHop(t, nil)
	s := testStack()
	_, network, err := net.ParseCIDR("10.9.8.16/28")
	if err != nil {
		t.Fatal(err)
	}

	// AddRoutes adds several routes at once, and all of them need the route to the next hop first.
	var done sync.WaitGroup
	for i := 0; i < 16; i++ {
		done.Add(1)
		go func() {
			defer done.Done()
			if got := s.gateway(network); got != nextHop {
				t.Errorf("gateway = %s, want %s", got, nextHop)
			}
		}()
	}
	done.Wait()

	if through := rec.routedThrough(); len(through) != 1 {
		t.Errorf("routes to the next hop asked for: %q, want one", through)
	}
}

func TestAddRouteRejectsWhatItCannotRoute(t *testing.T) {
	rec := recordNextHop(t, nil)
	s := testStack()

	for _, target := range []string{"2001:db8::1/128", "10.9.8.16", "not a prefix"} {
		if err := s.AddRoute(target); err == nil {
			t.Errorf("AddRoute(%s) succeeded", target)
		}
	}
	if through := rec.routedThrough(); len(through) != 0 {
		t.Errorf("routes to the next hop asked for: %q, want none", through)
	}
}

// TestAddRouteReachesTheLastAddress adds routes with the real route command to a temporary Wintun adapter and
// connects to the last address of every routed prefix, answering on the adapter itself. Installing the adapter
// and changing the route table need administrator rights, so it runs only when ZJU_TUN_ROUTE_TEST is set, and
// wintun.dll must be next to the test binary. Everything it adds is gone when it ends. The addresses are the
// documentation ranges of RFC 5737, which no real network uses.
func TestAddRouteReachesTheLastAddress(t *testing.T) {
	if os.Getenv("ZJU_TUN_ROUTE_TEST") == "" {
		t.Skip("set ZJU_TUN_ROUTE_TEST=1 and run as administrator: adds routes to a temporary Wintun adapter")
	}

	const (
		name     = "ZJU Route Test"
		address  = "198.51.100.1"  // the adapter's own address
		oldRoute = "203.0.113.128" // added through the adapter's address, as routes were added before the fix
		oldMask  = "255.255.255.128"
	)
	// The last address of every route is the one Windows refused connections to.
	routes := []struct {
		route     string
		addresses []string
	}{
		{"203.0.113.8/31", []string{"203.0.113.8", "203.0.113.9"}},
		{"203.0.113.16/28", []string{"203.0.113.17", "203.0.113.31"}},
		{"203.0.113.64/26", []string{"203.0.113.100", "203.0.113.127"}},
		{"203.0.113.200/32", []string{"203.0.113.200"}},
	}
	// route add takes the address as it is given, and one that does not start its prefix gives a route that
	// matches nothing. A mistake in this table must not look like a failure of the code under test.
	for _, r := range routes {
		if _, network, err := net.ParseCIDR(r.route); err != nil || network.String() != r.route {
			t.Fatalf("%s is not a prefix in canonical form", r.route)
		}
	}

	guid, err := windows.GenerateGUID()
	if err != nil {
		t.Fatal(err)
	}
	dev, err := tun.CreateTUNWithRequestedGUID(name, &guid, int(MTU))
	if err != nil {
		t.Fatalf("create adapter: %v", err)
	}
	t.Cleanup(func() { _ = dev.Close() })
	// Cleanup runs from here on. The route to the next hop is removed through this adapter only, so that a
	// VPN running at the same time keeps its own.
	t.Cleanup(func() {
		for _, r := range routes {
			_ = exec.Command("route", "delete", strings.SplitN(r.route, "/", 2)[0]).Run()
		}
		_ = exec.Command("route", "delete", oldRoute).Run()
		_ = exec.Command("route", "delete", nextHop, address).Run()
	})
	if err := winipcfg.LUID(dev.(*tun.NativeTun).LUID()).SetIPAddresses([]netip.Prefix{netip.MustParsePrefix(address + "/32")}); err != nil {
		t.Fatalf("set adapter address: %v", err)
	}
	for i := 0; i < 50; i++ {
		if iface, err := net.InterfaceByName(name); err == nil && iface.Flags&net.FlagUp != 0 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	time.Sleep(500 * time.Millisecond) // the stack needs a moment before it routes through the adapter

	s := &Stack{endpoint: &Endpoint{dev: dev, ip: net.ParseIP(address).To4()}}
	go answerOnAdapter(s.endpoint)

	for _, r := range routes {
		if err := s.AddRoute(r.route); err != nil {
			t.Fatalf("AddRoute(%s): %v", r.route, err)
		}
	}
	for _, r := range routes {
		for _, ip := range r.addresses {
			conn, err := net.DialTimeout("tcp", net.JoinHostPort(ip, "81"), 3*time.Second)
			if err != nil {
				t.Errorf("connect to %s through %s: %v", ip, r.route, err)
				continue
			}
			_ = conn.Close()
			t.Logf("connected to %-14s through %s", ip, r.route)
		}
	}

	// For comparison, the last address of a route through the adapter's own address, as routes were added before.
	_ = exec.Command("route", "add", oldRoute, "mask", oldMask, address, "metric", "1").Run()
	_, err = net.DialTimeout("tcp", "203.0.113.255:81", 3*time.Second)
	t.Logf("for comparison, connecting to 203.0.113.255 through a route to the adapter's own address: %v", err)
	_ = exec.Command("route", "delete", oldRoute).Run()
}

// answerOnAdapter answers every SYN that arrives through the endpoint with a SYN-ACK, as a server on the other
// side would, so a connect that reaches the adapter completes instead of timing out.
func answerOnAdapter(ep *Endpoint) {
	buf := make([]byte, MTU)
	for {
		n, err := ep.Read(buf)
		if err != nil {
			return
		}
		packet := buf[:n]
		if n < 40 || packet[0]>>4 != 4 || packet[9] != 6 {
			continue
		}
		ihl := int(packet[0]&0x0f) * 4
		if n < ihl+20 || packet[ihl+13]&0x16 != 0x02 {
			continue
		}
		_ = ep.Write(answer(packet, ihl, 1, binary.BigEndian.Uint32(packet[ihl+4:ihl+8])+1, 0x12))
	}
}

// answer builds the IPv4 and TCP headers of a reply to packet, a TCP packet without payload. The reply carries
// no TCP options.
func answer(packet []byte, ihl int, sequence, acknowledgment uint32, flags byte) []byte {
	out := make([]byte, ihl+20)
	copy(out, packet[:ihl])
	copy(out[12:16], packet[16:20])
	copy(out[16:20], packet[12:16])
	binary.BigEndian.PutUint16(out[2:4], uint16(ihl+20))
	out[6], out[7] = 0x40, 0
	out[8] = 64
	binary.BigEndian.PutUint16(out[10:12], 0) // the checksum of the received header must not be summed again

	tcp := out[ihl:]
	copy(tcp[0:2], packet[ihl+2:ihl+4])
	copy(tcp[2:4], packet[ihl:ihl+2])
	binary.BigEndian.PutUint32(tcp[4:8], sequence)
	binary.BigEndian.PutUint32(tcp[8:12], acknowledgment)
	tcp[12] = 5 << 4
	tcp[13] = flags
	binary.BigEndian.PutUint16(tcp[14:16], 65535)

	binary.BigEndian.PutUint16(out[10:12], checksum(out[:ihl]))
	binary.BigEndian.PutUint16(tcp[16:18], tcpChecksum(out[12:16], out[16:20], tcp))
	return out
}

// tcpChecksum is the checksum of a TCP segment with its IPv4 pseudo-header.
func tcpChecksum(source, destination, segment []byte) uint16 {
	pseudo := make([]byte, 12, 12+len(segment))
	copy(pseudo[0:4], source)
	copy(pseudo[4:8], destination)
	pseudo[9] = 6
	binary.BigEndian.PutUint16(pseudo[10:12], uint16(len(segment)))
	return checksum(append(pseudo, segment...))
}

func checksum(b []byte) uint16 {
	sum := uint32(0)
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)&1 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 > 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

// Addresses of the handshake tests, from the documentation ranges of RFC 5737.
const (
	handshakeServerIP = "203.0.113.31"
	handshakeClientIP = "198.51.100.1"
	handshakePort     = 81
)

// synPacket is a TCP SYN from the client to the server, with room for the given number of option bytes.
func synPacket(t *testing.T, ipOptions, tcpOptions int, clientSequence uint32) []byte {
	t.Helper()

	ihl := 20 + ipOptions
	syn := make([]byte, ihl+20+tcpOptions)
	syn[0] = 0x40 | byte(ihl/4)
	binary.BigEndian.PutUint16(syn[2:4], uint16(len(syn)))
	binary.BigEndian.PutUint16(syn[6:8], 0x4000)
	syn[8], syn[9] = 128, 6
	copy(syn[12:16], net.ParseIP(handshakeClientIP).To4())
	copy(syn[16:20], net.ParseIP(handshakeServerIP).To4())
	binary.BigEndian.PutUint16(syn[10:12], checksum(syn[:ihl]))
	tcp := syn[ihl:]
	binary.BigEndian.PutUint16(tcp[0:2], 40000)
	binary.BigEndian.PutUint16(tcp[2:4], handshakePort)
	binary.BigEndian.PutUint32(tcp[4:8], clientSequence)
	tcp[12] = byte((20+tcpOptions)/4) << 4
	tcp[13] = 0x02
	binary.BigEndian.PutUint16(tcp[16:18], tcpChecksum(syn[12:16], syn[16:20], tcp))
	if syn[0]>>4 != 4 || int(syn[0]&0x0f)*4 != ihl || checksum(syn[:ihl]) != 0 || tcpChecksum(syn[12:16], syn[16:20], tcp) != 0 {
		t.Fatal("the SYN of this test is not a valid packet")
	}
	return syn
}

// checkSynAck fails the test unless reply is a well-formed SYN-ACK from the server to the client's SYN.
func checkSynAck(t *testing.T, syn, reply []byte, clientSequence uint32) {
	t.Helper()

	ihl := int(syn[0]&0x0f) * 4
	header, segment := reply[:len(reply)-20], reply[len(reply)-20:]
	server, client := net.ParseIP(handshakeServerIP).To4(), net.ParseIP(handshakeClientIP).To4()
	if len(reply) != ihl+20 || string(header[12:16]) != string(server) || string(header[16:20]) != string(client) {
		t.Errorf("reply is %d bytes, %v -> %v; want %d bytes, %s -> %s", len(reply), net.IP(header[12:16]), net.IP(header[16:20]), ihl+20, handshakeServerIP, handshakeClientIP)
		return
	}
	if binary.BigEndian.Uint16(header[2:4]) != uint16(ihl+20) {
		t.Errorf("reply total length = %d, want %d", binary.BigEndian.Uint16(header[2:4]), ihl+20)
	}
	if binary.BigEndian.Uint16(segment[0:2]) != handshakePort || binary.BigEndian.Uint16(segment[2:4]) != 40000 {
		t.Errorf("reply ports %d -> %d, want %d -> 40000", binary.BigEndian.Uint16(segment[0:2]), binary.BigEndian.Uint16(segment[2:4]), handshakePort)
	}
	if binary.BigEndian.Uint32(segment[4:8]) != 1 || binary.BigEndian.Uint32(segment[8:12]) != clientSequence+1 {
		t.Errorf("reply sequence %d, acknowledgment %d; want 1 and the client's sequence plus one, %d", binary.BigEndian.Uint32(segment[4:8]), binary.BigEndian.Uint32(segment[8:12]), clientSequence+1)
	}
	if segment[12] != 5<<4 || segment[13] != 0x12 {
		t.Errorf("reply data offset %d, flags %#02x; want a 20-byte header and SYN|ACK", segment[12]>>4, segment[13])
	}

	// The checksum helpers of this file check themselves, so gVisor's implementation is asked as well: a mistake
	// in a helper must not hide behind that helper.
	pseudo := make([]byte, 12)
	copy(pseudo[0:4], server)
	copy(pseudo[4:8], client)
	pseudo[9] = 6
	binary.BigEndian.PutUint16(pseudo[10:12], uint16(len(segment)))
	if checksum(header) != 0 || gvchecksum.Checksum(header, 0) != 0xffff {
		t.Errorf("reply IP header checksum = %#04x, want a valid one", binary.BigEndian.Uint16(header[10:12]))
	}
	if checksum(append(pseudo, segment...)) != 0 || gvchecksum.Combine(gvchecksum.Checksum(pseudo, 0), gvchecksum.Checksum(segment, 0)) != 0xffff {
		t.Errorf("reply TCP checksum = %#04x, want a valid one", binary.BigEndian.Uint16(segment[16:18]))
	}
}

func TestAnswerCompletesASyn(t *testing.T) {
	for name, options := range map[string]struct{ ip, tcp int }{
		"without options": {0, 0},
		"with options":    {4, 12},
	} {
		t.Run(name, func(t *testing.T) {
			syn := synPacket(t, options.ip, options.tcp, 1000)
			checkSynAck(t, syn, answer(syn, int(syn[0]&0x0f)*4, 1, 1001, 0x12), 1000)
		})
	}
}

// fakeAdapter stands in for the Wintun device: what is sent to input is what the endpoint reads, and what the
// endpoint writes arrives on written.
type fakeAdapter struct {
	input   chan []byte
	written chan []byte
}

func (f *fakeAdapter) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	packet, ok := <-f.input
	if !ok {
		return 0, errors.New("adapter closed")
	}
	copy(bufs[0][offset:], packet)
	sizes[0] = len(packet)
	return 1, nil
}

func (f *fakeAdapter) Write(bufs [][]byte, offset int) (int, error) {
	f.written <- append([]byte{}, bufs[0][offset:]...)
	return 1, nil
}

func (f *fakeAdapter) Close() error             { close(f.input); return nil }
func (f *fakeAdapter) File() *os.File           { return nil }
func (f *fakeAdapter) MTU() (int, error)        { return int(MTU), nil }
func (f *fakeAdapter) Name() (string, error)    { return "fake", nil }
func (f *fakeAdapter) Events() <-chan tun.Event { return nil }
func (f *fakeAdapter) BatchSize() int           { return 1 }

// TestAnswerOnAdapterCompletesHandshakes runs the answering of TestAddRouteReachesTheLastAddress against a
// fake adapter: a SYN gets a valid SYN-ACK for its own connection, and anything else gets no answer.
func TestAnswerOnAdapterCompletesHandshakes(t *testing.T) {
	dev := &fakeAdapter{input: make(chan []byte), written: make(chan []byte, 8)}
	defer dev.Close()
	go answerOnAdapter(&Endpoint{dev: dev})

	next := func() []byte {
		select {
		case reply := <-dev.written:
			return reply
		case <-time.After(3 * time.Second):
			t.Fatal("no answer arrived")
			return nil
		}
	}

	syn := synPacket(t, 4, 12, 1000)
	dev.input <- syn
	checkSynAck(t, syn, next(), 1000)

	syn = synPacket(t, 0, 0, 2000)
	dev.input <- syn
	checkSynAck(t, syn, next(), 2000)

	ack := synPacket(t, 0, 0, 3000)
	ack[20+13] = 0x10 // ACK
	udp := synPacket(t, 0, 0, 4000)
	udp[9] = 17
	for _, packet := range [][]byte{ack, udp, syn[:30]} {
		dev.input <- packet
	}
	select {
	case reply := <-dev.written:
		t.Errorf("answered a packet that is not a complete TCP SYN: %v", reply)
	case <-time.After(300 * time.Millisecond):
	}
}
