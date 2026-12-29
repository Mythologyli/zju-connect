//go:build !android

package tun

import (
	"context"
	"encoding/binary"
	"net"
	"testing"

	"github.com/mythologyli/zju-connect/client"
	"github.com/mythologyli/zju-connect/internal/ippool"
	"github.com/mythologyli/zju-connect/resolve"
)

type sharedAddressClient struct {
	client.Client
	dialed context.Context
}

func (*sharedAddressClient) CanUseTCPTunnel() bool { return true }
func (*sharedAddressClient) IPv6() net.IP          { return net.ParseIP("2001:db8::1") }
func (c *sharedAddressClient) DialTCP(ctx context.Context, _ *net.TCPAddr) (net.Conn, error) {
	c.dialed = ctx
	return nil, net.ErrClosed
}

func TestSharedAddressUsesOnlyExplicitIPPolicy(t *testing.T) {
	for _, address := range []string{"192.0.2.80", "2001:db8:42::80"} {
		t.Run(address, func(t *testing.T) {
			ip := net.ParseIP(address)
			pool, err := ippool.NewIPPool[[]client.DomainResource]("198.18.0.0/16")
			if err != nil {
				t.Fatal(err)
			}
			for _, host := range []string{"one.example", "two.example"} {
				rs := []client.DomainResource{{Protocol: "all", PortMin: 18081, PortMax: 18082, AppID: host}}
				if err := pool.SetIPDomain(ip, host, rs); err != nil {
					t.Fatal(err)
				}
			}
			c := &sharedAddressClient{}
			q := &domainQueue{}
			d := &recordingNetworkDispatcher{}
			s := &Stack{ipPool: pool, endpoint: &Endpoint{client: c}, l3Conn: q,
				tcpListenerEndpoint: &TCPListenerEndpoint{dispatcher: d}}
			s.UpdateIPResources([]client.IPResource{
				{IPMin: ip, IPMax: ip, Protocol: "tcp", PortMin: 18080, PortMax: 18080, AppID: "fixed"},
				{IPMin: ip, IPMax: ip, Protocol: "all", PortMin: 18081, PortMax: 18082, AppID: "one", FromDomain: true, ControllerPriority: true},
				{IPMin: ip, IPMax: ip, Protocol: "udp", PortMin: 18083, PortMax: 18083, AppID: "udp"},
				{IPMin: ip, IPMax: ip, Protocol: "tcp", PortMin: 18084, PortMax: 18084, AppID: "l3", EnableTCPPrefL3: true},
			})
			send := func(proto byte, port uint16) error {
				q.packet, d.packet = nil, nil
				plen := 20
				if proto == 17 {
					plen = 8
				}
				packet := make([]byte, 40+plen)
				binary.BigEndian.PutUint16(packet[40:], 34567)
				binary.BigEndian.PutUint16(packet[42:], port)
				if proto == 17 {
					binary.BigEndian.PutUint16(packet[44:], 8)
				} else {
					packet[52], packet[53] = 0x50, 2
				}
				if v4 := ip.To4(); v4 != nil {
					packet = packet[20:]
					packet[0], packet[9] = 0x45, proto
					binary.BigEndian.PutUint16(packet[2:], uint16(len(packet)))
					copy(packet[16:], v4)
					return s.processIPV4(packet)
				}
				packet[0], packet[6] = 0x60, proto
				binary.BigEndian.PutUint16(packet[4:], uint16(plen))
				copy(packet[24:], ip)
				return s.processIPv6(packet)
			}
			if err := send(6, 18080); err != nil || d.packet == nil || q.packet != nil {
				t.Errorf("explicit TCP did not reach listener: %v", err)
			}
			for _, test := range []struct {
				proto byte
				port  uint16
			}{{17, 18083}, {6, 18084}} {
				if err := send(test.proto, test.port); err != nil || q.packet == nil || q.rule.AppID != "" || d.packet != nil {
					t.Errorf("explicit L3 %v: %v, domain=%q", test, err, q.rule.AppID)
				}
			}
			for _, test := range []struct {
				proto byte
				port  uint16
			}{{17, 18080}, {6, 18083}, {6, 18081}, {17, 18082}} {
				if err := send(test.proto, test.port); err == nil || q.packet != nil || d.packet != nil {
					t.Errorf("misrouted unbound packet %v", test)
				}
			}
			// A DNS collision or policy revocation can also happen between
			// delivering a SYN to the listener and opening the remote socket.
			accepted := func(port uint16) context.Context {
				c.dialed = nil
				local, peer := net.Pipe()
				defer peer.Close()
				s.handleInboundConn(local, address, port)
				return c.dialed
			}
			if ctx := accepted(18080); ctx == nil || ctx.Value(resolve.ContextKeyResolveHost) != nil || ctx.Value(resolve.ContextKeyDomainResource) != nil {
				t.Error("fixed TCP must dial without a DNS identity")
			}
			for _, port := range []uint16{18081, 18083, 18084} {
				if accepted(port) != nil {
					t.Errorf("listener dialed disallowed TCP port %d", port)
				}
			}
			// A refresh can revoke the independent grant while retaining
			// an identical tuple in a controller-provided domain answer.
			rule := client.IPResource{IPMin: ip, IPMax: ip, Protocol: "tcp", PortMin: 18080, PortMax: 18080, ControllerPriority: true, FromDomain: true}
			s.UpdateIPResources([]client.IPResource{rule})
			if send(6, 18080) != client.ErrResourceNotFound || accepted(18080) != nil {
				t.Error("domain address retained the previous IP grant")
			}
			rule.FromDomain = false
			s.UpdateIPResources([]client.IPResource{rule})
			if send(6, 18080) != nil || d.packet == nil || accepted(18080) == nil {
				t.Error("republished TCP policy not applied")
			}
			s.UpdateIPResources(nil)
			if send(6, 18080) != client.ErrResourceNotFound || accepted(18080) != nil {
				t.Error("revoked TCP policy still in use")
			}
		})
	}
}
