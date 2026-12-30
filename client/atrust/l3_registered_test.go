package atrust

import (
	"context"
	"errors"
	"testing"

	"github.com/mythologyli/zju-connect/client"
	"github.com/mythologyli/zju-connect/internal/ipresource"
	"github.com/mythologyli/zju-connect/resolve"
)

func TestRegisteredLiteralIgnoresCachedDomain(t *testing.T) {
	for _, protocol := range []string{"udp", "tcp"} {
		t.Run(protocol, func(t *testing.T) {
			c := newSessionTestClient()
			defer c.Close()
			p := makeUDPPacket(3125, 443)
			if protocol == "tcp" {
				tcp := makeTCPPacket(2)
				copy(tcp[12:24], p[12:24])
				p = tcp
			}
			m, err := buildPacketMeta(p)
			if err != nil {
				t.Fatal(err)
			}
			ipRule := client.IPResource{IPMin: m.dstIP, IPMax: m.dstIP, PortMin: 443, PortMax: 443, Protocol: protocol, EnableTCPPrefL3: true, AppID: "literal", NodeGroupID: "ip-region"}
			c.resourceIndex = ipresource.New([]client.IPResource{ipRule})
			cached := client.DomainResource{AppID: "other", NodeGroupID: "domain-region", ResolvedHost: "cached.example", Protocol: protocol, PortMin: 443, PortMax: 443, EnableTCPPrefL3: true}
			c.domainIndex = resolve.NewDomainResourceIndex(client.DomainResources{cached.ResolvedHost: {cached}})
			ipQ, domainQ := make(chan queuedL3Packet, 4), make(chan queuedL3Packet, 4)
			link := &L3Conn{l3Tunnel: &L3Tunnel{client: c}, closeCh: make(chan struct{}), queues: map[string]chan queuedL3Packet{"ip-region": ipQ, "domain-region": domainQ}}
			defer link.Close()
			release := c.RegisterL3Flow(context.Background(), m.proto, m.srcIP, m.dstIP, m.srcPort, m.dstPort)
			defer release()
			check := func() {
				t.Helper()
				if len(ipQ) != 1 || len(domainQ) != 0 {
					t.Fatalf("unexpected queues: ip=%d domain=%d", len(ipQ), len(domainQ))
				}
				got := <-ipQ
				if got.appID != "literal" || got.meta.domain.host != "" {
					t.Fatalf("wrong IP authorization: %q", got.appID)
				}
			}
			for _, masked := range []bool{false, true} {
				cached.AddrPretend = masked
				if _, err := link.EnqueueDomainPacket(p, cached); err != nil {
					t.Fatal(err)
				}
				check()
			}
			if handled, err := link.EnqueueRegisteredPacket(p); !handled || err != nil {
				t.Fatalf("registered: %v %v", handled, err)
			}
			check()
			c.resourceIndex = ipresource.New(nil)
			cached.AddrPretend = false
			if _, err := link.EnqueueDomainPacket(p, cached); !errors.Is(err, client.ErrResourceNotFound) {
				t.Fatalf("revoked IP fell back to cached domain: %v", err)
			}
			if handled, err := link.EnqueueRegisteredPacket(p); !handled || !errors.Is(err, client.ErrResourceNotFound) {
				t.Fatalf("revoked proxy accepted: %v %v", handled, err)
			}
			release()
			if handled, err := link.EnqueueRegisteredPacket(p); handled || err != nil {
				t.Fatalf("registration survived close: %v %v", handled, err)
			}
			c.resourceIndex = ipresource.New([]client.IPResource{ipRule})
			ctx := context.WithValue(t.Context(), resolve.ContextKeyDomainResource, cached)
			ctx = context.WithValue(ctx, resolve.ContextKeyResolveHost, "other.example")
			defer c.RegisterL3Flow(ctx, m.proto, m.srcIP, m.dstIP, m.srcPort, m.dstPort)()
			if handled, err := link.EnqueueRegisteredPacket(p); !handled || !errors.Is(err, client.ErrResourceNotFound) {
				t.Fatal("domain socket inherited IP rule")
			}
		})
	}
}
