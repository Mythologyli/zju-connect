package resolve

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/mythologyli/zju-connect/client"
	"github.com/mythologyli/zju-connect/stack"
)

func TestPolicyUpdateDiscardsOldDNSAndResourceBindings(t *testing.T) {
	r := NewResolver(nil, "", "", 0, nil, nil, false)
	defer r.Close()
	host := "app.example"
	old := client.DomainResource{AppID: "old", Protocol: "tcp", PortMin: 443, PortMax: 443, AddrPretend: true, MatchFullHost: true}
	initial := &client.ResourceSnapshot{DomainResources: client.DomainResources{host: {old}}}
	r.UpdateResources(initial)
	ctx := context.WithValue(context.Background(), ContextKeyFakeIP, true)
	_, fake, err := r.Resolve(ctx, host)
	if err != nil || fake == nil {
		t.Fatalf("fake resolution: %v %v", fake, err)
	}
	r.setDNSCache(host, net.IPv4(192, 0, 2, 9))
	r.SetPermanentDNS("custom.example", net.IPv4(192, 0, 2, 10))
	next := &client.ResourceSnapshot{DNSResource: map[string][]net.IP{host: {net.IPv4(192, 0, 2, 11)}}}
	r.UpdateResources(next)
	if _, _, ok := r.IPPool.GetDomain(fake); ok {
		t.Fatal("revoked synthetic address still has an application binding")
	}
	resolved, ip, err := r.Resolve(ctx, host)
	if err != nil || !ip.Equal(next.DNSResource[host][0]) || resolved.Value(ContextKeyDomainResource) != nil {
		t.Fatalf("updated policy: %v %v %v", ip, err, resolved.Value(ContextKeyDomainResource))
	}
	if ip, ok := r.getDNSCache("custom.example"); !ok || !ip.Equal(net.IPv4(192, 0, 2, 10)) {
		t.Fatalf("custom DNS lost: %v", ip)
	}
}

func TestSharedResolutionIsolatedByPolicyGeneration(t *testing.T) {
	r := NewResolver(nil, "", "", 60, nil, nil, true)
	defer r.Close()
	const host = "app.example"
	oldIP, newIP := net.IPv4(192, 0, 2, 1), net.IPv4(192, 0, 2, 2)
	started, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		_, _ = r.resolveCoordinated(t.Context(), resolutionKey{0, host}, func(ctx context.Context) (net.IP, error) {
			close(started)
			select {
			case <-release:
				return oldIP, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		})
	}()
	<-started
	r.UpdateResources(&client.ResourceSnapshot{DomainResources: client.DomainResources{host: {{AppID: "new", Protocol: "udp"}}}})
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	v, err := r.resolveCoordinated(ctx, resolutionKey{r.policyGen, host}, func(context.Context) (net.IP, error) { return newIP, nil })
	close(release)
	<-done
	if err != nil || !v.Equal(newIP) {
		t.Fatalf("joined an earlier generation: %v %v", v, err)
	}
}

func TestInvalidPermanentDNSCannotMaskPolicy(t *testing.T) {
	ip := net.IPv4(192, 0, 2, 5)
	r := NewResolver(nil, "", "", 60, nil, map[string][]net.IP{"app.example": {ip}}, false)
	defer r.Close()
	r.SetPermanentDNS("app.example", nil)
	_, got, e := r.Resolve(t.Context(), "app.example")
	if e != nil || !got.Equal(ip) {
		t.Fatalf("invalid override: %v %v", got, e)
	}
}

type policyTestStack struct {
	stack.Stack
	dial func(context.Context, *net.TCPAddr) (net.Conn, error)
}

func (s *policyTestStack) TCPOnly() bool { return true }
func (s *policyTestStack) DialTCP(ctx context.Context, a *net.TCPAddr) (net.Conn, error) {
	return s.dial(ctx, a)
}

func TestResolveDoesNotPublishStaleInflightAnswer(t *testing.T) {
	const host = "app.review.test"
	rules := func(app string) client.DomainResources {
		return client.DomainResources{host: {{AppID: app, Protocol: "udp"}}}
	}
	vpn := &policyTestStack{}
	r := NewResolver(vpn, "192.0.2.1", "", 60, rules("old"), nil, true)
	defer r.Close()

	var calls atomic.Int32
	ready, release := make(chan struct{}), make(chan struct{})
	old, fresh := net.IPv4(192, 0, 2, 41), net.IPv4(192, 0, 2, 42)
	vpn.dial = func(ctx context.Context, addr *net.TCPAddr) (net.Conn, error) {
		first := calls.Add(1) == 1
		if first != (addr.IP.String() == "192.0.2.1") {
			t.Errorf("incorrect upstream %s", addr)
		}
		a, b := net.Pipe()
		go func() {
			defer b.Close()
			peer := &dns.Conn{Conn: b}
			q, e := peer.ReadMsg()
			if e != nil {
				return
			}
			ip := fresh
			if first {
				close(ready)
				select {
				case <-release:
				case <-t.Context().Done():
					return
				}
				ip = old
			}
			msg := new(dns.Msg).SetReply(q)
			msg.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: ip}}
			_ = peer.WriteMsg(msg)
		}()
		return a, nil
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		if _, ip, err := r.ResolveFamily(ctx, host, "ip4"); ip != nil || err == nil {
			t.Errorf("stale result %v %v", ip, err)
		}
	}()
	select {
	case <-ready:
	case <-ctx.Done():
		t.Fatal("old upstream never called")
	}
	r.UpdatePolicy(&client.ResourceSnapshot{DomainResources: rules("new")}, "192.0.2.2", "", true, false)
	_, answer, e := r.ResolveFamily(ctx, host, "ip4")
	close(release)
	<-done
	cached, ok := r.getDNSCache("ip4/" + host)
	_, bound, found := r.IPPool.GetDomain(fresh)
	_, _, stale := r.IPPool.GetDomain(old)
	if e != nil || !answer.Equal(fresh) || !ok || !cached.Equal(fresh) || !found || len(bound) == 0 || bound[0].AppID != "new" || stale {
		t.Fatalf("answer=%v err=%v cache=%v bound=%v stale=%v", answer, e, cached, bound, stale)
	}
}

func TestInFlightDNSRouteKeepsVPNServerAfterPolicyChange(t *testing.T) {
	var addresses []string
	vpn := &policyTestStack{dial: func(_ context.Context, a *net.TCPAddr) (net.Conn, error) {
		addresses = append(addresses, a.IP.String())
		return nil, net.ErrClosed
	}}
	r := NewResolver(vpn, "192.0.2.1", "192.0.2.2", 60, nil, nil, true)
	defer r.Close()
	r.SetUpstreams("192.0.2.1", "192.0.2.2", true, true)
	r.policyMu.RLock()
	old := r.routeLocked()
	r.policyMu.RUnlock()
	// A delayed fallback on the old VPN lookup must not be sent directly or
	// switch to one of the next policy's addresses.
	r.UpdatePolicy(&client.ResourceSnapshot{}, "192.0.2.3", "127.0.0.1", true, false)
	for _, server := range []*net.Resolver{old.udp, old.tcp, old.secondary, old.secondaryTCP} {
		conn, err := server.Dial(t.Context(), "udp", "127.0.0.1:53")
		if conn != nil {
			_ = conn.Close()
		}
		if err != net.ErrClosed {
			t.Fatalf("old lookup left the original VPN route: %v", err)
		}
	}
	if len(addresses) != 4 || addresses[0] != "192.0.2.1" || addresses[1] != "192.0.2.1" || addresses[2] != "192.0.2.2" || addresses[3] != "192.0.2.2" {
		t.Fatalf("dialed %v", addresses)
	}
}

func TestFakeIPTakesPrecedenceOverPriorRealLookups(t *testing.T) {
	const host = "only-domain.test"
	rules := client.DomainResources{host: {{AppID: "app", AddrPretend: true, Protocol: "tcp", MatchFullHost: true, PortMin: 443, PortMax: 443}}}
	r := NewResolver(nil, "", "", 60, rules, nil, true)
	defer r.Close()
	ctx := context.WithValue(t.Context(), ContextKeyFakeIP, true)
	for _, ip := range []net.IP{net.ParseIP("192.0.2.7"), net.ParseIP("2001:db8::1")} {
		family := "ip4"
		if ip.To4() == nil {
			family = "ip6"
		}
		r.setDNSCache(family+"/"+host, ip)
		if _, real, err := r.ResolveFamily(t.Context(), host, family); err != nil || !real.Equal(ip) {
			t.Fatalf("real %s %v %v", family, real, err)
		}
		if _, fake, err := r.ResolveFamily(ctx, host, "ip4"); err != nil || !fake.Equal(net.IPv4(198, 18, 0, 2)) {
			t.Fatalf("fake after %s: %v %v", family, fake, err)
		}
	}
	if _, aaaa, err := r.ResolveFamily(ctx, host, "ip6"); err != nil || aaaa != nil {
		t.Fatalf("fake AAAA: %v %v", aaaa, err)
	}
	// An explicit address takes priority over synthesis, but an already
	// reserved address cannot represent another name.
	r.SetPermanentDNS("other.example", net.IPv4(198, 18, 0, 2))
	if _, got, err := r.Resolve(ctx, "other.example"); err == nil || got != nil {
		t.Fatalf("alias %v %v", got, err)
	}
	if got, found := r.StaticDNSAddresses("other.example"); !found || len(got) != 0 {
		t.Fatal(got, found)
	}
	r.SetPermanentDNS(host, net.IPv4(192, 0, 2, 77))
	if _, got, err := r.ResolveFamily(ctx, host, "ip4"); err != nil || !got.Equal(net.IPv4(192, 0, 2, 77)) {
		t.Fatalf("permanent override %v %v", got, err)
	}
}

func TestResolverCloseStopsUpstreamAndDirectFallback(t *testing.T) {
	started := make(chan struct{}, 1)
	vpn := &policyTestStack{dial: func(ctx context.Context, _ *net.TCPAddr) (net.Conn, error) {
		select {
		case started <- struct{}{}:
		default:
		}
		<-ctx.Done()
		return nil, ctx.Err()
	}}
	r := NewResolver(vpn, "192.0.2.1", "", 60, nil, nil, true)
	defer r.Close()
	var fallbacks atomic.Int32
	r.secondaryResolver.Dial = func(context.Context, string, string) (net.Conn, error) { fallbacks.Add(1); return nil, net.ErrClosed }
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { _, _, err := r.ResolveFamily(ctx, "stop.example.test", "ip4"); done <- err }()
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	r.Close()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) && !errors.Is(err, net.ErrClosed) {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("inflight query did not stop")
	}
	if _, _, err := r.ResolveFamily(ctx, "later.example.test", "ip4"); !errors.Is(err, net.ErrClosed) {
		t.Fatal(err)
	}
	if _, _, err := r.ResolveWithSecondaryDNS(ctx, "later.example.test"); !errors.Is(err, net.ErrClosed) {
		t.Fatal(err)
	}
	if _, err := r.LookupRemoteIPv4(ctx, "later.example.test"); !errors.Is(err, net.ErrClosed) {
		t.Fatal(err)
	}
	if fallbacks.Load() != 0 {
		t.Fatalf("direct fallback after close: %d", fallbacks.Load())
	}
}

func TestSyntheticBindingSurvivesUnrelatedRefresh(t *testing.T) {
	host := "app.example"
	rules := client.DomainResources{host: {{AppID: "app", Protocol: "tcp", MatchFullHost: true, AddrPretend: true, PortMin: 80, PortMax: 80}}}
	r := NewResolver(nil, "", "", 60, rules, nil, false)
	defer r.Close()
	ctx := context.WithValue(t.Context(), ContextKeyFakeIP, true)
	_, ip, err := r.Resolve(ctx, host)
	if err != nil || ip == nil {
		t.Fatal(err)
	}
	r.UpdatePolicy(&client.ResourceSnapshot{DomainResources: rules}, "192.0.2.1", "", true, false)
	if name, rs, ok := r.IPPool.GetDomain(ip); !ok || name != host || rs[0].AppID != "app" {
		t.Fatal("binding lost")
	}
	_, next, _ := r.Resolve(ctx, host)
	if !ip.Equal(next) {
		t.Fatal("changed address")
	}
	r.UpdateResources(&client.ResourceSnapshot{})
	if _, _, found := r.IPPool.GetDomain(ip); found {
		t.Fatal("revoked application still mapped")
	}
}
