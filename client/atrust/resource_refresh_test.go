package atrust

import (
	"context"
	"errors"
	"fmt"
	"github.com/mythologyli/zju-connect/client"
	"github.com/mythologyli/zju-connect/resolve"
	"net"
	"sync"
	"testing"
)

func resourcePolicyForTest(host, ip string, port int) []byte {
	return []byte(fmt.Sprintf(`{"data":{"appList":{"code":0,"data":{"appInfo":[{"apps":[{"id":"app","nodeGroupID":"group","accessModel":"L3VPN","addressList":[{"protocol":"tcp","port":"%d","host":"%s","ip":["%s"]}]}]}]}},"sdpPolicy":{"data":{"clientOption":{"dnsOption":{"firstDNS":"%s"}}}}}}`, port, host, ip, ip))
}

func TestResourceRefreshPublishesWholeSnapshot(t *testing.T) {
	c := &Client{}
	initial := resourcePolicyForTest("OLD.Example.", "10.0.0.1", 80)
	if err := c.parseResource(initial); err != nil {
		t.Fatal(err)
	}
	before := c.CurrentResourceSnapshot()
	if !before.DomainResources["old.example"][0].MatchFullHost || len(before.DNSResource["old.example"]) != 1 {
		t.Fatal("initial domain was not normalized")
	}
	wake := c.ResourceChanges()
	for _, body := range []string{
		`{"code":9,"data":{}}`, `{"data":{"appList":{"code":9,"data":{"appInfo":[]}}}}`,
		`{"data":{"appList":{"data":{"appInfo":[]}},"sdpPolicy":{"code":9}}}`, `{}`, `{"data":{"appList":{"data":{}}}}`, `broken`,
	} {
		if err := c.refreshResources(context.Background(), []byte(body), nil); err == nil {
			t.Fatalf("accepted %s", body)
		}
		if c.CurrentResourceSnapshot() != before {
			t.Fatal("replaced good policy after error")
		}
	}
	next := resourcePolicyForTest("new.example", "10.0.0.2", 443)
	if err := c.refreshResources(context.Background(), next, nil); err != nil {
		t.Fatal(err)
	}
	select {
	case <-wake:
	default:
		t.Fatal("no policy change notification")
	}
	after := c.CurrentResourceSnapshot()
	if after == before || len(after.DomainResources["old.example"]) != 0 || len(before.DomainResources["new.example"]) != 0 ||
		len(after.DNSResource["new.example"]) != 1 || after.DNSServers[0] != "10.0.0.2" {
		t.Fatal("inconsistent policy generations")
	}
	index := c.currentResourceIndex()
	if _, ok := index.Match(net.ParseIP("10.0.0.1"), "tcp", 80); ok {
		t.Fatal("removed IP rule retained")
	}
	if _, ok := index.Match(net.ParseIP("10.0.0.2"), "tcp", 443); !ok {
		t.Fatal("new IP rule missing")
	}
	if err := c.refreshResources(context.Background(), next, nil); err != nil {
		t.Fatal(err)
	}
	if c.CurrentResourceSnapshot() != after {
		t.Fatal("unchanged generation replaced")
	}
	select {
	case <-wake:
		t.Fatal("unchanged generation notified")
	default:
	}
	if err := c.refreshResources(context.Background(), []byte(`{"data":{"appList":{"data":{"appInfo":[]}}}}`), nil); err != nil {
		t.Fatal(err)
	}
	if len(c.CurrentResourceSnapshot().IPResources) != 0 {
		t.Fatal("explicit revocation was not applied")
	}
}

func TestConcurrentResourceSnapshotReaders(t *testing.T) {
	c := &Client{}
	first := resourcePolicyForTest("one", "10.0.0.1", 80)
	second := resourcePolicyForTest("two", "10.0.0.2", 443)
	if err := c.parseResource(first); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for n := 0; n < 100; n++ {
			view := c.CurrentResourceSnapshot()
			if len(view.IPResources) != 1 || view.IPResources[0].IPMin.String() != view.DNSServers[0] {
				t.Error("mixed policy generations")
				return
			}
			_, _ = c.IPResources()
			_, _ = c.DNSResource()
			_ = c.currentResourceIndex()
		}
	}()
	for n := 0; n < 20; n++ {
		if err := c.refreshResources(context.Background(), [][]byte{first, second}[n%2], nil); err != nil {
			t.Fatal(err)
		}
	}
	wg.Wait()
}

func TestResourceRefreshRevokesOldAuthorizationAndVIPQueues(t *testing.T) {
	c := &Client{}
	old := []byte(`{"data":{"appList":{"data":{"appInfo":[{"apps":[{"id":"old","nodeGroupID":"g","accessModel":"L3VPN","addressList":[{"protocol":"udp","port":"53","host":"2001:db8::1"}]}]}]}}}}`)
	if err := c.parseResource(old); err != nil {
		t.Fatal(err)
	}
	meta := packetMeta{key: "flow", proto: 17, dstIP: net.ParseIP("2001:db8::1"), dstPort: 53}
	manager := newConntrackMgr()
	ct := manager.getOrCreate(meta.key, "old", "g")
	if _, err := manager.cachePacket(ct, meta, []byte{1}); err != nil {
		t.Fatal(err)
	}
	conn := &l3TunnelConn{conntrackMgr: manager, vipPending: []vipPendingPacket{{ct: ct, meta: meta, appID: "old", group: "g"}}}
	conn.info.allowsResource = c.allowsL3
	c.l3Tunnel = &L3Tunnel{conntrackMgrs: map[string]*conntrackMgr{"g": manager}, conns: map[string]*l3TunnelConn{"g": conn}}
	jobs, _ := manager.nextAuthBatch(1)
	if len(jobs) != 1 || !conn.allowed(ct, meta) {
		t.Fatal("expected a pending authorization")
	}
	if err := c.refreshResources(context.Background(), []byte(`{"data":{"appList":{"data":{"appInfo":[]}}}}`), nil); err != nil {
		t.Fatal(err)
	}
	if manager.getByID(ct.authID) != nil || conn.allowed(jobs[0].conntrack, meta) || len(conn.vipPending) != 0 {
		t.Fatal("revoked flow survived refresh")
	}
	if err := conn.WritePacket(meta, "old", "g", []byte{1}); !errors.Is(err, client.ErrResourceNotFound) {
		t.Fatalf("stale write: %v", err)
	}
	next := manager.getOrCreate(meta.key, "new", "g")
	if manager.getOrCreate(meta.key, "changed", "g") == next || manager.getByID(next.authID) != nil {
		t.Fatal("remapped flow retained old identity")
	}
}

func TestDomainResourceRevalidatedBeforeTCPAuthorization(t *testing.T) {
	c := &Client{}
	if err := c.parseResource(resourcePolicyForTest("old.example", "10.0.0.1", 443)); err != nil {
		t.Fatal(err)
	}
	ctx := context.WithValue(context.Background(), resolve.ContextKeyDomainResource, c.domainResources["old.example"][0])
	ctx = context.WithValue(ctx, resolve.ContextKeyResolveHost, "old.example")
	addr := &net.TCPAddr{IP: net.ParseIP("10.0.0.1"), Port: 443}
	if _, _, _, _, err := c.tcpResource(ctx, addr); err != nil {
		t.Fatal(err)
	}
	if err := c.refreshResources(ctx, resourcePolicyForTest("new.example", "10.0.0.2", 443), nil); err != nil {
		t.Fatal(err)
	}
	if _, _, _, _, err := c.tcpResource(ctx, addr); !errors.Is(err, client.ErrResourceNotFound) {
		t.Fatalf("stale dial: %v", err)
	}
}

func TestControllerAddressPrioritiesAndExclusions(t *testing.T) {
	policy := []byte(`{"data":{"appList":{"data":{"appInfo":[{"apps":[
      {"id":"excluded","accessModel":"L3VPN","addressList":[{"host":"*.example","protocol":"all","port":"1-65535"}],"excludeAddressList":[{"host":"skip.example","protocol":"udp","port":"999"}]},
      {"id":"generic","accessModel":"L3VPN","addressList":[{"host":"*.example","protocol":"all","port":"1-65535"},{"host":"2001:db8::/64","protocol":"all","port":"1-65535"}]},
      {"id":"web","subModel":"TUN2WEB","accessModel":"L3VPN","addressList":[{"host":"*.example","protocol":"tcp","port":"443"}]},
      {"id":"tcp","accessModel":"L3VPN","addressList":[{"host":"*.example","protocol":"tcp","port":"443"}]},
      {"id":"multi","accessModel":"L3VPN","addressList":[{"host":"same.example","protocol":"tcp","port":"80,443"}]},
      {"id":"single","accessModel":"L3VPN","addressList":[{"host":"same.example","protocol":"tcp","port":"443"}],"ipv6AddressList":[{"host":"2001:db8::7","protocol":"tcp","port":"443"}]},
      {"id":"broad","accessModel":"L3VPN","addressList":[{"host":"other.example","protocol":"all","port":"1-65535"}]}
    ]}]}}}}`)
	c := &Client{}
	if err := c.parseResource(policy); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		host     string
		port     int
		want     string
		excluded bool
	}{
		{"same.example", 443, "single", false}, {"skip.example", 443, "", true}, {"xyz.example", 443, "tcp", false},
		{"other.example", 443, "tcp", false}, {"other.example", 80, "broad", false},
	} {
		_, rules, _ := c.domainIndex.Match(tc.host)
		got, ok := client.MatchDomainResource(rules, "tcp", tc.port)
		if ok != (tc.want != "") || got.AppID != tc.want || client.DomainResourceExcluded(rules, "tcp", tc.port) != tc.excluded {
			t.Errorf("%s:%d => %q excluded=%v", tc.host, tc.port, got.AppID, client.DomainResourceExcluded(rules, "tcp", tc.port))
		}
	}
	if got, ok := c.resourceIndex.Match(net.ParseIP("2001:db8::7"), "tcp", 443); !ok || got.AppID != "single" {
		t.Errorf("ipv6AddressList selection = %#v %v", got, ok)
	}
}
