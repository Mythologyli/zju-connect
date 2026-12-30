package atrust

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mythologyli/zju-connect/client"
	"github.com/mythologyli/zju-connect/client/atrust/auth"
	"github.com/mythologyli/zju-connect/resolve"
)

func TestDomainL3QueueAndRevocation(t *testing.T) {
	const host = "dns.lab.example"
	for _, pretend := range []bool{false, true} {
		t.Run(fmt.Sprint(pretend), func(t *testing.T) {
			c := newSessionTestClient()
			body := func(port int) []byte {
				return []byte(fmt.Sprintf(`{"data":{"appList":{"data":{"appInfo":[{"apps":[{"id":"app","nodeGroupID":"group","accessModel":"L3VPN","addrPretend":%t,"addressList":[{"protocol":"udp","port":"%d","host":"*.lab.example"}]}]}]}}}}`, pretend, port))
			}
			if err := c.parseResource(body(53)); err != nil {
				t.Fatal(err)
			}
			_, rules, _ := c.domainIndex.Match(host)
			rule, ok := client.MatchDomainResource(rules, "udp", 53)
			if !ok {
				t.Fatal("no domain policy")
			}
			m := newConntrackMgr()
			region := &l3TunnelConn{conntrackMgr: m, authWake: make(chan struct{}, 1), info: clientInfo{allowsResource: c.allowsL3}}
			c.l3Tunnel = &L3Tunnel{client: c, conns: map[string]*l3TunnelConn{"group": region}, conntrackMgrs: map[string]*conntrackMgr{"group": m}, closeCh: make(chan struct{})}
			link := &L3Conn{l3Tunnel: c.l3Tunnel, closeCh: make(chan struct{})}
			defer link.Close()
			packet := makeUDPPacket(5000, 53)
			rule.ResolvedHost = host
			if pretend {
				if _, err := link.EnqueueDomainPacket(packet, rule); !errors.Is(err, client.ErrResourceNotFound) {
					t.Fatalf("masqueraded L3 destination: %v", err)
				}
				return
			}
			if _, err := link.EnqueueDomainPacket(packet, rule); err != nil {
				t.Fatal(err)
			}
			select {
			case <-region.authWake:
			case <-time.After(time.Second):
				t.Fatal("domain flow did not reach authorization")
			}
			jobs, _ := m.nextAuthBatch(1)
			if len(jobs) != 1 {
				t.Fatal("missing authorization")
			}
			job := jobs[0]
			if !region.allowed(job.conntrack, job.meta) {
				t.Fatal("domain flow rejected")
			}
			plain := job.meta
			plain.domain = l3Domain{}
			if c.allowsL3(plain, "app", "group") {
				t.Fatal("domain rule admitted bare IP")
			}
			data, err := buildAuthRequest(clientInfo{sid: "test"}, nil, job.meta, job.conntrack)
			if err != nil {
				t.Fatal(err)
			}
			var req authRequestIP
			if err = json.Unmarshal(data, &req); err != nil {
				t.Fatal(err)
			}
			want := "*.lab.example"
			if req.Domain != want {
				t.Fatalf("domain %q want %q", req.Domain, want)
			}
			region.vipPending = []vipPendingPacket{{ct: job.conntrack, meta: job.meta, appID: "app", group: "group"}}
			if err = c.refreshResources(t.Context(), body(54), nil); err != nil {
				t.Fatal(err)
			}
			if len(region.vipPending) != 0 || region.allowed(job.conntrack, job.meta) || c.allowsL3(job.meta, "app", "group") {
				t.Fatal("revoked domain still allowed")
			}
		})
	}
}

func TestL3AuthUsesFirstApplicationAddress(t *testing.T) {
	for _, tc := range []struct{ first, want string }{
		{"*.FIRST.EXAMPLE", "*.first.example"},
		{"192.0.2.4", ""},
		{"192.0.2.0/24", ""},
		{"192.0.2.3-192.0.2.9", ""},
	} {
		t.Run(tc.first, func(t *testing.T) {
			c := newSessionTestClient()
			defer c.Close()
			data := fmt.Sprintf(`{"data":{"appList":{"data":{"appInfo":[{"apps":[{
   "id":"a","accessModel":"L3VPN","addrPretend":false,"addressList":[
   {"protocol":"tcp","host":"%s","port":"80"},
   {"protocol":"udp","host":"echo.example","port":"53"}]
   }]}]}}}}`, tc.first)
			if err := c.parseResource([]byte(data)); err != nil {
				t.Fatal(err)
			}
			_, rules, _ := c.domainIndex.Match("echo.example")
			rule, ok := client.MatchDomainResource(rules, "udp", 53)
			if !ok || domainForRule("echo.example", rule).authDomain != tc.want {
				t.Fatalf("first=%s want=%q got=%+v", tc.first, tc.want, rule.Policy)
			}
		})
	}
}

func TestL3VirtualSocketUsesResolvedDomain(t *testing.T) {
	c := newSessionTestClient()
	defer c.Close()
	const body = `{"data":{"appList":{"data":{"appInfo":[{"apps":[
  {"id":"app","nodeGroupId":"g","accessModel":"L3VPN","addrPretend":false,"enableTCPPrefL3":true,
   "addressList":[{"host":"*.lab.example","protocol":"all","port":"443"}],
   "excludeAddressList":[{"host":"skip.lab.example"}]}
 ]}]}}}}`
	if err := c.parseResource([]byte(body)); err != nil {
		t.Fatal(err)
	}
	r := resolve.NewResolver(nil, "", "", 60, c.domainResources, nil, false)
	defer r.Close()
	tr := &L3Tunnel{client: c}
	dst := net.IPv4(198, 51, 100, 1)
	for _, protocol := range []string{"udp", "tcp"} {
		t.Run(protocol, func(t *testing.T) {
			p := makeUDPPacket(4444, 443)
			if protocol == "tcp" {
				p = makeTCPPacket(2)
				copy(p[12:16], net.IPv4(192, 0, 2, 1).To4())
				copy(p[16:20], dst.To4())
				binary.BigEndian.PutUint16(p[20:], 4444)
				binary.BigEndian.PutUint16(p[22:], 443)
			}
			m, err := buildPacketMeta(p)
			if err != nil {
				t.Fatal(err)
			}
			register := func(host string) (packetMeta, func()) {
				t.Helper()
				r.SetPermanentDNS(host, dst)
				ctx, ip, err := r.Resolve(t.Context(), host)
				if err != nil || !ip.Equal(dst) {
					t.Fatalf("DNS: %s %v", ip, err)
				}
				rules, ok := ctx.Value(resolve.ContextKeyDomainResource).([]client.DomainResource)
				name, _ := ctx.Value(resolve.ContextKeyResolveHost).(string)
				rule, match := client.MatchDomainResource(rules, protocol, 443)
				if !ok || !match || name != host || !rule.EnableTCPPrefL3 {
					t.Fatal("lost DNS rule", name)
				}
				ctx = context.WithValue(ctx, resolve.ContextKeyDomainResource, rule)
				release := c.RegisterL3Flow(ctx, m.proto, m.srcIP, ip, m.srcPort, m.dstPort)
				got, res, err := tr.packetResource(p)
				if err != nil || res.AppID != "app" || res.NodeGroupID != "g" || got.domain.host != host || got.domain.authDomain != "*.lab.example" {
					t.Fatalf("domain-only flow %q: %v, %v", got.domain.host, res, err)
				}
				return got, release
			}
			mgr := newConntrackMgr()
			first, release1 := register("one.lab.example")
			old := mgr.flowForPacket(first, "app", "g")
			second, release2 := register("two.lab.example")
			if _, _, found, ambiguous := r.IPPool.LookupDomain(dst); found || !ambiguous {
				t.Fatal("shared IP must not select a domain")
			}
			release1()
			if mgr.flowForPacket(second, "app", "g") == old || mgr.getByID(old.authID) != nil {
				t.Fatal("authorization inherited by a different host")
			}
			if got, _, err := tr.packetResource(p); err != nil || got.domain != second.domain {
				t.Fatal("old socket removed current policy", err)
			}
			second.domain.host = "skip.lab.example"
			if c.allowsL3(second, "app", "g") {
				t.Fatal("excluded host allowed")
			}
			release2()
			if _, _, err := tr.packetResource(p); !errors.Is(err, client.ErrResourceNotFound) {
				t.Fatal("bare IP inherited domain policy", err)
			}
		})
	}
}

func TestLineDenialFinishesWaiters(t *testing.T) {
	c := newSessionTestClient()
	defer c.Close()
	c.BestNodes = map[string]string{"g": "a"}
	c.NodeGroups = map[string]NodeGroup{"g": {WAN: []string{"a", "b"}}}
	tr := &L3Tunnel{client: c, closeCh: make(chan struct{}), reconnectInterval: time.Millisecond}
	defer tr.Close()
	tr.connect = func(context.Context, string, *conntrackMgr) (*l3TunnelConn, error) {
		return nil, tunnelSessionRejection(10000004)
	}
	done := make(chan error, 1)
	go func() { _, e := tr.getConn("g"); done <- e }()
	select {
	case e := <-done:
		if !errors.Is(e, os.ErrPermission) || errors.Is(e, auth.ErrSessionInvalid) {
			t.Fatal(e)
		}
	case <-time.After(time.Second):
		t.Fatal("waiter did not finish")
	}
	refused := map[string]error{"a": os.ErrPermission}
	if !tr.reselectRejectedLine(t.Context(), "g", "a", refused, func(groups map[string][]string) map[string]string { return map[string]string{"g": groups["g"][0]} }) {
		t.Fatal("first switch failed")
	}
	if tr.reselectRejectedLine(t.Context(), "g", "b", refused, func(map[string][]string) map[string]string { t.Fatal("probed rejected node"); return nil }) {
		t.Fatal("switched back")
	}
}

type vipExclusionRecorder struct {
	unavailableSetupDialer
	excluded net.IP
}

func (d *vipExclusionRecorder) ExcludeIP(ip net.IP) { d.excluded = append(net.IP(nil), ip...) }

func TestSecondaryIPv6VIPExcludedAndRetryKeepsFamily(t *testing.T) {
	d := &vipExclusionRecorder{}
	c := NewClient(ClientOptions{UnderlayDialer: d})
	defer c.Close()
	c.BestNodes = map[string]string{"region": "example:443"}
	c.SetIPv6UpdateHandler(func(net.IP) error { return nil })
	mgr := newConntrackMgr()
	makeConn := func(write func([]byte) error) *l3TunnelConn {
		return &l3TunnelConn{tlsConn: tls.Client(&trackingNetConn{closed: make(chan struct{})}, &tls.Config{}), closeCh: make(chan struct{}), incoming: make(chan []byte), conntrackMgr: mgr, writeFrameHook: write}
	}
	old := makeConn(func([]byte) error { return net.ErrClosed })
	tr := &L3Tunnel{client: c, conns: map[string]*l3TunnelConn{"region": old}, conntrackMgrs: map[string]*conntrackMgr{"region": mgr}, regionAddressTypes: map[string]byte{"region": 1}, closeCh: make(chan struct{}), reconnectInterval: time.Millisecond}
	defer tr.Close()
	src, dst := net.ParseIP("2001:db8::2"), net.ParseIP("2001:db8::3")
	tr.updateVIP([]net.IP{src})
	if !d.excluded.Equal(src) {
		t.Fatal("secondary VIP not excluded")
	}
	packet := make([]byte, 48)
	packet[0], packet[5], packet[6], packet[7] = 0x60, 8, 17, 64
	copy(packet[8:24], src)
	copy(packet[24:40], dst)
	binary.BigEndian.PutUint16(packet[40:], 4000)
	binary.BigEndian.PutUint16(packet[42:], 53)
	binary.BigEndian.PutUint16(packet[44:], 8)
	meta, err := buildPacketMeta(packet)
	if err != nil {
		t.Fatal(err)
	}
	meta.key = connTrackKey(meta)
	ct := mgr.flowForPacket(meta, "app", "region")
	mgr.completeAuth(ct.authID, "token", nil)
	family := make(chan byte, 1)
	writes := 0
	tr.connect = func(ctx context.Context, _ string, _ *conntrackMgr) (*l3TunnelConn, error) {
		f, _ := ctx.Value(l3AddressFamilyKey{}).(byte)
		family <- f
		return makeConn(func([]byte) error { writes++; return nil }), nil
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	if err = tr.writePolicyPacket(packet, "app", "region", ctx.Done(), meta); err != nil {
		t.Fatal(err)
	}
	select {
	case f := <-family:
		if f != 4 || writes != 1 {
			t.Fatalf("address type %d, writes %d", f, writes)
		}
	case <-ctx.Done():
		t.Fatal("no retry")
	}
}

func TestVIPOverflowAndUnlockedFlush(t *testing.T) {
	m := newConntrackMgr()
	ct := m.getOrCreate("flow", "app", "g")
	a, b := net.Pipe()
	defer b.Close()
	c := &l3TunnelConn{tlsConn: tls.Client(a, &tls.Config{}), info: clientInfo{secondVIP: true}, closeCh: make(chan struct{}), conntrackMgr: m, vipPending: make([]vipPendingPacket, defaultPendingPacketLimit)}
	defer c.Close()
	if _, e := m.cachePacket(ct, packetMeta{atype: 4}, []byte{1}); e != nil {
		t.Fatal(e)
	}
	c.completeAuthentication(ct.authID, "token", nil)
	if err := c.WritePacket(packetMeta{key: "flow", atype: 4}, "app", "g", makeUDPPacket(123, 53)); err != nil || len(c.vipPending) != defaultPendingPacketLimit {
		t.Fatalf("overflow after authentication: %v, length %d", err, len(c.vipPending))
	}
	select {
	case <-c.closeCh:
		t.Fatal("overflow closed tunnel")
	default:
	}
	c.vipPending = []vipPendingPacket{{ct: ct, meta: packetMeta{atype: 4}, packet: makeUDPPacket(123, 53)}}
	checked := 0
	check := func() {
		if !c.vipMu.TryLock() {
			t.Fatal("held VIP mutex")
		}
		c.vipMu.Unlock()
		checked++
	}
	c.onVIP = func(ips []net.IP) []net.IP { check(); return ips }
	c.writeFrameHook = func([]byte) error { check(); return nil }
	c.handleSecondVipResp(0, []byte(`{"vip":"198.51.100.5"}`))
	if checked != 2 {
		t.Fatal(checked)
	}
}

func TestVIPCallbackDoesNotBlockHeartbeat(t *testing.T) {
	read, write := net.Pipe()
	defer write.Close()
	entered, release, returned := make(chan struct{}), make(chan struct{}), make(chan struct{})
	c := &l3TunnelConn{reader: bufio.NewReader(read), tlsConn: tls.Client(read, &tls.Config{}), closeCh: make(chan struct{}), onVIP: func(ips []net.IP) []net.IP {
		close(entered)
		<-release
		close(returned)
		return ips
	}}
	defer c.Close()
	defer close(release)
	go c.readLoop()
	write.SetWriteDeadline(time.Now().Add(2 * time.Second))
	payload := []byte(`{"vip":"198.51.100.5"}`)
	if _, err := write.Write(append([]byte{l3Version, cmdSecondVipResp, 0, 0, byte(len(payload))}, payload...)); err != nil {
		t.Fatal(err)
	}
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("no callback")
	}
	atomic.StoreInt32(&c.heartbeatMisses, 2)
	if _, err := write.Write([]byte{l3Version, cmdHeartbeatResp, 0, 0}); err != nil {
		t.Fatal("VIP callback stalled reader", err)
	}
	until := time.Now().Add(time.Second)
	for atomic.LoadInt32(&c.heartbeatMisses) != 0 {
		if time.Now().After(until) {
			t.Fatal("heartbeat not processed")
		}
		time.Sleep(time.Millisecond)
	}
	select {
	case <-returned:
		t.Fatal("callback unexpectedly returned")
	default:
	}
}

func TestSetupTailCanRetry(t *testing.T) {
	for _, fail := range []bool{true, false} {
		c := NewClient(ClientOptions{Session: SessionOptions{SID: "sid", DeviceID: "device"}, UnderlayDialer: unavailableSetupDialer{}})
		defer c.Close()
		ctx, cancel := context.WithCancel(t.Context())
		opts := SetupOptions{TCPOnly: true, ServerAddress: "vpn.example", ServerPort: 443, ClientData: []byte(`{"server_version_host":"vpn.example","server_version_info":{"code":0}}`), ResourceData: []byte(`{"data":{}}`), SessionRefreshInterval: time.Hour, BestNodesRefreshInterval: time.Hour, SaveClientData: func([]byte) error {
			if fail {
				return errors.New("save error")
			}
			cancel()
			return nil
		}}
		_, err := c.SetupContext(ctx, opts)
		cancel()
		if err == nil || c.refreshDone != nil || c.nodeDone != nil || c.l3Tunnel != nil {
			t.Fatal("failed setup published workers")
		}
		opts.SaveClientData = nil
		if _, err = c.SetupContext(t.Context(), opts); err != nil {
			t.Fatal(err)
		}
		c.Close()
		select {
		case <-c.nodeDone:
		default:
			t.Fatal("node worker still active")
		}
	}
}

func TestProbeFailureRetainsOnlyConfiguredNodes(t *testing.T) {
	got := retainReachableNodes(map[string]NodeGroup{"a": {WAN: []string{"node"}}, "b": {LAN: []string{"new"}}}, map[string]string{"a": "node", "b": "old", "gone": "stale"}, nil)
	if len(got) != 1 || got["a"] != "node" {
		t.Fatal(got)
	}
}

func TestDomainQueueChecksProxyBinding(t *testing.T) {
	c := newSessionTestClient()
	defer c.Close()
	const body = `{"data":{"appList":{"data":{"appInfo":[{"apps":[
        {"id":"app","nodeGroupId":"g","accessModel":"L3VPN","addrPretend":false,
         "addressList":[{"host":"*.lab.example","protocol":"udp","port":"443"}]}
    ]}]}}}}`
	if err := c.parseResource([]byte(body)); err != nil {
		t.Fatal(err)
	}
	p := makeUDPPacket(3345, 443)
	m, err := buildPacketMeta(p)
	if err != nil {
		t.Fatal(err)
	}
	q := make(chan queuedL3Packet, 3)
	l := &L3Conn{l3Tunnel: &L3Tunnel{client: c}, closeCh: make(chan struct{}), queues: map[string]chan queuedL3Packet{"g": q}}
	defer l.Close()
	_, rs, _ := c.domainIndex.Match("one.lab.example")
	rule, ok := client.MatchDomainResource(rs, "udp", 443)
	if !ok {
		t.Fatal("domain rule not found")
	}
	rule.ResolvedHost = "one.lab.example"
	register := func(host string, rule client.DomainResource) func() {
		ctx := context.WithValue(t.Context(), resolve.ContextKeyResolveHost, host)
		ctx = context.WithValue(ctx, resolve.ContextKeyDomainResource, rule)
		return c.RegisterL3Flow(ctx, m.proto, m.srcIP, m.dstIP, m.srcPort, m.dstPort)
	}
	release := register(rule.ResolvedHost, rule)
	if _, err = l.EnqueueDomainPacket(p, rule); err != nil {
		t.Fatal(err)
	}
	if got := <-q; got.appID != "app" || got.meta.domain.host != "one.lab.example" {
		t.Fatal("lost registered domain policy")
	}
	release()
	if _, err = l.EnqueueDomainPacket(p, rule); err != nil {
		t.Fatal(err)
	}
	if got := <-q; got.appID != "app" || got.meta.domain.host != "one.lab.example" {
		t.Fatal("raw datagram lost domain policy")
	}
	reject := func(reason string, release func()) {
		t.Helper()
		defer release()
		if _, err := l.EnqueueDomainPacket(p, rule); !errors.Is(err, client.ErrResourceNotFound) {
			t.Fatalf("%s: mismatched registration accepted: %v", reason, err)
		}
	}
	other := rule
	other.AppID = "other"
	reject("application", register(rule.ResolvedHost, other))
	other = rule
	other.NodeGroupID = "other"
	reject("group", register(rule.ResolvedHost, other))
	reject("hostname", register("two.lab.example", rule))
	reject("literal IP", c.RegisterL3Flow(context.Background(), m.proto, m.srcIP, m.dstIP, m.srcPort, m.dstPort))
	if len(q) != 0 {
		t.Fatal("unexpected queue insertion")
	}
}
