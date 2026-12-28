package dial

import (
	"context"
	"errors"
	"net"
	"testing"

	"github.com/mythologyli/zju-connect/client"
	"github.com/mythologyli/zju-connect/internal/ippool"
	"github.com/mythologyli/zju-connect/internal/ipresource"
	"github.com/mythologyli/zju-connect/internal/zcdns"
	"github.com/mythologyli/zju-connect/resolve"
)

func TestFailedDNSPreservesDomainRouting(t *testing.T) {
	const host = "localhost"
	allowed := client.DomainResource{Protocol: "udp", PortMin: 53, PortMax: 53, MatchFullHost: true, AppID: "dns"}
	excluded := allowed
	excluded.Policy = &client.ApplicationDomainPolicy{Pattern: host}
	excluded.ExcludedBy, excluded.ExclusionExact = host, true
	otherPort := allowed
	otherPort.PortMin, otherPort.PortMax = 54, 54
	otherProtocol := allowed
	otherProtocol.Protocol = "tcp"
	for _, empty := range []bool{false, true} {
		mode := "error"
		var static map[string][]net.IP
		if empty {
			mode = "empty"
			static = map[string][]net.IP{host: {nil}}
		}
		for _, tc := range []struct {
			name                  string
			rules                 []client.DomainResource
			force, direct, denied bool
		}{
			{name: "matched", rules: []client.DomainResource{allowed}},
			{name: "forced", force: true},
			{name: "unmatched", direct: true},
			{name: "other-port", rules: []client.DomainResource{otherPort}, direct: true},
			{name: "other-protocol", rules: []client.DomainResource{otherProtocol}, direct: true},
			{name: "excluded", rules: []client.DomainResource{excluded}, direct: true},
			{name: "excluded-forced", rules: []client.DomainResource{excluded}, force: true, denied: true},
		} {
			t.Run(mode+"/"+tc.name, func(t *testing.T) {
				domains := client.DomainResources{}
				if len(tc.rules) != 0 {
					domains[host] = tc.rules
				}
				// Close the coordinator to return a deterministic lookup error.
				// A static empty answer takes the earlier path without any I/O.
				r := resolve.NewResolver(nil, "192.0.2.1", "192.0.2.1", 60, domains, static, true)
				r.Close()
				d := NewDialer(&capturingStack{}, r, nil, tc.force, "")
				conn, err := d.Dial(t.Context(), "udp", host+":53")
				if conn != nil {
					defer conn.Close()
				}
				if tc.direct {
					if err != nil || conn == nil || !conn.RemoteAddr().(*net.UDPAddr).IP.IsLoopback() {
						t.Fatalf("ordinary direct dial failed: %v", err)
					}
					return
				}
				if conn != nil || err == nil {
					t.Fatal("unexpected direct connection after VPN lookup failed")
				}
				if tc.denied {
					if !errors.Is(err, ErrACLDenied) {
						t.Fatal(err)
					}
				} else if empty {
					var dnsErr *net.DNSError
					if !errors.As(err, &dnsErr) || dnsErr.Name != host {
						t.Fatal(err)
					}
				} else if !errors.Is(err, net.ErrClosed) {
					t.Fatal(err)
				}
			})
		}
	}
}

func TestMatchesIPResourcePreservesRangePortAndProtocolRules(t *testing.T) {
	resources := []client.IPResource{{
		IPMin:    net.IPv4(10, 0, 0, 1),
		IPMax:    net.IPv4(10, 0, 0, 10),
		PortMin:  443,
		PortMax:  443,
		Protocol: "tcp",
	}}
	index := ipresource.New(resources)

	tests := []struct {
		name    string
		ip      net.IP
		network string
		port    int
		want    bool
	}{
		{name: "match", ip: net.IPv4(10, 0, 0, 5), network: "tcp", port: 443, want: true},
		{name: "outside range", ip: net.IPv4(10, 0, 0, 11), network: "tcp", port: 443},
		{name: "wrong port", ip: net.IPv4(10, 0, 0, 5), network: "tcp", port: 80},
		{name: "wrong protocol", ip: net.IPv4(10, 0, 0, 5), network: "udp", port: 443},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := matchesIPResource(index, test.ip, test.network, test.port); got != test.want {
				t.Fatalf("matchesIPResource() = %v, want %v", got, test.want)
			}
		})
	}
}

func TestDialIPPortSelectsMatchingDomainResource(t *testing.T) {
	resources := []client.DomainResource{
		{PortMin: 443, PortMax: 443, Protocol: "tcp", AppID: "https"},
		{PortMin: 80, PortMax: 80, Protocol: "tcp", AppID: "http"},
	}
	ctx := context.WithValue(context.Background(), resolve.ContextKeyDomainResource, resources)
	dialer := &Dialer{stack: &capturingStack{}, resourceIndex: ipresource.New(nil)}

	_, err := dialer.DialIPPort(ctx, "tcp", "[2001:db8::1]:443")
	if err != nil {
		t.Fatalf("DialIPPort() error = %v", err)
	}
	if got := dialer.stack.(*capturingStack).domainResource.AppID; got != "https" {
		t.Fatalf("selected AppID = %q, want https", got)
	}
}

func TestDialIPPortPrefersTCPTunnelResourceOverOverlappingL3Resource(t *testing.T) {
	resources := []client.DomainResource{
		{PortMin: 443, PortMax: 443, Protocol: "tcp", AppID: "l3", EnableTCPPrefL3: true},
		{PortMin: 443, PortMax: 443, Protocol: "tcp", AppID: "tcp"},
	}
	ctx := context.WithValue(context.Background(), resolve.ContextKeyDomainResource, resources)
	dialer := &Dialer{stack: &capturingStack{}, resourceIndex: ipresource.New(nil)}

	if _, err := dialer.DialIPPort(ctx, "tcp", "[2001:db8::1]:443"); err != nil {
		t.Fatalf("DialIPPort() error = %v", err)
	}
	if got := dialer.stack.(*capturingStack).domainResource.AppID; got != "tcp" {
		t.Fatalf("selected AppID = %q, want tcp", got)
	}
}

func TestDialIPPortCarriesTCPPrefL3IPResource(t *testing.T) {
	resource := client.IPResource{
		IPMin: net.IPv4(10, 0, 0, 42), IPMax: net.IPv4(10, 0, 0, 42), PortMin: 443, PortMax: 443,
		Protocol: "tcp", AppID: "l3", EnableTCPPrefL3: true,
	}
	stack := &capturingStack{}
	dialer := &Dialer{stack: stack, ipResources: []client.IPResource{resource}, resourceIndex: ipresource.New([]client.IPResource{resource})}

	if _, err := dialer.DialIPPort(context.Background(), "tcp", "10.0.0.42:443"); err != nil {
		t.Fatalf("DialIPPort() error = %v", err)
	}
	if !stack.ipResource.EnableTCPPrefL3 || stack.ipResource.AppID != "l3" {
		t.Fatalf("selected IP resource = %#v, want l3 TCP-prefers-L3", stack.ipResource)
	}
}

type capturingStack struct {
	domainResource client.DomainResource
	ipResource     client.IPResource
}

func (s *capturingStack) Run()                                                {}
func (s *capturingStack) SetupResolve(zcdns.LocalServer)                      {}
func (s *capturingStack) SetupIPPool(*ippool.IPPool[[]client.DomainResource]) {}
func (s *capturingStack) DialTCP(ctx context.Context, _ *net.TCPAddr) (net.Conn, error) {
	if resource, ok := ctx.Value(resolve.ContextKeyDomainResource).(client.DomainResource); ok {
		s.domainResource = resource
	}
	if resource, ok := ctx.Value(resolve.ContextKeyIPResource).(client.IPResource); ok {
		s.ipResource = resource
	}
	return nil, nil
}
func (s *capturingStack) DialUDP(context.Context, *net.UDPAddr) (net.Conn, error) {
	return nil, nil
}

func TestExcludedDomainDoesNotFallBackToMatchingIP(t *testing.T) {
	target := net.ParseIP("127.0.0.1")
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: target})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	addr := ln.Addr().(*net.TCPAddr)
	ipRules := []client.IPResource{{IPMin: target, IPMax: target, Protocol: "tcp", PortMin: 1, PortMax: 65535, AppID: "ip-app"}}
	excluded := client.DomainResource{Policy: &client.ApplicationDomainPolicy{Pattern: "*.example"}, ExcludedBy: "blocked.example", ExclusionExact: true, Protocol: "tcp", PortMin: 1, PortMax: 65535, AppID: "domain-app"}
	ctx := context.WithValue(context.Background(), resolve.ContextKeyDomainResource, []client.DomainResource{excluded})
	d := NewDialer(&capturingStack{}, nil, ipRules, true, "")
	if _, err := d.DialIPPort(ctx, "tcp", addr.String()); err != ErrACLDenied {
		t.Fatalf("forced VPN result: %v", err)
	}
	d.alwaysUseVPN = false
	conn, err := d.DialIPPort(ctx, "tcp", addr.String())
	if err != nil || conn == nil {
		t.Fatalf("direct result: %v %v", conn, err)
	}
	conn.Close()
	if got := d.stack.(*capturingStack).ipResource.AppID; got != "" {
		t.Fatalf("excluded host selected %q", got)
	}
}
