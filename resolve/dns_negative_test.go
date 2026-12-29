package resolve

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/miekg/dns"
)

// Exercise net.Resolver's handling of actual DNS replies without contacting
// the system nameservers. A net.Pipe uses DNS stream framing.
func testDNSReply(calls *atomic.Int32, rcode int, ip net.IP) *net.Resolver {
	return &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
		calls.Add(1)
		a, b := net.Pipe()
		go func() {
			defer b.Close()
			c := &dns.Conn{Conn: b}
			q, err := c.ReadMsg()
			if err != nil {
				return
			}
			m := new(dns.Msg).SetRcode(q, rcode)
			m.Authoritative = true
			if ip != nil && q.Question[0].Qtype == dns.TypeA {
				m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET}, A: ip}}
			}
			_ = c.WriteMsg(m)
		}()
		return a, nil
	}}
}

func TestResolveFamilyPreservesNegativeReply(t *testing.T) {
	for _, tc := range []struct {
		name, family string
		rcode        int
	}{
		{"nodata", "ip6", dns.RcodeSuccess},
		{"nxdomain", "ip4", dns.RcodeNameError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := NewResolver(nil, "192.0.2.1", "192.0.2.2", 60, nil, nil, true)
			defer r.Close()
			var udp, tcp, direct atomic.Int32
			r.remoteUDPResolver = testDNSReply(&udp, tc.rcode, nil)
			r.remoteTCPResolver = testDNSReply(&tcp, tc.rcode, nil)
			r.secondaryResolver = testDNSReply(&direct, dns.RcodeServerFailure, nil)
			_, ip, err := r.ResolveFamily(t.Context(), "MiSs.Intranet.test.", tc.family)
			var e *net.DNSError
			if ip != nil || !errors.As(err, &e) || !e.IsNotFound || e.Name != "miss.intranet.test." {
				t.Errorf("negative answer for an absolute name: %v %v", ip, err)
			}
			if udp.Load() != 1 || tcp.Load() != 0 || direct.Load() == 0 {
				t.Errorf("unexpected retries: udp=%d tcp=%d direct=%d", udp.Load(), tcp.Load(), direct.Load())
			}
		})
	}
}

func TestResolveFamilySecondaryPaths(t *testing.T) {
	for _, path := range []string{"policy", "nodata", "nxdomain", "transport failure", "direct only"} {
		t.Run(path, func(t *testing.T) {
			r := NewResolver(nil, "192.0.2.1", "192.0.2.2", 60, nil, nil, path != "direct only")
			defer r.Close()
			if path == "policy" {
				r.SetUpstreams("192.0.2.1", "192.0.2.2", true, true)
			}
			var primary, secondary atomic.Int32
			r.tcpOnly = true
			r.remoteTCPResolver = failingNetResolver()
			switch path {
			case "policy", "nodata":
				r.remoteTCPResolver = testDNSReply(&primary, dns.RcodeSuccess, nil)
			case "nxdomain":
				r.remoteTCPResolver = testDNSReply(&primary, dns.RcodeNameError, nil)
			}
			want := net.IPv4(192, 0, 2, 33)
			r.secondaryResolver = testDNSReply(&secondary, dns.RcodeSuccess, want)
			ctx, ip, err := r.ResolveFamily(t.Context(), "MiXeD.Test.", "ip4")
			if err != nil || !ip.Equal(want) || ctx.Value(ContextKeyResolveHost) != "mixed.test" {
				t.Fatalf("secondary answer or binding: %v %v %v", ip, err, ctx.Value(ContextKeyResolveHost))
			}
			_, ip, err = r.ResolveFamily(t.Context(), "mixed.test", "ip6")
			var e *net.DNSError
			if ip != nil || !errors.As(err, &e) || !e.IsNotFound || e.Name != "mixed.test." {
				t.Fatalf("missing AAAA: %v %v", ip, err)
			}
		})
	}
}

func TestResolveFamilySecondaryTimeout(t *testing.T) {
	for _, tc := range []struct {
		name         string
		primaryCode  int
		wantNegative bool
	}{
		{"negative then timeout", dns.RcodeNameError, true},
		{"servfail then timeout", dns.RcodeServerFailure, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := NewResolver(nil, "192.0.2.1", "192.0.2.2", 60, nil, nil, true)
			defer r.Close()
			var vpn, direct atomic.Int32
			r.tcpOnly = true
			r.remoteTCPResolver = testDNSReply(&vpn, tc.primaryCode, nil)
			r.secondaryResolver = &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
				direct.Add(1)
				return nil, context.DeadlineExceeded
			}}
			_, ip, err := r.ResolveFamily(t.Context(), "timeout.example.test.", "ip4")
			var e *net.DNSError
			if ip != nil || !errors.As(err, &e) || e.IsNotFound != tc.wantNegative || (!tc.wantNegative && !e.Timeout()) || direct.Load() == 0 {
				t.Fatalf("secondary timeout: %v %v (calls=%d)", ip, err, direct.Load())
			}
		})
	}
}

func TestResolveFamilySilentSecondary(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// Disable the cache janitor inside the simulated clock.
		r := NewResolver(nil, "192.0.2.1", "192.0.2.2", 0, nil, nil, true)
		defer r.Close()
		var vpn, direct atomic.Int32
		r.tcpOnly = true
		r.remoteTCPResolver = testDNSReply(&vpn, dns.RcodeSuccess, nil)
		r.secondaryResolver = &net.Resolver{PreferGo: true, Dial: func(lookup context.Context, _, _ string) (net.Conn, error) {
			direct.Add(1)
			<-lookup.Done()
			return nil, lookup.Err()
		}}
		// The local DNS handler has a ten-second request deadline.
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		_, _, err := r.ResolveFamily(ctx, "silent.example.test.", "ip4")
		if !dnsNotFound(err) || ctx.Err() != nil || direct.Load() == 0 {
			t.Fatalf("lost negative answer: %v, caller: %v, calls: %d", err, ctx.Err(), direct.Load())
		}
	})
}

func TestResolveFamilyCancelDuringSecondary(t *testing.T) {
	r := NewResolver(nil, "192.0.2.1", "192.0.2.2", 60, nil, nil, true)
	defer r.Close()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var vpn atomic.Int32
	r.tcpOnly = true
	r.remoteTCPResolver = testDNSReply(&vpn, dns.RcodeNameError, nil)
	r.secondaryResolver = &net.Resolver{PreferGo: true, Dial: func(lookup context.Context, _, _ string) (net.Conn, error) {
		cancel()
		<-lookup.Done()
		return nil, lookup.Err()
	}}
	if _, _, err := r.ResolveFamily(ctx, "cancel.example.test.", "ip4"); !errors.Is(err, context.Canceled) {
		t.Fatalf("lost caller cancellation: %v", err)
	}
}

func TestTCPFallbackPreservesNegativeReply(t *testing.T) {
	negative := &net.DNSError{IsNotFound: true, Err: "no such host"}
	udp := func(context.Context, string, string) ([]net.IP, error) {
		return nil, &net.DNSError{IsTimeout: true, Err: "timed out"}
	}
	tcp := func(context.Context, string, string) ([]net.IP, error) {
		return nil, negative
	}
	_, _, err := lookupIPWithTCPFallback(t.Context(), "miss.test.", "ip6", udp, tcp, time.Second)
	var e *net.DNSError
	if !errors.As(err, &e) || e != negative {
		t.Errorf("UDP failure masked the TCP answer: %v", err)
	}
}

func TestResolveKeepsProxyFallbackOnMissingAddress(t *testing.T) {
	r := NewResolver(nil, "192.0.2.1", "192.0.2.2", 60, nil, nil, true)
	defer r.Close()
	var vpn, direct atomic.Int32
	r.remoteUDPResolver = testDNSReply(&vpn, dns.RcodeSuccess, nil)
	r.remoteTCPResolver = failingNetResolver()
	want := net.IPv4(192, 0, 2, 47)
	r.secondaryResolver = testDNSReply(&direct, dns.RcodeSuccess, want)
	_, ip, err := r.Resolve(t.Context(), "proxy-fallback.example.test")
	if err != nil || !ip.Equal(want) || vpn.Load() == 0 || direct.Load() == 0 {
		t.Fatalf("ordinary proxy lookup: %v %v (vpn=%d direct=%d)", ip, err, vpn.Load(), direct.Load())
	}
}

func TestPolicyDNSCallerCancellationBeatsNegative(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		time.AfterFunc(500*time.Millisecond, cancel)
		_, err := lookupPolicyDNS(ctx, time.Second, 2*time.Second,
			func(context.Context) (net.IP, error) { return nil, &net.DNSError{IsNotFound: true} },
			func(ctx context.Context) (net.IP, error) { <-ctx.Done(); return nil, ctx.Err() },
		)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("caller cancellation lost: %v", err)
		}
	})
}

func TestPolicyDNSNegativeBeatsTransportFailure(t *testing.T) {
	negative := &net.DNSError{IsNotFound: true, Err: "no such host"}
	miss := func(context.Context) (net.IP, error) { return nil, negative }
	fail := func(context.Context) (net.IP, error) { return nil, &net.DNSError{IsTimeout: true, Err: "timeout"} }
	silent := func(ctx context.Context) (net.IP, error) { <-ctx.Done(); return nil, ctx.Err() }
	for _, tc := range []struct {
		name          string
		first, second func(context.Context) (net.IP, error)
	}{
		{"first timeout", fail, miss},
		{"second timeout", miss, fail},
		{"first silent", silent, miss},
		{"second silent", miss, silent},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				_, err := lookupPolicyDNS(t.Context(), time.Second, 2*time.Second, tc.first, tc.second)
				var e *net.DNSError
				if !errors.As(err, &e) || e != negative {
					t.Errorf("negative reply lost: %v", err)
				}
			})
		})
	}
}
