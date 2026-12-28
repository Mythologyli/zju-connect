package service

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/mythologyli/zju-connect/resolve"
	"github.com/mythologyli/zju-connect/stack"
)

type changingVIP struct {
	mu      sync.Mutex
	ip      net.IP
	changed chan struct{}
}

func (v *changingVIP) IP() (net.IP, error)        { v.mu.Lock(); defer v.mu.Unlock(); return v.ip, nil }
func (v *changingVIP) IPChanges() <-chan struct{} { return v.changed }

func TestVirtualIPDNSMovesListener(t *testing.T) {
	v := &changingVIP{ip: net.ParseIP("127.0.0.1"), changed: make(chan struct{}, 1)}
	socket, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, err := net.SplitHostPort(socket.LocalAddr().String())
	socket.Close()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); serveVirtualIPDNS(ctx, v, DNSServer{}, port) }()
	defer func() { cancel(); <-done }()
	probe := func(ip string) bool {
		q := new(dns.Msg)
		q.SetQuestion("example.test.", dns.TypeTXT)
		_, _, err := (&dns.Client{Timeout: 100 * time.Millisecond}).Exchange(q, net.JoinHostPort(ip, port))
		return err == nil
	}
	wait := func(ip string, want bool) {
		t.Helper()
		limit := time.Now().Add(3 * time.Second)
		for time.Now().Before(limit) {
			if probe(ip) == want {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("DNS availability on %s, want %v", ip, want)
	}
	wait("127.0.0.1", true)
	v.mu.Lock()
	v.ip = net.ParseIP("127.0.0.2")
	v.mu.Unlock()
	v.changed <- struct{}{}
	wait("127.0.0.2", true)
	wait("127.0.0.1", false)
}

func TestLocalDNSSeparatesAAndAAAA(t *testing.T) {
	r := resolve.NewResolver(nil, "", "", 60, nil, map[string][]net.IP{"app.example": {net.ParseIP("2001:db8::2"), net.ParseIP("192.0.2.8")}}, false)
	defer r.Close()
	d := NewDnsServer(r, nil)
	for _, test := range []struct {
		qtype uint16
		want  string
	}{{dns.TypeAAAA, "2001:db8::2"}, {dns.TypeA, "192.0.2.8"}, {dns.TypeAAAA, "2001:db8::2"}} {
		q := new(dns.Msg)
		q.SetQuestion("app.example.", test.qtype)
		reply, err := d.HandleDnsMsg(context.Background(), q)
		if err != nil || len(reply.Answer) != 1 {
			t.Fatalf("reply: %v, %v", reply, err)
		}
		var got net.IP
		switch rr := reply.Answer[0].(type) {
		case *dns.A:
			got = rr.A
		case *dns.AAAA:
			got = rr.AAAA
		}
		if reply.Answer[0].Header().Rrtype != test.qtype || !got.Equal(net.ParseIP(test.want)) {
			t.Fatalf("answer: %v", reply.Answer[0])
		}
	}
}

func TestLocalDNSAnyIncludesAllStaticBindings(t *testing.T) {
	r := resolve.NewResolver(nil, "", "", 60, nil, map[string][]net.IP{"app.example": {net.ParseIP("2001:db8::2"), net.ParseIP("192.0.2.8"), net.ParseIP("192.0.2.9")}}, false)
	defer r.Close()
	q := new(dns.Msg)
	q.SetQuestion("APP.example.", dns.TypeANY)
	reply, err := NewDnsServer(r, nil).HandleDnsMsg(context.Background(), q)
	if err != nil || len(reply.Answer) != 3 {
		t.Fatalf("ANY addresses: %v %v", reply, err)
	}
	for i, kind := range []uint16{dns.TypeAAAA, dns.TypeA, dns.TypeA} {
		if reply.Answer[i].Header().Rrtype != kind {
			t.Fatalf("record %d: %v", i, reply.Answer[i])
		}
	}
}

type blockedDNSStack struct {
	stack.Stack
	entered, exited chan struct{}
	once            sync.Once
}

func (s *blockedDNSStack) DialUDP(ctx context.Context, _ *net.UDPAddr) (net.Conn, error) {
	s.once.Do(func() { close(s.entered); <-ctx.Done(); close(s.exited) })
	<-ctx.Done()
	return nil, ctx.Err()
}

func (s *blockedDNSStack) DialTCP(ctx context.Context, _ *net.TCPAddr) (net.Conn, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

type dnsSink struct{ dns.ResponseWriter }

func (dnsSink) WriteMsg(*dns.Msg) error { return nil }

func TestDNSShutdownCancelsInflightQuery(t *testing.T) {
	s := &blockedDNSStack{entered: make(chan struct{}), exited: make(chan struct{})}
	r := resolve.NewResolver(s, "192.0.2.2", "", 60, nil, nil, true)
	defer r.Close()
	life, cancel := context.WithCancel(t.Context())
	defer cancel()
	h := NewDnsServer(r, nil).handler(life)
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.ServeDNS(dnsSink{}, new(dns.Msg).SetQuestion("blocked.review.test.", dns.TypeA))
	}()
	select {
	case <-s.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("upstream not called")
	}
	cancel()
	for _, signal := range []chan struct{}{done, s.exited} {
		select {
		case <-signal:
		case <-time.After(2 * time.Second):
			t.Fatal("shutdown left request running")
		}
	}
}
