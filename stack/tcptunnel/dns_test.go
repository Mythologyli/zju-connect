package tcptunnel

import (
	"context"
	"errors"
	"github.com/miekg/dns"
	"github.com/mythologyli/zju-connect/client"
	"github.com/mythologyli/zju-connect/resolve"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

type policyDNSClient struct {
	client.Client
	mainTCP, spareTCP atomic.Int32
}

func (*policyDNSClient) CanUseTCPTunnel() bool { return true }
func (c *policyDNSClient) DialTCP(ctx context.Context, addr *net.TCPAddr) (net.Conn, error) {
	if addr.IP.String() != "192.0.2.2" {
		c.mainTCP.Add(1)
		return nil, errors.New("main unavailable")
	}
	c.spareTCP.Add(1)
	a, b := net.Pipe()
	go func() {
		defer b.Close()
		b.SetDeadline(time.Now().Add(2 * time.Second))
		dc := &dns.Conn{Conn: b}
		req, e := dc.ReadMsg()
		if e != nil || len(req.Question) == 0 {
			return
		}
		resp := new(dns.Msg)
		resp.SetReply(req)
		resp.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 10}, A: net.ParseIP("192.0.2.7").To4()}}
		dc.WriteMsg(resp)
	}()
	return a, nil
}

type policyDNSStack struct {
	*Stack
	mainUDP, spareUDP atomic.Int32
}

func (s *policyDNSStack) DialUDP(ctx context.Context, addr *net.UDPAddr) (net.Conn, error) {
	if addr.IP.String() == "192.0.2.2" {
		s.spareUDP.Add(1)
	} else {
		s.mainUDP.Add(1)
	}
	return s.Stack.DialUDP(ctx, addr)
}
func TestTCPOnlyUsesBackupDNSOverTCP(t *testing.T) {
	c := &policyDNSClient{}
	s, _ := NewStack(c)
	ss := &policyDNSStack{Stack: s}
	r := resolve.NewResolver(ss, "192.0.2.1", "192.0.2.2", 60, nil, nil, true)
	defer r.Close()
	r.SetUpstreams("192.0.2.1", "192.0.2.2", true, true)
	_, ip, err := r.ResolveFamily(t.Context(), "dual-dns.example.test.", "ip4")
	if err != nil || !ip.Equal(net.ParseIP("192.0.2.7")) || c.spareTCP.Load() == 0 || ss.mainUDP.Load() != 0 || ss.spareUDP.Load() != 0 {
		t.Fatalf("backup DNS reply %v err %v primary(UDP/TCP) %d/%d backup(UDP/TCP) %d/%d", ip, err, ss.mainUDP.Load(), c.mainTCP.Load(), ss.spareUDP.Load(), c.spareTCP.Load())
	}
}
