package service

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/mythologyli/zju-connect/client"
	"github.com/mythologyli/zju-connect/dial"
	"github.com/mythologyli/zju-connect/resolve"
	"github.com/things-go/go-socks5"
	"github.com/things-go/go-socks5/statute"
)

func TestSocksUDPUsesVPNDialerForIPAndDomain(t *testing.T) {
	ip := net.IPv4(127, 0, 0, 1)
	const host = "relay.example"
	domains := client.DomainResources{host: {{Protocol: "udp", PortMin: 53, PortMax: 53, AppID: "domain", MatchFullHost: true}}}
	ips := []client.IPResource{{Protocol: "udp", PortMin: 53, PortMax: 53, AppID: "ip", IPMin: ip, IPMax: ip}}
	resolver := resolve.NewResolver(nil, "", "", 60, domains, map[string][]net.IP{host: {ip}}, false)
	defer resolver.Close()
	hits := make(chan string, 2)
	stack := udpForwardTestStack{dialUDP: func(ctx context.Context, addr *net.UDPAddr) (net.Conn, error) {
		domainRule, _ := ctx.Value(resolve.ContextKeyDomainResource).(client.DomainResource)
		ipRule, _ := ctx.Value(resolve.ContextKeyIPResource).(client.IPResource)
		if !addr.IP.Equal(ip) || addr.Port != 53 {
			hits <- "unexpected destination"
		} else {
			hits <- domainRule.AppID + ipRule.AppID
		}
		return nil, net.ErrClosed
	}}
	dialer := dial.NewDialer(stack, resolver, ips, true, "")
	server := newSocksServer(t.Context(), dialer, resolver, []socks5.Authenticator{socks5.NoAuthAuthenticator{}})
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	ctrl, err := net.Dial("tcp4", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer ctrl.Close()
	accepted, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer accepted.Close()
	go server.ServeConn(accepted)
	ctrl.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err = ctrl.Write([]byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	if method, e := statute.ParseMethodReply(ctrl); e != nil || method.Method != 0 {
		t.Fatal(method, e)
	}
	if _, err = ctrl.Write([]byte{5, statute.CommandAssociate, 0, statute.ATYPIPv4, 0, 0, 0, 0, 0, 0}); err != nil {
		t.Fatal(err)
	}
	reply, err := statute.ParseReply(ctrl)
	if err != nil || reply.Response != statute.RepSuccess {
		t.Fatal(reply, err)
	}
	udp, err := net.Dial("udp4", reply.BndAddr.String())
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	for _, tc := range []struct{ target, app string }{{"127.0.0.1:53", "ip"}, {host + ":53", "domain"}} {
		p, e := statute.NewDatagram(tc.target, []byte("test"))
		if e != nil {
			t.Fatal(e)
		}
		if _, e = udp.Write(p.Bytes()); e != nil {
			t.Fatal(e)
		}
		select {
		case got := <-hits:
			if got != tc.app {
				t.Fatalf("target %s dialed with %q", tc.target, got)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("target %s missed VPN dialer", tc.target)
		}
	}
}
