package service

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/miekg/dns"
	"github.com/mythologyli/zju-connect/internal/hook_func"
	"github.com/mythologyli/zju-connect/internal/ippool"
	"github.com/mythologyli/zju-connect/log"
	"github.com/mythologyli/zju-connect/resolve"
)

type DNSServer struct {
	resolver *resolve.Resolver
	localDNS []net.IP
}

func (d DNSServer) handler(parent context.Context) dns.Handler {
	mux := dns.NewServeMux()
	mux.HandleFunc(".", func(w dns.ResponseWriter, r *dns.Msg) {
		ctx, cancel := context.WithTimeout(parent, 10*time.Second)
		defer cancel()
		m := new(dns.Msg)
		m.SetReply(r)
		m.Compress = false

		_ = d.handleSingleDNSResolve(ctx, r, m)

		_ = w.WriteMsg(m)
	})
	return mux
}

func (d DNSServer) HandleDnsMsg(ctx context.Context, requestMsg *dns.Msg) (*dns.Msg, error) {
	resMsg := new(dns.Msg)
	resMsg.SetReply(requestMsg)
	resMsg.Compress = false

	err := d.handleSingleDNSResolve(ctx, requestMsg, resMsg)
	return resMsg, err
}

func (d DNSServer) CheckDnsHijack(dstIP net.IP) bool {
	if d.resolver != nil {
		return !d.resolver.IsUpstream(dstIP)
	}
	for _, ip := range d.localDNS {
		if ip.Equal(dstIP) {
			return false
		}
	}
	return true
}

func (d DNSServer) handleSingleDNSResolve(ctx context.Context, requestMsg *dns.Msg, resMsg *dns.Msg) error {
	switch requestMsg.Opcode {
	case dns.OpcodeQuery:
		for _, q := range requestMsg.Question {
			name := q.Name
			if len(name) > 1 && name[len(name)-1] == '.' {
				name = name[:len(name)-1]
			}

			if q.Qtype != dns.TypeA && q.Qtype != dns.TypeAAAA && q.Qtype != dns.TypeANY {
				continue
			}
			if addresses, found := d.resolver.StaticDNSAddresses(name); found {
				for _, ip := range addresses {
					if (q.Qtype == dns.TypeA && ip.To4() == nil) || (q.Qtype == dns.TypeAAAA && ip.To4() != nil) {
						continue
					}
					appendDNSAddress(resMsg, q, ip)
				}
				continue
			}
			if q.Qtype == dns.TypeANY {
				continue
			}
			family := "ip4"
			if q.Qtype == dns.TypeAAAA {
				family = "ip6"
			}
			_, ip, err := d.resolver.ResolveFamily(ctx, name, family)
			if err != nil {
				var dnsErr *net.DNSError
				if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
					// Go's LookupIP maps both NODATA and NXDOMAIN to IsNotFound; return
					// NOERROR with an empty answer section so single-family misses (e.g.
					// AAAA on IPv4-only hosts) do not negative-cache the whole domain.
					continue
				}
				resMsg.Rcode = dns.RcodeServerFailure
				return nil
			}
			if ip == nil {
				continue
			}
			appendDNSAddress(resMsg, q, ip)
		}
	}
	return nil
}

func appendDNSAddress(reply *dns.Msg, q dns.Question, ip net.IP) {
	h := dns.RR_Header{Name: q.Name, Class: q.Qclass, Ttl: uint32(ippool.SyntheticTTL / time.Second)}
	if v4 := ip.To4(); v4 != nil {
		h.Rrtype = dns.TypeA
		reply.Answer = append(reply.Answer, &dns.A{Hdr: h, A: v4})
	} else if ip.To16() != nil {
		h.Rrtype = dns.TypeAAAA
		reply.Answer = append(reply.Answer, &dns.AAAA{Hdr: h, AAAA: ip})
	}
}

func NewDnsServer(resolver *resolve.Resolver, dnsServers []string) DNSServer {
	netIPs := make([]net.IP, 0, len(dnsServers))
	for _, dnsServer := range dnsServers {
		if net.ParseIP(dnsServer) != nil {
			netIPs = append(netIPs, net.ParseIP(dnsServer))
		}
	}
	return DNSServer{resolver: resolver, localDNS: netIPs}
}

func ServeDNS(bindAddr string, dnsServer DNSServer) error {
	life, cancel := context.WithCancel(context.Background())
	defer cancel()
	mux := dnsServer.handler(life)

	socket, err := net.ListenPacket("udp", bindAddr)
	if err != nil {
		return err
	}
	defer socket.Close()
	started := make(chan struct{})
	done := make(chan struct{})
	defer close(done)
	server := &dns.Server{Addr: bindAddr, PacketConn: socket, Handler: mux, NotifyStartedFunc: func() { close(started) }}
	log.Printf("Starting DNS server at %s", server.Addr)

	if !hook_func.RegisterTerminalFunc("CloseDNSListener", func(ctx context.Context) error {
		cancel()
		log.Println("Closing DNS listener...")
		select {
		case <-started:
		case <-done:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
		if err := server.ShutdownContext(ctx); err != nil {
			return fmt.Errorf("close DNS listener failed: %w", err)
		}
		return nil
	}) {
		return nil
	}

	err = server.ActivateAndServe()
	if err != nil {
		return err
	} else {
		log.Println("DNS server closed")
	}
	return nil
}

type VirtualIPSource interface {
	IP() (net.IP, error)
	IPChanges() <-chan struct{}
}

func StartVirtualIPDNS(source VirtualIPSource, handler DNSServer) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	if !hook_func.RegisterTerminalFunc("CloseVirtualIPDNS", func(shutdown context.Context) error {
		cancel()
		select {
		case <-done:
			return nil
		case <-shutdown.Done():
			return shutdown.Err()
		}
	}) {
		cancel()
		return
	}
	go func() { defer close(done); serveVirtualIPDNS(ctx, source, handler, "53") }()
}

func serveVirtualIPDNS(ctx context.Context, source VirtualIPSource, handler DNSServer, port string) {
	changes := source.IPChanges()
	var cancelActive context.CancelFunc
	var active *dns.Server
	var activeAddr string
	var activeDone <-chan error
	stopActive := func() {
		if active == nil {
			return
		}
		cancelActive()
		shutdown, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := active.ShutdownContext(shutdown); err != nil {
			_ = active.PacketConn.Close()
			log.Printf("Virtual-IP DNS shutdown: %v", err)
		}
	}
	defer stopActive()
	for ctx.Err() == nil {
		var retry <-chan time.Time
		ip, err := source.IP()
		if err == nil {
			addr := net.JoinHostPort(ip.String(), port)
			if addr != activeAddr {
				var socket net.PacketConn
				socket, err = net.ListenPacket("udp", addr)
				if err == nil {
					started := make(chan struct{})
					life, cancel := context.WithCancel(ctx)
					next := &dns.Server{PacketConn: socket, Handler: handler.handler(life), NotifyStartedFunc: func() { close(started) }}
					exited := make(chan error, 1)
					go func() { exited <- next.ActivateAndServe() }()
					select {
					case <-started:
						stopActive()
						cancelActive = cancel
						active, activeAddr, activeDone = next, addr, exited
					case err = <-exited:
						cancel()
						_ = socket.Close()
					}
				}
			}
		}
		if err != nil {
			log.Printf("Virtual-IP DNS listener: %v", err)
			retry = time.After(time.Second)
		}
		select {
		case <-ctx.Done():
			return
		case _, open := <-changes:
			if !open {
				changes = nil
			}
		case err := <-activeDone:
			cancelActive()
			log.Printf("Virtual-IP DNS listener %s stopped: %v", activeAddr, err)
			_ = active.PacketConn.Close()
			active, activeAddr, activeDone = nil, "", nil
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Second):
			}
		case <-retry:
		}
	}
}
