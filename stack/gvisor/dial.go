package gvisor

import (
	"context"
	"errors"
	"fmt"
	"net"

	"github.com/mythologyli/zju-connect/client"
	"github.com/mythologyli/zju-connect/resolve"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

func networkAddress(ip net.IP) (tcpip.Address, tcpip.NetworkProtocolNumber) {
	if v4 := ip.To4(); v4 != nil {
		return tcpip.AddrFromSlice(v4), header.IPv4ProtocolNumber
	}
	return tcpip.AddrFromSlice(ip.To16()), header.IPv6ProtocolNumber
}

func (s *Stack) prepareL3(ctx context.Context, ip net.IP, protocol string, port int) error {
	if rule, ok := ctx.Value(resolve.ContextKeyDomainResource).(client.DomainResource); ok && rule.AddrPretend {
		return fmt.Errorf("address masquerading does not support L3 domain traffic: %w", client.ErrResourceNotFound)
	}
	if ip.To4() != nil {
		return nil
	}
	if provider, ok := s.endpoint.client.(interface {
		EnsureIPv6VIP(context.Context, net.IP, string, int) error
	}); ok {
		return provider.EnsureIPv6VIP(ctx, ip, protocol, port)
	}
	return nil
}

func (s *Stack) DialTCP(ctx context.Context, addr *net.TCPAddr) (net.Conn, error) {
	if s.endpoint.client.CanUseTCPTunnel() && !resolve.TCPPrefersL3(ctx) {
		return s.endpoint.client.DialTCP(ctx, addr)
	}

	if err := s.prepareL3(ctx, addr.IP, "tcp", addr.Port); err != nil {
		return nil, err
	}
	target, protocol := networkAddress(addr.IP)
	if reg, ok := s.endpoint.client.(flowRegistry); ok {
		if shouldTrackFlow(ctx) {
			return s.dialTrackedTCP(ctx, reg, tcpip.FullAddress{NIC: NICID, Port: uint16(addr.Port), Addr: target}, protocol)
		}
	}
	return gonet.DialContextTCP(ctx, s.gvisorStack, tcpip.FullAddress{
		NIC:  NICID,
		Port: uint16(addr.Port),
		Addr: target,
	}, protocol)
}

func (s *Stack) DialUDP(ctx context.Context, addr *net.UDPAddr) (net.Conn, error) {
	if err := s.prepareL3(ctx, addr.IP, "udp", addr.Port); err != nil {
		return nil, err
	}
	target, protocol := networkAddress(addr.IP)
	conn, err := gonet.DialUDP(s.gvisorStack, nil, &tcpip.FullAddress{
		NIC:  NICID,
		Port: uint16(addr.Port),
		Addr: target,
	}, protocol)
	if err != nil {
		return nil, err
	}
	if reg, ok := s.endpoint.client.(flowRegistry); ok {
		if shouldTrackFlow(ctx) {
			local := conn.LocalAddr().(*net.UDPAddr)
			release := reg.RegisterL3Flow(ctx, int(udp.ProtocolNumber), local.IP, addr.IP, uint16(local.Port), uint16(addr.Port))
			return &trackedUDP{conn, release}, nil
		}
	}
	return conn, nil
}

func shouldTrackFlow(ctx context.Context) bool {
	_, domain := ctx.Value(resolve.ContextKeyDomainResource).(client.DomainResource)
	return domain
}

type flowRegistry interface {
	RegisterL3Flow(context.Context, int, net.IP, net.IP, uint16, uint16) func()
}

type trackedUDP struct {
	*gonet.UDPConn
	release func()
}

func (c *trackedUDP) Close() error { defer c.release(); return c.UDPConn.Close() }

type trackedTCP struct {
	*gonet.TCPConn
	release func()
}

func (c *trackedTCP) Close() error { defer c.release(); return c.TCPConn.Close() }

// Bind first so the flow policy is registered before Connect emits the SYN.
func (s *Stack) dialTrackedTCP(ctx context.Context, reg flowRegistry, dst tcpip.FullAddress, protocol tcpip.NetworkProtocolNumber) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.ipMu.Lock()
	src := s.ip
	if protocol == header.IPv6ProtocolNumber {
		src = s.ipv6
	}
	s.ipMu.Unlock()
	if src.BitLen() == 0 {
		return nil, net.ErrClosed
	}
	var q waiter.Queue
	ep, e := s.gvisorStack.NewEndpoint(tcp.ProtocolNumber, protocol, &q)
	if e != nil {
		return nil, errors.New(e.String())
	}
	if e = ep.Bind(tcpip.FullAddress{NIC: NICID, Addr: src}); e != nil {
		ep.Close()
		return nil, errors.New(e.String())
	}
	local, e := ep.GetLocalAddress()
	if e != nil {
		ep.Close()
		return nil, errors.New(e.String())
	}
	release := reg.RegisterL3Flow(ctx, int(tcp.ProtocolNumber), src.AsSlice(), dst.Addr.AsSlice(), local.Port, dst.Port)
	entry, ready := waiter.NewChannelEntry(waiter.WritableEvents)
	q.EventRegister(&entry)
	defer q.EventUnregister(&entry)
	e = ep.Connect(dst)
	if _, pending := e.(*tcpip.ErrConnectStarted); pending {
		select {
		case <-ctx.Done():
			ep.Close()
			release()
			return nil, ctx.Err()
		case <-ready:
			e = ep.LastError()
		}
	}
	if e != nil {
		ep.Close()
		release()
		return nil, errors.New(e.String())
	}
	return &trackedTCP{gonet.NewTCPConn(&q, ep), release}, nil
}
