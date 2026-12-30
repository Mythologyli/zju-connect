//go:build !android

package tun

import (
	"context"
	"net"

	"github.com/mythologyli/zju-connect/client"
	"github.com/mythologyli/zju-connect/resolve"
)

func (s *Stack) DialTCP(ctx context.Context, addr *net.TCPAddr) (net.Conn, error) {
	if s.endpoint.client.CanUseTCPTunnel() && !resolve.TCPPrefersL3(ctx) {
		return s.endpoint.client.DialTCP(ctx, addr)
	}
	if rule, ok := ctx.Value(resolve.ContextKeyDomainResource).(client.DomainResource); ok && rule.AddrPretend {
		return nil, client.ErrResourceNotFound
	}
	if err := s.ensureIPv6(ctx, addr.IP, "tcp", addr.Port); err != nil {
		return nil, err
	}
	s.endpoint.configMu.RLock()
	v4, v6 := s.endpoint.ip, s.endpoint.ip6
	s.endpoint.configMu.RUnlock()
	return s.dialTCPFromVIP(ctx, addr, v4, v6)
}

func (s *Stack) DialUDP(ctx context.Context, addr *net.UDPAddr) (net.Conn, error) {
	if err := s.ensureIPv6(ctx, addr.IP, "udp", addr.Port); err != nil {
		return nil, err
	}
	s.endpoint.configMu.RLock()
	v4, v6 := s.endpoint.ip, s.endpoint.ip6
	s.endpoint.configMu.RUnlock()
	return s.dialUDPFromVIP(ctx, addr, v4, v6, s.endpoint.bindInterface)
}
