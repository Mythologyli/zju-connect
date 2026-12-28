package tun

import (
	"context"
	"net"

	"github.com/mythologyli/zju-connect/resolve"
)

// Android uses the IPv4 address of the VPN service's preconfigured device.
func (s *Stack) DialTCP(ctx context.Context, addr *net.TCPAddr) (net.Conn, error) {
	if s.endpoint.client.CanUseTCPTunnel() && !resolve.TCPPrefersL3(ctx) {
		return s.endpoint.client.DialTCP(ctx, addr)
	}
	return s.endpoint.tcpDialer.DialContext(ctx, "tcp4", addr.String())
}

func (s *Stack) DialUDP(ctx context.Context, addr *net.UDPAddr) (net.Conn, error) {
	return s.endpoint.udpDialer.DialContext(ctx, "udp4", addr.String())
}
