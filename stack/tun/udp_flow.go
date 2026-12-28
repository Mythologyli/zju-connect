//go:build !android

package tun

import (
	"context"
	"net"
	"syscall"

	"github.com/mythologyli/zju-connect/client"
	"github.com/mythologyli/zju-connect/internal/zctcpip"
	"github.com/mythologyli/zju-connect/resolve"
)

type nativeFlowRegistry interface {
	RegisterL3Flow(context.Context, int, net.IP, net.IP, uint16, uint16) func()
}

type trackedUDPConn struct {
	*net.UDPConn
	release func()
}

func (c *trackedUDPConn) Close() error {
	// Revoke the association before the OS can reuse this port.
	c.release()
	return c.UDPConn.Close()
}

// Only a proxy-owned socket carries a registered domain or IP policy into the
// device path. Packets from other applications have no such registration.
func (s *Stack) dialUDPFromVIP(ctx context.Context, addr *net.UDPAddr, v4, v6 net.IP, control func(string, string, syscall.RawConn) error) (net.Conn, error) {
	rule, domain := ctx.Value(resolve.ContextKeyDomainResource).(client.DomainResource)
	if domain && rule.AddrPretend {
		return nil, client.ErrResourceNotFound
	}
	conn, err := dialFromVIP(ctx, "udp", addr.String(), addr.IP, v4, v6, control)
	if err != nil {
		return nil, err
	}
	reg, ok := s.endpoint.client.(nativeFlowRegistry)
	if !ok {
		return conn, nil
	}
	_, byIP := ctx.Value(resolve.ContextKeyIPResource).(client.IPResource)
	if !domain && !byIP {
		return conn, nil
	}
	udp := conn.(*net.UDPConn)
	src, dst := udp.LocalAddr().(*net.UDPAddr), udp.RemoteAddr().(*net.UDPAddr)
	release := s.trackFlow(reg.RegisterL3Flow(ctx, int(zctcpip.UDP), src.IP, dst.IP, uint16(src.Port), uint16(dst.Port)))
	return &trackedUDPConn{udp, release}, nil
}
