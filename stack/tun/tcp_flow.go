//go:build !android

package tun

import (
	"context"
	"net"
	"sync"

	"github.com/mythologyli/zju-connect/client"
	"github.com/mythologyli/zju-connect/internal/zctcpip"
	"github.com/mythologyli/zju-connect/resolve"
)

func (s *Stack) trackFlow(release func()) func() {
	s.nativeFlows.Add(1)
	return sync.OnceFunc(func() {
		release()
		s.nativeFlows.Add(-1)
	})
}

type trackedTCPConn struct {
	*net.TCPConn
	release func()
}

func (c *trackedTCPConn) Close() error {
	c.release()
	return c.TCPConn.Close()
}

func (s *Stack) dialTCPFromVIP(ctx context.Context, dst *net.TCPAddr, v4, v6 net.IP) (net.Conn, error) {
	reg, ok := s.endpoint.client.(nativeFlowRegistry)
	if !ok {
		return dialFromVIP(ctx, "tcp", dst.String(), dst.IP, v4, v6, s.endpoint.bindInterface)
	}
	_, domain := ctx.Value(resolve.ContextKeyDomainResource).(client.DomainResource)
	_, byIP := ctx.Value(resolve.ContextKeyIPResource).(client.IPResource)
	if !domain && !byIP {
		return dialFromVIP(ctx, "tcp", dst.String(), dst.IP, v4, v6, s.endpoint.bindInterface)
	}
	src, family, err := sourceVIP(dst.IP, v4, v6)
	if err != nil {
		return nil, err
	}
	// The source port must belong to this exact socket before the first
	// SYN leaves the host. Reserving a port on a temporary listener races
	// other local sockets and may attach their traffic to the wrong flow.
	var release func()
	conn, err := s.endpoint.connectBoundTCP(ctx, "tcp"+family, src, dst, func(port uint16) {
		if release != nil {
			release() // net.Dialer may retry on a fresh socket.
		}
		release = s.trackFlow(reg.RegisterL3Flow(ctx, int(zctcpip.TCP), src, dst.IP, port, uint16(dst.Port)))
	})
	if err != nil {
		if release != nil {
			release()
		}
		return nil, err
	}
	return &trackedTCPConn{conn, release}, nil
}
