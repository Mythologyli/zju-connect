//go:build windows || (linux && !android) || (darwin && !ios)

package tun

import (
	"context"
	"errors"
	"net"
	"testing"

	"github.com/mythologyli/zju-connect/client"
	"github.com/mythologyli/zju-connect/internal/zctcpip"
	"github.com/mythologyli/zju-connect/resolve"
)

type nativeUDPRegistry struct {
	client.Client
	record func(context.Context, int, net.IP, net.IP, uint16, uint16) func()
}

func (r *nativeUDPRegistry) RegisterL3Flow(ctx context.Context, p int, src, dst net.IP, sp, dp uint16) func() {
	return r.record(ctx, p, src, dst, sp, dp)
}

func TestTUNForwardUDPAssociation(t *testing.T) {
	for _, tc := range []struct{ network, host string }{{"udp4", "127.0.0.1"}, {"udp6", "::1"}} {
		t.Run(tc.network, func(t *testing.T) {
			ip := net.ParseIP(tc.host)
			listener, err := net.ListenUDP(tc.network, &net.UDPAddr{IP: ip})
			if err != nil {
				if tc.network == "udp6" {
					t.Skip(err)
				}
				t.Fatal(err)
			}
			defer listener.Close()
			dst := listener.LocalAddr().(*net.UDPAddr)
			reg := &nativeUDPRegistry{}
			s := &Stack{endpoint: &Endpoint{client: reg}}
			for _, domain := range []bool{false, true} {
				callCtx := t.Context()
				if domain {
					callCtx = context.WithValue(callCtx, resolve.ContextKeyDomainResource, client.DomainResource{AppID: "app"})
					callCtx = context.WithValue(callCtx, resolve.ContextKeyResolveHost, "echo.example")
				} else {
					callCtx = context.WithValue(callCtx, resolve.ContextKeyIPResource, client.IPResource{AppID: "ip"})
				}
				var registered int
				reg.record = func(got context.Context, proto int, from, to net.IP, sp, dp uint16) func() {
					if proto != int(zctcpip.UDP) || !ip.Equal(from) || !ip.Equal(to) || int(dp) != dst.Port ||
						got.Value(resolve.ContextKeyResolveHost) != callCtx.Value(resolve.ContextKeyResolveHost) {
						t.Fatal("flow binding changed")
					}
					registered = int(sp)
					return func() { registered = 0 }
				}
				conn, err := s.dialUDPFromVIP(callCtx, dst, ip, ip, nil)
				if err != nil {
					t.Fatal(err)
				}
				if registered == 0 || registered != conn.LocalAddr().(*net.UDPAddr).Port {
					conn.Close()
					t.Fatal("wrong source port")
				}
				if err = conn.Close(); err != nil || registered != 0 {
					t.Fatalf("closed socket kept registration: %v", err)
				}
			}
			reg.record = func(context.Context, int, net.IP, net.IP, uint16, uint16) func() {
				t.Fatal("untracked IP flow registered")
				return nil
			}
			conn, err := s.dialUDPFromVIP(t.Context(), dst, ip, ip, nil)
			if err != nil {
				t.Fatal(err)
			}
			conn.Close()
			masked := context.WithValue(t.Context(), resolve.ContextKeyDomainResource, client.DomainResource{AddrPretend: true})
			if _, err = s.dialUDPFromVIP(masked, dst, ip, ip, nil); !errors.Is(err, client.ErrResourceNotFound) {
				t.Fatal("masqueraded UDP allowed", err)
			}
		})
	}
}
