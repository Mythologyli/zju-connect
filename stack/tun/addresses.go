//go:build !android

package tun

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"syscall"

	"github.com/mythologyli/zju-connect/client"
)

func tunAddresses(primary net.IP, vpn client.Client) ([]netip.Prefix, []netip.Prefix, error) {
	addr, ok := netip.AddrFromSlice(primary)
	if !ok {
		return nil, nil, fmt.Errorf("invalid primary TUN address %v", primary)
	}
	addr = addr.Unmap()
	var v4, v6 []netip.Prefix
	if addr.Is4() {
		v4 = []netip.Prefix{netip.PrefixFrom(addr, 32)}
	} else {
		v6 = []netip.Prefix{netip.PrefixFrom(addr, 128)}
	}
	if provider, ok := vpn.(client.IPv6AddressProvider); ok {
		if ip6, ok := netip.AddrFromSlice(provider.IPv6()); ok && ip6.Is6() && !ip6.Is4In6() {
			v6 = []netip.Prefix{netip.PrefixFrom(ip6, 128)}
		}
	}
	return v4, v6, nil
}

func routeNextHop(prefix netip.Prefix) netip.Addr {
	if prefix.Addr().Is6() {
		return netip.IPv6Unspecified()
	}
	return netip.IPv4Unspecified()
}

func sourceVIP(dst, v4, v6 net.IP) (net.IP, string, error) {
	if dst.To16() == nil {
		return nil, "", fmt.Errorf("invalid tunnel destination %v", dst)
	}
	source := v4.To4()
	family := "4"
	if dst.To4() == nil {
		source = v6
		family = "6"
	}
	if source == nil || source.IsUnspecified() || source.To16() == nil || (family == "6" && source.To4() != nil) {
		return nil, "", fmt.Errorf("no IPv%s virtual address for %s", family, dst)
	}
	return source, family, nil
}

func dialFromVIP(ctx context.Context, network, address string, dst, v4, v6 net.IP, control func(string, string, syscall.RawConn) error) (net.Conn, error) {
	source, family, err := sourceVIP(dst, v4, v6)
	if err != nil {
		return nil, err
	}
	d := net.Dialer{Control: control}
	if network == "tcp" {
		d.LocalAddr = &net.TCPAddr{IP: source}
	} else {
		d.LocalAddr = &net.UDPAddr{IP: source}
	}
	return d.DialContext(ctx, network+family, address)
}

func (s *Stack) ensureIPv6(ctx context.Context, ip net.IP, protocol string, port int) error {
	if ip.To4() == nil {
		if provider, ok := s.endpoint.client.(interface {
			EnsureIPv6VIP(context.Context, net.IP, string, int) error
		}); ok {
			return provider.EnsureIPv6VIP(ctx, ip, protocol, port)
		}
	}
	return nil
}
