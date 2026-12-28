package tun

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"sync"

	"github.com/mythologyli/zju-connect/client"
	"github.com/mythologyli/zju-connect/internal/hook_func"
	"github.com/mythologyli/zju-connect/log"
	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

const guid = "{4F5CDE94-D2A3-4AA5-A4A3-0FE6CB909E83}"
const interfaceName = "ZJU Connect"

type Endpoint struct {
	client client.Client

	dev         tun.Device
	link        winipcfg.LUID
	dnsFamilies map[winipcfg.AddressFamily]bool
	configMu    sync.RWMutex
	readLock    sync.Mutex
	writeLock   sync.Mutex
	ip          net.IP
	ip6         net.IP
}

func (ep *Endpoint) Write(buf []byte) error {
	if len(buf) == 0 {
		return nil
	}
	ep.writeLock.Lock()
	defer ep.writeLock.Unlock()
	bufs := [][]byte{buf}

	_, err := ep.dev.Write(bufs, 0)
	if err != nil {
		return err
	}

	return nil
}

func (ep *Endpoint) Read(buf []byte) (int, error) {
	ep.readLock.Lock()
	defer ep.readLock.Unlock()
	bufs := [][]byte{buf}
	sizes := []int{1}

	_, err := ep.dev.Read(bufs, sizes, 0)
	if err != nil {
		return 0, err
	}

	return sizes[0], nil
}

func (s *Stack) AddRoute(target string) error {
	prefix, err := netip.ParsePrefix(target)
	if err != nil {
		return err
	}

	return s.endpoint.link.AddRoute(prefix.Masked(), routeNextHop(prefix), 1)
}

func NewStack(vpnClient client.Client, dnsHijack, fakeIP bool, ipResources []client.IPResource) (*Stack, error) {
	s := &Stack{}
	s.ipResources = ipResources
	s.fakeIP = fakeIP
	s.dnsHijack = dnsHijack

	guid, err := windows.GUIDFromString(guid)
	if err != nil {
		return nil, err
	}

	dev, err := tun.CreateTUNWithRequestedGUID(interfaceName, &guid, int(MTU))
	if err != nil {
		return nil, err
	}

	s.endpoint = &Endpoint{
		client: vpnClient,
	}

	s.endpoint.dev = dev

	nativeTunDevice := dev.(*tun.NativeTun)

	link := winipcfg.LUID(nativeTunDevice.LUID())

	s.endpoint.link = link
	s.endpoint.ip, err = vpnClient.IP()
	if err != nil {
		dev.Close()
		return nil, err
	}
	v4, v6, err := tunAddresses(s.endpoint.ip, vpnClient)
	if err == nil && len(v4) > 0 {
		err = link.SetIPAddressesForFamily(windows.AF_INET, v4)
	}
	if err == nil && len(v6) > 0 {
		err = link.SetIPAddressesForFamily(windows.AF_INET6, v6)
		s.endpoint.ip6 = net.IP(v6[0].Addr().AsSlice())
	}
	if err != nil {
		dev.Close()
		return nil, fmt.Errorf("configure TUN address: %w", err)
	}

	_, hasIPv6Provider := vpnClient.(client.IPv6AddressProvider)
	// Set MTU to 1400 otherwise error may occur when packets are large
	command := exec.Command("netsh", "interface", "ipv4", "set", "subinterface", interfaceName, fmt.Sprintf("mtu=%d", MTU), "store=persistent")
	err = command.Run()
	if err != nil {
		log.Printf("Run %s failed: %v", command.String(), err)
	}
	if len(v6) > 0 || hasIPv6Provider {
		command6 := exec.Command("netsh", "interface", "ipv6", "set", "subinterface", interfaceName, fmt.Sprintf("mtu=%d", MTU), "store=persistent")
		if err := command6.Run(); err != nil {
			log.Printf("Run %s failed: %v", command6.String(), err)
		}
	}

	// We must add a route to 0.0.0.0/0, otherwise Windows will refuse to send packets to public network via TUN interface
	// Set metric to 9999 to make sure normal traffic not go through TUN interface
	if err := link.AddRoute(netip.MustParsePrefix("0.0.0.0/0"), netip.IPv4Unspecified(), 9999); err != nil {
		log.Printf("Add default TUN route failed: %v", err)
	}
	if len(v6) > 0 || hasIPv6Provider {
		if err := link.AddRoute(netip.MustParsePrefix("::/0"), netip.IPv6Unspecified(), 9999); err != nil {
			log.Printf("Add default IPv6 TUN route failed: %v", err)
		}
	}

	dnsFamily := windows.AF_INET
	dnsAddress, _ := netip.AddrFromSlice(s.endpoint.ip)
	dnsAddress = dnsAddress.Unmap()
	if fakeIP {
		dnsAddress = netip.MustParseAddr("198.18.0.1")
	}
	if dnsAddress.Is6() {
		dnsFamily = windows.AF_INET6
	}
	if dnsHijack {
		s.endpoint.dnsFamilies = make(map[winipcfg.AddressFamily]bool)
		if err := link.SetDNS(winipcfg.AddressFamily(dnsFamily), []netip.Addr{dnsAddress}, nil); err != nil {
			dev.Close()
			return nil, fmt.Errorf("configure TUN DNS: %w", err)
		}
	}
	if dnsHijack {
		s.endpoint.dnsFamilies[winipcfg.AddressFamily(dnsFamily)] = true
	}
	hook_func.RegisterTerminalFunc("Close Tun Device", func(context.Context) error {
		var dnsErr error
		s.endpoint.configMu.Lock()
		defer s.endpoint.configMu.Unlock()
		for family := range s.endpoint.dnsFamilies {
			dnsErr = errors.Join(dnsErr, link.FlushDNS(family))
		}
		return errors.Join(dnsErr, dev.Close())
	})
	client.RegisterIPUpdateHandler(vpnClient, func(ip net.IP) error {
		return s.endpoint.updateIP(ip, dnsHijack && !fakeIP)
	})
	client.RegisterIPv6UpdateHandler(vpnClient, func(ip net.IP) error { return s.endpoint.updateIPv6(ip, dnsHijack && !fakeIP) })
	return s, nil
}

func (ep *Endpoint) updateIP(ip net.IP, moveDNS bool) error {
	next, ok := netip.AddrFromSlice(ip.To4())
	if !ok {
		return fmt.Errorf("virtual IP update is not IPv4")
	}
	return ep.replaceVIP(next, moveDNS)
}

func (ep *Endpoint) replaceVIP(next netip.Addr, moveDNS bool) error {
	ep.configMu.Lock()
	defer ep.configMu.Unlock()
	primary, _ := netip.AddrFromSlice(ep.ip)
	old, _ := netip.AddrFromSlice(ep.ip.To4())
	if next.Is6() {
		old, _ = netip.AddrFromSlice(ep.ip6)
	}
	var dns func(netip.Addr, netip.Addr) error
	if moveDNS {
		dns = ep.moveDNS
	}
	primary, err := migrateVIP(primary.Unmap(), old.Unmap(), next,
		func(a netip.Addr) error { return ep.link.AddIPAddress(netip.PrefixFrom(a, a.BitLen())) },
		func(a netip.Addr) error { return ep.link.DeleteIPAddress(netip.PrefixFrom(a, a.BitLen())) }, dns)
	if err != nil {
		return err
	}
	ep.ip = net.IP(primary.AsSlice())
	if next.Is6() {
		ep.ip6 = net.IP(next.AsSlice())
	}
	return nil
}

func windowsDNSFamily(a netip.Addr) winipcfg.AddressFamily {
	if a.Is6() {
		return windows.AF_INET6
	}
	return windows.AF_INET
}

func (ep *Endpoint) moveDNS(old, next netip.Addr) error {
	family, previous := windowsDNSFamily(next), windowsDNSFamily(old)
	ep.dnsFamilies[family] = true
	// Remember every family possibly changed until cleanup has succeeded.
	reset := func() error {
		err := ep.link.SetDNS(previous, []netip.Addr{old}, nil)
		if family != previous {
			clearErr := ep.link.FlushDNS(family)
			if clearErr == nil {
				delete(ep.dnsFamilies, family)
			}
			err = errors.Join(err, clearErr)
		}
		return err
	}
	if err := ep.link.SetDNS(family, []netip.Addr{next}, nil); err != nil {
		return errors.Join(err, reset())
	}
	if family != previous {
		if err := ep.link.FlushDNS(previous); err != nil {
			return errors.Join(err, reset())
		}
		delete(ep.dnsFamilies, previous)
	}
	return nil
}

func (s *Stack) RemoveRoute(target string) error {
	prefix, err := netip.ParsePrefix(target)
	if err != nil {
		return err
	}
	return s.endpoint.link.DeleteRoute(prefix.Masked(), routeNextHop(prefix))
}

func (ep *Endpoint) updateIPv6(ip net.IP, moveDNS bool) error {
	next, ok := netip.AddrFromSlice(ip)
	if !ok || !next.Is6() || next.Is4In6() {
		return fmt.Errorf("invalid IPv6 virtual address %v", ip)
	}
	return ep.replaceVIP(next, moveDNS)
}
