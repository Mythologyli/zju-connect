package tun

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"sync"

	tun "github.com/mythologyli/sing-tun"
	"github.com/mythologyli/zju-connect/client"
	"github.com/mythologyli/zju-connect/internal/hook_func"
	"github.com/mythologyli/zju-connect/log"
)

type Endpoint struct {
	client client.Client

	ifce      tun.Tun
	ifceName  string
	ifceIndex int
	readLock  sync.Mutex
	writeLock sync.Mutex
	configMu  sync.RWMutex
	ip        net.IP
	ip6       net.IP

	dnsServices []string
}

func (ep *Endpoint) Write(buf []byte) error {
	if len(buf) == 0 {
		return nil
	}
	ep.writeLock.Lock()
	defer ep.writeLock.Unlock()
	_, err := ep.ifce.Write(buf)
	return err
}

func (ep *Endpoint) Read(buf []byte) (int, error) {
	ep.readLock.Lock()
	defer ep.readLock.Unlock()
	return ep.ifce.Read(buf)
}

func (s *Stack) AddRoute(target string) error {
	prefix, err := netip.ParsePrefix(target)
	if err != nil {
		return err
	}
	flag := "-net"
	if prefix.Addr().Is6() {
		flag = "-inet6"
	}
	return exec.Command("route", "-n", "add", flag, target, "-interface", s.endpoint.ifceName).Run()
}

func (s *Stack) AddDnsServer(dnsServer string, targetHost string) error {
	fileName := fmt.Sprintf("/etc/resolver/%s", targetHost)
	file, err := os.Create(fileName)
	if err != nil {
		return err
	}
	defer file.Close()

	file.WriteString(fmt.Sprintf("nameserver %s\n", dnsServer))

	hook_func.RegisterTerminalFunc("DelDnsServer_"+targetHost, func(ctx context.Context) error {
		delCommand := exec.Command("rm", fmt.Sprintf("/etc/resolver/%s", targetHost))
		delErr := delCommand.Run()
		if delErr != nil {
			return delErr
		}
		return nil
	})
	return nil
}

func NewStack(vpnClient client.Client, dnsHijack, fakeIP bool, ipResources []client.IPResource) (*Stack, error) {
	var err error
	s := &Stack{}
	s.ipResources = ipResources
	s.fakeIP = fakeIP
	s.dnsHijack = dnsHijack
	s.endpoint = &Endpoint{
		client: vpnClient,
	}

	s.endpoint.ip, err = vpnClient.IP()
	if err != nil {
		return nil, err
	}
	v4, v6, err := tunAddresses(s.endpoint.ip, vpnClient)
	if err != nil {
		return nil, err
	}
	if len(v6) > 0 {
		s.endpoint.ip6 = net.IP(v6[0].Addr().AsSlice())
	}
	tunName := "utun0"
	tunName = tun.CalculateInterfaceName(tunName)
	tunOptions := tun.Options{
		Name:         tunName,
		MTU:          MTU,
		Inet4Address: v4,
		Inet6Address: v6,
		// Inet4Address and Inet4RouteAddress must be set concurrently if we want to enable AutoRoute
		// otherwise the sing-tun will add weird router
		AutoRoute: false,
	}

	ifce, err := tun.New(tunOptions)
	if err != nil {
		return nil, err
	}
	hook_func.RegisterTerminalFunc("Close Tun Device", func(ctx context.Context) error {
		return ifce.Close()
	})
	s.endpoint.ifce = ifce
	s.endpoint.ifceName = tunName
	netIfce, err := net.InterfaceByName(tunName)
	if err != nil {
		return nil, err
	}

	s.endpoint.ifceIndex = netIfce.Index
	log.Printf("Interface Name: %s, index %d\n", tunName, netIfce.Index)

	if dnsHijack {
		dnsServers, err := hook_func.ListNetworkServices()
		if err != nil {
			return nil, err
		}
		for _, dnsServer := range dnsServers {
			if hook_func.SetDNSServerWithHook(dnsServer, s.endpoint.ip.String()) != nil {
				log.Println("Warning: failed to set DNS server", s.endpoint.ifceName)
			} else {
				s.endpoint.dnsServices = append(s.endpoint.dnsServices, dnsServer)
			}
		}
	}
	client.RegisterIPUpdateHandler(vpnClient, s.updateIP)
	client.RegisterIPv6UpdateHandler(vpnClient, s.updateIPv6)
	return s, nil
}

func (s *Stack) updateIP(ip net.IP) error {
	next, ok := netip.AddrFromSlice(ip.To4())
	if !ok {
		return fmt.Errorf("virtual IP update is not IPv4")
	}
	return s.replaceVIP(next)
}

func (s *Stack) replaceVIP(next netip.Addr) error {
	ep := s.endpoint
	ep.configMu.Lock()
	defer ep.configMu.Unlock()
	primary, _ := netip.AddrFromSlice(ep.ip)
	old, _ := netip.AddrFromSlice(ep.ip.To4())
	if next.Is6() {
		old, _ = netip.AddrFromSlice(ep.ip6)
	}
	add := func(a netip.Addr) error {
		args := []string{ep.ifceName, "inet", a.String(), a.String(), "netmask", "255.255.255.255", "alias"}
		if a.Is6() {
			args = []string{ep.ifceName, "inet6", a.String(), "prefixlen", "128", "alias"}
		}
		out, err := exec.Command("ifconfig", args...).CombinedOutput()
		if err != nil {
			return fmt.Errorf("add TUN address %s: %w: %s", a, err, out)
		}
		return nil
	}
	remove := func(a netip.Addr) error {
		family := "inet"
		if a.Is6() {
			family = "inet6"
		}
		out, err := exec.Command("ifconfig", ep.ifceName, family, a.String(), "-alias").CombinedOutput()
		if err != nil {
			return fmt.Errorf("remove TUN address %s: %w: %s", a, err, out)
		}
		return nil
	}
	var dns func(netip.Addr, netip.Addr) error
	if len(ep.dnsServices) > 0 {
		dns = ep.moveDNS
	}
	primary, err := migrateVIP(primary.Unmap(), old.Unmap(), next, add, remove, dns)
	if err != nil {
		return err
	}
	ep.ip = net.IP(primary.AsSlice())
	if next.Is6() {
		ep.ip6 = net.IP(next.AsSlice())
	}
	return nil
}

func (ep *Endpoint) moveDNS(old, next netip.Addr) error {
	for i, service := range ep.dnsServices {
		if err := hook_func.SetDNSServer(service, next.String()); err != nil {
			for _, changed := range ep.dnsServices[:i+1] {
				err = errors.Join(err, hook_func.SetDNSServer(changed, old.String()))
			}
			return err
		}
	}
	return nil
}

func (s *Stack) RemoveRoute(target string) error {
	prefix, err := netip.ParsePrefix(target)
	if err != nil {
		return err
	}
	flag := "-net"
	if prefix.Addr().Is6() {
		flag = "-inet6"
	}
	return exec.Command("route", "-n", "delete", flag, target, "-interface", s.endpoint.ifceName).Run()
}

func (s *Stack) updateIPv6(ip net.IP) error {
	next, ok := netip.AddrFromSlice(ip)
	if !ok || !next.Is6() || next.Is4In6() {
		return fmt.Errorf("invalid IPv6 virtual address %v", ip)
	}
	return s.replaceVIP(next)
}
