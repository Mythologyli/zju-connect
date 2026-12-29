//go:build !android

package tun

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"strconv"
	"strings"
	"sync"

	tun "github.com/mythologyli/sing-tun"
	"github.com/mythologyli/zju-connect/client"
	"github.com/mythologyli/zju-connect/internal/hook_func"
	"github.com/mythologyli/zju-connect/log"
)

const dnsRouteTable = 1897

type Endpoint struct {
	client client.Client

	ifce       tun.Tun
	ifceName   string
	readLock   sync.Mutex
	writeLock  sync.Mutex
	configMu   sync.RWMutex
	ip         net.IP
	ip6        net.IP
	removeDNS6 func() error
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
	command := exec.Command("ip", "route", "add", target, "dev", s.endpoint.ifceName)
	err := command.Run()
	if err != nil {
		return err
	}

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
	tunName := "ZJU-Connect"
	tunName = tun.CalculateInterfaceName(tunName)

	tunOptions := tun.Options{
		Name:         tunName,
		MTU:          MTU,
		Inet4Address: v4,
		Inet6Address: v6,
	}
	if dnsHijack {
		tunOptions.AutoRoute = true
		tunOptions.TableIndex = dnsRouteTable
	}
	ifce, err := tun.New(tunOptions)
	if err != nil {
		return nil, err
	}
	s.endpoint.ifce = ifce
	s.endpoint.ifceName = tunName
	if !hook_func.RegisterTerminalFunc("Close Tun Device", func(context.Context) error {
		ep := s.endpoint
		ep.configMu.Lock()
		defer ep.configMu.Unlock()
		var err error
		if ep.removeDNS6 != nil {
			err = ep.removeDNS6()
		}
		return errors.Join(err, ifce.Close())
	}) {
		return nil, errors.Join(net.ErrClosed, ifce.Close())
	}
	log.Printf("Interface Name: %s\n", tunName)

	client.RegisterIPUpdateHandler(vpnClient, s.updateIP)
	client.RegisterIPv6UpdateHandler(vpnClient, s.updateIPv6)

	return s, nil
}

func (s *Stack) updateIP(ip net.IP) error {
	newIP := ip.To4()
	if newIP == nil {
		return fmt.Errorf("virtual IP update is not IPv4")
	}
	s.endpoint.configMu.Lock()
	defer s.endpoint.configMu.Unlock()
	oldIP := append(net.IP(nil), s.endpoint.ip...)
	if oldIP.Equal(newIP) {
		return nil
	}
	add := exec.Command("ip", "address", "replace", newIP.String()+"/32", "dev", s.endpoint.ifceName)
	if output, err := add.CombinedOutput(); err != nil {
		return fmt.Errorf("add virtual IP: %w: %s", err, output)
	}
	if oldIP.To4() != nil {
		del := exec.Command("ip", "address", "del", oldIP.String()+"/32", "dev", s.endpoint.ifceName)
		if output, err := del.CombinedOutput(); err != nil {
			_ = exec.Command("ip", "address", "del", newIP.String()+"/32", "dev", s.endpoint.ifceName).Run()
			return fmt.Errorf("remove old virtual IP: %w: %s", err, output)
		}
	}
	s.endpoint.ip = append(net.IP(nil), newIP...)
	return nil
}

func (s *Stack) RemoveRoute(target string) error {
	return exec.Command("ip", "route", "del", target, "dev", s.endpoint.ifceName).Run()
}

func runIP6(args ...string) error {
	if output, err := exec.Command("ip", append([]string{"-6"}, args...)...).CombinedOutput(); err != nil {
		return fmt.Errorf("ip -6 %s: %w: %s", strings.Join(args, " "), err, output)
	}
	return nil
}

// sing-tun installs policy routing only for address families present at
// creation. A later IPv6 VIP needs its own route and a local UDP/53 rule.
// Neither depends on the VIP itself, so keep them across address changes.
func addIPv6DNSRoute(dev string) (func() error, error) {
	table := strconv.Itoa(dnsRouteTable)
	route := func(op string) error {
		return runIP6("route", op, "default", "dev", dev, "table", table)
	}
	rule := func(op string) error {
		return runIP6("rule", op, "priority", "9000", "iif", "lo", "ipproto", "17", "dport", "53", "lookup", table)
	}
	if err := route("add"); err != nil {
		return nil, err
	}
	if err := rule("add"); err != nil {
		return nil, errors.Join(err, route("del"))
	}
	return func() error {
		return errors.Join(rule("del"), route("del"))
	}, nil
}

func (s *Stack) updateIPv6(ip net.IP) error {
	if ip.To16() == nil || ip.To4() != nil {
		return fmt.Errorf("invalid IPv6 virtual address %v", ip)
	}
	ep := s.endpoint
	ep.configMu.Lock()
	defer ep.configMu.Unlock()
	if hook_func.IsTerminal() {
		return net.ErrClosed
	}
	if ip.Equal(ep.ip6) {
		return nil
	}
	address := func(op string, addr net.IP) error {
		return runIP6("address", op, addr.String()+"/128", "dev", ep.ifceName)
	}
	if err := address("replace", ip); err != nil {
		return err
	}
	if ep.ip6 != nil {
		if err := address("del", ep.ip6); err != nil {
			return errors.Join(err, address("del", ip))
		}
	} else if s.dnsHijack {
		remove, err := addIPv6DNSRoute(ep.ifceName)
		if err != nil {
			return errors.Join(err, address("del", ip))
		}
		ep.removeDNS6 = remove
	}
	ep.ip6 = append(net.IP(nil), ip...)
	if ep.ip == nil || ep.ip.To4() == nil {
		ep.ip = append(net.IP(nil), ip...)
	}
	return nil
}
