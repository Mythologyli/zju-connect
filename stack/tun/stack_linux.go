//go:build !android

package tun

import (
	"context"
	"errors"
	"fmt"
	"net"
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
	readLock  sync.Mutex
	writeLock sync.Mutex
	configMu  sync.RWMutex
	ip        net.IP
	ip6       net.IP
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
		tunOptions.TableIndex = 1897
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

func (s *Stack) updateIPv6(ip net.IP) error {
	if ip.To16() == nil || ip.To4() != nil {
		return fmt.Errorf("invalid IPv6 virtual address %v", ip)
	}
	ep := s.endpoint
	ep.configMu.Lock()
	defer ep.configMu.Unlock()
	if ip.Equal(ep.ip6) {
		return nil
	}
	add := exec.Command("ip", "-6", "address", "replace", ip.String()+"/128", "dev", ep.ifceName)
	if output, err := add.CombinedOutput(); err != nil {
		return fmt.Errorf("add IPv6 address: %w: %s", err, output)
	}
	if ep.ip6 != nil {
		if err := exec.Command("ip", "-6", "address", "del", ep.ip6.String()+"/128", "dev", ep.ifceName).Run(); err != nil {
			return errors.Join(err, exec.Command("ip", "-6", "address", "del", ip.String()+"/128", "dev", ep.ifceName).Run())
		}
	}
	ep.ip6 = append(net.IP(nil), ip...)
	if ep.ip == nil || ep.ip.To4() == nil {
		ep.ip = append(net.IP(nil), ip...)
	}
	return nil
}
