package tun

import (
	"context"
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

// nextHop is the gateway of network routes, see AddRoute. 192.0.2.0/24 is reserved for documentation (RFC 5737),
// so no real host has this address.
const nextHop = "192.0.2.1"

type Endpoint struct {
	client client.Client

	dev       tun.Device
	readLock  sync.Mutex
	writeLock sync.Mutex
	ip        net.IP

	nextHopOnce sync.Once
	nextHopErr  error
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
	ipaddr, ipv4Net, err := net.ParseCIDR(target)
	if err != nil {
		return err
	}

	ip := ipaddr.To4()
	if ip == nil {
		return fmt.Errorf("not a valid IPv4 address")
	}

	gateway := s.gateway(ipv4Net)

	command := exec.Command("route", "add", ip.String(), "mask", net.IP(ipv4Net.Mask).String(), gateway, "metric", "1")
	err = command.Run()
	if err != nil {
		return err
	}

	return nil
}

// gateway returns the address a route to ipv4Net goes through. Through the adapter's own address, a network route
// makes its prefix a directly attached network, whose last address Windows takes for the broadcast address and
// refuses to connect to. Such routes go through nextHop instead, a neighbor on the adapter. A host route has no
// last address to lose and stays on the adapter.
func (s *Stack) gateway(ipv4Net *net.IPNet) string {
	if ones, _ := ipv4Net.Mask.Size(); ones < 32 && s.routeNextHop() == nil {
		return nextHop
	}
	return s.endpoint.ip.String()
}

// addNextHopRoute routes nextHop through the adapter. Tests replace it, as they must not touch the route table.
var addNextHopRoute = func(adapterIP string) error {
	command := exec.Command("route", "add", nextHop, "mask", "255.255.255.255", adapterIP, "metric", "1")
	return command.Run()
}

// routeNextHop routes nextHop through the adapter, once per stack. It has to be in place before the first network
// route points at nextHop: Windows sends a route whose gateway nothing reaches yet out of whichever interface
// does reach that address, which is the physical one by default.
func (s *Stack) routeNextHop() error {
	s.endpoint.nextHopOnce.Do(func() {
		s.endpoint.nextHopErr = addNextHopRoute(s.endpoint.ip.String())
		if s.endpoint.nextHopErr != nil {
			log.Printf("Route to %s failed: %v", nextHop, s.endpoint.nextHopErr)
		}
	})
	return s.endpoint.nextHopErr
}

func NewStack(client client.Client, dnsHijack, fakeIP bool, ipResources []client.IPResource) (*Stack, error) {
	s := &Stack{}
	s.ipResources = ipResources
	s.fakeIP = fakeIP

	guid, err := windows.GUIDFromString(guid)
	if err != nil {
		return nil, err
	}

	dev, err := tun.CreateTUNWithRequestedGUID(interfaceName, &guid, int(MTU))
	if err != nil {
		return nil, err
	}

	s.endpoint = &Endpoint{
		client: client,
	}

	s.endpoint.dev = dev

	nativeTunDevice := dev.(*tun.NativeTun)

	link := winipcfg.LUID(nativeTunDevice.LUID())

	s.endpoint.ip, err = client.IP()
	if err != nil {
		return nil, err
	}

	prefix, err := netip.ParsePrefix(s.endpoint.ip.String() + "/32")
	if err != nil {
		log.Printf("Parse prefix failed: %v", err) // Fail to set TUN IP is not a fatal problem, so we don't return an error
	}

	err = link.SetIPAddresses([]netip.Prefix{prefix})
	if err != nil {
		log.Printf("Set IP address failed: %v", err)
	}

	// Set MTU to 1400 otherwise error may occur when packets are large
	command := exec.Command("netsh", "interface", "ipv4", "set", "subinterface", interfaceName, fmt.Sprintf("mtu=%d", MTU), "store=persistent")
	err = command.Run()
	if err != nil {
		log.Printf("Run %s failed: %v", command.String(), err)
	}

	// We must add a route to 0.0.0.0/0, otherwise Windows will refuse to send packets to public network via TUN interface
	// Set metric to 9999 to make sure normal traffic not go through TUN interface
	command = exec.Command("route", "add", "0.0.0.0", "mask", "0.0.0.0", s.endpoint.ip.String(), "metric", "9999")
	err = command.Run()
	if err != nil {
		log.Printf("Run %s failed: %v", command.String(), err)
	}

	command = exec.Command("netsh", "interface", "ipv4", "delete", "dnsservers", "ZJU Connect", "all")
	err = command.Run()
	if err != nil {
		log.Printf("Run %s failed: %v", command.String(), err)
	}
	if dnsHijack {
		dnsServerIP := s.endpoint.ip.String()
		if fakeIP {
			dnsServerIP = "198.18.0.1"
		}
		command = exec.Command("netsh", "interface", "ipv4", "add", "dnsservers", "ZJU Connect", dnsServerIP)
		err = command.Run()
		if err != nil {
			log.Printf("Run %s failed: %v", command.String(), err)
		}
	}

	hook_func.RegisterTerminalFunc("Close Tun Device", func(ctx context.Context) error {
		dev.Close()
		closeCommand := exec.Command("netsh", "interface", "ipv4", "delete", "dnsservers", "ZJU Connect", "all")
		return closeCommand.Run()
	})
	return s, nil
}
