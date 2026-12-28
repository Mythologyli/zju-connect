package gvisor

import (
	"errors"
	"io"
	"net"
	"os"
	"sync"

	clientpkg "github.com/mythologyli/zju-connect/client"
	"github.com/mythologyli/zju-connect/client/easyconnect"
	"github.com/mythologyli/zju-connect/internal/hook_func"
	"github.com/mythologyli/zju-connect/internal/ippool"
	"github.com/mythologyli/zju-connect/internal/zcdns"
	"github.com/mythologyli/zju-connect/log"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

type Stack struct {
	gvisorStack *stack.Stack
	resolve     zcdns.LocalServer
	ipPool      *ippool.IPPool[[]clientpkg.DomainResource]

	endpoint *Endpoint
	ipMu     sync.Mutex
	ip       tcpip.Address
	ipv6     tcpip.Address
}

const NICID tcpip.NICID = 1
const MTU uint32 = 1400
const maxInboundPacketSize = 65535 + 40

type Endpoint struct {
	client clientpkg.Client

	linkMu sync.RWMutex
	l3Conn io.ReadWriteCloser

	dispatcher stack.NetworkDispatcher
}

func (ep *Endpoint) ParseHeader(*stack.PacketBuffer) bool {
	return true
}

func (ep *Endpoint) MTU() uint32 {
	return MTU
}

func (ep *Endpoint) SetMTU(mtu uint32) {
	log.Printf("don't support change MTU from %d to %d", MTU, mtu)
}

func (ep *Endpoint) MaxHeaderLength() uint16 {
	return 0
}

func (ep *Endpoint) LinkAddress() tcpip.LinkAddress {
	return ""
}

func (ep *Endpoint) SetLinkAddress(addr tcpip.LinkAddress) {}

func (ep *Endpoint) Capabilities() stack.LinkEndpointCapabilities {
	return stack.CapabilityNone
}

func (ep *Endpoint) Attach(dispatcher stack.NetworkDispatcher) {
	ep.linkMu.Lock()
	defer ep.linkMu.Unlock()
	ep.dispatcher = dispatcher
}

func (ep *Endpoint) IsAttached() bool {
	ep.linkMu.RLock()
	defer ep.linkMu.RUnlock()
	return ep.dispatcher != nil
}

func (ep *Endpoint) Wait() {}

func (ep *Endpoint) ARPHardwareType() header.ARPHardwareType {
	return header.ARPHardwareNone
}

func (ep *Endpoint) AddHeader(*stack.PacketBuffer) {}

func (ep *Endpoint) Close() {}

func (ep *Endpoint) SetOnCloseAction(func()) {}

// WritePackets is called when get packets from gVisor stack. Then it sends them to VPN server
func (ep *Endpoint) WritePackets(list stack.PacketBufferList) (int, tcpip.Error) {
	ep.linkMu.RLock()
	conn := ep.l3Conn
	ep.linkMu.RUnlock()
	if conn == nil && list.Len() != 0 {
		return 0, &tcpip.ErrAborted{}
	}
	for i, packetBuffer := range list.AsSlice() {
		buf := joinPacketSlices(packetBuffer.AsSlices())

		if q, ok := conn.(interface{ EnqueuePacket([]byte) (int, error) }); ok {
			_, err := q.EnqueuePacket(buf)
			if err == nil || errors.Is(err, clientpkg.ErrResourceNotFound) {
				continue
			}
			if errors.Is(err, io.ErrShortWrite) {
				return i, &tcpip.ErrNoBufferSpace{}
			}
			log.DebugPrintf("Failed to queue L3 packet: %v", err)
			return i, &tcpip.ErrAborted{}
		}
		n, err := conn.Write(buf)
		if err != nil {
			if errors.Is(err, clientpkg.ErrResourceNotFound) {
				log.Printf("%v", err)
				continue
			}

			// Server-initiated SHUTDOWN: known terminal state from
			// sangfor (cmd 0x08). No point retrying; run the registered
			// cleanup hooks (DNS revert, tun device close, etc.) and
			// exit so systemd / a wrapper can do a fresh login. This
			// is strictly better than panicking with a gvisor stack
			// trace, which obscures the actual cause.
			if errors.Is(err, easyconnect.ErrSangforShutdown) {
				log.Printf("WritePackets: server SHUTDOWN; running cleanup hooks and exiting for clean restart")
				if !hook_func.IsTerminal() {
					if err := hook_func.Shutdown(nil); err != nil {
						log.Printf("Shutdown: %v", err)
					}
				}
				os.Exit(2)
			}

			if hook_func.IsTerminal() {
				return list.Len(), nil
			} else {
				panic(err)
			}
		}
		log.DebugPrintf("Send: wrote %d bytes", n)
		log.DebugDumpHex(buf[:n])
	}

	return list.Len(), nil
}

func joinPacketSlices(slices [][]byte) []byte {
	total := 0
	for _, slice := range slices {
		total += len(slice)
	}
	buf := make([]byte, total)
	offset := 0
	for _, slice := range slices {
		offset += copy(buf[offset:], slice)
	}
	return buf
}

func NewStack(client clientpkg.Client) (*Stack, error) {
	s := &Stack{}

	protocols := []stack.NetworkProtocolFactory{ipv4.NewProtocol}
	v6Provider, dualStack := client.(clientpkg.IPv6AddressProvider)
	if dualStack {
		protocols = append(protocols, ipv6.NewProtocol)
	}
	s.gvisorStack = stack.New(stack.Options{
		NetworkProtocols:   protocols,
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
		HandleLocal:        true,
	})

	s.endpoint = &Endpoint{
		client: client,
	}

	tcpipErr := s.gvisorStack.CreateNIC(NICID, s.endpoint)
	if tcpipErr != nil {
		return nil, errors.New(tcpipErr.String())
	}

	ip, err := client.IP()
	if err != nil {
		return nil, err
	}

	if v4 := ip.To4(); v4 != nil {
		if err := s.updateIP(v4); err != nil {
			return nil, err
		}
	}
	clientpkg.RegisterIPUpdateHandler(client, s.updateIP)
	if dualStack {
		s.gvisorStack.AddRoute(tcpip.Route{Destination: header.IPv6EmptySubnet, NIC: NICID})
		if v6 := v6Provider.IPv6(); v6 != nil {
			if err := s.updateIPv6(v6); err != nil {
				return nil, err
			}
		}
		clientpkg.RegisterIPv6UpdateHandler(client, s.updateIPv6)
	}
	sOpt := tcpip.TCPSACKEnabled(true)
	s.gvisorStack.SetTransportProtocolOption(tcp.ProtocolNumber, &sOpt)
	cOpt := tcpip.CongestionControlOption("cubic")
	s.gvisorStack.SetTransportProtocolOption(tcp.ProtocolNumber, &cOpt)
	s.gvisorStack.AddRoute(tcpip.Route{Destination: header.IPv4EmptySubnet, NIC: NICID})

	return s, nil
}

func (s *Stack) updateIP(ip net.IP) error {
	ip = ip.To4()
	if ip == nil {
		return errors.New("virtual IP update is not IPv4")
	}
	newAddr := tcpip.AddrFromSlice(ip)
	s.ipMu.Lock()
	defer s.ipMu.Unlock()
	if newAddr == s.ip {
		return nil
	}
	protoAddr := tcpip.ProtocolAddress{
		AddressWithPrefix: tcpip.AddressWithPrefix{Address: newAddr, PrefixLen: 32},
		Protocol:          ipv4.ProtocolNumber,
	}
	if err := s.gvisorStack.AddProtocolAddress(NICID, protoAddr, stack.AddressProperties{}); err != nil {
		return errors.New(err.String())
	}
	if s.ip.BitLen() != 0 {
		if err := s.gvisorStack.RemoveAddress(NICID, s.ip); err != nil {
			_ = s.gvisorStack.RemoveAddress(NICID, newAddr)
			return errors.New(err.String())
		}
	}
	s.ip = newAddr
	return nil
}

func (s *Stack) updateIPv6(ip net.IP) error {
	if ip.To4() != nil || ip.To16() == nil {
		return errors.New("invalid IPv6 VIP")
	}
	addr := tcpip.AddrFromSlice(ip.To16())
	s.ipMu.Lock()
	defer s.ipMu.Unlock()
	if addr == s.ipv6 {
		return nil
	}
	p := tcpip.ProtocolAddress{Protocol: ipv6.ProtocolNumber, AddressWithPrefix: tcpip.AddressWithPrefix{Address: addr, PrefixLen: 128}}
	if err := s.gvisorStack.AddProtocolAddress(NICID, p, stack.AddressProperties{}); err != nil {
		return errors.New(err.String())
	}
	if s.ipv6.BitLen() != 0 {
		if err := s.gvisorStack.RemoveAddress(NICID, s.ipv6); err != nil {
			_ = s.gvisorStack.RemoveAddress(NICID, addr)
			return errors.New(err.String())
		}
	}
	s.ipv6 = addr
	return nil
}

func (s *Stack) SetupResolve(r zcdns.LocalServer) {
	s.resolve = r
}

func (s *Stack) SetupIPPool(ipPool *ippool.IPPool[[]clientpkg.DomainResource]) {
	s.ipPool = ipPool
}

// Start publishes the L3 link synchronously, before proxy listeners can
// accept their first datagram. Only the receive loop runs in the background.
func (s *Stack) Start() error {
	conn, err := s.attachLink()
	if err != nil {
		return err
	}
	go s.readLoop(conn)
	return nil
}

func (s *Stack) Run() {
	conn, err := s.attachLink()
	if err != nil {
		log.Printf("Failed to start L3 link: %v", err)
		return
	}
	s.readLoop(conn)
}

func (s *Stack) attachLink() (io.ReadWriteCloser, error) {
	conn, err := s.endpoint.client.NewL3Conn()
	if err != nil {
		return nil, err
	}
	s.endpoint.linkMu.Lock()
	if s.endpoint.l3Conn != nil {
		s.endpoint.linkMu.Unlock()
		_ = conn.Close()
		return nil, errors.New("L3 link already attached")
	}
	s.endpoint.l3Conn = conn
	s.endpoint.linkMu.Unlock()
	return conn, nil
}

func (s *Stack) readLoop(conn io.ReadWriteCloser) {
	defer func() {
		s.endpoint.linkMu.Lock()
		s.endpoint.l3Conn = nil
		s.endpoint.linkMu.Unlock()
		_ = conn.Close()
	}()
	// Read from VPN server and send to gVisor stack
	buf := make([]byte, maxInboundPacketSize)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			if hook_func.IsTerminal() || errors.Is(err, net.ErrClosed) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrClosedPipe) {
				return
			} else {
				panic(err)
			}
		}
		log.DebugPrintf("Recv: read %d bytes", n)
		log.DebugDumpHex(buf[:n])

		s.deliverInbound(buf[:n])
	}
}

func (s *Stack) deliverInbound(buf []byte) {
	if len(buf) == 0 {
		return
	}
	protocol := header.IPv4ProtocolNumber
	switch buf[0] >> 4 {
	case 4:
	case 6:
		protocol = header.IPv6ProtocolNumber
	default:
		return
	}
	packetBuffer := makeInboundPacketBuffer(buf, len(buf))
	s.endpoint.linkMu.RLock()
	dispatcher := s.endpoint.dispatcher
	s.endpoint.linkMu.RUnlock()
	if dispatcher != nil {
		dispatcher.DeliverNetworkPacket(protocol, packetBuffer)
	}
	packetBuffer.DecRef()
}

func makeInboundPacketBuffer(buf []byte, n int) *stack.PacketBuffer {
	return stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData(buf[:n]),
	})
}
