//go:build !android

package tun

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"

	"github.com/miekg/dns"
	tun "github.com/mythologyli/sing-tun"
	"github.com/mythologyli/zju-connect/client"
	"github.com/mythologyli/zju-connect/internal/hook_func"
	"github.com/mythologyli/zju-connect/internal/ippool"
	"github.com/mythologyli/zju-connect/internal/ipresource"
	"github.com/mythologyli/zju-connect/internal/zcdns"
	"github.com/mythologyli/zju-connect/internal/zctcpip"
	"github.com/mythologyli/zju-connect/log"
	"github.com/mythologyli/zju-connect/resolve"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	gvisorstack "gvisor.dev/gvisor/pkg/tcpip/stack"
)

const MTU uint32 = 1400
const maxInboundPacketSize = 65535 + 40

type Stack struct {
	endpoint            *Endpoint
	tcpListenerEndpoint *TCPListenerEndpoint
	tcpListenerStack    *gvisorstack.Stack
	l3Conn              io.ReadWriteCloser
	resolve             zcdns.LocalServer
	ipResources         []client.IPResource
	policyMu            sync.RWMutex
	resourceIndexOnce   sync.Once
	resourceIndex       *ipresource.Index
	resourceCache       *resourceDecisionCache
	ipPool              *ippool.IPPool[[]client.DomainResource]
	fakeIP              bool
	dnsHijack           bool
	nativeFlows         atomic.Int64
}

func (s *Stack) SetupResolve(r zcdns.LocalServer) {
	s.resolve = r
}

func (s *Stack) SetupIPPool(ipPool *ippool.IPPool[[]client.DomainResource]) {
	s.ipPool = ipPool
}

func (s *Stack) Run() {
	if s.endpoint.client.CanUseTCPTunnel() {
		err := s.CreateTCPListener()
		if err != nil {
			panic(err)
		}
		s.StartTCPListener()
	}

	var connErr error
	s.l3Conn, connErr = s.endpoint.client.NewL3Conn()
	if connErr != nil {
		panic(connErr)
	}
	defer s.l3Conn.Close()

	// Read from VPN server and send to TUN stack
	go func() {
		buf := make([]byte, maxInboundPacketSize+tun.PacketOffset)
		for {
			n, err := s.l3Conn.Read(buf)
			if err != nil {
				if hook_func.IsTerminal() || errors.Is(err, net.ErrClosed) || errors.Is(err, io.EOF) {
					return
				}
				panic(err)
			}
			log.DebugPrintf("Recv: read %d bytes", n)
			log.DebugDumpHex(buf[:n])

			err = s.endpoint.Write(buf[:n])
			if err != nil {
				if hook_func.IsTerminal() {
					return
				} else {
					log.Printf("Error occurred while writing to TUN stack: %v", err)
					panic(err)
				}
			}
		}
	}()

	// Read from TUN stack and send to VPN server
	buf := make([]byte, MTU+tun.PacketOffset)
	for {
		n, err := s.endpoint.Read(buf)
		if err != nil {
			if hook_func.IsTerminal() {
				return
			} else {
				log.Printf("Error occurred while reading from TUN stack: %v", err)
				panic(err)
			}
		}

		if n < zctcpip.IPv4PacketMinLength {
			continue
		}

		// whether this should be a blocking operation?
		packet := buf[tun.PacketOffset:n]
		switch ipVersion := packet[0] >> 4; ipVersion {
		case zctcpip.IPv4Version:
			err = s.processIPV4(packet)
		case 6:
			err = s.processIPv6(packet)
		default:
			err = fmt.Errorf("unsupport IP version %d", ipVersion)
		}
		if err != nil {
			log.DebugPrintf("Error occurred while processing IP packet: %v", err)
			continue
		}

	}
}

func (s *Stack) processIPv6(packet []byte) error {
	if len(packet) >= 40 && packet[6] == 44 {
		if q, ok := s.l3Conn.(interface{ ReassembleIPv6Packet([]byte) []byte }); ok {
			packet = q.ReassembleIPv6Packet(packet)
			if packet == nil {
				return nil
			}
		}
	}
	if len(packet) < 40 || 40+int(binary.BigEndian.Uint16(packet[4:6])) != len(packet) {
		return fmt.Errorf("invalid IPv6 length")
	}
	destination := net.IP(packet[24:40])
	if !destination.IsGlobalUnicast() {
		return nil
	}
	s.policyMu.RLock()
	defer s.policyMu.RUnlock()
	if packet[6] == 44 {
		// Other transports may handle fragments internally.
		if _, ok := s.endpoint.client.(client.IPv6AddressProvider); !ok {
			return client.ErrResourceNotFound
		}
		_, err := s.writeOutboundPacket(packet)
		return err
	}
	var protocol string
	switch packet[6] {
	case 6:
		protocol = "tcp"
	case 17:
		protocol = "udp"
	case 58:
		protocol = "icmp"
	default:
		return client.ErrResourceNotFound
	}
	if (protocol == "tcp" && len(packet) < 60) || (protocol == "udp" && len(packet) < 48) || (protocol == "icmp" && len(packet) < 44) {
		return io.ErrUnexpectedEOF
	}
	port := -1
	if protocol == "tcp" || protocol == "udp" {
		port = int(binary.BigEndian.Uint16(packet[42:44]))
		if protocol == "udp" && port == 53 && s.dnsHijack && s.resolve.CheckDnsHijack(destination) {
			udp := zctcpip.UDPPacket(packet[40:])
			if !udp.Valid() {
				return fmt.Errorf("invalid IPv6 UDP length")
			}
			go s.answerIPv6DNS(append([]byte(nil), packet...))
			return nil
		}
	}
	if handled, err := s.enqueueRegistered(packet); handled {
		return err
	}
	domain, rules, _, ambiguous := s.ipPool.LookupDomain(destination)
	if client.DomainResourceExcluded(rules, protocol, port) {
		return client.ErrResourceNotFound
	}
	rule, domainMatched := client.MatchDomainResource(rules, protocol, port)
	ipMatched := s.matchesIPPolicy(destination, protocol, port, ambiguous)
	if !domainMatched && !ipMatched {
		return client.ErrResourceNotFound
	}
	if protocol == "tcp" && port >= 0 && s.endpoint.client.CanUseTCPTunnel() {
		_, domainTCP := client.MatchDomainResourceWhere(rules, protocol, port, func(r client.DomainResource) bool { return !r.EnableTCPPrefL3 })
		if domainTCP || (!domainMatched && ipMatched && s.matchesStaticTCPTunnel(destination, port, ambiguous)) {
			pkt := gvisorstack.NewPacketBuffer(gvisorstack.PacketBufferOptions{Payload: buffer.MakeWithData(packet)})
			defer pkt.DecRef()
			s.tcpListenerEndpoint.dispatcher.DeliverNetworkPacket(ipv6.ProtocolNumber, pkt)
			return nil
		}
	}

	if domainMatched && rule.AppID != "" {
		if q, ok := s.l3Conn.(interface {
			EnqueueDomainPacket([]byte, client.DomainResource) (int, error)
		}); ok {
			rule.ResolvedHost = domain
			_, err := q.EnqueueDomainPacket(packet, rule)
			return err
		}
	}
	if _, ok := s.endpoint.client.(client.IPv6AddressProvider); !ok {
		return client.ErrResourceNotFound
	}
	_, err := s.writeOutboundPacket(packet)
	return err
}

func (s *Stack) processIPV4(packet zctcpip.IPv4Packet) error {
	if len(packet) < 20 || int(packet.HeaderLen()) < 20 || packet.HeaderLen() > packet.TotalLen() || int(packet.TotalLen()) > len(packet) {
		return fmt.Errorf("invalid IPv4 packet length")
	}
	if binary.BigEndian.Uint16(packet[6:8])&0x3fff != 0 {
		if q, ok := s.l3Conn.(interface{ ReassembleIPv4Packet([]byte) []byte }); ok {
			packet = q.ReassembleIPv4Packet(packet[:packet.TotalLen()])
			if packet == nil {
				return nil
			}
		}
	}
	switch packet.Protocol() {
	case zctcpip.TCP:
		if packet.DataLen() < 20 {
			return io.ErrUnexpectedEOF
		}
	case zctcpip.UDP:
		if packet.DataLen() < 8 {
			return io.ErrUnexpectedEOF
		}
	case zctcpip.ICMP:
		if packet.DataLen() < 4 {
			return io.ErrUnexpectedEOF
		}
	}
	s.policyMu.RLock()
	defer s.policyMu.RUnlock()
	protocol := ""
	port := -1
	switch packet.Protocol() {
	case zctcpip.TCP:
		protocol = "tcp"
		port = int(zctcpip.TCPPacket(packet.Payload()).DestinationPort())
	case zctcpip.UDP:
		udpPacket := zctcpip.UDPPacket(packet.Payload())
		if s.shouldHijackUDPDns(packet, udpPacket) {
			if !udpPacket.Valid() {
				return fmt.Errorf("invalid IPv4 UDP length")
			}
			newPacket := make(zctcpip.IPv4Packet, len(packet))
			copy(newPacket, packet)
			newUdpPacket := zctcpip.UDPPacket(newPacket.Payload())
			// need to be non-blocking
			go s.doHijackUDPDns(newPacket, newUdpPacket)
			return nil
		}

		protocol = "udp"
		port = int(zctcpip.UDPPacket(packet.Payload()).DestinationPort())
	case zctcpip.ICMP:
		protocol = "icmp"
	default:
		return fmt.Errorf("protocol %d not supported, skip", packet.Protocol())
	}

	if handled, err := s.enqueueRegistered(packet); handled {
		return err
	}
	domain, resources, ok, ambiguous := s.ipPool.LookupDomain(packet.DestinationIP())
	if ok {
		log.DebugPrintf("IP to domain %s", domain)
		if client.DomainResourceExcluded(resources, protocol, port) {
			return client.ErrResourceNotFound
		}

		if rule, matched := client.MatchDomainResource(resources, protocol, port); matched {
			if protocol == "tcp" {
				if _, ok := client.MatchDomainResourceWhere(resources, protocol, port, func(r client.DomainResource) bool { return !r.EnableTCPPrefL3 }); ok {
					return s.processIPV4TCP(packet, packet.Payload(), true)
				}
			}
			if packet.DestinationIP().IsGlobalUnicast() && rule.AppID != "" {
				if queue, ok := s.l3Conn.(interface {
					EnqueueDomainPacket([]byte, client.DomainResource) (int, error)
				}); ok {
					rule.ResolvedHost = domain
					_, err := queue.EnqueueDomainPacket(packet, rule)
					return err
				}
			}
			switch protocol {
			case "tcp":
				return s.processIPV4TCP(packet, packet.Payload(), false)
			case "udp":
				return s.processIPV4UDP(packet, packet.Payload())
			case "icmp":
				return s.processIPV4ICMP(packet, packet.Payload())
			}
		}
	}

	if s.matchesIPPolicy(packet.DestinationIP(), protocol, port, ambiguous) {
		if protocol == "icmp" {
			return s.processIPV4ICMP(packet, packet.Payload())
		}
		if protocol == "tcp" {
			return s.processIPV4TCP(packet, packet.Payload(), s.matchesStaticTCPTunnel(packet.DestinationIP(), port, ambiguous))
		} else {
			return s.processIPV4UDP(packet, packet.Payload())
		}
	}

	if ambiguous {
		return client.ErrResourceNotFound
	}
	if port != -1 {
		return fmt.Errorf("no VPN resources found for %s:%d, [%s], skip", packet.DestinationIP(), port, protocol)
	} else {
		return fmt.Errorf("no VPN resources found for %s, [%s], skip", packet.DestinationIP(), protocol)
	}
}

func (s *Stack) matchesStaticResource(destination net.IP, protocol string, port int) bool {
	s.policyMu.RLock()
	defer s.policyMu.RUnlock()
	ip, ok := ipresource.IPv4Uint32(destination)
	if !ok {
		return false
	}
	index := s.staticResources()
	key := resourceDecisionKey{ip: ip, protocol: protocol, port: port}
	if decision, ok := s.resourceCache.get(key); ok {
		return decision
	}
	_, decision := index.Match(destination, protocol, port)
	s.resourceCache.set(key, decision)
	return decision
}

// Callers hold policyMu while using the current index.
func (s *Stack) staticResources() *ipresource.Index {
	s.resourceIndexOnce.Do(func() {
		s.resourceIndex = ipresource.New(s.ipResources)
		s.resourceCache = newResourceDecisionCache()
	})
	return s.resourceIndex
}

// A shared address has no unique DNS identity. The controller can also
// include resolved domain addresses in the IP index, so only an independent
// IP rule can authorize this protocol and port in that case.
func (s *Stack) matchesIPPolicy(destination net.IP, protocol string, port int, ambiguous bool) bool {
	rule, ok := s.staticResources().Match(destination, protocol, port)
	return ok && (!ambiguous || !rule.FromDomain)
}

func (s *Stack) matchesStaticTCPTunnel(destination net.IP, port int, ambiguous bool) bool {
	_, ok := s.staticResources().MatchWhere(destination, "tcp", port, func(r client.IPResource) bool {
		return !r.EnableTCPPrefL3 && (!ambiguous || !r.FromDomain)
	})
	return ok
}

func (s *Stack) UpdateIPResources(resources []client.IPResource) {
	index := ipresource.New(resources)
	s.policyMu.Lock()
	defer s.policyMu.Unlock()
	s.resourceIndexOnce.Do(func() {})
	s.ipResources, s.resourceIndex, s.resourceCache = resources, index, newResourceDecisionCache()
}

// Proxy-owned sockets have a more specific binding than an IP-to-hostname
// cache entry. Ordinary TUN traffic pays no extra packet parse without them.
func (s *Stack) enqueueRegistered(packet []byte) (bool, error) {
	if s.nativeFlows.Load() != 0 {
		if q, ok := s.l3Conn.(interface{ EnqueueRegisteredPacket([]byte) (bool, error) }); ok {
			return q.EnqueueRegisteredPacket(packet)
		}
	}
	return false, nil
}

func (s *Stack) writeOutboundPacket(packet []byte) (int, error) {
	if queue, ok := s.l3Conn.(interface{ EnqueuePacket([]byte) (int, error) }); ok {
		return queue.EnqueuePacket(packet)
	}
	return s.l3Conn.Write(packet)
}

func (s *Stack) processIPV4TCP(packet zctcpip.IPv4Packet, tcpPacket zctcpip.TCPPacket, useTCPTunnel bool) error {
	log.DebugPrintf("receive tcp %s:%d -> %s:%d", packet.SourceIP(), tcpPacket.SourcePort(), packet.DestinationIP(), tcpPacket.DestinationPort())

	if !packet.DestinationIP().IsGlobalUnicast() {
		return s.endpoint.Write(packet)
	}

	if useTCPTunnel && s.endpoint.client.CanUseTCPTunnel() {
		pkt := gvisorstack.NewPacketBuffer(gvisorstack.PacketBufferOptions{
			Payload: buffer.MakeWithData(packet),
		})
		defer pkt.DecRef()
		s.tcpListenerEndpoint.dispatcher.DeliverNetworkPacket(ipv4.ProtocolNumber, pkt)
		return nil
	}

	n, err := s.writeOutboundPacket(packet)
	if err != nil {
		if hook_func.IsTerminal() || errors.Is(err, net.ErrClosed) || errors.Is(err, client.ErrResourceNotFound) || errors.Is(err, io.ErrShortWrite) {
			return err
		}
		panic(err)
	}
	log.DebugPrintf("Send: wrote %d bytes", n)
	log.DebugDumpHex(packet[:n])

	return err
}

func (s *Stack) processIPV4UDP(packet zctcpip.IPv4Packet, udpPacket zctcpip.UDPPacket) error {
	log.DebugPrintf("receive udp %s:%d -> %s:%d", packet.SourceIP(), udpPacket.SourcePort(), packet.DestinationIP(), udpPacket.DestinationPort())

	if !packet.DestinationIP().IsGlobalUnicast() {
		return s.endpoint.Write(packet)
	}

	n, err := s.writeOutboundPacket(packet)
	if err != nil {
		if hook_func.IsTerminal() || errors.Is(err, net.ErrClosed) || errors.Is(err, client.ErrResourceNotFound) || errors.Is(err, io.ErrShortWrite) {
			return err
		}
		panic(err)
	}
	log.DebugPrintf("Send: wrote %d bytes", n)
	log.DebugDumpHex(packet[:n])

	return err
}

func (s *Stack) processIPV4ICMP(packet zctcpip.IPv4Packet, icmpHeader zctcpip.ICMPPacket) error {
	log.DebugPrintf("receive icmp %s -> %s", packet.SourceIP(), packet.DestinationIP())
	if icmpHeader.Code() != 0 {
		return nil
	}

	n, err := s.writeOutboundPacket(packet)
	if err != nil {
		if hook_func.IsTerminal() || errors.Is(err, net.ErrClosed) || errors.Is(err, client.ErrResourceNotFound) || errors.Is(err, io.ErrShortWrite) {
			return err
		}
		panic(err)
	}
	log.DebugPrintf("Send: wrote %d bytes", n)
	log.DebugDumpHex(packet[:n])

	return err
}

// only can handle udp dns query!
func (s *Stack) shouldHijackUDPDns(ipHeader zctcpip.IPv4Packet, udpHeader zctcpip.UDPPacket) bool {
	if !s.dnsHijack || udpHeader.DestinationPort() != 53 {
		return false
	}
	return s.resolve.CheckDnsHijack(ipHeader.DestinationIP())
}

func (s *Stack) doHijackUDPDns(ipHeader zctcpip.IPv4Packet, udpHeader zctcpip.UDPPacket) {
	log.DebugPrintf("hijack dns %s:%d -> %s:%d", ipHeader.SourceIP(), udpHeader.SourcePort(), ipHeader.DestinationIP(), udpHeader.DestinationPort())
	resByte, err := s.dnsPayload(udpHeader, int(MTU)-int(ipHeader.HeaderLen())-8)
	if err != nil {
		log.DebugPrintf("DNS query: %v", err)
		return
	}

	totalLen := int(ipHeader.HeaderLen()) + zctcpip.UDPHeaderSize + len(resByte)

	newPacket := make(zctcpip.IPv4Packet, totalLen)
	copy(newPacket, ipHeader[:ipHeader.HeaderLen()])
	newPacket.SetTotalLength(uint16(totalLen))
	newPacket.SetSourceIP(ipHeader.DestinationIP())
	newPacket.SetDestinationIP(ipHeader.SourceIP())

	newUDPHeader := zctcpip.UDPPacket(newPacket.Payload())
	newUDPHeader.SetSourcePort(udpHeader.DestinationPort())
	newUDPHeader.SetDestinationPort(udpHeader.SourcePort())
	newUDPHeader.SetLength(zctcpip.UDPHeaderSize + uint16(len(resByte)))
	copy(newUDPHeader.Payload(), resByte)

	newUDPHeader.ResetChecksum(newPacket.PseudoSum())
	newPacket.ResetChecksum()
	_ = s.endpoint.Write(newPacket)
}

func (s *Stack) dnsPayload(request zctcpip.UDPPacket, limit int) ([]byte, error) {
	var query dns.Msg
	if err := query.Unpack(request.Payload()); err != nil {
		return nil, err
	}
	if query.Response {
		return nil, fmt.Errorf("unexpected DNS response on local query path")
	}
	ctx := context.Background()
	if s.fakeIP && s.endpoint.client.CanUseTCPTunnel() {
		ctx = context.WithValue(ctx, resolve.ContextKeyFakeIP, true)
	}
	reply, err := s.resolve.HandleDnsMsg(ctx, &query)
	if err != nil {
		return nil, err
	}
	size := 512
	if opt := query.IsEdns0(); opt != nil {
		size = max(size, int(opt.UDPSize()))
	}
	reply.Truncate(min(limit, size))
	return reply.Pack()
}

func (s *Stack) answerIPv6DNS(packet []byte) {
	request := zctcpip.UDPPacket(packet[40:])
	payload, err := s.dnsPayload(request, int(MTU)-48)
	if err != nil {
		log.DebugPrintf("IPv6 DNS query: %v", err)
		return
	}
	reply := ipv6DNSReply(packet, payload)
	if err := s.endpoint.Write(reply); err != nil {
		log.DebugPrintf("IPv6 DNS response: %v", err)
	}
}

func ipv6DNSReply(packet, payload []byte) []byte {
	request := zctcpip.UDPPacket(packet[40:])
	reply := make([]byte, 48+len(payload))
	reply[0], reply[6], reply[7] = 0x60, 17, 64
	binary.BigEndian.PutUint16(reply[4:6], uint16(8+len(payload)))
	copy(reply[8:24], packet[24:40])
	copy(reply[24:40], packet[8:24])
	udp := zctcpip.UDPPacket(reply[40:])
	udp.SetSourcePort(request.DestinationPort())
	udp.SetDestinationPort(request.SourcePort())
	udp.SetLength(uint16(len(udp)))
	copy(udp.Payload(), payload)
	udp.ResetChecksum(zctcpip.Sum(reply[8:40]) + 17 + uint32(len(udp)))
	if udp.Checksum() == 0 {
		udp.SetChecksum([2]byte{255, 255})
	}
	return reply
}
