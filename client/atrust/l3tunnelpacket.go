package atrust

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"strings"

	"github.com/mythologyli/zju-connect/client"
	"github.com/mythologyli/zju-connect/internal/ipresource"
	"github.com/mythologyli/zju-connect/internal/zctcpip"
	"github.com/mythologyli/zju-connect/log"
)

func (t *L3Tunnel) processIPV4(packet zctcpip.IPv4Packet) error {
	protocol := ""
	port := -1
	switch packet.Protocol() {
	case zctcpip.TCP:
		protocol = "tcp"
		port = int(zctcpip.TCPPacket(packet.Payload()).DestinationPort())
	case zctcpip.UDP:
		protocol = "udp"
		port = int(zctcpip.UDPPacket(packet.Payload()).DestinationPort())
	case zctcpip.ICMP:
		protocol = "icmp"
	default:
		return fmt.Errorf("protocol %d: %w", packet.Protocol(), client.ErrResourceNotFound)
	}

	resource, ok := matchL3IPResource(t.resourceIndex, packet.DestinationIP(), protocol, port)
	if ok {
		return t.writePacket(packet, resource.AppID, resource.NodeGroupID)
	}

	if port != -1 {
		return fmt.Errorf("%s:%d, [%s]: %w", packet.DestinationIP(), port, protocol, client.ErrResourceNotFound)
	}
	return fmt.Errorf("%s, [%s]: %w", packet.DestinationIP(), protocol, client.ErrResourceNotFound)
}

func matchL3IPResource(index *ipresource.Index, destination net.IP, protocol string, port int) (client.IPResource, bool) {
	return index.MatchWhere(destination, protocol, port, func(resource client.IPResource) bool {
		return protocol != "tcp" || resource.EnableTCPPrefL3
	})
}

func (t *L3Tunnel) writePacket(packet zctcpip.IPv4Packet, appID, nodeGroupID string) error {
	meta, err := buildPacketMeta(packet)
	if err != nil {
		return err
	}
	meta.key = connTrackKey(meta)

	conn, err := t.getConn(nodeGroupID)
	if err != nil {
		if isClosedConnErr(err) {
			log.Printf("Drop packet while l3-tunnel reconnects after connection failure: %v", err)
			return nil
		}
		return err
	}
	log.DebugPrintf("l3-tunnel send packet appID=%s group=%s len=%d", appID, nodeGroupID, len(packet))
	logPacket("send", packet)
	err = conn.WritePacket(meta, appID, nodeGroupID, packet)
	for retry := 0; retry < 1 && isClosedConnErr(err); retry++ {
		// If the cached tunnel conn was closed by network flaps, evict it and retry.
		log.Printf("Write packet failed with closed connection, evicting conn and retrying: %v", err)
		t.evictConn(nodeGroupID, conn)
		t.startReconnect(nodeGroupID)
		retryConn, retryErr := t.getConn(nodeGroupID)
		if retryErr != nil {
			if isClosedConnErr(retryErr) {
				err = retryErr
				continue
			}
			return retryErr
		}
		conn = retryConn
		err = conn.WritePacket(meta, appID, nodeGroupID, packet)
	}
	if isAuthTimeoutErr(err) {
		log.Printf("Drop packet after conntrack authentication timed out: %v", err)
		return nil
	}
	if isClosedConnErr(err) {
		log.Printf("Drop packet while l3-tunnel reconnect remains unavailable: %v", err)
		t.evictConn(nodeGroupID, conn)
		t.startReconnect(nodeGroupID)
		return nil
	}
	return err
}

func isClosedConnErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, net.ErrClosed) {
		return true
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	return strings.Contains(err.Error(), "use of closed network connection")
}

func isAuthTimeoutErr(err error) bool {
	return errors.Is(err, errL3TunnelAuthTimeout)
}

func buildPacketMeta(packet zctcpip.IPv4Packet) (packetMeta, error) {
	if packet.Protocol() == zctcpip.ICMP {
		return packetMeta{
			atype:   4,
			proto:   int(packet.Protocol()),
			srcIP:   packet.SourceIP(),
			dstIP:   packet.DestinationIP(),
			srcPort: 0,
			dstPort: 0,
		}, nil
	}

	var srcPort, dstPort uint16
	switch packet.Protocol() {
	case zctcpip.TCP:
		tcpPacket := zctcpip.TCPPacket(packet.Payload())
		srcPort = tcpPacket.SourcePort()
		dstPort = tcpPacket.DestinationPort()
	case zctcpip.UDP:
		udpPacket := zctcpip.UDPPacket(packet.Payload())
		srcPort = udpPacket.SourcePort()
		dstPort = udpPacket.DestinationPort()
	default:
		return packetMeta{}, fmt.Errorf("unsupported protocol %d", packet.Protocol())
	}

	return packetMeta{
		atype:   4,
		proto:   int(packet.Protocol()),
		srcIP:   packet.SourceIP(),
		dstIP:   packet.DestinationIP(),
		srcPort: srcPort,
		dstPort: dstPort,
	}, nil
}

func logPacket(direction string, packet []byte) {
	if !log.DebugEnabled() {
		return
	}
	if len(packet) == 0 {
		log.DebugPrintf("l3-tunnel %s packet len=0", direction)
		return
	}

	version := packet[0] >> 4
	switch version {
	case zctcpip.IPv4Version:
		ipHeader := zctcpip.IPv4Packet(packet)
		if !ipHeader.Valid() {
			log.DebugPrintf("l3-tunnel %s ipv4 invalid len=%d", direction, len(packet))
			log.DebugDumpHex(packet)
			return
		}
		switch ipHeader.Protocol() {
		case zctcpip.TCP:
			payload := ipHeader.Payload()
			if len(payload) < zctcpip.TCPHeaderSize {
				log.DebugPrintf("l3-tunnel %s tcp %s -> %s len=%d invalid", direction, ipHeader.SourceIP(), ipHeader.DestinationIP(), len(packet))
				log.DebugDumpHex(packet)
				return
			}
			tcpHeader := zctcpip.TCPPacket(payload)
			if !tcpHeader.Valid() {
				log.DebugPrintf("l3-tunnel %s tcp %s -> %s len=%d invalid", direction, ipHeader.SourceIP(), ipHeader.DestinationIP(), len(packet))
				log.DebugDumpHex(packet)
				return
			}
			log.DebugPrintf("l3-tunnel %s tcp %s:%d -> %s:%d len=%d", direction, ipHeader.SourceIP(), tcpHeader.SourcePort(), ipHeader.DestinationIP(), tcpHeader.DestinationPort(), len(packet))
		case zctcpip.UDP:
			payload := ipHeader.Payload()
			if len(payload) < zctcpip.UDPHeaderSize {
				log.DebugPrintf("l3-tunnel %s udp %s -> %s len=%d invalid", direction, ipHeader.SourceIP(), ipHeader.DestinationIP(), len(packet))
				log.DebugDumpHex(packet)
				return
			}
			udpHeader := zctcpip.UDPPacket(payload)
			if !udpHeader.Valid() {
				log.DebugPrintf("l3-tunnel %s udp %s -> %s len=%d invalid", direction, ipHeader.SourceIP(), ipHeader.DestinationIP(), len(packet))
				log.DebugDumpHex(packet)
				return
			}
			log.DebugPrintf("l3-tunnel %s udp %s:%d -> %s:%d len=%d", direction, ipHeader.SourceIP(), udpHeader.SourcePort(), ipHeader.DestinationIP(), udpHeader.DestinationPort(), len(packet))
		case zctcpip.ICMP:
			log.DebugPrintf("l3-tunnel %s icmp %s -> %s len=%d", direction, ipHeader.SourceIP(), ipHeader.DestinationIP(), len(packet))
		default:
			log.DebugPrintf("l3-tunnel %s proto %d %s -> %s len=%d", direction, ipHeader.Protocol(), ipHeader.SourceIP(), ipHeader.DestinationIP(), len(packet))
		}
	case 6:
		log.DebugPrintf("l3-tunnel %s ipv6 len=%d", direction, len(packet))
	default:
		log.DebugPrintf("l3-tunnel %s ipver %d len=%d", direction, version, len(packet))
	}
	log.DebugDumpHex(packet)
}

func innerIPPacket(packet []byte) (packetMeta, []byte, error) {
	if len(packet) == 0 {
		return packetMeta{}, nil, io.ErrUnexpectedEOF
	}
	switch packet[0] >> 4 {
	case 4:
		ip := zctcpip.IPv4Packet(packet)
		if !ip.Valid() || ip.HeaderLen() < 20 {
			return packetMeta{}, nil, fmt.Errorf("invalid IPv4 header")
		}
		return packetMeta{atype: 4, proto: int(ip.Protocol()), srcIP: ip.SourceIP(), dstIP: ip.DestinationIP()}, ip.Payload(), nil
	case 6:
		if len(packet) < 40 {
			return packetMeta{}, nil, io.ErrUnexpectedEOF
		}
		size := 40 + int(binary.BigEndian.Uint16(packet[4:6]))
		if size > len(packet) {
			return packetMeta{}, nil, io.ErrUnexpectedEOF
		}
		return packetMeta{atype: 6, proto: int(packet[6]), srcIP: net.IP(packet[8:24]), dstIP: net.IP(packet[24:40])}, packet[40:size], nil
	default:
		return packetMeta{}, nil, fmt.Errorf("unknown IP version %d", packet[0]>>4)
	}
}

// sendIPv4Fragments divides the authenticated inner datagram, preserving its
// identification and transport checksum. Only copied IP options follow it
// beyond the first fragment.
func sendIPv4Fragments(packet zctcpip.IPv4Packet, mtu int, send func([]byte) error) error {
	if len(packet) < 20 || packet[0]>>4 != 4 || int(packet.TotalLen()) != len(packet) {
		return fmt.Errorf("invalid oversized IPv4 packet length %d", len(packet))
	}
	hlen := int(packet.HeaderLen())
	if hlen < 20 || hlen > len(packet) || mtu-hlen < 8 {
		return fmt.Errorf("invalid IPv4 fragment header length %d or MTU %d", hlen, mtu)
	}
	nextHeader := append([]byte(nil), packet[:hlen]...)
	for pos := 20; pos < hlen; {
		option := nextHeader[pos]
		if option == 0 {
			break
		}
		if option == 1 {
			pos++
			continue
		}
		if pos+2 > hlen {
			return fmt.Errorf("truncated IPv4 option")
		}
		size := int(nextHeader[pos+1])
		if size < 2 || pos+size > hlen {
			return fmt.Errorf("invalid IPv4 option length %d", size)
		}
		if option&0x80 == 0 {
			for i := pos; i < pos+size; i++ {
				nextHeader[i] = 1
			}
		}
		pos += size
	}
	initialFlags := binary.BigEndian.Uint16(packet[6:8])
	baseOffset := int(initialFlags&0x1fff) * 8
	body := packet[hlen:]
	if baseOffset+len(body) > 65535-hlen {
		return fmt.Errorf("IPv4 fragment exceeds datagram length")
	}
	step := (mtu - hlen) &^ 7
	for offset := 0; offset < len(body); {
		size := min(len(body)-offset, step)
		part := zctcpip.IPv4Packet(make([]byte, hlen+size))
		if offset == 0 {
			copy(part, packet[:hlen])
		} else {
			copy(part, nextHeader)
		}
		copy(part[hlen:], body[offset:offset+size])
		part.SetTotalLength(uint16(len(part)))
		flags := uint16((baseOffset + offset) / 8)
		if offset+size < len(body) || initialFlags&0x2000 != 0 {
			flags |= 0x2000
		}
		binary.BigEndian.PutUint16(part[6:8], flags)
		part.ResetChecksum()
		if err := send(part); err != nil {
			return err
		}
		offset += size
	}
	return nil
}

func sendIPv6Fragments(packet []byte, mtu int, send func([]byte) error) error {
	meta, payload, err := innerIPPacket(packet)
	if err != nil {
		return err
	}
	if meta.atype != 6 || len(payload)+40 != len(packet) || mtu < 56 {
		return errors.New("invalid IPv6 packet or fragment MTU")
	}
	switch byte(meta.proto) {
	case zctcpip.TCP, zctcpip.UDP, zctcpip.ICMPv6:
	default:
		return fmt.Errorf("unsupported IPv6 next header: %d", meta.proto)
	}
	id := rand.Uint32()
	step := (mtu - 48) &^ 7
	for offset := 0; offset < len(payload); {
		n := min(step, len(payload)-offset)
		part := make([]byte, 48+n)
		copy(part[:40], packet[:40])
		binary.BigEndian.PutUint16(part[4:6], uint16(8+n))
		part[6] = 44
		part[40] = byte(meta.proto)
		flags := uint16(offset)
		if offset+n < len(payload) {
			flags |= 1
		}
		binary.BigEndian.PutUint16(part[42:44], flags)
		binary.BigEndian.PutUint32(part[44:48], id)
		copy(part[48:], payload[offset:offset+n])
		if err := send(part); err != nil {
			return err
		}
		offset += n
	}
	return nil
}
