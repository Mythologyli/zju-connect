//go:build !android

package tun

import (
	"io"
	"net"
	"testing"

	"github.com/mythologyli/zju-connect/internal/zctcpip"
)

func TestIPv6DNSReplyAddressesAndChecksum(t *testing.T) {
	packet := make([]byte, 48)
	copy(packet[8:24], net.ParseIP("2001:db8::1").To16())
	copy(packet[24:40], net.ParseIP("2001:db8::53").To16())
	in := zctcpip.UDPPacket(packet[40:])
	in.SetSourcePort(40000)
	in.SetDestinationPort(53)
	in.SetLength(8)
	reply := ipv6DNSReply(packet, []byte{1, 2, 3})
	out := zctcpip.UDPPacket(reply[40:])
	if !net.IP(reply[8:24]).Equal(net.IP(packet[24:40])) || !net.IP(reply[24:40]).Equal(net.IP(packet[8:24])) || out.SourcePort() != 53 || out.DestinationPort() != 40000 {
		t.Fatalf("wrong DNS return path: %x", reply)
	}
	if c := zctcpip.Checksum(zctcpip.Sum(reply[8:40])+17+uint32(len(out)), out); c != [2]byte{} {
		t.Fatalf("invalid UDP checksum: %x", c)
	}
}

func TestShortIPv6TransportRejectedBeforePolicy(t *testing.T) {
	for proto, minLen := range map[byte]int{6: 60, 17: 48, 58: 44} {
		for n := 40; n < minLen; n++ {
			b := make([]byte, n)
			b[0] = 96
			b[5] = byte(n - 40)
			b[6] = proto
			copy(b[24:], net.ParseIP("2001:db8::1").To16())
			if err := new(Stack).processIPv6(b); err != io.ErrUnexpectedEOF {
				t.Fatalf("proto=%d length=%d: %v", proto, n, err)
			}
		}
	}
}
