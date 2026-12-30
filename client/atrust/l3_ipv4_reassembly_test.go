package atrust

import (
	"bytes"
	"encoding/binary"
	"github.com/mythologyli/zju-connect/internal/zctcpip"
	"testing"
)

func TestIPv4ReassemblyBeforePolicy(t *testing.T) {
	p := zctcpip.IPv4Packet(append(makeUDPPacket(4567, 18083), bytes.Repeat([]byte{7}, 4096)...))
	p.SetTotalLength(uint16(len(p)))
	binary.BigEndian.PutUint16(p[24:], uint16(len(p)-20))
	p.ResetChecksum()
	var parts [][]byte
	if err := sendIPv4Fragments(p, 1400, func(b []byte) error { parts = append(parts, b); return nil }); err != nil {
		t.Fatal(err)
	}
	if len(parts) != 3 {
		t.Fatal(len(parts))
	}
	var c L3Conn
	for _, idx := range []int{2, 1} {
		if c.ReassembleIPv4Packet(parts[idx]) != nil {
			t.Fatal("partial datagram")
		}
	}
	if got := c.ReassembleIPv4Packet(parts[0]); !bytes.Equal(got, p) {
		t.Fatalf("reassembled %d bytes", len(got))
	}
	for _, idx := range []int{0, 0, 1, 2} {
		if c.ReassembleIPv4Packet(parts[idx]) != nil {
			t.Fatal("overlap retained")
		}
	}
}
