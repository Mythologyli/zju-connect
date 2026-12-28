package atrust

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/mythologyli/zju-connect/client"
	"github.com/mythologyli/zju-connect/client/atrust/auth"
)

func TestRegionalAddressFamiliesUseOnlyLocalL3Rules(t *testing.T) {
	c := newSessionTestClient()
	defer c.Close()
	c.ipResources = []client.IPResource{
		{NodeGroupID: "v4", IPMin: net.ParseIP("192.0.2.1"), Protocol: "udp"},
		{NodeGroupID: "v4", IPMin: net.ParseIP("2001:db8::1"), Protocol: "tcp"},
		{NodeGroupID: "v6", IPMin: net.ParseIP("2001:db8::1"), Protocol: "udp"},
		{NodeGroupID: "dual", IPMin: net.ParseIP("192.0.2.2"), Protocol: "udp"},
		{NodeGroupID: "dual", IPMin: net.ParseIP("2001:db8::2"), Protocol: "tcp", EnableTCPPrefL3: true},
	}
	for _, test := range []struct {
		group       string
		families    bool
		first, want byte
	}{
		{"v4", true, 1, 1}, {"v6", true, 4, 4}, {"dual", false, 1, 1}, {"dual", false, 4, 1},
		{"dual", true, 1, 6}, {"dual", true, 4, 6}, {"dual", true, 6, 6}, {"unknown", true, 4, 4},
	} {
		c.l3AddressFamilies = test.families
		got := c.initialAddressType(c.regionalAddressType(test.group, test.first))
		if got != test.want {
			t.Fatalf("%+v got %d", test, got)
		}
	}
}

func TestRegionalRetryBacksOffOnlyOnFailures(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newSessionTestClient()
		defer c.Close()
		c.BestNodes = map[string]string{"g": "a"}
		tr := &L3Tunnel{client: c, closeCh: make(chan struct{})}
		defer tr.Close()
		var attempts []time.Duration
		start := time.Now()
		tr.connect = func(context.Context, string, *conntrackMgr) (*l3TunnelConn, error) {
			attempts = append(attempts, time.Since(start))
			switch len(attempts) {
			case 1:
				return nil, errLineReselected
			case 2:
				return nil, errors.New("temporary")
			default:
				return nil, auth.ErrSessionInvalid
			}
		}
		_, err := tr.getConn("g")
		if !errors.Is(err, auth.ErrSessionInvalid) || len(attempts) != 3 || attempts[1] != 0 || attempts[2] != defaultReconnectInterval {
			t.Fatalf("unexpected retry timing %v (%v)", attempts, err)
		}
	})
}

func TestIPv6AtomicFragmentDoesNotDisturbReassembly(t *testing.T) {
	part := func(flags uint16, protocol byte, body string) []byte {
		b := make([]byte, 48+len(body))
		b[0], b[6], b[40], b[41] = 0x60, 44, protocol, 0xff
		binary.BigEndian.PutUint16(b[4:], uint16(len(b)-40))
		binary.BigEndian.PutUint16(b[42:], flags)
		copy(b[48:], body)
		return b
	}
	for _, reversed := range []bool{false, true} {
		// Non-zero offsets are allowed to carry a different Next Header.
		first, last := part(1|6, 17, "abcdefgh"), part(8|6, 59, "ijklmnop")
		if reversed {
			first, last = last, first
		}
		var fragments ipv6Fragments
		if got := fragments.packet(first); got != nil {
			t.Fatalf("premature output %x", got)
		}
		atom := fragments.packet(part(6, 58, "isolated"))
		if len(atom) != 48 || atom[6] != 58 || !bytes.Equal(atom[40:], []byte("isolated")) {
			t.Fatalf("atomic %x", atom)
		}
		got := fragments.packet(last)
		if len(got) != 56 || got[6] != 17 || binary.BigEndian.Uint16(got[4:]) != 16 || string(got[40:]) != "abcdefghijklmnop" || len(fragments.pending) != 0 {
			t.Fatalf("reversed=%v packet=%x", reversed, got)
		}
	}
}
