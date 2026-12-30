package service

import (
	"errors"
	"net"
	"strconv"
	"syscall"
	"testing"
	"time"
)

type udpReadFixture struct {
	net.PacketConn
	steps []error
}

func (f *udpReadFixture) ReadFrom([]byte) (int, net.Addr, error) {
	err := f.steps[0]
	f.steps = f.steps[1:]
	return 0, nil, &net.OpError{Op: "read", Net: "udp", Err: err}
}

func TestUDPReadErrorScope(t *testing.T) {
	s, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &udpReadFixture{s, []error{syscall.ECONNRESET, syscall.ECONNREFUSED, syscall.EMSGSIZE, syscall.EBADF}}
	err = udpRemote(f, func(c net.PacketConn) net.PacketConn { return c }, nil)
	if !errors.Is(err, syscall.EBADF) || len(f.steps) > 0 {
		t.Fatalf("unexpected end of read loop: %v", err)
	}
}

func TestUDPNATBudget(t *testing.T) {
	m := newNATMap(time.Minute)
	left, right := net.Pipe()
	defer right.Close()
	defer left.Close()
	for i := 0; i < udpNATLimit; i++ {
		if !m.Set(udpNATKey{strconv.Itoa(i / udpNATPeerLimit), strconv.Itoa(i)}, left) {
			t.Fatal(i)
		}
		if i == udpNATPeerLimit-1 && m.canAdd("0") {
			t.Fatal("peer limit")
		}
	}
	if m.canAdd("other") || m.Set(udpNATKey{"other", "new"}, left) {
		t.Fatal("global limit")
	}
	m.Del(udpNATKey{"0", "0"})
	if !m.canAdd("0") || !m.canAdd("other") {
		t.Fatal("budget not released")
	}
	m.closeAll()
}
