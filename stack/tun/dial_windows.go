package tun

import (
	"context"
	"encoding/binary"
	"net"
	"syscall"

	"golang.org/x/sys/windows"
)

// Windows selects the VPN interface through the bound source VIP.
func (ep *Endpoint) bindInterface(_, _ string, _ syscall.RawConn) error { return nil }

// Windows' net.Dialer must perform its own bind before ConnectEx. Reserve
// exactly one ephemeral port for this socket, then let that bind consume it.
// The kernel releases the reservation when the socket closes on any path.
func (ep *Endpoint) connectBoundTCP(ctx context.Context, network string, src net.IP, dst *net.TCPAddr, bound func(uint16)) (*net.TCPConn, error) {
	d := net.Dialer{LocalAddr: &net.TCPAddr{IP: src}, Control: func(_, _ string, raw syscall.RawConn) error {
		var port uint16
		var reserveErr error
		if err := raw.Control(func(fd uintptr) {
			port, reserveErr = reserveTCPPort(windows.Handle(fd))
		}); err != nil {
			return err
		}
		if reserveErr != nil {
			return reserveErr
		}
		bound(port)
		return ctx.Err()
	}}
	conn, err := d.DialContext(ctx, network, dst.String())
	if err != nil {
		return nil, err
	}
	return conn.(*net.TCPConn), nil
}

func reserveTCPPort(fd windows.Handle) (uint16, error) {
	// mstcpip.h: INET_PORT_RANGE (host-order count, network-order port),
	// then padding to the aligned 64-bit token in INET_PORT_RESERVATION_INSTANCE.
	const (
		acquire   = windows.IOC_IN | windows.IOC_VENDOR | 100
		associate = windows.IOC_IN | windows.IOC_VENDOR | 102
	)
	request := [4]byte{0, 0, 1, 0}
	var reply [16]byte
	var n uint32
	if err := windows.WSAIoctl(fd, acquire, &request[0], 4, &reply[0], 16, &n, nil, 0); err != nil {
		return 0, err
	}
	port := binary.BigEndian.Uint16(reply[:2])
	if n != 16 || port == 0 || binary.LittleEndian.Uint16(reply[2:4]) != 1 {
		return 0, syscall.EINVAL
	}
	if err := windows.WSAIoctl(fd, associate, &reply[8], 8, nil, 0, &n, nil, 0); err != nil {
		return 0, err
	}
	return port, nil
}
