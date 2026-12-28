//go:build (linux && !android) || darwin

package tun

import (
	"context"
	"errors"
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

func (ep *Endpoint) connectBoundTCP(ctx context.Context, network string, src net.IP, dst *net.TCPAddr, bound func(uint16)) (*net.TCPConn, error) {
	var sa unix.Sockaddr
	if network == "tcp4" {
		sa = &unix.SockaddrInet4{Addr: [4]byte(src.To4())}
	} else {
		sa = &unix.SockaddrInet6{Addr: [16]byte(src.To16())}
	}
	d := net.Dialer{Control: func(network, address string, raw syscall.RawConn) error {
		if err := ep.bindInterface(network, address, raw); err != nil {
			return err
		}
		var bindErr error
		var local unix.Sockaddr
		err := raw.Control(func(fd uintptr) {
			if bindErr = unix.Bind(int(fd), sa); bindErr == nil {
				local, bindErr = unix.Getsockname(int(fd))
			}
		})
		if err != nil || bindErr != nil {
			return errors.Join(err, bindErr)
		}
		switch a := local.(type) {
		case *unix.SockaddrInet4:
			bound(uint16(a.Port))
		case *unix.SockaddrInet6:
			bound(uint16(a.Port))
		default:
			return unix.EAFNOSUPPORT
		}
		return ctx.Err()
	}}
	conn, err := d.DialContext(ctx, network, dst.String())
	if err != nil {
		return nil, err
	}
	return conn.(*net.TCPConn), nil
}
