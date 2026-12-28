package tun

import (
	"errors"
	"syscall"

	"golang.org/x/sys/unix"
)

// The upper dialer already decided to use the VPN. Installed system
// routes may lag that policy, so always scope these sockets to the utun.
func (ep *Endpoint) bindInterface(network, _ string, c syscall.RawConn) error {
	level, opt := unix.IPPROTO_IP, unix.IP_BOUND_IF
	if network == "tcp6" || network == "udp6" {
		level, opt = unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF
	}
	var bindErr error
	err := c.Control(func(fd uintptr) {
		bindErr = unix.SetsockoptInt(int(fd), level, opt, ep.ifceIndex)
	})
	return errors.Join(err, bindErr)
}
