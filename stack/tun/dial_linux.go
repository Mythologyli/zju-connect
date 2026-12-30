//go:build !android

package tun

import (
	"errors"
	"syscall"
)

func (ep *Endpoint) bindInterface(_, _ string, c syscall.RawConn) error {
	var bindErr error
	err := c.Control(func(fd uintptr) {
		bindErr = syscall.BindToDevice(int(fd), ep.ifceName)
	})
	return errors.Join(err, bindErr)
}
