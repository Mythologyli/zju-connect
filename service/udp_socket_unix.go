//go:build !windows

package service

import (
	"errors"
	"syscall"
)

func recoverableUDPError(err error) bool {
	return errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.EMSGSIZE)
}
