package service

import (
	"errors"
	"syscall"

	"golang.org/x/sys/windows"
)

func recoverableUDPError(err error) bool {
	return errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.EMSGSIZE) ||
		errors.Is(err, windows.WSAECONNRESET) || errors.Is(err, windows.WSAECONNREFUSED) ||
		errors.Is(err, windows.WSAEMSGSIZE) || errors.Is(err, windows.WSAENETRESET)
}
