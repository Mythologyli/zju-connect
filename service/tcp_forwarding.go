package service

import (
	"context"
	"errors"
	"fmt"
	"net"

	"github.com/mythologyli/zju-connect/client"
	"github.com/mythologyli/zju-connect/internal/hook_func"
	"github.com/mythologyli/zju-connect/internal/tcprelay"
	"github.com/mythologyli/zju-connect/log"
)

func handleTCPForwardingRequest(dialContext client.DialContextFunc, conn net.Conn, remoteAddress string) {
	log.Printf("Port forwarding (TCP): %s -> %s -> %s", conn.RemoteAddr(), conn.LocalAddr(), remoteAddress)

	proxy, err := dialContext(context.Background(), "tcp", remoteAddress)
	if err != nil {
		log.Printf("Port forwarding (TCP) dial %s failed: %v", remoteAddress, err)
		_ = conn.Close()
		return
	}

	tcprelay.Relay(conn, proxy, conn)
}

func ServeTCPForwarding(dialContext client.DialContextFunc, bindAddress string, remoteAddress string) error {
	ln, err := net.Listen("tcp", bindAddress)
	if err != nil {
		return err
	}

	log.Printf("TCP port forwarding: %s -> %s", bindAddress, remoteAddress)

	lifetime, cancel := context.WithCancel(context.Background())
	defer cancel()
	defer ln.Close()
	dialContext = serviceDial(lifetime, dialContext)
	if !hook_func.RegisterTerminalFunc("CloseTCPForwardingPort", func(ctx context.Context) error {
		cancel()
		log.Println("Closing TCP forwarding port...")
		if err := ln.Close(); err != nil {
			return fmt.Errorf("close TCP forwarding listener failed: %w", err)
		}
		return nil
	}) {
		return nil
	}

	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				log.Println("TCP forwarding port closed")
				return nil
			}
			return err
		}

		go handleTCPForwardingRequest(dialContext, manageConn(lifetime, conn), remoteAddress)
	}
}
