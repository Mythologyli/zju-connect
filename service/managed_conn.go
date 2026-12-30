package service

import (
	"context"
	"errors"
	"net"

	"github.com/mythologyli/zju-connect/client"
)

// serviceConn keeps established relay endpoints tied to the service lifetime.
type serviceConn struct {
	net.Conn
	stop func() bool
}

func manageConn(ctx context.Context, conn net.Conn) net.Conn {
	return &serviceConn{Conn: conn, stop: context.AfterFunc(ctx, func() { _ = conn.Close() })}
}

func (c *serviceConn) Close() error {
	c.stop()
	return c.Conn.Close()
}

func (c *serviceConn) CloseWrite() error {
	if half, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return half.CloseWrite()
	}
	return errors.New("connection does not support half close")
}

type serviceListener struct {
	net.Listener
	ctx context.Context
}

func (l serviceListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return manageConn(l.ctx, conn), nil
}

func serviceDial(ctx context.Context, dial client.DialContextFunc) client.DialContextFunc {
	return func(request context.Context, network, address string) (net.Conn, error) {
		child, cancel := context.WithCancel(request)
		defer cancel()
		stop := context.AfterFunc(ctx, cancel)
		defer stop()
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		conn, err := dial(child, network, address)
		if err != nil {
			return nil, err
		}
		return manageConn(ctx, conn), nil
	}
}
