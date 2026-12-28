package atrust

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"

	"github.com/mythologyli/zju-connect/client"
)

// tunnelTLSConfig mirrors the official client's standard TLS transport.
func tunnelTLSConfig(keyLogWriter io.Writer) *tls.Config {
	return &tls.Config{
		InsecureSkipVerify:     true,
		KeyLogWriter:           keyLogWriter,
		SessionTicketsDisabled: true,
	}
}

func dialTLSContext(ctx context.Context, dialer client.UnderlayDialer, network, address string, config *tls.Config) (*tls.Conn, error) {
	if dialer == nil {
		return nil, errors.New("underlay dialer is required")
	}
	return dialTLSWith(ctx, dialer.DialContext, network, address, config)
}

func dialTLSWith(ctx context.Context, dial client.DialContextFunc, network, address string, config *tls.Config) (*tls.Conn, error) {
	rawConn, err := dial(ctx, network, address)
	if err != nil {
		return nil, err
	}
	if config == nil {
		config = &tls.Config{}
	} else {
		config = config.Clone()
	}
	if config.ServerName == "" {
		host, _, splitErr := net.SplitHostPort(address)
		if splitErr == nil {
			config.ServerName = host
		}
	}
	tlsConn := tls.Client(rawConn, config)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	return tlsConn, nil
}
