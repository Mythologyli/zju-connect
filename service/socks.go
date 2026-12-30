package service

import (
	"context"
	"errors"
	"fmt"
	"net"

	"github.com/mythologyli/zju-connect/dial"
	"github.com/mythologyli/zju-connect/internal/hook_func"
	"github.com/mythologyli/zju-connect/log"
	"github.com/mythologyli/zju-connect/resolve"
	"github.com/things-go/go-socks5"
)

func ServeSocks5(bindAddr string, dialer *dial.Dialer, resolver *resolve.Resolver, user string, password string) error {
	if (user == "") != (password == "") {
		return errors.New("SOCKS5 authentication requires both username and password")
	}
	var authMethods []socks5.Authenticator
	if user != "" && password != "" {
		authMethods = append(authMethods, socks5.UserPassAuthenticator{
			Credentials: socks5.StaticCredentials{user: password},
		})

		log.Println("Neither traffic nor credentials are encrypted in the SOCKS5 protocol!")
		log.Println("DO NOT deploy it to the public network. All consequences and responsibilities have nothing to do with the developer")
	} else {
		authMethods = append(authMethods, socks5.NoAuthAuthenticator{})
	}

	lifetime, cancel := context.WithCancel(context.Background())
	defer cancel()
	server := newSocksServer(lifetime, dialer, resolver, authMethods)

	log.Printf("SOCKS5 server listening on %s", bindAddr)

	listener, err := net.Listen("tcp", bindAddr)
	if err != nil {
		return err
	}

	defer listener.Close()
	if !hook_func.RegisterTerminalFunc("CloseSocks5Listener", func(ctx context.Context) error {
		cancel()
		log.Println("Closing SOCKS5 listener...")
		if err := listener.Close(); err != nil {
			return fmt.Errorf("close SOCKS5 listener failed: %w", err)
		}
		return nil
	}) {
		return nil
	}

	if err = server.Serve(serviceListener{listener, lifetime}); err != nil {
		if errors.Is(err, net.ErrClosed) {
			log.Println("SOCKS5 server closed")
		} else {
			return err
		}
	}
	return nil
}

func newSocksServer(lifetime context.Context, dialer *dial.Dialer, resolver *resolve.Resolver, methods []socks5.Authenticator) *socks5.Server {
	dialTarget := serviceDial(lifetime, dialer.Dial)
	return socks5.NewServer(
		socks5.WithAuthMethods(methods),
		socks5.WithResolver(resolver),
		socks5.WithDial(func(_ context.Context, network, addr string) (net.Conn, error) {
			return dialTarget(lifetime, network, addr)
		}),
		socks5.WithDialAndRequest(func(ctx context.Context, network, addr string, _ *socks5.Request) (net.Conn, error) {
			return dialTarget(ctx, network, addr)
		}),
		socks5.WithLogger(socks5.NewLogger(log.NewLogger("[SOCKS5] "))),
	)
}
