//go:build !tun

package main

import (
	"context"
	"crypto"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"os"
	"os/signal"
	"runtime"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/containers/winquit/pkg/winquit"
	"github.com/mythologyli/zju-connect/client"
	atrustclient "github.com/mythologyli/zju-connect/client/atrust"
	"github.com/mythologyli/zju-connect/client/atrust/auth"
	easyconnectclient "github.com/mythologyli/zju-connect/client/easyconnect"
	"github.com/mythologyli/zju-connect/configs"
	"github.com/mythologyli/zju-connect/dial"
	"github.com/mythologyli/zju-connect/internal/hook_func"
	"github.com/mythologyli/zju-connect/internal/keylog"
	"github.com/mythologyli/zju-connect/internal/privatefile"
	"github.com/mythologyli/zju-connect/log"
	"github.com/mythologyli/zju-connect/resolve"
	"github.com/mythologyli/zju-connect/service"
	"github.com/mythologyli/zju-connect/stack"
	"github.com/mythologyli/zju-connect/stack/gvisor"
	"github.com/mythologyli/zju-connect/stack/tcptunnel"
	"github.com/mythologyli/zju-connect/stack/tun"
	"github.com/mythologyli/zju-connect/underlay"
	"golang.org/x/crypto/pkcs12"
	"inet.af/netaddr"
)

var conf configs.Config

func main() {
	if exitCode := initialize(os.Args[1:]); exitCode >= 0 {
		os.Exit(exitCode)
	}

	log.Init()
	if err := runAndShutdown(runClient); err != nil {
		log.Printf("ZJU-Connect stopped with errors: %v", err)
		os.Exit(1)
	}
	log.Println("Shutdown ZJU-Connect success, Bye~")
}

func runAndShutdown(run func(*sync.WaitGroup) error) error {
	var services sync.WaitGroup
	err := run(&services)
	log.Println("Shutdown ZJU-Connect ......")
	return errors.Join(err, hook_func.Shutdown(&services))
}

func runClient(services *sync.WaitGroup) error {

	log.Println("Start ZJU Connect " + zjuConnectVersionString())
	if conf.DebugDump {
		log.EnableDebug()
	}
	if errs := hook_func.ExecInitialFunc(context.Background(), conf); errs != nil {
		return fmt.Errorf("initialize: %w", errors.Join(errs...))
	}
	underlayDialer, underlayErr := underlay.New(underlay.Options{
		InterfaceName:  conf.BindInterface,
		AutoDetect:     conf.AutoDetectInterface,
		DebugPCAPFile:  conf.DebugPCAPFile,
		LocalDNSServer: conf.LocalDNSServer,
	})
	if underlayErr != nil {
		return fmt.Errorf("create underlay dialer: %w", underlayErr)
	}
	tlsKeyLogWriter, tlsKeyLogErr := keylog.Open(conf.DebugTLSLogFile)
	if tlsKeyLogErr != nil {
		return errors.Join(fmt.Errorf("create TLS key log: %w", tlsKeyLogErr), underlayDialer.Close())
	}
	if conf.DebugPCAPFile != "" {
		log.Printf("VPN underlay PCAP capture enabled: %s", conf.DebugPCAPFile)
	}
	if conf.DebugTLSLogFile != "" {
		log.Printf("TLS key logging enabled: %s", conf.DebugTLSLogFile)
	}
	var vpnClient client.Client
	// Cleanup is LIFO. Keep the capture and key log open through Client.Close.
	hook_func.RegisterTerminalFunc("CloseUnderlayDialer", func(ctx context.Context) error { return underlayDialer.Close() })
	if tlsKeyLogWriter != nil {
		hook_func.RegisterTerminalFunc("CloseTLSKeyLog", func(ctx context.Context) error { return tlsKeyLogWriter.Close() })
	}
	hook_func.RegisterTerminalFunc("CloseVPNClient", func(ctx context.Context) error {
		if closer, ok := vpnClient.(interface{ Close() }); ok {
			closer.Close()
		}
		return nil
	})
	switch conf.Protocol {
	case "easyconnect":
		tlsCert := tls.Certificate{}
		if conf.CertFile != "" {
			p12Data, err := os.ReadFile(conf.CertFile)
			if err != nil {
				return fmt.Errorf("Read certificate file error: %w", err)
			}

			key, cert, err := pkcs12.Decode(p12Data, conf.CertPassword)
			if err != nil {
				return fmt.Errorf("Decode certificate file error: %w", err)
			}

			tlsCert = tls.Certificate{
				Certificate: [][]byte{cert.Raw},
				PrivateKey:  key.(crypto.PrivateKey),
				Leaf:        cert,
			}
		}

		vpnClient = easyconnectclient.NewClient(easyconnectclient.Options{
			Server: net.JoinHostPort(conf.ServerAddress, strconv.Itoa(conf.ServerPort)),
			Auth: easyconnectclient.AuthOptions{
				Username:      conf.Username,
				Password:      conf.Password,
				TOTPSecret:    conf.TOTPSecret,
				Certificate:   tlsCert,
				GraphCodeFile: conf.GraphCodeFile,
			},
			SessionID:     conf.TwfID,
			TestMultiLine: !conf.DisableMultiLine,
			Resources: easyconnectclient.ResourceOptions{
				Fetch:          !conf.DisableServerConfig,
				IncludeDomains: !conf.SkipDomainResource,
			},
			UnderlayDialer:  underlayDialer,
			TLSKeyLogWriter: tlsKeyLogWriter,
		})

		log.Printf("VPN protocol: %s", conf.Protocol)
		err := vpnClient.(*easyconnectclient.Client).Setup()
		if err != nil {
			return fmt.Errorf("VPN client setup: %w", err)
		}
		if vpnClient.CanUseTCPTunnel() {
			conf.TCPTunnelMode = true
		}
	case "atrust":
		var err error
		var resourceData []byte

		if conf.ResourceFile != "" {
			resourceData, err = os.ReadFile(conf.ResourceFile)
			if err != nil {
				return fmt.Errorf("Read resource file error: %w", err)
			}
		}

		var clientData []byte
		if conf.ClientDataFile != "" {
			clientData, err = os.ReadFile(conf.ClientDataFile)
			if err != nil {
				log.Printf("Read client data file error: %s", err)
				log.Println("Will create a new client data file if log in successfully")
			}
			log.Printf("Client data will be saved to %s", conf.ClientDataFile)
		}

		var loginMethod auth.LoginMethod
		if conf.SID == "" || conf.DeviceID == "" || resourceData == nil {
			loginMethod, err = auth.NewLoginMethod(auth.LoginMethodOptions{
				AuthType:      conf.AuthType,
				Username:      conf.Username,
				Password:      conf.Password,
				Phone:         conf.Phone,
				Domain:        conf.LoginDomain,
				GraphCodeFile: conf.GraphCodeFile,
				CASTicket:     conf.CasTicket,
				OAuth2Code:    conf.OAuth2Code,
			})
			if err != nil {
				return fmt.Errorf("Configure aTrust login: %w", err)
			}
		}

		envOverrides, err := configs.ParseEnvOverrides(conf.EnvOverride)
		if err != nil {
			return fmt.Errorf("Configure aTrust environment overrides: %w", err)
		}

		vpnClient = atrustclient.NewClient(atrustclient.ClientOptions{
			Session: atrustclient.SessionOptions{
				Username:     conf.Username,
				SID:          conf.SID,
				DeviceID:     conf.DeviceID,
				MACAddresses: conf.MACAddresses,
				EnvOverrides: envOverrides,
				SignKey:      conf.SignKey,
			},
			UnderlayDialer:  underlayDialer,
			TLSKeyLogWriter: tlsKeyLogWriter,
		})

		var saveClientDataFunc func(data []byte) error
		if conf.ClientDataFile != "" {
			saveClientDataFunc = func(data []byte) error {
				return privatefile.Replace(conf.ClientDataFile, data)
			}
		}

		log.Printf("VPN protocol: %s", conf.Protocol)
		clientData, err = vpnClient.(*atrustclient.Client).Setup(atrustclient.SetupOptions{
			TCPOnly:                  conf.TCPTunnelMode,
			ServerAddress:            conf.ServerAddress,
			ServerPort:               conf.ServerPort,
			LoginMethod:              loginMethod,
			TOTPSecret:               conf.TOTPSecret,
			ClientData:               clientData,
			ResourceData:             resourceData,
			BestNodesRefreshInterval: time.Duration(conf.UpdateBestNodesInterval) * time.Second,
			SessionRefreshInterval:   time.Duration(conf.SessionRefreshInterval) * time.Second,
			SaveClientData:           saveClientDataFunc,
		})
		if err != nil {
			return fmt.Errorf("VPN client setup: %w", err)
		}
	}

	log.Printf("VPN client started")

	var initialPolicy *client.ResourceSnapshot
	if source, ok := vpnClient.(resourceSource); ok {
		initialPolicy = source.CurrentResourceSnapshot()
	}
	ipResources, err := vpnClient.IPResources()
	if err != nil && !conf.DisableServerConfig {
		log.Println("No IP resources")
	}

	ipSet, err := vpnClient.IPSet()
	if err != nil && !conf.DisableServerConfig {
		log.Println("No IP set")
	}

	domainResources, err := vpnClient.DomainResources()
	if err != nil && !conf.DisableServerConfig {
		log.Println("No domain resources")
	}

	dnsResource, err := vpnClient.DNSResource()
	if err != nil && !conf.DisableServerConfig {
		log.Println("No DNS resource")
	}

	if initialPolicy != nil {
		ipResources, ipSet = initialPolicy.IPResources, initialPolicy.IPSet
		domainResources, dnsResource = initialPolicy.DomainResources, initialPolicy.DNSResource
	}
	if conf.Protocol == "easyconnect" {
		if !conf.DisableZJUConfig {
			if domainResources == nil {
				domainResources = make(client.DomainResources)
			}

			domainResources["zju.edu.cn"] = []client.DomainResource{{
				PortMin:  1,
				PortMax:  65535,
				Protocol: "all",
			}}

			if ipResources == nil {
				ipResources = []client.IPResource{}
			}

			ipResources = append([]client.IPResource{{
				IPMin:    net.ParseIP("10.0.0.0"),
				IPMax:    net.ParseIP("10.255.255.255"),
				PortMin:  1,
				PortMax:  65535,
				Protocol: "all",
			}}, ipResources...)

			ipSetBuilder := netaddr.IPSetBuilder{}
			if ipSet != nil {
				ipSetBuilder.AddSet(ipSet)
			}
			ipSetBuilder.AddPrefix(netaddr.MustParseIPPrefix("10.0.0.0/8"))
			ipSet, _ = ipSetBuilder.IPSet()
		}

		for _, customProxyDomain := range conf.CustomProxyDomain {
			if domainResources != nil {
				domainResources[customProxyDomain] = append(domainResources[customProxyDomain], client.DomainResource{
					PortMin:  1,
					PortMax:  65535,
					Protocol: "all",
				})
			} else {
				domainResources = client.DomainResources{
					customProxyDomain: {{
						PortMin:  1,
						PortMax:  65535,
						Protocol: "all",
					}},
				}
			}
		}
	}

	quit := make(chan os.Signal, 1)
	if runtime.GOOS == "windows" {
		signal.Notify(quit, syscall.SIGINT)
		winquit.SimulateSigTermOnQuit(quit)
	} else {
		signal.Notify(quit, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	}
	defer signal.Stop(quit)
	var vpnStack stack.Stack
	installedRoutes := make(map[string]bool)
	var policyRoutes routeEditor
	if conf.TCPTunnelMode {
		vpnStack, err = tcptunnel.NewStack(vpnClient)
		if err != nil {
			return fmt.Errorf("TCP Tunnel stack setup error: %w", err)
		}
	} else if conf.TUNMode {
		vpnTUNStack, err := tun.NewStack(vpnClient, conf.DNSHijack, conf.FakeIP, ipResources)
		if err != nil {
			return fmt.Errorf("Tun stack setup error, make sure you are root user : %w", err)
		}

		if conf.AddRoute && ipSet != nil {
			for _, prefix := range ipSet.Prefixes() {
				log.Printf("Add route to %s", prefix.String())
				if conf.FakeIP && prefix.String() == "198.18.0.0/16" {
					continue
				}
				if err := vpnTUNStack.AddRoute(prefix.String()); err == nil {
					installedRoutes[prefix.String()] = true
				} else {
					log.Printf("Add resource route %s: %v", prefix, err)
				}
			}
		} else if !conf.AddRoute && !conf.DisableZJUConfig && conf.Protocol == "easyconnect" {
			log.Println("Add route to 10.0.0.0/8")
			if err := vpnTUNStack.AddRoute("10.0.0.0/8"); err != nil {
				log.Printf("Add default ZJU route: %v", err)
			}
		}

		if conf.FakeIP {
			if err := vpnTUNStack.AddRoute("198.18.0.0/16"); err != nil {
				log.Printf("Add Fake IP route: %v", err)
			}
		}

		if editor, ok := any(vpnTUNStack).(routeEditor); ok && conf.AddRoute {
			policyRoutes = editor
		}
		vpnStack = vpnTUNStack
	} else {
		vpnStack, err = gvisor.NewStack(vpnClient)
		if err != nil {
			return fmt.Errorf("gVisor stack setup error: %w", err)
		}
	}

	policyDNSServers, _ := vpnClient.DNSServers()
	if initialPolicy != nil {
		policyDNSServers = initialPolicy.DNSServers
	} else if len(policyDNSServers) == 0 && !conf.DisableRemoteDNS && conf.RemoteDNSServer == "auto" {
		if server, err := vpnClient.DNSServer(); err == nil {
			policyDNSServers = []string{server}
		}
	}
	remoteDNSServer, secondaryDNSServer, useRemoteDNS, secondaryViaVPN := policyDNS(conf.RemoteDNSServer, conf.SecondaryDNSServer, !conf.DisableRemoteDNS, policyDNSServers)
	if useRemoteDNS {
		log.Printf("Use remote DNS server %s", remoteDNSServer)
	} else if !conf.DisableRemoteDNS {
		log.Println("No valid DNS server provided by server. Disable remote DNS")
	}
	vpnResolver := resolve.NewResolver(
		vpnStack,
		remoteDNSServer,
		secondaryDNSServer,
		conf.DNSTTL,
		domainResources,
		dnsResource,
		useRemoteDNS,
	)
	if secondaryViaVPN {
		vpnResolver.SetUpstreams(remoteDNSServer, secondaryDNSServer, useRemoteDNS, true)
	}
	hook_func.RegisterTerminalFunc("CloseResolver", func(ctx context.Context) error {
		vpnResolver.Close()
		return nil
	})

	for _, customDns := range conf.CustomDNSList {
		ipAddr := net.ParseIP(customDns.IP)
		if ipAddr == nil {
			log.Printf("Custom DNS for host name %s is invalid, SKIP", customDns.HostName)
			continue
		}
		vpnResolver.SetPermanentDNS(customDns.HostName, ipAddr)
		log.Printf("Add custom DNS: %s -> %s\n", customDns.HostName, customDns.IP)
	}
	localResolver := service.NewDnsServer(vpnResolver, []string{remoteDNSServer, secondaryDNSServer})
	vpnStack.SetupResolve(localResolver)
	vpnStack.SetupIPPool(vpnResolver.IPPool)

	if userspace, ok := vpnStack.(*gvisor.Stack); ok {
		if err := userspace.Start(); err != nil {
			return fmt.Errorf("start gVisor L3 link: %w", err)
		}
	} else {
		go vpnStack.Run()
	}

	vpnDialer := dial.NewDialer(vpnStack, vpnResolver, ipResources, conf.ProxyAll, conf.DialDirectProxy)

	if source, ok := vpnClient.(resourceSource); ok {
		applied := initialPolicy
		watchResourceChanges(source, func(next *client.ResourceSnapshot) bool {
			if next != applied {
				vpnDialer.UpdateIPResources(next.IPResources)
				if target, ok := vpnStack.(interface{ UpdateIPResources([]client.IPResource) }); ok {
					target.UpdateIPResources(next.IPResources)
				}
				primary, secondary, usePrimary, policySecondary := policyDNS(conf.RemoteDNSServer, conf.SecondaryDNSServer, !conf.DisableRemoteDNS, next.DNSServers)
				vpnResolver.UpdatePolicy(next, primary, secondary, usePrimary, policySecondary)
				applied = next
			}
			return policyRoutes == nil || reconcileResourceRoutes(policyRoutes, installedRoutes, next.IPSet, conf.FakeIP)
		})
	}
	serviceFailed := make(chan error, 1)
	startService := func(name string, run func() error) {
		services.Add(1)
		go func() {
			defer services.Done()
			err := run()
			if err == nil && !hook_func.IsTerminal() {
				err = fmt.Errorf("listener stopped unexpectedly")
			}
			if err != nil {
				select {
				case serviceFailed <- fmt.Errorf("%s: %w", name, err):
				default:
				}
			}
		}()
	}
	if conf.DNSServerBind != "" {
		startService("ServeDNS", func() error { return service.ServeDNS(conf.DNSServerBind, localResolver) })
	}
	if conf.TUNMode && !conf.TCPTunnelMode {
		if changing, ok := vpnClient.(service.VirtualIPSource); ok {
			service.StartVirtualIPDNS(changing, localResolver)
		} else {
			clientIP, err := vpnClient.IP()
			if err != nil || clientIP == nil {
				log.Printf("Client IP unavailable, skip DNS binding: %v", err)
			} else {
				startService("ServeDNS", func() error { return service.ServeDNS(net.JoinHostPort(clientIP.String(), "53"), localResolver) })
			}
		}
	}

	if conf.SocksBind != "" {
		startService("ServeSocks5", func() error {
			return service.ServeSocks5(conf.SocksBind, vpnDialer, vpnResolver, conf.SocksUser, conf.SocksPasswd)
		})
	}

	if conf.HTTPBind != "" {
		startService("ServeHTTP", func() error { return service.ServeHTTP(conf.HTTPBind, vpnDialer) })
	}

	if conf.ShadowsocksURL != "" {
		startService("ServeShadowsocks", func() error { return service.ServeShadowsocks(vpnDialer, conf.ShadowsocksURL) })
	}

	for _, portForwarding := range conf.PortForwardingList {
		switch portForwarding.NetworkType {
		case "tcp":
			startService("ServeTCPForwarding", func() error {
				return service.ServeTCPForwarding(vpnDialer.Dial, portForwarding.BindAddress, portForwarding.RemoteAddress)
			})
		case "udp":
			startService("ServeUDPForwarding", func() error {
				return service.ServeUDPForwarding(vpnStack, portForwarding.BindAddress, portForwarding.RemoteAddress)
			})
		default:
			log.Printf("Port forwarding: unknown network type %s. Aborting", portForwarding.NetworkType)
		}
	}

	if !conf.DisableKeepAlive {
		if conf.KeepAliveURL == "" && !useRemoteDNS {
			log.Println("Keep alive is disabled because remote DNS is disabled, and no KeepAliveURL is provided")
		} else {
			keepAliveCtx, keepAliveCancel := context.WithCancel(context.Background())
			hook_func.RegisterTerminalFunc("CloseKeepAlive", func(ctx context.Context) error {
				keepAliveCancel()
				return nil
			})
			go service.KeepAlive(keepAliveCtx, vpnResolver, vpnDialer, conf.KeepAliveURL)
		}
	}

	var sessionFailure <-chan error
	if c, ok := vpnClient.(interface{ SessionFailure() <-chan error }); ok {
		sessionFailure = c.SessionFailure()
	}
	var serviceErr error
	select {
	case <-quit:
	case serviceErr = <-sessionFailure:
		log.Printf("VPN session ended: %v", serviceErr)
	case serviceErr = <-serviceFailed:
		log.Printf("Configured service failed: %v", serviceErr)
	}

	return serviceErr
}
