package atrust

import (
	"context"
	"crypto/md5"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mythologyli/zju-connect/client"
	"github.com/mythologyli/zju-connect/client/atrust/auth"
	"github.com/mythologyli/zju-connect/client/authchallenge"
	"github.com/mythologyli/zju-connect/internal/ipresource"
	"github.com/mythologyli/zju-connect/internal/keylog"
	"github.com/mythologyli/zju-connect/log"
	"github.com/mythologyli/zju-connect/resolve"
	"github.com/mythologyli/zju-connect/underlay"
	"inet.af/netaddr"
)

type SessionOptions struct {
	Username     string
	SID          string
	DeviceID     string
	MACAddresses []string
	EnvOverrides map[string]string
	SignKey      string
}

type ClientOptions struct {
	Session         SessionOptions
	UnderlayDialer  client.UnderlayDialer
	TLSKeyLogWriter io.Writer
}

type SetupOptions struct {
	TCPOnly                  bool
	ServerAddress            string
	ServerPort               int
	LoginMethod              auth.LoginMethod
	TOTPSecret               string
	ClientData               []byte
	ResourceData             []byte
	BestNodesRefreshInterval time.Duration
	ChallengeHandler         authchallenge.Handler
	SessionRefreshInterval   time.Duration
	SaveClientData           func([]byte) error
	// OnSecurityEvent receives synchronous notices. It must not block or call Close.
	OnSecurityEvent func(auth.SecurityEvent)
}

type Client struct {
	l3Flows      sync.Map // connTrackKey -> *l3Flow, scoped to a live proxy socket
	Username     string
	SID          string
	DeviceID     string
	MACAddresses []string
	EnvOverrides map[string]string
	ConnectionID string
	SignKey      string

	sessionMu          sync.RWMutex
	tcpSessionRevision uint64
	sessionErr         error
	refreshDone        chan struct{}
	sessionFailure     chan error

	resourceApplyMu  sync.Mutex
	activeTCPMu      sync.Mutex
	activeTCP        map[*tcpTunnelConn]tcpBinding
	resourceSnapshot *client.ResourceSnapshot
	resourceChanged  chan struct{}
	nodeRevision     uint64
	serverAddress    string
	ipResources      []client.IPResource
	resourceIndex    *ipresource.Index
	domainIndex      *resolve.DomainResourceIndex
	domainResources  client.DomainResources
	ipSet            *netaddr.IPSet
	dnsResource      map[string][]net.IP
	dnsServer        string
	dnsServers       []string

	MajorNodeGroup   string
	NodeGroups       map[string]NodeGroup
	BestNodes        map[string]string
	BestNodesRWMutex sync.RWMutex

	ipChanged         chan struct{}
	ipMu              sync.RWMutex
	ipv6ApplyMu       sync.Mutex
	ip                net.IP // Client IP
	ipv6              net.IP
	ipv6UpdateHandler func(net.IP) error

	ipUpdateMu      sync.RWMutex
	ipUpdateHandler func(net.IP) error

	l3Tunnel   *L3Tunnel
	l3TunnelMu sync.Mutex

	setupMu           sync.Mutex
	workerMu          sync.Mutex
	ipv6Workers       sync.WaitGroup
	nodeDone          chan struct{}
	lifecycleCtx      context.Context
	lifecycleCancel   context.CancelFunc
	closeOnce         sync.Once
	underlayDialer    client.UnderlayDialer
	tlsKeyLogWriter   io.Writer
	l3SecondVIP       bool
	l3AddressFamilies bool
	tcpTunnelZeroRTT  bool
}

func NewClient(options ClientOptions) *Client {
	lifecycleCtx, lifecycleCancel := context.WithCancel(context.Background())
	return &Client{
		Username:        options.Session.Username,
		SID:             options.Session.SID,
		DeviceID:        options.Session.DeviceID,
		MACAddresses:    options.Session.MACAddresses,
		EnvOverrides:    maps.Clone(options.Session.EnvOverrides),
		SignKey:         options.Session.SignKey,
		underlayDialer:  options.UnderlayDialer,
		tlsKeyLogWriter: options.TLSKeyLogWriter,
		lifecycleCtx:    lifecycleCtx,
		lifecycleCancel: lifecycleCancel,
		sessionFailure:  make(chan error, 1),
	}
}

func (c *Client) canResume(resourceData []byte) bool {
	return c.SID != "" && c.DeviceID != "" && resourceData != nil
}

func (c *Client) Close() {
	c.closeOnce.Do(func() {
		c.lifecycleCancel()
		c.workerMu.Lock()
		nodeDone := c.nodeDone
		c.workerMu.Unlock()
		if nodeDone != nil {
			<-nodeDone
		}
		c.sessionMu.RLock()
		done := c.refreshDone
		c.sessionMu.RUnlock()
		if done != nil {
			<-done
		}
		c.closeL3()
		c.ipv6Workers.Wait()
	})
}

func (c *Client) closeL3() {
	c.l3TunnelMu.Lock()
	tunnel := c.l3Tunnel
	c.l3TunnelMu.Unlock()
	if tunnel != nil {
		tunnel.Close()
	}
}

func (c *Client) IP() (net.IP, error) {
	c.ipMu.RLock()
	defer c.ipMu.RUnlock()
	if c.ip == nil {
		if c.ipv6 != nil {
			return append(net.IP(nil), c.ipv6...), nil
		}
		return nil, errors.New("IP not available")
	}

	return append(net.IP(nil), c.ip.To4()...), nil
}

func (c *Client) IPv6() net.IP {
	c.ipMu.RLock()
	defer c.ipMu.RUnlock()
	return append(net.IP(nil), c.ipv6...)
}

func (c *Client) SetIPv6UpdateHandler(handler func(net.IP) error) {
	c.ipUpdateMu.Lock()
	c.ipv6UpdateHandler = handler
	c.ipUpdateMu.Unlock()
	if handler != nil {
		c.prepareIPv6Regions()
	}
}

// A platform with only an IPv4 VIP cannot originate its first IPv6 packet.
// Start address negotiation only for configured regions carrying IPv6 L3 resources.
func (c *Client) EnsureIPv6VIP(ctx context.Context, destination net.IP, protocol string, port int) error {
	if c.IPv6() != nil {
		return nil
	}
	if !c.l3SecondVIP && !c.l3AddressFamilies {
		return errors.New("IPv6 VIP not allocated and secondary address allocation is unavailable")
	}
	res, ok := matchL3IPResource(c.currentResourceIndex(), destination, protocol, port)
	if rule, found := ctx.Value(resolve.ContextKeyDomainResource).(client.DomainResource); found {
		host, _ := ctx.Value(resolve.ContextKeyResolveHost).(string)
		proto := 17
		if protocol == "tcp" {
			proto = 6
		}
		ok = host != "" && c.allowsL3(packetMeta{domain: domainForRule(host, rule), proto: proto, dstIP: destination, dstPort: uint16(port)}, rule.AppID, rule.NodeGroupID)
		res.NodeGroupID = rule.NodeGroupID
	}
	if !ok {
		return fmt.Errorf("no matching IPv6 L3 resource: %w", client.ErrResourceNotFound)
	}
	c.l3TunnelMu.Lock()
	tunnel := c.l3Tunnel
	c.l3TunnelMu.Unlock()
	if tunnel == nil {
		return errors.New("L3 tunnel unavailable")
	}
	conn, err := tunnel.getConnForFamily(res.NodeGroupID, ctx.Done(), 4)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return err
	}
	conn.vipMu.Lock()
	if conn.hasRegionalAddress(6) {
		conn.vipMu.Unlock()
		if c.IPv6() == nil {
			return errors.New("IPv6 VIP was not installed by the stack")
		}
		return nil
	}
	if !c.l3SecondVIP {
		conn.vipMu.Unlock()
		return errors.New("region did not allocate IPv6 and secondary address allocation is unavailable")
	}
	conn.startSecondVIPLocked()
	done := conn.vipRequestStop
	conn.vipMu.Unlock()
	select {
	case <-done:
		conn.vipMu.Lock()
		ready := conn.hasRegionalAddress(6)
		conn.vipMu.Unlock()
		if !ready || c.IPv6() == nil {
			return errors.New("region did not provide a usable IPv6 VIP")
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-conn.closeCh:
		return net.ErrClosed
	}
}

func (c *Client) prepareIPv6Regions() {
	if (!c.l3SecondVIP && !c.l3AddressFamilies) || c.IPv6() != nil {
		return
	}
	c.l3TunnelMu.Lock()
	tunnel := c.l3Tunnel
	c.l3TunnelMu.Unlock()
	if tunnel == nil {
		return
	}
	resources, err := c.IPResources()
	if err != nil {
		return
	}
	groups := make(map[string]struct{})
	for _, resource := range resources {
		if resource.IPMin.To16() == nil || resource.IPMin.To4() != nil || (resource.Protocol == "tcp" && !resource.EnableTCPPrefL3) {
			continue
		}
		groups[resource.NodeGroupID] = struct{}{}
	}
	// Serialize worker registration with Close's post-cancellation barrier.
	c.workerMu.Lock()
	defer c.workerMu.Unlock()
	ctx := c.lifecycleCtx
	if ctx.Err() != nil {
		return
	}
	for group := range groups {
		c.ipv6Workers.Go(func() {
			if ctx.Err() != nil {
				return
			}
			conn, err := tunnel.getConnForFamily(group, ctx.Done(), 4)
			if err != nil {
				return
			}
			conn.vipMu.Lock()
			defer conn.vipMu.Unlock()
			if ctx.Err() == nil && c.l3SecondVIP && !conn.hasRegionalAddress(6) {
				conn.startSecondVIPLocked()
			}
		})
	}
}

func (c *Client) updateIPv6(ip net.IP, initial bool) error {
	if ip.To4() != nil || ip.To16() == nil {
		return errors.New("invalid IPv6 VIP")
	}
	c.ipv6ApplyMu.Lock()
	defer c.ipv6ApplyMu.Unlock()
	if ip.Equal(c.IPv6()) {
		return nil
	}
	c.ipUpdateMu.RLock()
	handler := c.ipv6UpdateHandler
	c.ipUpdateMu.RUnlock()
	if !initial {
		if handler == nil {
			return errors.New("network stack does not support IPv6 VIP updates")
		}
		if err := handler(append(net.IP(nil), ip.To16()...)); err != nil {
			return err
		}
	}
	c.ipMu.Lock()
	c.ipv6 = append(net.IP(nil), ip.To16()...)
	if c.ip == nil && c.ipChanged != nil {
		select {
		case c.ipChanged <- struct{}{}:
		default:
		}
	}
	c.ipMu.Unlock()
	return nil
}

func (c *Client) setIP(ip net.IP) {
	c.ipMu.Lock()
	c.ip = append(net.IP(nil), ip...)
	if c.ipChanged != nil {
		select {
		case c.ipChanged <- struct{}{}:
		default:
		}
	}
	c.ipMu.Unlock()
}

// IPChanges wakes the virtual-IP DNS listener after an address has been applied.
func (c *Client) IPChanges() <-chan struct{} {
	c.ipMu.Lock()
	defer c.ipMu.Unlock()
	if c.ipChanged == nil {
		c.ipChanged = make(chan struct{}, 1)
	}
	return c.ipChanged
}

func (c *Client) SetIPUpdateHandler(handler func(net.IP) error) {
	c.ipUpdateMu.Lock()
	c.ipUpdateHandler = handler
	c.ipUpdateMu.Unlock()
}

func (c *Client) applyIPUpdate(ip net.IP) error {
	c.ipUpdateMu.RLock()
	handler := c.ipUpdateHandler
	c.ipUpdateMu.RUnlock()
	if handler == nil {
		return errors.New("network stack does not support virtual IP updates")
	}
	return handler(append(net.IP(nil), ip...))
}

func (c *Client) IPSet() (*netaddr.IPSet, error) {
	c.BestNodesRWMutex.RLock()
	defer c.BestNodesRWMutex.RUnlock()
	if c.ipSet == nil {
		return nil, errors.New("IP set not available")
	}

	return c.ipSet, nil
}

func (c *Client) IPResources() ([]client.IPResource, error) {
	c.BestNodesRWMutex.RLock()
	defer c.BestNodesRWMutex.RUnlock()
	if c.ipResources == nil {
		return nil, errors.New("IP resources not available")
	}

	return c.ipResources, nil
}

func (c *Client) DomainResources() (client.DomainResources, error) {
	c.BestNodesRWMutex.RLock()
	defer c.BestNodesRWMutex.RUnlock()
	if c.domainResources == nil {
		return nil, errors.New("domain resources not available")
	}

	return c.domainResources, nil
}

func (c *Client) DNSResource() (map[string][]net.IP, error) {
	c.BestNodesRWMutex.RLock()
	defer c.BestNodesRWMutex.RUnlock()
	if c.dnsResource == nil {
		return nil, errors.New("DNS resource not available")
	}

	return c.dnsResource, nil
}

func (c *Client) DNSServer() (string, error) {
	c.BestNodesRWMutex.RLock()
	defer c.BestNodesRWMutex.RUnlock()
	if c.dnsServer == "" {
		return "", errors.New("DNS server not available")
	}

	return c.dnsServer, nil
}

func (c *Client) DNSServers() ([]string, error) {
	c.BestNodesRWMutex.RLock()
	defer c.BestNodesRWMutex.RUnlock()
	if len(c.dnsServers) == 0 {
		return nil, errors.New("DNS servers not available")
	}
	return append([]string(nil), c.dnsServers...), nil
}

func randHex(n int) string {
	numBytes := (n + 1) / 2
	b := make([]byte, numBytes)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return strings.ToUpper(hex.EncodeToString(b)[:n])
}

func controllerHost(address string, port int) string {
	host := strings.TrimSuffix(strings.TrimPrefix(address, "["), "]")
	if port == 443 {
		if strings.Contains(host, ":") {
			return "[" + host + "]"
		}
		return host
	}
	return net.JoinHostPort(host, strconv.Itoa(port))
}

func GetAuthInfoList(serverAddress string, serverPort int, bindInterface string, autoDetectInterface bool, localDNSServer, debugTLSLogFile string) (authInfo []auth.AuthInfo, err error) {
	serverHost := controllerHost(serverAddress, serverPort)
	dialer, err := newUnderlayDialer(bindInterface, autoDetectInterface, localDNSServer)
	if err != nil {
		return nil, err
	}
	defer dialer.Close()
	tlsKeyLogWriter, err := keylog.Open(debugTLSLogFile)
	if err != nil {
		return nil, fmt.Errorf("open TLS key log: %w", err)
	}
	defer func() {
		if tlsKeyLogWriter != nil {
			if closeErr := tlsKeyLogWriter.Close(); closeErr != nil {
				err = errors.Join(err, fmt.Errorf("close TLS key log: %w", closeErr))
			}
		}
	}()
	sess := auth.NewSession(serverHost, tlsKeyLogWriter, dialer.DialContext)
	return sess.GetAuthInfoList()
}

func (c *Client) CanUseTCPTunnel() bool {
	return true
}

func (c *Client) NewL3Conn() (io.ReadWriteCloser, error) {
	c.l3TunnelMu.Lock()
	tunnel := c.l3Tunnel
	c.l3TunnelMu.Unlock()
	if tunnel == nil {
		return nil, errors.New("L3 tunnel not initialized")
	}
	return tunnel.NewL3Conn()
}

func SetTrusted(serverAddress string, serverPort int, authData []byte, trusted bool, bindInterface string, autoDetectInterface bool, localDNSServer, debugTLSLogFile string) (err error) {
	var clientAuthData auth.ClientAuthData
	if authData != nil {
		err := json.Unmarshal(authData, &clientAuthData)
		if err != nil {
			log.Println("Error parsing client data:", err)
			return err
		}
	}

	if clientAuthData.DeviceID == "" {
		clientAuthData.DeviceID = strings.ToLower(randHex(32))
	}
	if len(clientAuthData.MACAddresses) == 0 {
		clientAuthData.MACAddresses = []string{randMACAddress()}
	}

	serverHost := controllerHost(serverAddress, serverPort)
	dialer, err := newUnderlayDialer(bindInterface, autoDetectInterface, localDNSServer)
	if err != nil {
		return err
	}
	defer dialer.Close()
	tlsKeyLogWriter, err := keylog.Open(debugTLSLogFile)
	if err != nil {
		return fmt.Errorf("open TLS key log: %w", err)
	}
	defer func() {
		if tlsKeyLogWriter != nil {
			if closeErr := tlsKeyLogWriter.Close(); closeErr != nil {
				err = errors.Join(err, fmt.Errorf("close TLS key log: %w", closeErr))
			}
		}
	}()
	sess := auth.NewSession(serverHost, tlsKeyLogWriter, dialer.DialContext)

	if _, err := sess.Login(nil, auth.LoginOptions{
		DeviceID:     clientAuthData.DeviceID,
		MACAddresses: clientAuthData.MACAddresses,
		Cookies:      clientAuthData.Cookies,
	}); err != nil {
		return err
	}
	result, err := sess.QueryDevice()
	if err != nil {
		return err
	}

	if trusted {
		if result.DeviceTrusted {
			log.Println("Device already trusted, skipping")
			return nil
		}
		return sess.TrustDevice([]string{result.SelfID})
	} else {
		if !result.DeviceTrusted {
			log.Println("Device already untrusted, skipping")
			return nil
		}
		return sess.UntrustDevice([]string{result.SelfID})
	}
}

func (c *Client) Setup(options SetupOptions) ([]byte, error) {
	return c.SetupContext(context.Background(), options)
}

func (c *Client) SetupContext(ctx context.Context, options SetupOptions) ([]byte, error) {
	if !c.setupMu.TryLock() {
		return nil, errors.New("aTrust setup already in progress")
	}
	defer c.setupMu.Unlock()
	if err := c.lifecycleCtx.Err(); err != nil {
		return nil, err
	}
	c.sessionMu.RLock()
	started := c.refreshDone != nil
	c.sessionMu.RUnlock()
	if started {
		return nil, errors.New("aTrust client already started")
	}
	setupCtx, cancelSetup := context.WithCancel(ctx)
	defer cancelSetup()
	stopLifecycleCancellation := context.AfterFunc(c.lifecycleCtx, cancelSetup)
	defer stopLifecycleCancellation()
	if err := setupCtx.Err(); err != nil {
		return nil, err
	}
	if c.underlayDialer == nil {
		return nil, errors.New("underlay dialer is required")
	}
	c.serverAddress = options.ServerAddress

	var clientAuthData auth.ClientAuthData
	if options.ClientData != nil {
		if err := json.Unmarshal(options.ClientData, &clientAuthData); err != nil {
			log.Println("Error parsing client data:", err)
			return nil, err
		}
	}

	saved := sessionMonitor{data: clientAuthData, save: options.SaveClientData}
	if clientAuthData.DeviceID == "" && c.DeviceID != "" {
		clientAuthData.DeviceID = c.DeviceID
	}
	if len(clientAuthData.MACAddresses) == 0 && len(c.MACAddresses) > 0 {
		clientAuthData.MACAddresses = c.MACAddresses
	}

	authServerHost := controllerHost(options.ServerAddress, options.ServerPort)
	sess := auth.NewSessionContext(setupCtx, authServerHost, c.tlsKeyLogWriter, c.underlayDialer.DialContext)
	sess.SetEnvOverrides(c.EnvOverrides)
	sess.OnSecurityEvent = options.OnSecurityEvent
	serverVersionInfo, manifestErr := sess.ServerVersionInfo()
	serverVersionInfo, err := resolveServerVersionInfo(cachedManifestForHost(clientAuthData, authServerHost), serverVersionInfo, manifestErr)
	if err != nil {
		return nil, err
	}
	if manifestErr != nil {
		log.Printf("Failed to refresh aTrust server manifest, using cached version: %v", manifestErr)
	}
	clientAuthData.ServerVersionHost = authServerHost
	clientAuthData.ServerVersionInfo = serverVersionInfo
	parsedServerVersion, err := auth.ParseServerVersionInfo(serverVersionInfo)
	if err != nil {
		return nil, err
	}
	c.l3AddressFamilies = parsedServerVersion.Data.Capacities.ClientResource.TunV6.Version != ""
	c.l3SecondVIP = parsedServerVersion.Data.Capacities.SpaSupportIPv6.Version != ""
	c.tcpTunnelZeroRTT = parsedServerVersion.TCPTunnelZeroRTT()
	log.Printf("aTrust TCP tunnel zero-RTT: %t", c.tcpTunnelZeroRTT)

	resourceData := options.ResourceData
	resumed := c.canResume(resourceData)
	if resumed {
		log.Println("Skipping login")

		c.ConnectionID = buildConnectionID(c.DeviceID)
		if c.SignKey == "" {
			c.SignKey = randHex(64)
		}
		sess.Restore(c.DeviceID, c.SID, clientAuthData.Cookies)
	} else {
		if clientAuthData.DeviceID == "" {
			clientAuthData.DeviceID = strings.ToLower(randHex(32))
		}
		c.DeviceID = clientAuthData.DeviceID
		c.ConnectionID = buildConnectionID(c.DeviceID)
		c.SignKey = randHex(64)
		if len(clientAuthData.MACAddresses) == 0 {
			clientAuthData.MACAddresses = []string{randMACAddress()}
		}
		c.MACAddresses = clientAuthData.MACAddresses

		if options.LoginMethod == nil {
			log.Println("No auth type specified, trying to skip auth")
		}

		loginResult, err := sess.Login(options.LoginMethod, auth.LoginOptions{
			DeviceID:         c.DeviceID,
			MACAddresses:     c.MACAddresses,
			EnvOverrides:     c.EnvOverrides,
			Cookies:          clientAuthData.Cookies,
			TOTPSecret:       options.TOTPSecret,
			ChallengeHandler: options.ChallengeHandler,
		})
		if err != nil {
			log.Println("Login error:", err)
			saved.clearRejectedCookies(authServerHost, err)
			return nil, err
		}
		c.Username = loginResult.Username

		resourceData, err = sess.ClientResource()
		if err != nil {
			log.Println("Error fetching client resource:", err)
			saved.clearRejectedCookies(authServerHost, err)
			return nil, err
		}

	}
	snapshot, err := sess.Snapshot()
	if err != nil {
		saved.clearRejectedCookies(authServerHost, err)
		return nil, err
	}
	c.setSessionSID(snapshot.SID, nil)
	clientAuthData.DeviceID = c.DeviceID
	clientAuthData.Cookies = snapshot.Cookies
	authData, err := json.Marshal(clientAuthData)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal client data: %w", err)
	}

	err = c.replaceResources(setupCtx, resourceData, !resumed, nil)
	if err != nil {
		return nil, err
	}

	c.BestNodes = getBestNodes(setupCtx, c.NodeGroups, c.underlayDialer.DialContext, c.tlsKeyLogWriter)
	if err := setupCtx.Err(); err != nil {
		return nil, err
	}

	if !options.TCPOnly {
		err = c.getIP(setupCtx)
		if err != nil {
			saved.clearRejectedCookies(authServerHost, err)
			return nil, err
		}
		if ip, err := c.IP(); err == nil {
			c.underlayDialer.ExcludeIP(ip)
		}
		if ip6 := c.IPv6(); ip6 != nil {
			c.underlayDialer.ExcludeIP(ip6)
		}
	}
	if err := setupCtx.Err(); err != nil {
		return nil, err
	}
	if options.SaveClientData != nil {
		if err := options.SaveClientData(authData); err != nil {
			return nil, fmt.Errorf("failed to save client data: %w", err)
		}
	}
	// Commit only after all external setup calls (including persistence) succeeded.
	// Close cancels the lifetime before synchronizing with this short startup phase.
	c.workerMu.Lock()
	defer c.workerMu.Unlock()
	if err := setupCtx.Err(); err != nil {
		return nil, err
	}
	if err := c.lifecycleCtx.Err(); err != nil {
		return nil, err
	}
	if !options.TCPOnly {
		tunnel, err := NewL3Tunnel(c)
		if err != nil {
			return nil, fmt.Errorf("failed to create L3 tunnel: %w", err)
		}
		c.l3TunnelMu.Lock()
		c.l3Tunnel = tunnel
		c.l3TunnelMu.Unlock()
	}
	// The event channel is independent of the periodic refresh timer.
	{
		maintenance := sess.WithContext(c.lifecycleCtx)
		var resources func(context.Context) (auth.LoginResult, error)
		if !resumed {
			resources = func(ctx context.Context) (auth.LoginResult, error) {
				body, resourceErr := maintenance.ClientResource()
				if resourceErr == nil {
					resourceErr = c.refreshResources(ctx, body, func(groups map[string]NodeGroup) map[string]string {
						return getBestNodes(ctx, groups, c.underlayDialer.DialContext, c.tlsKeyLogWriter)
					})
				}
				if errors.Is(resourceErr, auth.ErrSessionInvalid) {
					return auth.LoginResult{}, resourceErr
				}
				// A valid response can rotate the SID even when its policy cannot be installed.
				snap, err := maintenance.Snapshot()
				return snap, errors.Join(err, resourceErr)
			}
		}
		monitor := sessionMonitor{
			refresh: maintenance.Refresh, resources: resources, poll: maintenance.PollEvents, data: clientAuthData,
			save: options.SaveClientData, interval: options.SessionRefreshInterval,
			initialCheck: maintenance.SecurityRecheckPending(),
		}
		if parsedServerVersion.Data.Capacities.ReportEnv.Version != "" {
			monitor.report = maintenance.ReportEnvironment
			monitor.initialCheck = monitor.initialCheck || resumed
		}
		if err := c.startSessionMonitor(monitor); err != nil {
			c.l3TunnelMu.Lock()
			tunnel := c.l3Tunnel
			c.l3Tunnel = nil
			c.l3TunnelMu.Unlock()
			if tunnel != nil {
				tunnel.Close()
			}
			return nil, err
		}
	}

	if options.BestNodesRefreshInterval > 0 {
		done := make(chan struct{})
		c.nodeDone = done
		go func() {
			defer close(done)
			c.updateBestNodes(c.lifecycleCtx, options.BestNodesRefreshInterval)
		}()
	}
	return authData, nil
}

func newUnderlayDialer(bindInterface string, autoDetectInterface bool, localDNSServer string) (*underlay.Dialer, error) {
	return underlay.New(underlay.Options{
		InterfaceName:  bindInterface,
		AutoDetect:     autoDetectInterface,
		LocalDNSServer: localDNSServer,
	})
}

func cachedManifestForHost(data auth.ClientAuthData, host string) []byte {
	if data.ServerVersionHost != "" {
		if strings.EqualFold(data.ServerVersionHost, host) {
			return data.ServerVersionInfo
		}
		return nil
	}
	// Older snapshots recorded the controller host only in their cookies.
	if len(data.Cookies) == 0 {
		return nil
	}
	for _, cookie := range data.Cookies {
		if !strings.EqualFold(cookie.Host, host) {
			return nil
		}
	}
	return data.ServerVersionInfo
}

func resolveServerVersionInfo(cached, fetched []byte, fetchErr error) ([]byte, error) {
	if fetchErr == nil {
		return fetched, nil
	}
	if len(cached) == 0 {
		return nil, fmt.Errorf("failed to acquire aTrust server manifest: %w", fetchErr)
	}
	return cached, nil
}

func buildConnectionID(deviceID string) string {
	sum := md5.Sum([]byte(deviceID))
	return fmt.Sprintf("%X-%d", sum, time.Now().UnixMicro())
}

func randMACAddress() string {
	mac := make([]byte, 6)
	if _, err := rand.Read(mac); err != nil {
		panic(err)
	}
	mac[0] = mac[0]&0xfe | 0x02 // locally administered, unicast
	return net.HardwareAddr(mac).String()
}
