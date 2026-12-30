package resolve

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mythologyli/zju-connect/client"
	"github.com/mythologyli/zju-connect/internal/ippool"
	"github.com/mythologyli/zju-connect/log"
	"github.com/mythologyli/zju-connect/stack"
	"github.com/patrickmn/go-cache"
)

type upstreamServers struct {
	primary, secondary string
	secondaryViaVPN    bool
}

type Resolver struct {
	upstreams            upstreamServers
	vpn                  stack.Stack
	policyMu             sync.RWMutex
	policyGen            uint64
	permanentDNS         map[string]net.IP
	remoteUDPResolver    *net.Resolver
	remoteTCPResolver    *net.Resolver
	secondaryResolver    *net.Resolver
	secondaryTCPResolver *net.Resolver
	tcpOnly              bool
	ttl                  uint64
	domainIndex          *domainResourceIndex
	dnsResource          map[string][]net.IP
	dnsResourceCursor    sync.Map
	useRemoteDNS         bool

	dnsCache *cache.Cache

	IPPool *ippool.IPPool[[]client.DomainResource]

	timer  *time.Timer
	useTCP bool
	// check to use tcp resolver or udp resolver
	tcpLock           sync.RWMutex
	resolutionMu      sync.Mutex
	resolutions       map[resolutionKey]*sharedResolution
	resolutionClosed  bool
	activeResolutions atomic.Int64

	closeOnce sync.Once
}

const remoteDNSTCPFallbackDelay = 300 * time.Millisecond
const policyDNSQueryTimeout = 3 * time.Second

type lookupIPFunc func(context.Context, string, string) ([]net.IP, error)

type dnsLookupResult struct {
	ips []net.IP
	err error
}

type resolutionKey struct {
	generation uint64
	name       string
}

type sharedResolution struct {
	ctx     context.Context
	cancel  context.CancelFunc
	done    chan struct{}
	waiters int
	ip      net.IP
	err     error
}

func (r *Resolver) UpdateResources(snapshot *client.ResourceSnapshot) {
	r.updatePolicy(snapshot, nil, false)
}

// UpdatePolicy publishes DNS servers and resource bindings in the same generation.
func (r *Resolver) UpdatePolicy(snapshot *client.ResourceSnapshot, primary, secondary string, useRemote, secondaryViaVPN bool) {
	r.updatePolicy(snapshot, &upstreamServers{primary: primary, secondary: secondary, secondaryViaVPN: secondaryViaVPN}, useRemote)
}

func (r *Resolver) updatePolicy(snapshot *client.ResourceSnapshot, servers *upstreamServers, useRemote bool) {
	index := newDomainResourceIndex(snapshot.DomainResources)
	r.policyMu.Lock()
	defer r.policyMu.Unlock()
	if servers != nil {
		r.setUpstreamsLocked(servers, useRemote)
	}
	oldDNS := r.dnsResource
	r.domainIndex, r.dnsResource = index, snapshot.DNSResource
	r.resetPolicyCacheLocked(oldDNS)
}

func (r *Resolver) resetPolicyCacheLocked(oldDNS map[string][]net.IP) {
	r.policyGen++
	// net.Resolver also coalesces LookupIP by family and host. Its internal
	// flights must not cross generations, even when the server IP is unchanged.
	r.initResolversLocked()
	r.dnsResourceCursor.Clear()
	r.dnsCache.Flush()
	for key, ip := range r.permanentDNS {
		r.dnsCache.Set(key, ip, cache.NoExpiration)
	}
	// A cached real answer can outlive a policy generation. Keep it only
	// while the name and its address are still valid under the new policy.
	owners := make(map[netip.Addr]string)
	record := func(host string, ip net.IP) {
		if a, ok := netip.AddrFromSlice(ip); ok {
			a = a.Unmap()
			if prev, found := owners[a]; found && prev != host {
				owners[a] = ""
			} else {
				owners[a] = host
			}
		}
	}
	for host, ip := range r.permanentDNS {
		record(host, ip)
	}
	for host, ips := range r.dnsResource {
		if r.permanentDNS[host] == nil {
			for _, ip := range ips {
				record(host, ip)
			}
		}
	}
	r.IPPool.RefreshMappings(func(host string, addr netip.Addr, fake bool) ([]client.DomainResource, bool) {
		_, rules, found := r.domainIndex.Match(host)
		owner, assigned := owners[addr]
		if !found || assigned && owner != host {
			return nil, false
		}
		static := r.permanentDNS[host] != nil || len(r.dnsResource[host]) != 0
		if fake {
			return rules, !static && syntheticEligible(rules)
		}
		if static {
			return rules, assigned
		}
		return rules, len(oldDNS[host]) == 0
	})
}

// One resolution, including delayed TCP/AAAA attempts, must never mix
// resolvers from different policies or switch from a VPN server to a direct one.
type dnsRoute struct {
	servers                           upstreamServers
	udp, tcp, secondary, secondaryTCP *net.Resolver
	tcpOnly, preferTCP                bool
}

func (r *Resolver) routeLocked() dnsRoute {
	r.tcpLock.RLock()
	defer r.tcpLock.RUnlock()
	return dnsRoute{servers: r.upstreams, udp: r.remoteUDPResolver, tcp: r.remoteTCPResolver,
		secondary: r.secondaryResolver, secondaryTCP: r.secondaryTCPResolver, tcpOnly: r.tcpOnly, preferTCP: r.useTCP}
}

func (r *Resolver) coordinationEntryCount() int {
	return int(r.activeResolutions.Load())
}

type contextKey string

var (
	ContextKeyFakeIP          = contextKey("FAKE_IP")
	ContextKeyResolveHost     = contextKey("RESOLVE_HOST")
	ContextKeyDomainResource  = contextKey("DOMAIN_RESOURCE")
	ContextKeyIPResource      = contextKey("IP_RESOURCE")
	contextKeyIgnoreTCPPrefL3 = contextKey("IGNORE_TCP_PREF_L3")
)

func WithIgnoreTCPPrefL3(ctx context.Context) context.Context {
	return context.WithValue(ctx, contextKeyIgnoreTCPPrefL3, true)
}

func IgnoreTCPPrefL3(ctx context.Context) bool {
	ignore, _ := ctx.Value(contextKeyIgnoreTCPPrefL3).(bool)
	return ignore
}

func TCPPrefersL3(ctx context.Context) bool {
	if resource, ok := ctx.Value(ContextKeyDomainResource).(client.DomainResource); ok {
		return resource.EnableTCPPrefL3
	}
	if resource, ok := ctx.Value(ContextKeyIPResource).(client.IPResource); ok {
		return resource.EnableTCPPrefL3
	}
	return false
}

// Resolve ip address. If the host could be visited via VPN, this function set a DOMAIN_RESOURCE value in context. If resolve success, this function set a RESOLVE_HOST value in context.
func (r *Resolver) Resolve(ctx context.Context, host string) (context.Context, net.IP, error) {
	return r.resolveFamily(ctx, host, "")
}

// ResolveFamily looks up an absolute DNS question, with separate A and AAAA caches.
func (r *Resolver) ResolveFamily(ctx context.Context, host, family string) (context.Context, net.IP, error) {
	if family != "ip4" && family != "ip6" {
		return ctx, nil, fmt.Errorf("unknown DNS address family %q", family)
	}
	return r.resolveFamily(ctx, host, family)
}
func (r *Resolver) resolveFamily(ctx context.Context, host, family string) (resCtx context.Context, resIP net.IP, resErr error) {
	host = normalizeHostname(host)
	var domainResourceFound bool
	var domainResources []client.DomainResource
	var policyGen uint64
	defer func() {
		if resErr == nil {
			resCtx = context.WithValue(resCtx, ContextKeyResolveHost, host)
			if resIP != nil && r.IPPool != nil {
				r.policyMu.RLock()
				if r.policyGen != policyGen {
					resIP = nil
					resErr = errors.New("DNS policy changed during lookup")
				} else {
					if domainResourceFound {
						resErr = r.IPPool.SetIPDomain(resIP, host, domainResources)
					} else if r.IPPool.ConflictsWithFake(resIP, host) {
						resErr = errors.New("DNS answer conflicts with another synthetic address")
					}
					if resErr != nil {
						resIP = nil
					}
				}
				r.policyMu.RUnlock()
			}
		}
	}()

	r.policyMu.RLock()
	policyGen = r.policyGen
	domainIndex := r.domainIndex
	useRemoteDNS := r.useRemoteDNS
	if domain, resources, found := matchDomainResource(domainIndex, host); found {
		domainResourceFound = true
		domainResources = resources
		ctx = context.WithValue(ctx, ContextKeyDomainResource, resources)
		log.DebugPrintf("Domain resource found: %s", domain)
	}

	key := host
	if family != "" {
		key = family + "/" + host
	}
	matchesFamily := func(ip net.IP) bool { return family == "" || (family == "ip4") == (ip.To4() != nil) }
	if ip, found := r.permanentDNS[host]; found {
		r.policyMu.RUnlock()
		if !matchesFamily(ip) {
			return ctx, nil, nil
		}
		return ctx, ip, nil
	}

	if r.dnsResource != nil {
		if ips, found := r.dnsResource[host]; found && len(ips) > 0 {
			if family != "" {
				filtered := make([]net.IP, 0, len(ips))
				for _, ip := range ips {
					if matchesFamily(ip) {
						filtered = append(filtered, ip)
					}
				}
				if len(filtered) == 0 {
					r.policyMu.RUnlock()
					return ctx, nil, nil
				}
				ips = filtered
			}
			cursorValue, _ := r.dnsResourceCursor.LoadOrStore(key, &atomic.Uint64{})
			cursor := cursorValue.(*atomic.Uint64)
			ip := ips[(cursor.Add(1)-1)%uint64(len(ips))]
			r.policyMu.RUnlock()
			log.Printf("%s -> %s", host, ip.String())
			return ctx, ip, nil
		}
	}
	if fake, _ := ctx.Value(ContextKeyFakeIP).(bool); fake && syntheticEligible(domainResources) && r.IPPool != nil {
		if family == "ip6" {
			r.policyMu.RUnlock()
			return ctx, nil, nil
		}
		if ip := r.IPPool.GenerateIP(host, domainResources); ip != nil && matchesFamily(ip) {
			r.policyMu.RUnlock()
			return ctx, ip, nil
		}
	}
	// Ordinary upstream answers cannot substitute for a requested synthetic address.
	if cachedIP, found := r.getDNSCache(key); found {
		r.policyMu.RUnlock()
		log.Printf("%s -> %s", host, cachedIP.String())
		return ctx, cachedIP, nil
	}
	route := r.routeLocked()
	r.policyMu.RUnlock()

	// A DNS question already contains the complete name. Keep the normalized
	// policy/cache key, but prevent net.Resolver from appending local search
	// domains to the question. Ordinary proxy lookups may still use short names.
	lookupName := host
	if family != "" && net.ParseIP(host) == nil {
		lookupName += "."
	}

	if useRemoteDNS {
		servers := route.servers
		sameServer := servers.primary != "" && servers.secondary != "" && (servers.primary == servers.secondary || net.ParseIP(servers.primary).Equal(net.ParseIP(servers.secondary)))
		paired := servers.secondaryViaVPN && servers.primary != "" && servers.secondary != "" && !sameServer
		primary := func(lookupCtx context.Context) (net.IP, error) {
			if family != "" {
				return r.resolveRemote(route, lookupCtx, lookupName, family)
			}
			ip, err := r.resolveRemote(route, lookupCtx, host, "ip4")
			if err != nil && lookupCtx.Err() == nil {
				return r.resolveRemote(route, lookupCtx, host, "ip6")
			}
			return ip, err
		}
		ip, err := r.resolveCoordinated(ctx, resolutionKey{policyGen, key}, func(lookupCtx context.Context) (net.IP, error) {
			if !paired {
				return primary(lookupCtx)
			}
			return lookupPolicyDNS(lookupCtx, 1500*time.Millisecond, policyDNSQueryTimeout, primary, func(ctx context.Context) (net.IP, error) {
				_, ip, err := route.resolveSecondaryFamily(ctx, lookupName, family)
				return ip, err
			})
		})
		if err != nil {
			if ctx.Err() != nil {
				return ctx, nil, ctx.Err()
			}
			if paired || sameServer || errors.Is(err, context.Canceled) || errors.Is(err, net.ErrClosed) {
				return ctx, nil, err
			}
			log.Printf("Resolve address failed using remote DNS: %s, using secondary DNS instead", host)
			if family == "" || !dnsNotFound(err) {
				return r.lookupSecondary(ctx, route, policyGen, lookupName, family)
			}
			// A secondary resolver may know a name missing from the VPN's
			// view. Bound that extra lookup so a silent server cannot consume
			// the DNS handler's entire deadline and mask a valid negative.
			fallbackCtx, cancel := context.WithTimeout(ctx, policyDNSQueryTimeout)
			defer cancel()
			_, fallbackIP, fallbackErr := r.lookupSecondary(fallbackCtx, route, policyGen, lookupName, family)
			if ctx.Err() != nil {
				return ctx, nil, ctx.Err()
			}
			if fallbackErr != nil && !errors.Is(fallbackErr, context.Canceled) && !errors.Is(fallbackErr, net.ErrClosed) {
				return ctx, nil, err
			}
			return ctx, fallbackIP, fallbackErr
		}
		r.policyMu.RLock()
		if r.policyGen == policyGen {
			r.setDNSCache(key, ip)
		}
		r.policyMu.RUnlock()
		log.Printf("%s -> %s", host, ip.String())
		return ctx, ip, nil
	} else {
		return r.lookupSecondary(ctx, route, policyGen, lookupName, family)
	}
}

func (r *Resolver) resolveCoordinated(ctx context.Context, host resolutionKey, lookup func(context.Context) (net.IP, error)) (net.IP, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	r.resolutionMu.Lock()
	if r.resolutionClosed {
		r.resolutionMu.Unlock()
		return nil, net.ErrClosed
	}
	call := r.resolutions[host]
	if call == nil {
		lookupCtx, cancel := context.WithCancel(context.Background())
		call = &sharedResolution{ctx: lookupCtx, cancel: cancel, done: make(chan struct{})}
		if r.resolutions == nil {
			r.resolutions = make(map[resolutionKey]*sharedResolution)
		}
		r.resolutions[host] = call
		r.activeResolutions.Add(1)
		go r.runResolution(host, call, lookup)
	}
	call.waiters++
	r.resolutionMu.Unlock()

	select {
	case <-ctx.Done():
		r.releaseResolutionWaiter(host, call)
		return nil, ctx.Err()
	case <-call.done:
		return call.ip, call.err
	}
}

func (r *Resolver) runResolution(host resolutionKey, call *sharedResolution, lookup func(context.Context) (net.IP, error)) {
	call.ip, call.err = lookup(call.ctx)
	r.resolutionMu.Lock()
	if r.resolutions[host] == call {
		delete(r.resolutions, host)
	}
	r.resolutionMu.Unlock()
	call.cancel()
	r.activeResolutions.Add(-1)
	close(call.done)
}

func (r *Resolver) releaseResolutionWaiter(host resolutionKey, call *sharedResolution) {
	r.resolutionMu.Lock()
	if r.resolutions[host] == call {
		call.waiters--
		if call.waiters == 0 {
			delete(r.resolutions, host)
			call.cancel()
		}
	}
	r.resolutionMu.Unlock()
}

func matchDomainResource(index *domainResourceIndex, host string) (string, []client.DomainResource, bool) {
	return index.Match(host)
}

func (r *Resolver) resolveRemote(route dnsRoute, ctx context.Context, host, family string) (net.IP, error) {
	udp, tcp := route.udp, route.tcp
	if route.tcpOnly || route.preferTCP {
		ips, err := tcp.LookupIP(ctx, family, host)
		return firstIP(ips, err)
	}

	ips, udpFailed, err := lookupIPWithTCPFallback(
		ctx,
		host, family,
		udp.LookupIP,
		tcp.LookupIP,
		remoteDNSTCPFallbackDelay,
	)
	if err != nil {
		return nil, err
	}
	if udpFailed {
		// An old upstream may finish its fallback after a policy change.
		r.policyMu.RLock()
		if r.remoteUDPResolver == udp && ctx.Err() == nil {
			r.preferTCPTemporarily()
		}
		r.policyMu.RUnlock()
	}
	return firstIP(ips, nil)
}

func lookupIPWithTCPFallback(ctx context.Context, host, family string, udpLookup, tcpLookup lookupIPFunc, fallbackDelay time.Duration) ([]net.IP, bool, error) {
	lookupCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	udpResult := make(chan dnsLookupResult, 1)
	go func() {
		ips, err := udpLookup(lookupCtx, family, host)
		udpResult <- dnsLookupResult{ips: ips, err: err}
	}()

	timer := time.NewTimer(fallbackDelay)
	defer timer.Stop()
	var tcpResult chan dnsLookupResult
	var udpErr, tcpErr error
	udpDone := false
	tcpDone := false

	startTCP := func() {
		if tcpResult != nil {
			return
		}
		tcpResult = make(chan dnsLookupResult, 1)
		go func() {
			ips, err := tcpLookup(lookupCtx, family, host)
			tcpResult <- dnsLookupResult{ips: ips, err: err}
		}()
	}

	for {
		select {
		case result := <-udpResult:
			udpDone = true
			if result.err == nil || dnsNotFound(result.err) {
				return result.ips, false, result.err
			}
			udpErr = result.err
			startTCP()
			if tcpDone {
				return nil, true, errors.Join(udpErr, tcpErr)
			}
		case result := <-tcpResult:
			tcpDone = true
			if result.err == nil || dnsNotFound(result.err) {
				return result.ips, udpDone, result.err
			}
			tcpErr = result.err
			if udpDone {
				return nil, true, errors.Join(udpErr, tcpErr)
			}
		case <-timer.C:
			startTCP()
		case <-ctx.Done():
			return nil, false, ctx.Err()
		}
	}
}

func (r *Resolver) preferTCPTemporarily() {
	r.tcpLock.Lock()
	defer r.tcpLock.Unlock()
	r.useTCP = true
	if r.timer == nil {
		var current *time.Timer
		current = time.AfterFunc(10*time.Minute, func() {
			r.tcpLock.Lock()
			defer r.tcpLock.Unlock()
			if r.timer == current {
				r.useTCP = false
				r.timer = nil
			}
		})
		r.timer = current
	}
}

func (r *Resolver) resetTCPPreference() {
	r.tcpLock.Lock()
	defer r.tcpLock.Unlock()
	if r.timer != nil {
		r.timer.Stop()
		r.timer = nil
	}
	r.useTCP = false
}

func firstIP(ips []net.IP, err error) (net.IP, error) {
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, errors.New("DNS lookup returned no addresses")
	}

	return ips[0], nil
}

func normalizeHostname(host string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
}

// LookupRemoteIPv4 performs a fresh keepalive query against the current
// VPN resolver, without falling back to the host or using the DNS cache.
func (r *Resolver) LookupRemoteIPv4(ctx context.Context, host string) (net.IP, error) {
	r.policyMu.RLock()
	route := r.routeLocked()
	enabled, gen := r.useRemoteDNS, r.policyGen
	r.policyMu.RUnlock()
	if !enabled || route.servers.primary == "" {
		return nil, errors.New("remote DNS unavailable")
	}
	return r.resolveCoordinated(ctx, resolutionKey{gen, "keepalive/" + host}, func(lookup context.Context) (net.IP, error) { return r.resolveRemote(route, lookup, host, "ip4") })
}

func (r *Resolver) RemoteUDPResolver() (*net.Resolver, error) {
	r.policyMu.RLock()
	defer r.policyMu.RUnlock()
	if r.remoteUDPResolver != nil {
		return r.remoteUDPResolver, nil
	} else {
		return nil, errors.New("remote UDP resolver is nil")
	}
}

func (r *Resolver) RemoteTCPResolver() (*net.Resolver, error) {
	r.policyMu.RLock()
	defer r.policyMu.RUnlock()
	if r.remoteTCPResolver != nil {
		return r.remoteTCPResolver, nil
	} else {
		return nil, errors.New("remote TCP resolver is nil")
	}
}

func (r *Resolver) ResolveWithSecondaryDNS(ctx context.Context, host string) (context.Context, net.IP, error) {
	r.policyMu.RLock()
	route, gen := r.routeLocked(), r.policyGen
	r.policyMu.RUnlock()
	return r.lookupSecondary(ctx, route, gen, host, "")
}

func (r *Resolver) lookupSecondary(ctx context.Context, route dnsRoute, gen uint64, host, family string) (context.Context, net.IP, error) {
	ip, err := r.resolveCoordinated(ctx, resolutionKey{gen, "secondary/" + family + "/" + host}, func(lookup context.Context) (net.IP, error) {
		_, ip, err := route.resolveSecondaryFamily(lookup, host, family)
		return ip, err
	})
	return ctx, ip, err
}

func (route dnsRoute) resolveSecondaryFamily(ctx context.Context, host, family string) (context.Context, net.IP, error) {
	if family != "" {
		secondary, tcp := route.secondary, route.secondaryTCP
		var ips []net.IP
		var err error
		if route.servers.secondaryViaVPN && tcp != nil && !route.tcpOnly {
			ips, _, err = lookupIPWithTCPFallback(ctx, host, family, secondary.LookupIP, tcp.LookupIP, remoteDNSTCPFallbackDelay)
		} else {
			ips, err = secondary.LookupIP(ctx, family, host)
		}
		ip, err := firstIP(ips, err)
		return ctx, ip, err
	}
	result, ip, err := route.resolveSecondaryFamily(ctx, host, "ip4")
	if err != nil && ctx.Err() == nil {
		return route.resolveSecondaryFamily(ctx, host, "ip6")
	}
	return result, ip, err
}

func (r *Resolver) Close() {
	r.closeOnce.Do(func() {
		r.resolutionMu.Lock()
		r.resolutionClosed = true
		for host, call := range r.resolutions {
			delete(r.resolutions, host)
			call.cancel()
		}
		r.resolutionMu.Unlock()
		r.resetTCPPreference()
	})
}

func NewResolver(stack stack.Stack, remoteDNSServer, secondaryDNSServer string, ttl uint64, domainResources client.DomainResources, dnsResource map[string][]net.IP, useRemoteDNS bool) *Resolver {
	resolver := &Resolver{
		ttl:          ttl,
		domainIndex:  newDomainResourceIndex(domainResources),
		dnsResource:  dnsResource,
		dnsCache:     cache.New(time.Duration(ttl)*time.Second, time.Duration(ttl)*2*time.Second),
		useRemoteDNS: useRemoteDNS,
	}

	resolver.vpn = stack
	resolver.upstreams = upstreamServers{primary: remoteDNSServer, secondary: secondaryDNSServer}
	if s, ok := stack.(interface{ TCPOnly() bool }); ok {
		resolver.tcpOnly = s.TCPOnly()
	}
	resolver.initResolversLocked()
	var err error
	resolver.IPPool, err = ippool.NewIPPool[[]client.DomainResource]("198.18.0.0/16")
	if err != nil {
		log.Fatalf("Create Fake IP Pool failed: %v", err)
	}

	return resolver
}

func (resolver *Resolver) initResolversLocked() {
	servers, stack, tcpOnly := resolver.upstreams, resolver.vpn, resolver.tcpOnly
	// Go's resolver normally asks for UDP first, even on a TCP-only stack.
	// A stream returned by Dial is framed as DNS over TCP by net.Resolver.
	newUpstream := func(secondary, forceTCP bool) *net.Resolver {
		return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, address string) (net.Conn, error) {

			server := servers.primary
			if secondary {
				server = servers.secondary
				if !servers.secondaryViaVPN {
					if server != "" {
						address = net.JoinHostPort(server, "53")
					}
					return (&net.Dialer{}).DialContext(ctx, network, address)
				}
			}
			ip := net.ParseIP(server)
			if ip == nil {
				return nil, fmt.Errorf("invalid VPN DNS server %q", server)
			}
			if stack == nil {
				return nil, errors.New("VPN DNS requires a network stack")
			}
			if forceTCP || tcpOnly || strings.HasPrefix(network, "tcp") {
				return stack.DialTCP(ctx, &net.TCPAddr{IP: ip, Port: 53})
			}
			return stack.DialUDP(ctx, &net.UDPAddr{IP: ip, Port: 53})
		}}
	}
	resolver.remoteUDPResolver = newUpstream(false, false)
	resolver.remoteTCPResolver = newUpstream(false, true)
	resolver.secondaryResolver = newUpstream(true, false)
	resolver.secondaryTCPResolver = newUpstream(true, true)
}

func (r *Resolver) SetUpstreams(primary, secondary string, useRemote, secondaryViaVPN bool) {
	r.policyMu.Lock()
	defer r.policyMu.Unlock()
	servers := upstreamServers{primary: primary, secondary: secondary, secondaryViaVPN: secondaryViaVPN}
	if r.upstreams == servers && r.useRemoteDNS == useRemote {
		return
	}
	r.setUpstreamsLocked(&servers, useRemote)
	r.resetPolicyCacheLocked(r.dnsResource)
}

func (r *Resolver) setUpstreamsLocked(servers *upstreamServers, useRemote bool) {
	if r.upstreams != *servers || r.useRemoteDNS != useRemote {
		r.resetTCPPreference()
	}
	r.upstreams = *servers
	r.useRemoteDNS = useRemote
}

// IsUpstream reports whether a DNS packet is already addressed to the configured resolvers.
func (r *Resolver) IsUpstream(ip net.IP) bool {
	r.policyMu.RLock()
	servers := r.upstreams
	r.policyMu.RUnlock()
	return ip != nil && (ip.Equal(net.ParseIP(servers.primary)) || ip.Equal(net.ParseIP(servers.secondary)))
}

// StaticDNSAddresses returns the configured address set for local DNS replies.
// Dialers still rotate a single selected address for each connection.
func (r *Resolver) StaticDNSAddresses(host string) ([]net.IP, bool) {
	r.policyMu.RLock()
	defer r.policyMu.RUnlock()
	host = normalizeHostname(host)
	addresses, found := r.dnsResource[host]
	if ip, ok := r.permanentDNS[host]; ok {
		addresses, found = []net.IP{ip}, true
	}
	if found && r.IPPool != nil {
		_, rules, match := matchDomainResource(r.domainIndex, host)
		valid := make([]net.IP, 0, len(addresses))
		for _, ip := range addresses {
			if match {
				if err := r.IPPool.SetIPDomain(ip, host, rules); err != nil {
					continue
				}
			} else if r.IPPool.ConflictsWithFake(ip, host) {
				continue
			}
			valid = append(valid, ip)
		}
		addresses = valid
	}
	return addresses, found
}

func syntheticEligible(rules []client.DomainResource) bool {
	for _, rule := range rules {
		if rule.ExcludedBy != "" || (rule.MatchFullHost && (!rule.AddrPretend || rule.EnableTCPPrefL3 || rule.Protocol != "tcp")) {
			return false
		}
	}
	return len(rules) > 0
}
