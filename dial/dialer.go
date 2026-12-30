package dial

import (
	"context"
	"errors"
	"net"
	"strconv"
	"strings"
	"sync"

	"github.com/mythologyli/zju-connect/client"
	"github.com/mythologyli/zju-connect/internal/ipresource"
	"github.com/mythologyli/zju-connect/log"
	"github.com/mythologyli/zju-connect/resolve"
	"github.com/mythologyli/zju-connect/stack"
)

// ErrACLDenied is returned by DialIPPort when the caller forced VPN routing
// (via alwaysUseVPN / proxy_all) for a destination that the sangfor server
// would not accept. Sending it through the L3 tunnel would cause the server
// to terminate the entire session with cmd 0x08 SHUTDOWN, killing all other
// in-flight connections. Refusing here mirrors what the official EasyConnect
// client does and keeps the tunnel alive.
var ErrACLDenied = errors.New("destination not in sangfor IPResources whitelist (would trigger tunnel SHUTDOWN)")

type Dialer struct {
	resourceMu           sync.RWMutex
	stack                stack.Stack
	resolver             *resolve.Resolver
	ipResources          []client.IPResource
	resourceIndex        *ipresource.Index
	alwaysUseVPN         bool
	dialDirectHTTPProxy  string // format: "ip:port"
	dialDirectSocksProxy string // WORKING IN PROCESS
}

// dialDirectIP need have a `hostAddr` parameter, which will be passed to PROXY. But `hostAddr` maybe empty, ipAddr never be empty.
func (d *Dialer) dialDirectIP(ctx context.Context, network, ipAddr string, hostAddr string) (net.Conn, error) {
	// only support http proxy now and tcp network type
	if d.dialDirectHTTPProxy != "" && network == "tcp" {
		usedAddr := ipAddr
		if hostAddr != "" {
			usedAddr = hostAddr
		}
		return d.dialDirectWithHTTPProxy(ctx, usedAddr)
		// only support tcp for socks proxy
	} else if d.dialDirectSocksProxy != "" && network == "tcp" {
		if hostAddr != "" {
			return d.dialDirectWithSocksProxy(ctx, network, hostAddr, false)
		} else {
			return d.dialDirectWithSocksProxy(ctx, network, ipAddr, true)
		}
	} else {
		return d.dialDirectWithoutProxy(ctx, network, ipAddr)
	}
}

func (d *Dialer) dialDirectHost(ctx context.Context, network, hostAddr string) (net.Conn, error) {
	// only support http proxy now and tcp network type
	if d.dialDirectHTTPProxy != "" && network == "tcp" {
		return d.dialDirectWithHTTPProxy(ctx, hostAddr)
		// only support tcp for socks proxy
	} else if d.dialDirectSocksProxy != "" && network == "tcp" {
		return d.dialDirectWithSocksProxy(ctx, network, hostAddr, false)
	} else {
		return d.dialDirectWithoutProxy(ctx, network, hostAddr)
	}
}

func (d *Dialer) DialIPPort(ctx context.Context, network, ipAddr string) (net.Conn, error) {
	ip, portStr, err := net.SplitHostPort(ipAddr)
	if err != nil {
		return nil, errors.New("Invalid address: " + ipAddr)
	}

	hostAddr := ""
	if host, ok := ctx.Value(resolve.ContextKeyResolveHost).(string); ok && host != "" {
		hostAddr = net.JoinHostPort(host, portStr)
	}

	port, err := strconv.Atoi(portStr)
	if err != nil {
		return nil, errors.New("Invalid port in address: " + ipAddr)
	}

	d.resourceMu.RLock()
	index, hasIPPolicy := d.resourceIndex, d.ipResources != nil
	d.resourceMu.RUnlock()
	var useVPN = false
	var target *net.IPAddr

	if pureIp := net.ParseIP(ip); pureIp != nil {
		target = &net.IPAddr{IP: pureIp}
	} else {
		log.Printf("Illegal situation, host is not pure IP format: %s", ip)
		return d.dialDirectIP(ctx, network, ipAddr, hostAddr)
	}

	if d.alwaysUseVPN {
		useVPN = true
	}

	// Track whether dst:port matches any sangfor-issued resource. We always
	// run both resource lookups (even if useVPN was already forced true by
	// alwaysUseVPN) so we can enforce the server-side ACL client-side.
	resource, matchedResource, excluded := domainRoute(ctx, network, port)
	if excluded {
		if d.alwaysUseVPN {
			return nil, ErrACLDenied
		}
		return d.dialDirectIP(ctx, network, ipAddr, hostAddr)
	}
	if matchedResource {
		ctx = context.WithValue(ctx, resolve.ContextKeyDomainResource, resource)
		useVPN = true
	}

	if !matchedResource && hasIPPolicy {
		if resource, matched := matchIPResourceForTunnel(index, target.IP, network, port); matched {
			ctx = context.WithValue(ctx, resolve.ContextKeyIPResource, resource)
			useVPN = true
			matchedResource = true
		}
	}

	// Client-side ACL enforcement: if alwaysUseVPN forced VPN routing for a
	// dst:port that isn't in the server-issued resource list, sending it
	// upstream causes sangfor to terminate the L3 tunnel (cmd 0x08 SHUTDOWN
	// on the next handshake). The official EasyConnect client filters here
	// via CSClient before traffic ever reaches the tunnel; we do the same.
	// Skipped when IPResources are unavailable (parse_resource=false), since
	// we have no whitelist to enforce. An empty but non-nil slice still means
	// resources were parsed and no IP destinations are allowed.
	if useVPN && !matchedResource && hasIPPolicy {
		log.Printf("ACL: refusing %s/%s — not in sangfor IPResources whitelist (would trigger tunnel SHUTDOWN)", ipAddr, network)
		return nil, ErrACLDenied
	}

	if useVPN {
		if network == "tcp" {
			log.Printf("%s -> VPN", ipAddr)

			return d.stack.DialTCP(ctx, &net.TCPAddr{
				IP:   target.IP,
				Port: port,
			})
		} else if network == "udp" {
			log.Printf("%s -> VPN", ipAddr)

			return d.stack.DialUDP(ctx, &net.UDPAddr{
				IP:   target.IP,
				Port: port,
			})
		} else {
			log.Printf("VPN only support TCP/UDP. Connection to %s will use direct connection", ipAddr)
			return d.dialDirectIP(ctx, network, ipAddr, hostAddr)
		}
	} else {
		return d.dialDirectIP(ctx, network, ipAddr, hostAddr)
	}
}

// Resolve puts the matched host rules in the context even on lookup failure.
// Apply the same exclusions and port/protocol selection on both paths.
func domainRoute(ctx context.Context, network string, port int) (resource client.DomainResource, matched, excluded bool) {
	var rules []client.DomainResource
	switch resources := ctx.Value(resolve.ContextKeyDomainResource).(type) {
	case []client.DomainResource:
		rules = resources
	case client.DomainResource:
		rules = []client.DomainResource{resources}
	default:
		return client.DomainResource{}, false, false
	}
	if client.DomainResourceExcluded(rules, network, port) {
		return client.DomainResource{}, false, true
	}
	resource, matched = matchDomainResourceForTunnel(rules, network, port)
	return resource, matched, false
}

func matchDomainResourceForTunnel(resources []client.DomainResource, network string, port int) (client.DomainResource, bool) {
	if network == "tcp" {
		if resource, ok := client.MatchDomainResourceWhere(resources, network, port, func(resource client.DomainResource) bool {
			return !resource.EnableTCPPrefL3
		}); ok {
			return resource, true
		}
	}
	return client.MatchDomainResource(resources, network, port)
}

func matchesIPResource(index *ipresource.Index, target net.IP, network string, port int) bool {
	_, ok := matchIPResourceForTunnel(index, target, network, port)
	return ok
}

func matchIPResourceForTunnel(index *ipresource.Index, target net.IP, network string, port int) (client.IPResource, bool) {
	if network == "tcp" {
		if resource, ok := index.MatchWhere(target, network, port, func(resource client.IPResource) bool {
			return !resource.EnableTCPPrefL3
		}); ok {
			return resource, true
		}
	}
	return index.Match(target, network, port)
}

func (d *Dialer) Dial(ctx context.Context, network string, addr string) (net.Conn, error) {
	// Scoped IPv6 addresses select a local interface.
	if scopedHost, _, err := net.SplitHostPort(addr); err == nil && strings.Contains(scopedHost, "%") {
		return d.dialDirectIP(ctx, network, addr, "")
	}

	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return d.dialDirectHost(ctx, network, addr)
	}

	ip := net.ParseIP(host)
	if ip == nil {
		ctx, ip, err = d.resolver.Resolve(ctx, host)
		if err != nil || ip.To16() == nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			n, portErr := net.LookupPort(network, port)
			if portErr != nil && (d.alwaysUseVPN || ctx.Value(resolve.ContextKeyDomainResource) != nil) {
				return nil, portErr
			}
			_, matched, excluded := domainRoute(ctx, network, n)
			if d.alwaysUseVPN && excluded {
				return nil, ErrACLDenied
			}
			if d.alwaysUseVPN || matched {
				if err == nil {
					err = &net.DNSError{Err: "no IP address", Name: host, IsNotFound: true}
				}
				return nil, err
			}
			return d.dialDirectHost(ctx, network, addr)
		}
	}

	return d.DialIPPort(ctx, network, net.JoinHostPort(ip.String(), port))
}

func (d *Dialer) UpdateIPResources(resources []client.IPResource) {
	index := ipresource.New(resources)
	d.resourceMu.Lock()
	d.ipResources, d.resourceIndex = resources, index
	d.resourceMu.Unlock()
}

func NewDialer(stack stack.Stack, resolver *resolve.Resolver, ipResources []client.IPResource, alwaysUseVPN bool, dialDirectProxy string) *Dialer {
	dialHttpProxy := ""
	dialSocksProxy := ""
	if strings.HasPrefix(dialDirectProxy, "http://") {
		dialHttpProxy = strings.TrimPrefix(dialDirectProxy, "http://")
	} else if strings.HasPrefix(dialDirectProxy, "socks://") {
		dialSocksProxy = strings.TrimPrefix(dialDirectProxy, "socks://")
	} else if len(dialDirectProxy) > 0 {
		log.Println("暂不支持除[http/socks]之外的DialDirectProxy，忽略该配置项")
	}
	return &Dialer{
		stack:                stack,
		resolver:             resolver,
		ipResources:          ipResources,
		resourceIndex:        ipresource.New(ipResources),
		alwaysUseVPN:         alwaysUseVPN,
		dialDirectHTTPProxy:  dialHttpProxy,
		dialDirectSocksProxy: dialSocksProxy,
	}
}
