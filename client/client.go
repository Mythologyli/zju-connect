package client

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"unicode/utf8"

	"inet.af/netaddr"
)

var ErrResourceNotFound = errors.New("resource not found")

type DialContextFunc func(context.Context, string, string) (net.Conn, error)

// UnderlayDialer provides network connections used to reach the VPN server.
// Implementations must be safe for concurrent use. The caller owns the
// dialer lifecycle; clients do not close it.
type UnderlayDialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
	ExcludeIP(ip net.IP)
}

type IPResource struct {
	ControllerPriority bool
	FromDomain         bool // Address supplied with a domain rule, not an independent IP grant.
	TUN2WEB            bool
	SinglePort         bool
	IPMin              net.IP
	IPMax              net.IP
	PortMin            int
	PortMax            int
	Protocol           string
	AppID              string
	NodeGroupID        string
	EnableTCPPrefL3    bool
}

// ApplicationDomainPolicy preserves the address entry before its port list is expanded.
type ApplicationDomainPolicy struct {
	AuthDomain   string // First domain sent in L3 authorization when address pretending is disabled.
	TUN2WEB      bool
	Pattern      string
	ExcludeHosts []string
	SinglePort   bool
	Order        int
}

type DomainResource struct {
	ResolvedHost    string // Concrete DNS name on a TUN packet. Never a wildcard expression.
	Policy          *ApplicationDomainPolicy
	ExactHost       bool   // Filled by hostname lookup.
	ExcludedBy      string // Best matching exclusion for this application.
	ExclusionExact  bool
	PortMin         int
	PortMax         int
	Protocol        string
	AppID           string
	NodeGroupID     string
	EnableTCPPrefL3 bool
	AddrPretend     bool
	MatchFullHost   bool // Match the entire host against the application pattern.
}

type DomainResources map[string][]DomainResource

func MatchDomainResource(resources []DomainResource, network string, port int) (DomainResource, bool) {
	return MatchDomainResourceWhere(resources, network, port, nil)
}

func MatchDomainResourceWhere(resources []DomainResource, network string, port int, accept func(DomainResource) bool) (DomainResource, bool) {
	rule, matched, _ := selectDomainResource(resources, network, port, accept)
	return rule, matched
}

// DomainResourceExcluded reports an explicit exclusion for this host's application candidates.
func DomainResourceExcluded(resources []DomainResource, network string, port int) bool {
	_, _, excluded := selectDomainResource(resources, network, port, nil)
	return excluded
}

func selectDomainResource(resources []DomainResource, network string, port int, accept func(DomainResource) bool) (DomainResource, bool, bool) {
	best, mostSpecific := DomainResource{}, DomainResource{}
	bestPriority, mostSpecificPriority := 8, 8
	var excluded string
	var excludeExact bool
	for _, resource := range resources {
		protocolMatches := resource.Protocol == network || resource.Protocol == "all"
		portMatches := network == "icmp" || network == "icmp6" || resource.PortMin <= port && port <= resource.PortMax
		if !protocolMatches || !portMatches {
			continue
		}
		if resource.Policy == nil {
			if accept == nil || accept(resource) {
				return resource, true, false
			}
			continue
		}
		if resource.ExcludedBy != "" {
			if MoreSpecificDomain(resource.ExcludedBy, resource.ExclusionExact, excluded, excludeExact) {
				excluded, excludeExact = resource.ExcludedBy, resource.ExclusionExact
			}
			continue
		}

		priority := ResourceMatchPriority(resource.ExactHost, resource.Protocol == network, resource.Policy.SinglePort && resource.PortMin == port && resource.PortMax == port)
		if priority < bestPriority || priority == bestPriority && preferApplication(resource.Policy, best.Policy) {
			best, bestPriority = resource, priority
		}
		if mostSpecific.Policy == nil || MoreSpecificDomain(resource.Policy.Pattern, resource.ExactHost, mostSpecific.Policy.Pattern, mostSpecific.ExactHost) ||
			resource.Policy.Pattern == mostSpecific.Policy.Pattern && (priority < mostSpecificPriority || priority == mostSpecificPriority && preferApplication(resource.Policy, mostSpecific.Policy)) {
			mostSpecific, mostSpecificPriority = resource, priority
		}
	}
	if bestPriority == 8 {
		return DomainResource{}, false, excluded != ""
	}
	if excluded == "" {
		return best, accept == nil || accept(best), false
	}
	if MoreSpecificDomain(excluded, excludeExact, mostSpecific.Policy.Pattern, mostSpecific.ExactHost) {
		return DomainResource{}, false, excluded != ""
	}
	return mostSpecific, accept == nil || accept(mostSpecific), false

}

func preferApplication(a, b *ApplicationDomainPolicy) bool {
	if a.TUN2WEB != b.TUN2WEB {
		return !a.TUN2WEB
	}
	return a.Order < b.Order
}

// ResourceMatchPriority groups controller matches by the three exact fields, ahead of partial matches.
func ResourceMatchPriority(host, protocol, port bool) int {
	switch {
	case host && protocol && port:
		return 0
	case host && protocol:
		return 1
	case host && port:
		return 2
	case protocol && port:
		return 3
	case host:
		return 4
	case protocol:
		return 5
	case port:
		return 6
	default:
		return 7
	}
}

// MoreSpecificDomain compares two matching controller host patterns. Equal scores preserve the first candidate.
func MoreSpecificDomain(pattern string, exact bool, other string, otherExact bool) bool {
	if pattern == "" {
		return false
	}
	if other == "" || exact != otherExact {
		return other == "" || exact
	}
	return utf8.RuneCountInString(pattern)-strings.Count(pattern, "*") > utf8.RuneCountInString(other)-strings.Count(other, "*")
}

type Client interface {
	IP() (net.IP, error)
	IPSet() (*netaddr.IPSet, error)
	IPResources() ([]IPResource, error)
	DomainResources() (DomainResources, error)
	DNSResource() (map[string][]net.IP, error)
	DNSServer() (string, error)
	DNSServers() ([]string, error)

	CanUseTCPTunnel() bool
	DialTCP(ctx context.Context, addr *net.TCPAddr) (net.Conn, error)
	NewL3Conn() (io.ReadWriteCloser, error)
}

type IPUpdateHandlerSetter interface {
	SetIPUpdateHandler(func(net.IP) error)
}

func RegisterIPUpdateHandler(c Client, handler func(net.IP) error) bool {
	setter, ok := c.(IPUpdateHandlerSetter)
	if ok {
		setter.SetIPUpdateHandler(handler)
	}
	return ok
}

// ResourceSnapshot contains one generation of controller policy. Readers
// must treat the maps, slices and addresses as immutable.
type ResourceSnapshot struct {
	IPSet           *netaddr.IPSet
	IPResources     []IPResource
	DomainResources DomainResources
	DNSResource     map[string][]net.IP
	DNSServers      []string
}

// IPv6AddressProvider exposes a negotiated IPv6 VIP when the client has one.
type IPv6AddressProvider interface{ IPv6() net.IP }

func RegisterIPv6UpdateHandler(c Client, handler func(net.IP) error) bool {
	setter, ok := c.(interface{ SetIPv6UpdateHandler(func(net.IP) error) })
	if ok {
		setter.SetIPv6UpdateHandler(handler)
	}
	return ok
}
