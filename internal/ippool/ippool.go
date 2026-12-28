package ippool

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"
)

type entry[T any] struct {
	addr      netip.Addr
	domain    string
	resource  T
	ambiguous bool
	expires   time.Time
}

const SyntheticTTL = time.Hour

type retiredAddress struct {
	addr  netip.Addr
	until time.Time
}

type IPPool[T any] struct {
	retired          []retiredAddress
	mu               sync.RWMutex
	fakeByDomain     map[string]*entry[T]
	ipToDomain       map[netip.Addr]*entry[T]
	maxIP, currentIP uint64
}

func NewIPPool[T any](cidr string) (*IPPool[T], error) {
	_, ipNet, err := net.ParseCIDR(cidr)
	if err != nil {
		return nil, err
	}

	ones, bits := ipNet.Mask.Size()
	if bits != 32 {
		return nil, errors.New("synthetic DNS range must be IPv4")
	}
	numIPs := uint64(1) << (bits - ones)
	minIP := uint64(binary.BigEndian.Uint32(ipNet.IP))

	return &IPPool[T]{
		fakeByDomain: make(map[string]*entry[T]),
		ipToDomain:   make(map[netip.Addr]*entry[T]),
		maxIP:        minIP + numIPs - 1,
		currentIP:    minIP + 2,
	}, nil
}

// ConflictsWithFake reports whether a real DNS answer would identify another
// application when the address is looked up on the TUN data path.
func (p *IPPool[T]) ConflictsWithFake(ip net.IP, host string) bool {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	e := p.ipToDomain[addr.Unmap()]
	return e != nil && e.domain != host && p.fakeByDomain[e.domain] == e
}

func (p *IPPool[T]) SetIPDomain(ip net.IP, domain string, res T) error {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return errors.New("invalid IP address")
	}
	addr = addr.Unmap()
	p.mu.Lock()
	defer p.mu.Unlock()

	// DNS answers are reverse lookups only. A real A/AAAA answer must never
	// replace the address reserved by GenerateIP, or steal its identity.
	if old := p.ipToDomain[addr]; old != nil && p.fakeByDomain[old.domain] == old {
		if old.domain != domain {
			return errors.New("address already reserved for a synthetic DNS binding")
		}
		old.resource = res
		return nil
	}
	now := time.Now()
	if old := p.ipToDomain[addr]; old != nil && now.Before(old.expires) && (old.ambiguous || old.domain != domain) {
		// Domain-aware callers still have their original context. Bare IPs
		// must not acquire the identity of the last name to resolve.
		p.ipToDomain[addr] = &entry[T]{addr: addr, ambiguous: true, expires: now.Add(SyntheticTTL)}
		return nil
	}
	p.ipToDomain[addr] = &entry[T]{addr: addr, domain: domain, resource: res, expires: now.Add(SyntheticTTL)}

	return nil
}

func (p *IPPool[T]) GenerateIP(domain string, res T) net.IP {
	p.mu.Lock()
	defer p.mu.Unlock()

	if e, ok := p.fakeByDomain[domain]; ok {
		return net.IP(e.addr.AsSlice())
	}

	now := time.Now()
	for len(p.retired) > 0 && !p.retired[0].until.After(now) {
		addr := p.retired[0].addr
		p.retired = p.retired[1:]
		if p.ipToDomain[addr] == nil {
			return p.reserve(addr, domain, res)
		}
	}
	// A controller may also publish real addresses inside the synthetic range.
	for p.currentIP <= p.maxIP {
		var raw [4]byte
		binary.BigEndian.PutUint32(raw[:], uint32(p.currentIP))
		p.currentIP++
		addr := netip.AddrFrom4(raw)
		if p.ipToDomain[addr] != nil {
			continue
		}
		return p.reserve(addr, domain, res)
	}
	return nil
}

func (p *IPPool[T]) reserve(addr netip.Addr, domain string, res T) net.IP {
	e := &entry[T]{addr: addr, domain: domain, resource: res}
	p.fakeByDomain[domain], p.ipToDomain[addr] = e, e
	return net.IP(addr.AsSlice())
}

func (p *IPPool[T]) GetDomain(ip net.IP) (string, T, bool) {
	name, res, ok, _ := p.LookupDomain(ip)
	return name, res, ok
}
func (p *IPPool[T]) LookupDomain(ip net.IP) (string, T, bool, bool) {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		var zero T
		return "", zero, false, false
	}
	p.mu.RLock()
	defer p.mu.RUnlock()

	if e, ok := p.ipToDomain[addr.Unmap()]; ok && (e.expires.IsZero() || time.Now().Before(e.expires)) {
		return e.domain, e.resource, !e.ambiguous, e.ambiguous
	}

	var zero T
	return "", zero, false, false
}

// RefreshMappings revalidates bindings without extending the original DNS lifetime.
// The callback runs under the pool lock and must not call back into the pool.
func (p *IPPool[T]) RefreshMappings(lookup func(string, netip.Addr, bool) (T, bool)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	for addr, e := range p.ipToDomain {
		if e.ambiguous && lookup != nil && now.Before(e.expires) {
			continue
		}
		fake := p.fakeByDomain[e.domain] == e
		if lookup != nil && (fake || now.Before(e.expires)) {
			if res, ok := lookup(e.domain, addr, fake); ok {
				e.resource = res
				continue
			}
		}
		delete(p.ipToDomain, addr)
		if fake {
			delete(p.fakeByDomain, e.domain)
			p.retired = append(p.retired, retiredAddress{addr, now.Add(SyntheticTTL)})
		}
	}
}
func (p *IPPool[T]) ClearMappings() { p.RefreshMappings(nil) }
