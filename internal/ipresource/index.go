package ipresource

import (
	"encoding/binary"
	"net"
	"net/netip"
	"sort"

	"github.com/mythologyli/zju-connect/client"
)

type indexedResource struct {
	resource client.IPResource
	start    netip.Addr
	end      netip.Addr
	order    int
}

type node struct {
	resource indexedResource
	maxEnd   netip.Addr
	left     *node
	right    *node
}

type Index struct {
	root *node
}

func New(resources []client.IPResource) *Index {
	indexed := make([]indexedResource, 0, len(resources))
	for order, resource := range resources {
		start, startOK := netip.AddrFromSlice(resource.IPMin)
		end, endOK := netip.AddrFromSlice(resource.IPMax)
		start, end = start.Unmap(), end.Unmap()
		if !startOK || !endOK || start.BitLen() != end.BitLen() || start.Compare(end) > 0 {
			continue
		}
		indexed = append(indexed, indexedResource{resource: resource, start: start, end: end, order: order})
	}
	sort.SliceStable(indexed, func(i, j int) bool { return indexed[i].start.Less(indexed[j].start) })
	return &Index{root: build(indexed)}
}

func build(resources []indexedResource) *node {
	if len(resources) == 0 {
		return nil
	}
	middle := len(resources) / 2
	n := &node{resource: resources[middle]}
	n.left = build(resources[:middle])
	n.right = build(resources[middle+1:])
	n.maxEnd = n.resource.end
	if n.left != nil && n.maxEnd.Less(n.left.maxEnd) {
		n.maxEnd = n.left.maxEnd
	}
	if n.right != nil && n.maxEnd.Less(n.right.maxEnd) {
		n.maxEnd = n.right.maxEnd
	}
	return n
}

func (i *Index) Match(destination net.IP, protocol string, port int) (client.IPResource, bool) {
	return i.match(destination, protocol, port, false, nil)
}

func (i *Index) MatchLast(destination net.IP, protocol string, port int) (client.IPResource, bool) {
	return i.match(destination, protocol, port, true, nil)
}

func (i *Index) MatchWhere(destination net.IP, protocol string, port int, accept func(client.IPResource) bool) (client.IPResource, bool) {
	return i.match(destination, protocol, port, false, accept)
}

func (i *Index) MatchLastWhere(destination net.IP, protocol string, port int, accept func(client.IPResource) bool) (client.IPResource, bool) {
	return i.match(destination, protocol, port, true, accept)
}

func (i *Index) match(destination net.IP, protocol string, port int, preferLast bool, accept func(client.IPResource) bool) (client.IPResource, bool) {
	ip, ok := netip.AddrFromSlice(destination)
	if !ok || i == nil || i.root == nil {
		return client.IPResource{}, false
	}
	var best *indexedResource
	i.root.match(ip.Unmap(), protocol, port, preferLast, accept, &best)
	// Controller rules choose the application before filtering by tunnel.
	if best == nil || (best.resource.ControllerPriority && accept != nil && !accept(best.resource)) {
		return client.IPResource{}, false
	}
	return best.resource, true
}

func (n *node) match(ip netip.Addr, protocol string, port int, preferLast bool, accept func(client.IPResource) bool, best **indexedResource) {
	if n.maxEnd.Less(ip) {
		return
	}
	if n.left != nil && !n.left.maxEnd.Less(ip) {
		n.left.match(ip, protocol, port, preferLast, accept, best)
	}
	resource := &n.resource
	if !ip.Less(resource.start) && !resource.end.Less(ip) &&
		(resource.resource.Protocol == protocol || resource.resource.Protocol == "all") &&
		(protocol == "icmp" || protocol == "icmp6" || resource.resource.PortMin <= port && port <= resource.resource.PortMax) &&
		(resource.resource.ControllerPriority || accept == nil || accept(resource.resource)) &&
		preferResource(resource, *best, protocol, port, preferLast) {
		*best = resource
	}
	if !ip.Less(resource.start) && n.right != nil && !n.right.maxEnd.Less(ip) {
		n.right.match(ip, protocol, port, preferLast, accept, best)
	}
}

func preferResource(candidate, best *indexedResource, protocol string, port int, preferLast bool) bool {
	if best == nil {
		return true
	}
	if candidate.resource.ControllerPriority && best.resource.ControllerPriority {
		priority := func(r *indexedResource) int {
			return client.ResourceMatchPriority(r.start == r.end, r.resource.Protocol == protocol, r.resource.SinglePort && r.resource.PortMin == port && r.resource.PortMax == port)
		}
		a, b := priority(candidate), priority(best)
		if a != b {
			return a < b
		}
		if candidate.resource.TUN2WEB != best.resource.TUN2WEB {
			return !candidate.resource.TUN2WEB
		}
		return candidate.order < best.order
	}
	if preferLast {
		return candidate.order > best.order
	}
	return candidate.order < best.order
}

func IPv4Uint32(ip net.IP) (uint32, bool) {
	ip = ip.To4()
	if ip == nil {
		return 0, false
	}
	return binary.BigEndian.Uint32(ip), true
}
