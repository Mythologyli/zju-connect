package atrust

import (
	"context"
	"maps"
	"reflect"
	"slices"

	"github.com/mythologyli/zju-connect/client"
	"github.com/mythologyli/zju-connect/internal/ipresource"
	"github.com/mythologyli/zju-connect/resolve"
)

// CurrentResourceSnapshot returns an immutable view; nil means setup has not
// installed a policy yet.
func (c *Client) CurrentResourceSnapshot() *client.ResourceSnapshot {
	c.BestNodesRWMutex.RLock()
	defer c.BestNodesRWMutex.RUnlock()
	return c.resourceSnapshot
}

// ResourceChanges coalesces notifications for one consumer. Subscribe before
// the initial read, and read the current snapshot after each notification.
func (c *Client) ResourceChanges() <-chan struct{} {
	c.BestNodesRWMutex.Lock()
	defer c.BestNodesRWMutex.Unlock()
	if c.resourceChanged == nil {
		c.resourceChanged = make(chan struct{}, 1)
	}
	return c.resourceChanged
}

func (c *Client) currentResourceIndex() *ipresource.Index {
	c.BestNodesRWMutex.RLock()
	defer c.BestNodesRWMutex.RUnlock()
	return c.resourceIndex
}

func (c *Client) parseResource(body []byte) error {
	return c.replaceResources(context.Background(), body, false, nil)
}

func (c *Client) refreshResources(ctx context.Context, body []byte, probe func(map[string]NodeGroup) map[string]string) error {
	return c.replaceResources(ctx, body, true, probe)
}

func (c *Client) replaceResources(ctx context.Context, body []byte, refresh bool, probe func(map[string]NodeGroup) map[string]string) error {
	c.resourceApplyMu.Lock()
	defer c.resourceApplyMu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	// Build all maps and indexes before making this generation visible.
	next := &Client{serverAddress: c.serverAddress}
	if err := next.decodeResource(body, refresh); err != nil {
		return err
	}
	snapshot := &client.ResourceSnapshot{
		IPSet: next.ipSet, IPResources: next.ipResources,
		DomainResources: next.domainResources, DNSResource: next.dnsResource, DNSServers: next.dnsServers,
	}
	c.BestNodesRWMutex.RLock()
	groupsChanged := !reflect.DeepEqual(c.NodeGroups, next.NodeGroups) || c.MajorNodeGroup != next.MajorNodeGroup
	unchanged := !groupsChanged && reflect.DeepEqual(snapshot, c.resourceSnapshot)
	c.BestNodesRWMutex.RUnlock()
	if unchanged {
		return nil
	}
	var best map[string]string
	if probe != nil && groupsChanged {
		best = probe(next.NodeGroups)
	}

	domainIndex := resolve.NewDomainResourceIndex(next.domainResources)
	c.BestNodesRWMutex.Lock()
	if err := ctx.Err(); err != nil {
		c.BestNodesRWMutex.Unlock()
		return err
	}

	c.resourceSnapshot = snapshot
	c.domainIndex = domainIndex
	c.ipSet, c.ipResources, c.resourceIndex = next.ipSet, next.ipResources, next.resourceIndex
	c.domainResources, c.dnsResource = next.domainResources, next.dnsResource
	c.dnsServer, c.dnsServers = next.dnsServer, next.dnsServers
	c.NodeGroups, c.MajorNodeGroup = next.NodeGroups, next.MajorNodeGroup
	if probe != nil && groupsChanged {
		c.BestNodes = retainReachableNodes(next.NodeGroups, c.BestNodes, best)
	}
	c.nodeRevision++
	if c.resourceChanged != nil {
		select {
		case c.resourceChanged <- struct{}{}:
		default:
		}
	}
	c.BestNodesRWMutex.Unlock()

	if refresh {
		c.revokeStaleTCP()
		c.l3TunnelMu.Lock()
		tunnel := c.l3Tunnel
		c.l3TunnelMu.Unlock()
		if tunnel != nil {
			tunnel.prunePolicyQueues(l3Policy{next.resourceIndex, domainIndex})
		}
	}
	if refresh && groupsChanged {
		c.evictStaleNodes()
	}
	if refresh {
		c.ipUpdateMu.RLock()
		ready := c.ipv6UpdateHandler != nil
		c.ipUpdateMu.RUnlock()
		if ready {
			c.prepareIPv6Regions()
		}
	}
	return nil
}

func (c *Client) evictStaleNodes() {
	c.l3TunnelMu.Lock()
	tunnel := c.l3Tunnel
	c.l3TunnelMu.Unlock()
	if tunnel == nil {
		return
	}
	c.BestNodesRWMutex.RLock()
	defer c.BestNodesRWMutex.RUnlock()
	tunnel.evictStaleRegions(c.BestNodes, c.MajorNodeGroup, c.regionConfiguredLocked)
}

type l3Policy struct {
	ips     *ipresource.Index
	domains *resolve.DomainResourceIndex
}

func (c *Client) allowsL3(meta packetMeta, appID, group string) bool {
	c.BestNodesRWMutex.RLock()
	policy := l3Policy{c.resourceIndex, c.domainIndex}
	c.BestNodesRWMutex.RUnlock()
	return policy.allows(meta, appID, group)
}

func (p l3Policy) allows(meta packetMeta, appID, group string) bool {
	protocol, port := protoName(meta.proto), int(meta.dstPort)
	if meta.domain.host != "" {
		_, rules, found := p.domains.Match(meta.domain.host)
		if !found || client.DomainResourceExcluded(rules, protocol, port) {
			return false
		}
		r, ok := client.MatchDomainResource(rules, protocol, port)
		// The controller reserves masqueraded domains for TCP proxying.
		return ok && !r.AddrPretend && r.AppID == appID && r.NodeGroupID == group &&
			(protocol != "tcp" || r.EnableTCPPrefL3) && domainForRule(meta.domain.host, r) == meta.domain
	}
	if protocol == "icmp" {
		port = -1
	}
	r, ok := matchL3IPResource(p.ips, meta.dstIP, protocol, port)
	return ok && r.AppID == appID && r.NodeGroupID == group
}

func (t *L3Tunnel) prunePolicyQueues(policy l3Policy) {
	t.connsMu.Lock()
	managers, connections := maps.Clone(t.conntrackMgrs), maps.Clone(t.conns)
	t.connsMu.Unlock()
	for _, manager := range managers {
		manager.mu.Lock()
		for _, ct := range manager.byID {
			if !policy.allows(ct.authMeta, ct.appID, ct.nodeGroupID) {
				manager.removeLocked(ct, client.ErrResourceNotFound)
			}
		}
		manager.mu.Unlock()
	}
	for _, conn := range connections {
		conn.vipMu.Lock()
		kept := conn.vipPending[:0]
		for _, item := range conn.vipPending {
			if policy.allows(item.meta, item.appID, item.group) {
				kept = append(kept, item)
			}
		}
		clear(conn.vipPending[len(kept):])
		conn.vipPending = kept
		conn.vipMu.Unlock()
	}
}

// A failed probe must not erase a still-configured route or resurrect a removed one.
func retainReachableNodes(groups map[string]NodeGroup, previous, probed map[string]string) map[string]string {
	best := make(map[string]string, len(groups))
	for id, nodes := range groups {
		if node := probed[id]; node != "" {
			best[id] = node
			continue
		}
		if old := previous[id]; old != "" && (slices.Contains(nodes.WAN, old) || slices.Contains(nodes.LAN, old)) {
			best[id] = old
		}
	}
	return best
}
