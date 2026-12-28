package atrust

import (
	"context"
	"reflect"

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
	c.BestNodesRWMutex.Unlock()
	return nil
}
