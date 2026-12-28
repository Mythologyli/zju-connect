package atrust

import (
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/mythologyli/zju-connect/client"
	"github.com/mythologyli/zju-connect/log"
)

type L3Conn struct {
	fragments   ipFragments
	l3Tunnel    *L3Tunnel
	writePacket func([]byte) error
	queueMu     sync.Mutex
	queues      map[string]chan queuedL3Packet
	recvLock    sync.Mutex
	closeCh     chan struct{}
	closeOnce   sync.Once
}

// try best to read, if return err!=nil, please panic
func (c *L3Conn) Read(p []byte) (n int, err error) {
	c.recvLock.Lock()
	defer c.recvLock.Unlock()
	select {
	case data := <-c.l3Tunnel.dataChan:
		if len(p) < len(data) {
			return 0, io.ErrShortBuffer
		}
		n = copy(p, data)
		return n, nil
	case <-c.closeCh:
		return 0, net.ErrClosed
	case <-c.l3Tunnel.closeCh:
		return 0, io.EOF
	}
}

// try best to write, if return err!=nil, please panic
func (c *L3Conn) Write(p []byte) (n int, err error) {
	select {
	case <-c.closeCh:
		return 0, net.ErrClosed
	case <-c.l3Tunnel.closeCh:
		return 0, net.ErrClosed
	default:
	}
	n = len(p)
	p = c.fragments.packet(p)
	if p == nil {
		return n, nil
	}
	if c.writePacket != nil {
		err = c.writePacket(p)
	} else {
		err = c.l3Tunnel.processIPPacket(p)
	}
	return n, err
}

// The DNS lookup name is distinct from the application's configured first address.
type l3Domain struct{ host, authDomain string }

func domainForRule(host string, rule client.DomainResource) l3Domain {
	d := l3Domain{host: host}
	if rule.Policy != nil && !rule.AddrPretend {
		d.authDomain = rule.Policy.AuthDomain
	}
	return d
}

type queuedL3Packet struct {
	meta  packetMeta
	data  []byte
	appID string
}

// ReassembleIPv4Packet keeps non-initial fragments out of port-based policy matching.
func (c *L3Conn) ReassembleIPv4Packet(p []byte) []byte { return c.fragments.packet(p) }

// ReassembleIPv6Packet lets TUN inspect the transport header before choosing
// a DNS policy or TCP proxy. A nil result means no complete datagram yet.
func (c *L3Conn) ReassembleIPv6Packet(packet []byte) []byte {
	return c.fragments.packet(packet)
}

// EnqueuePacket isolates the device read loop from a slow or reconnecting region.
func (c *L3Conn) EnqueuePacket(packet []byte) (int, error) {
	select {
	case <-c.closeCh:
		return 0, net.ErrClosed
	case <-c.l3Tunnel.closeCh:
		return 0, net.ErrClosed
	default:
	}
	n := len(packet)
	packet = c.fragments.packet(packet)
	if packet == nil {
		return n, nil
	}
	meta, resource, err := c.l3Tunnel.packetResource(packet)
	if err != nil {
		return 0, err
	}
	_, err = c.enqueuePacket(packet, resource, meta)
	if err != nil {
		return 0, err
	}
	return n, nil
}

// EnqueueRegisteredPacket gives a live proxy socket priority over shared
// reverse DNS mappings, including exclusions for a different host on the IP.
// A policy rejection is handled too: the caller must not try another rule.
func (c *L3Conn) EnqueueRegisteredPacket(packet []byte) (bool, error) {
	if c.l3Tunnel.client == nil {
		return false, nil
	}
	meta, err := buildPacketMeta(packet)
	if err != nil {
		return true, err
	}
	meta.key = connTrackKey(meta)
	flow := c.l3Tunnel.client.registeredL3Flow(meta.key)
	if flow == nil {
		return false, nil
	}
	_, err = c.enqueueFlow(packet, meta, flow)
	return true, err
}

func (c *L3Conn) enqueueFlow(packet []byte, meta packetMeta, flow *l3Flow) (int, error) {
	meta, resource, err := c.l3Tunnel.resourceForFlow(meta, flow)
	if err != nil {
		return 0, err
	}
	return c.enqueuePacket(packet, resource, meta)
}

// EnqueueDomainPacket preserves the policy selected for a DNS-resolved TUN destination.
func (c *L3Conn) EnqueueDomainPacket(packet []byte, rule client.DomainResource) (int, error) {
	select {
	case <-c.closeCh:
		return 0, net.ErrClosed
	case <-c.l3Tunnel.closeCh:
		return 0, net.ErrClosed
	default:
	}
	n := len(packet)
	packet = c.fragments.packet(packet)
	if packet == nil {
		return n, nil
	}
	meta, err := buildPacketMeta(packet)
	if err != nil {
		return 0, err
	}
	meta.key = connTrackKey(meta)
	owner := c.l3Tunnel.client
	var flow *l3Flow
	if owner != nil {
		flow = owner.registeredL3Flow(meta.key)
		if flow != nil && !flow.byDomain {
			// Neither the cached domain grant nor its app/group identifies
			// this socket. A missing IP rule is a hard rejection.
			if _, err := c.enqueueFlow(packet, meta, flow); err != nil {
				return 0, err
			}
			return n, nil
		}
	}
	host := rule.ResolvedHost
	if host == "" && rule.Policy != nil && rule.ExactHost {
		host = rule.Policy.Pattern
	}
	if rule.AddrPretend || host == "" || strings.ContainsAny(host, "*?") {
		return 0, client.ErrResourceNotFound
	}
	meta.domain = domainForRule(host, rule)
	if flow != nil {
		if flow.domain != meta.domain || flow.appID != rule.AppID || flow.group != rule.NodeGroupID {
			return 0, client.ErrResourceNotFound
		}
	}
	if owner != nil && !owner.allowsL3(meta, rule.AppID, rule.NodeGroupID) {
		return 0, client.ErrResourceNotFound
	}
	_, err = c.enqueuePacket(packet, client.IPResource{AppID: rule.AppID, NodeGroupID: rule.NodeGroupID}, meta)
	if err != nil {
		return 0, err
	}
	return n, nil
}

func (c *L3Conn) enqueueResourcePacket(packet []byte, resource client.IPResource) (int, error) {
	meta, err := buildPacketMeta(packet)
	if err != nil {
		return 0, err
	}
	meta.key = connTrackKey(meta)
	return c.enqueuePacket(packet, resource, meta)
}

func (c *L3Conn) enqueuePacket(packet []byte, resource client.IPResource, meta packetMeta) (int, error) {
	c.queueMu.Lock()
	defer c.queueMu.Unlock()
	select {
	case <-c.closeCh:
		return 0, net.ErrClosed
	case <-c.l3Tunnel.closeCh:
		return 0, net.ErrClosed
	default:
	}
	if c.queues == nil {
		c.queues = make(map[string]chan queuedL3Packet)
	}
	queue := c.queues[resource.NodeGroupID]
	if queue == nil {
		queue = make(chan queuedL3Packet, 128)
		c.queues[resource.NodeGroupID] = queue
		go c.drainRegion(resource.NodeGroupID, queue)
	}
	if len(queue) == cap(queue) {
		log.DebugPrintf("Drop outbound packet: region %s queue full", resource.NodeGroupID)
		return 0, io.ErrShortWrite
	}
	queue <- queuedL3Packet{meta: meta, data: append([]byte(nil), packet...), appID: resource.AppID}
	return len(packet), nil
}

func (c *L3Conn) drainRegion(group string, queue <-chan queuedL3Packet) {
	idle := time.NewTimer(time.Minute)
	defer idle.Stop()
	for {
		select {
		case <-idle.C:
			if c.retireIdleQueue(group, queue) {
				return
			}
			idle.Reset(time.Minute)
		case item := <-queue:
			idle.Reset(time.Minute)
			if err := c.l3Tunnel.writePolicyPacket(item.data, item.appID, group, c.closeCh, item.meta); err != nil {
				log.DebugPrintf("L3 write to region %s failed: %v", group, err)
			}
		case <-c.closeCh:
			return
		case <-c.l3Tunnel.closeCh:
			return
		}
	}
}

func (c *L3Conn) Close() error {
	c.closeOnce.Do(func() { close(c.closeCh) })
	return nil
}

func (t *L3Tunnel) NewL3Conn() (io.ReadWriteCloser, error) {
	conn := &L3Conn{
		l3Tunnel: t,
		closeCh:  make(chan struct{}),
	}

	return conn, nil
}

// Serialize retirement with enqueue so a new packet never enters an abandoned queue.
func (c *L3Conn) retireIdleQueue(group string, q <-chan queuedL3Packet) bool {
	c.queueMu.Lock()
	defer c.queueMu.Unlock()
	if c.queues[group] != q {
		return true
	}
	if len(q) != 0 {
		return false
	}
	delete(c.queues, group)
	return true
}
