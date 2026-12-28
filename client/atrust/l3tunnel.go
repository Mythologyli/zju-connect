package atrust

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"maps"
	"net"
	"slices"
	"sync"
	"time"

	"github.com/mythologyli/zju-connect/client/atrust/auth"
	"github.com/mythologyli/zju-connect/internal/ipresource"
	"github.com/mythologyli/zju-connect/log"
)

type L3Tunnel struct {
	client        *Client
	connectCtx    context.Context
	cancelConnect context.CancelFunc

	ip net.IP

	resourceIndex *ipresource.Index

	conns              map[string]*l3TunnelConn
	connsMu            sync.Mutex
	regionAddressTypes map[string]byte
	connecting         map[string]*l3TunnelConnectCall
	conntrackMgrs      map[string]*conntrackMgr
	connect            func(context.Context, string, *conntrackMgr) (*l3TunnelConn, error)
	reconnectInterval  time.Duration

	vipApplyMu sync.Mutex
	vipMu      sync.Mutex
	vipList    []net.IP

	dataChan  chan []byte
	closeCh   chan struct{}
	closeOnce sync.Once
}

type l3TunnelConnectCall struct {
	revision uint64
	addr     string
	done     chan struct{}
	conn     *l3TunnelConn
	err      error
}

const (
	defaultReconnectInterval = 5 * time.Second
)

func NewL3Tunnel(aTrustClient *Client) (*L3Tunnel, error) {
	t := &L3Tunnel{
		client:            aTrustClient,
		conns:             make(map[string]*l3TunnelConn),
		connecting:        make(map[string]*l3TunnelConnectCall),
		conntrackMgrs:     make(map[string]*conntrackMgr),
		reconnectInterval: defaultReconnectInterval,
		dataChan:          make(chan []byte, 4096),
		closeCh:           make(chan struct{}),
	}
	t.connect = func(ctx context.Context, addr string, conntrackMgr *conntrackMgr) (*l3TunnelConn, error) {
		requested, _ := ctx.Value(l3AddressFamilyKey{}).(byte)
		info := clientInfo{
			initialAddressType: aTrustClient.initialAddressType(requested),
			allowsResource:     aTrustClient.allowsL3,
			secondVIP:          aTrustClient.l3SecondVIP,
			sidProvider:        aTrustClient.sessionSID,
			deviceID:           aTrustClient.DeviceID,
			connectionID:       aTrustClient.ConnectionID,
			username:           aTrustClient.Username,
		}
		dialTLS := func(ctx context.Context, network, address string, config *tls.Config) (*tls.Conn, error) {
			return dialTLSContext(ctx, aTrustClient.underlayDialer, network, address, tunnelTLSConfig(aTrustClient.tlsKeyLogWriter))
		}
		return newL3TunnelConn(ctx, dialTLS, addr, info, aTrustClient.SignKey, conntrackMgr)
	}

	ip, err := aTrustClient.IP()
	if err != nil {
		return nil, fmt.Errorf("failed to get client IP: %v", err)
	}
	t.ip = ip
	t.connectCtx, t.cancelConnect = context.WithCancel(aTrustClient.lifecycleCtx)
	go t.scanExpiredFlows(30 * time.Second)

	return t, nil
}

// Flow lifetimes belong to a region, including while its transport reconnects.
func (t *L3Tunnel) scanExpiredFlows(interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-t.closeCh:
			return
		case <-ticker.C:
			t.connsMu.Lock()
			managers := make([]*conntrackMgr, 0, len(t.conntrackMgrs))
			for _, manager := range t.conntrackMgrs {
				managers = append(managers, manager)
			}
			t.connsMu.Unlock()
			for _, manager := range managers {
				manager.removeExpired()
			}
		}
	}
}

func (t *L3Tunnel) updateVIP(ips []net.IP) []net.IP {
	t.vipApplyMu.Lock()
	defer t.vipApplyMu.Unlock()
	return t.installVIP(ips)
}

func (t *L3Tunnel) installVIP(ips []net.IP) []net.IP {
	updated := make([]net.IP, 0, len(ips))
	var ipv4, ipv6 net.IP
	for _, ip := range ips {
		if ip == nil {
			continue
		}
		copyOfIP := append(net.IP(nil), ip...)
		updated = append(updated, copyOfIP)
		if ipv6 == nil && ip.To4() == nil {
			ipv6 = copyOfIP
		}
		if ipv4 == nil && ip.To4() != nil {
			ipv4 = append(net.IP(nil), ip.To4()...)
		}
	}
	t.vipMu.Lock()
	changed := ipv4 != nil && !t.ip.Equal(ipv4)
	t.vipList = updated
	t.vipMu.Unlock()
	if ipv6 != nil && t.client != nil {
		if err := t.client.updateIPv6(ipv6, false); err != nil {
			log.Printf("Failed to apply updated IPv6 VIP %s: %v", ipv6, err)
			ipv6 = nil
		} else if t.client.underlayDialer != nil {
			t.client.underlayDialer.ExcludeIP(ipv6)
		}
	}
	if changed && t.client != nil {
		if err := t.client.applyIPUpdate(ipv4); err != nil {
			log.Printf("Failed to apply updated l3-tunnel virtual IP %s: %v", ipv4, err)
			return []net.IP{ipv6}
		}
		t.vipMu.Lock()
		t.ip = append(net.IP(nil), ipv4...)
		t.vipMu.Unlock()
		t.client.setIP(ipv4)
		if t.client.underlayDialer != nil {
			t.client.underlayDialer.ExcludeIP(ipv4)
		}
		log.Printf("Updated l3-tunnel virtual IP: %s", ipv4)
	}
	return []net.IP{ipv4, ipv6}
}

func (t *L3Tunnel) Close() {
	t.closeOnce.Do(func() {
		if t.cancelConnect != nil {
			t.cancelConnect()
		}
		if t.closeCh != nil {
			close(t.closeCh)
		}
		t.connsMu.Lock()
		conns := make([]*l3TunnelConn, 0, len(t.conns))
		for _, conn := range t.conns {
			conns = append(conns, conn)
		}
		conntrackMgrs := make([]*conntrackMgr, 0, len(t.conntrackMgrs))
		for _, conntrackMgr := range t.conntrackMgrs {
			conntrackMgrs = append(conntrackMgrs, conntrackMgr)
		}
		t.conns = make(map[string]*l3TunnelConn)
		t.conntrackMgrs = make(map[string]*conntrackMgr)
		t.connsMu.Unlock()

		for _, conn := range conns {
			_ = conn.Close()
		}
		for _, conntrackMgr := range conntrackMgrs {
			conntrackMgr.close()
		}
	})
}

func (t *L3Tunnel) getConn(nodeGroupID string) (*l3TunnelConn, error) {
	return t.getConnUntil(nodeGroupID, nil)
}

type l3AddressFamilyKey struct{}

func (c *Client) initialAddressType(requested byte) byte {
	if c.l3AddressFamilies && (requested == 4 || requested == 6) {
		return requested
	}
	return 1
}

// A region shares one connection. When its L3 rules need both families,
// request both at the initial handshake, including on nodes without a
// second-VIP operation. Keep single-family and legacy handshakes unchanged.
func (c *Client) regionalAddressType(group string, requested byte) byte {
	if !c.l3AddressFamilies || requested == 6 {
		return requested
	}
	rules, _ := c.IPResources()
	for _, rule := range rules {
		if rule.NodeGroupID != group || rule.Protocol == "tcp" && !rule.EnableTCPPrefL3 || rule.IPMin.To16() == nil {
			continue
		}
		if (requested == 4) != (rule.IPMin.To4() == nil) {
			return 6
		}
	}
	return requested
}

func (t *L3Tunnel) getConnUntil(nodeGroupID string, stop <-chan struct{}) (*l3TunnelConn, error) {
	return t.getConnForFamily(nodeGroupID, stop, 1)
}

func (t *L3Tunnel) getConnForFamily(nodeGroupID string, stop <-chan struct{}, family byte) (*l3TunnelConn, error) {
	t.connsMu.Lock()
	if conn := t.conns[nodeGroupID]; conn != nil {
		t.connsMu.Unlock()
		return conn, nil
	}
	if call := t.connecting[nodeGroupID]; call != nil {
		t.connsMu.Unlock()
		return t.waitConnectCall(call, stop)
	}
	if t.regionAddressTypes == nil {
		t.regionAddressTypes = make(map[string]byte)
	}
	t.regionAddressTypes[nodeGroupID] = family
	call := &l3TunnelConnectCall{done: make(chan struct{})}
	if t.connecting == nil {
		t.connecting = make(map[string]*l3TunnelConnectCall)
	}
	t.connecting[nodeGroupID] = call
	t.connsMu.Unlock()
	go t.connectWithRetry(nodeGroupID, call, true)
	return t.waitConnectCall(call, stop)
}

func (t *L3Tunnel) waitConnectCall(call *l3TunnelConnectCall, stop <-chan struct{}) (*l3TunnelConn, error) {
	select {
	case <-call.done:
		return call.conn, call.err
	case <-stop:
		return nil, net.ErrClosed
	case <-t.closeCh:
		return nil, net.ErrClosed
	}
}

func (t *L3Tunnel) connectConn(nodeGroupID string, refused map[string]error, call *l3TunnelConnectCall) (*l3TunnelConn, error) {
	t.client.BestNodesRWMutex.RLock()
	if !t.client.regionConfiguredLocked(nodeGroupID) {
		t.client.BestNodesRWMutex.RUnlock()
		return nil, errNoRegionalNode
	}
	selectedGroup := nodeGroupID
	addr := t.client.BestNodes[selectedGroup]
	if addr == "" {
		selectedGroup = t.client.MajorNodeGroup
		addr = t.client.BestNodes[selectedGroup]
	}
	call.addr, call.revision = addr, t.client.nodeRevision
	t.client.BestNodesRWMutex.RUnlock()
	if denial := refused[addr]; denial != nil {
		return nil, denial
	}
	if addr == "" {
		return nil, fmt.Errorf("%w: %s", errNoRegionalNode, nodeGroupID)
	}

	parent := t.connectCtx
	if parent == nil {
		parent = t.client.lifecycleCtx
	}
	ctx, cancel := context.WithTimeout(parent, 10*time.Second)
	defer cancel()
	conntrackMgr, err := t.getConntrackMgr(nodeGroupID)
	if err != nil {
		return nil, err
	}
	t.connsMu.Lock()
	family := t.regionAddressTypes[nodeGroupID]
	t.connsMu.Unlock()
	family = t.client.regionalAddressType(nodeGroupID, family)
	ctx = context.WithValue(ctx, l3AddressFamilyKey{}, family)
	conn, err := t.connect(ctx, addr, conntrackMgr)
	var rejection *l3HandshakeRejection
	if errors.As(err, &rejection) {
		switch rejection.code {
		case 10000002, 10000003, 10000004, 99700001:
			if rejection.code == 10000004 {
				refused[addr] = err
			}
			switched := t.reselectRejectedLine(ctx, selectedGroup, addr, refused, func(groups map[string][]string) map[string]string {
				if t.client.underlayDialer == nil {
					return nil
				}
				return getBestReachableNodes(ctx, groups, t.client.underlayDialer.DialContext, t.client.tlsKeyLogWriter)
			})
			if rejection.code == 10000004 && switched {
				return nil, errLineReselected
			}
		}
	}
	return conn, err
}

var errNoRegionalNode = errors.New("no available regional node")
var errLineReselected = errors.New("regional handshake rejected, trying another line")

func (t *L3Tunnel) reselectRejectedLine(ctx context.Context, group, rejected string, refused map[string]error, probe nodeGroupsProbeFunc) bool {
	t.client.BestNodesRWMutex.RLock()
	nodes := t.client.NodeGroups[group]
	current := t.client.BestNodes[group]
	revision := t.client.nodeRevision
	t.client.BestNodesRWMutex.RUnlock()
	if current != rejected || ctx.Err() != nil {
		return false
	}
	isRejected := func(node string) bool { return node == rejected || refused[node] != nil }
	candidates := NodeGroup{
		WAN: slices.DeleteFunc(slices.Clone(nodes.WAN), isRejected),
		LAN: slices.DeleteFunc(slices.Clone(nodes.LAN), isRejected),
	}
	if len(candidates.WAN)+len(candidates.LAN) == 0 {
		return false
	}
	next := selectBestNodes(map[string]NodeGroup{group: candidates}, probe)[group]
	if next == "" || ctx.Err() != nil {
		return false
	}
	t.client.BestNodesRWMutex.Lock()
	if t.client.nodeRevision != revision || t.client.BestNodes[group] != rejected {
		t.client.BestNodesRWMutex.Unlock()
		return false
	}
	best := maps.Clone(t.client.BestNodes)
	best[group] = next
	t.client.BestNodes = best
	t.client.nodeRevision++
	major := t.client.MajorNodeGroup
	t.client.BestNodesRWMutex.Unlock()

	t.evictStaleConns(best, major)
	return true
}

func (t *L3Tunnel) getConntrackMgr(nodeGroupID string) (*conntrackMgr, error) {
	t.connsMu.Lock()
	defer t.connsMu.Unlock()
	select {
	case <-t.closeCh:
		return nil, net.ErrClosed
	default:
	}
	if t.conntrackMgrs == nil {
		t.conntrackMgrs = make(map[string]*conntrackMgr)
	}
	if manager := t.conntrackMgrs[nodeGroupID]; manager != nil {
		return manager, nil
	}
	manager := newConntrackMgr()
	t.conntrackMgrs[nodeGroupID] = manager
	return manager, nil
}

func (t *L3Tunnel) evictConn(nodeGroupID string, conn *l3TunnelConn) {
	t.evictConnForFamily(nodeGroupID, conn, 0)
}

func (t *L3Tunnel) evictConnForFamily(nodeGroupID string, conn *l3TunnelConn, family byte) {
	t.connsMu.Lock()
	removed := false
	if existing := t.conns[nodeGroupID]; existing == conn {
		delete(t.conns, nodeGroupID)
		// The reconnect worker may run before the packet writer joins it.
		if family != 0 {
			if t.regionAddressTypes == nil {
				t.regionAddressTypes = make(map[string]byte)
			}
			t.regionAddressTypes[nodeGroupID] = family
		}
		removed = true
	}
	t.connsMu.Unlock()
	if removed {
		_ = conn.Close()
	}
}

func (t *L3Tunnel) evictStaleConns(bestNodes map[string]string, majorNodeGroup string) {
	t.evictStaleRegions(bestNodes, majorNodeGroup, nil)
}
func (t *L3Tunnel) evictStaleRegions(bestNodes map[string]string, majorNodeGroup string, configured func(string) bool) {
	t.connsMu.Lock()
	var retired []*conntrackMgr
	if configured != nil {
		for group, mgr := range t.conntrackMgrs {
			if !configured(group) {
				delete(t.conntrackMgrs, group)
				delete(t.regionAddressTypes, group)
				retired = append(retired, mgr)
			}
		}
	}
	stale := make([]*l3TunnelConn, 0)
	for group, conn := range t.conns {
		addr := bestNodes[group]
		if addr == "" {
			addr = bestNodes[majorNodeGroup]
		}
		if addr == "" || conn.addr != addr || configured != nil && !configured(group) {
			delete(t.conns, group)
			stale = append(stale, conn)
		}
	}
	t.connsMu.Unlock()

	for _, mgr := range retired {
		mgr.close()
	}
	for _, conn := range stale {
		log.DebugPrintf("l3-tunnel best node changed, closing stale connection to %s", conn.addr)
		_ = conn.Close()
	}
}

func (t *L3Tunnel) forwardFromConn(nodeGroupID string, conn *l3TunnelConn) {
	defer func() {
		t.evictConn(nodeGroupID, conn)
		t.startReconnect(nodeGroupID)
	}()
	for {
		pkt, err := conn.ReadPacket()
		if err != nil {
			return
		}
		logPacket("recv", pkt)
		select {
		case t.dataChan <- pkt:
		case <-t.closeCh:
			return
		case <-conn.closeCh:
			return
		}
	}
}

func (t *L3Tunnel) startReconnect(nodeGroupID string) {
	if t.client == nil || t.connect == nil {
		return
	}
	select {
	case <-t.closeCh:
		return
	default:
	}
	t.client.BestNodesRWMutex.RLock()
	defer t.client.BestNodesRWMutex.RUnlock()
	if !t.client.regionConfiguredLocked(nodeGroupID) {
		return
	}
	t.connsMu.Lock()
	if t.conns[nodeGroupID] != nil || t.connecting[nodeGroupID] != nil {
		t.connsMu.Unlock()
		return
	}
	if t.connecting == nil {
		t.connecting = make(map[string]*l3TunnelConnectCall)
	}
	call := &l3TunnelConnectCall{done: make(chan struct{})}
	t.connecting[nodeGroupID] = call
	t.connsMu.Unlock()
	go t.connectWithRetry(nodeGroupID, call, false)
}

func (t *L3Tunnel) connectWithRetry(nodeGroupID string, call *l3TunnelConnectCall, immediate bool) {
	interval := t.reconnectInterval
	if interval <= 0 {
		interval = defaultReconnectInterval
	}
	refused := make(map[string]error)
	for {
		if !immediate {
			timer := time.NewTimer(interval)
			select {
			case <-timer.C:
			case <-t.closeCh:
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				t.finishConnect(nodeGroupID, call, nil, net.ErrClosed)
				return
			}
		}
		conn, err := t.connectConn(nodeGroupID, refused, call)
		if err == nil {
			if t.publishCurrent(nodeGroupID, call, conn) {
				return
			}
			_ = conn.Close()
			immediate = true
			continue
		}
		var rejected *l3HandshakeRejection
		if errors.Is(err, errNoRegionalNode) || errors.Is(err, auth.ErrSessionInvalid) || (errors.As(err, &rejected) && (rejected.code == 10000004 || rejected.code == 75500001)) {
			t.finishConnect(nodeGroupID, call, nil, err)
			return
		}
		// Reselection has already probed another node. Only transport failures need backoff.
		immediate = errors.Is(err, errLineReselected)
		log.DebugPrintf("l3-tunnel connect failed for group %s: %v", nodeGroupID, err)
	}
}

func (t *L3Tunnel) publishCurrent(group string, call *l3TunnelConnectCall, conn *l3TunnelConn) bool {
	c := t.client
	c.BestNodesRWMutex.RLock()
	defer c.BestNodesRWMutex.RUnlock()
	addr := c.BestNodes[group]
	if addr == "" {
		addr = c.BestNodes[c.MajorNodeGroup]
	}
	if addr == "" || addr != call.addr || call.revision != c.nodeRevision {
		return false
	}
	if len(conn.initialVIP) > 0 {
		t.vipApplyMu.Lock()
		t.connsMu.Lock()
		pending := t.connecting[group] == call
		t.connsMu.Unlock()
		select {
		case <-t.closeCh:
			pending = false
		default:
		}
		if !pending {
			t.vipApplyMu.Unlock()
			t.finishConnect(group, call, conn, net.ErrClosed)
			return true
		}
		conn.onVIP = t.installVIP
		installed := conn.setRegionalAddresses(conn.initialVIP)
		conn.initialVIP = nil
		t.vipApplyMu.Unlock()
		if !installed {
			t.finishConnect(group, call, conn, errors.New("regional VIP installation failed"))
			return true
		}
		conn.onVIP = func(ips []net.IP) []net.IP { return t.updateCurrentVIP(group, conn, ips) }
		t.finishConnect(group, call, conn, nil)
		go conn.authLoop()
		go conn.heartbeatLoop()
		go conn.readLoop()
		return true
	}
	t.finishConnect(group, call, conn, nil)
	return true
}

// A late second-VIP response must belong to the currently installed
// transport. An unrelated policy revision may keep that transport alive.
func (t *L3Tunnel) updateCurrentVIP(group string, conn *l3TunnelConn, ips []net.IP) []net.IP {
	c := t.client
	c.BestNodesRWMutex.RLock()
	defer c.BestNodesRWMutex.RUnlock()
	t.vipApplyMu.Lock()
	defer t.vipApplyMu.Unlock()
	t.connsMu.Lock()
	current := t.conns[group] == conn
	t.connsMu.Unlock()
	addr := c.BestNodes[group]
	if addr == "" {
		addr = c.BestNodes[c.MajorNodeGroup]
	}
	if !current || !c.regionConfiguredLocked(group) || addr == "" || conn.addr != addr {
		return nil
	}
	select {
	case <-conn.closeCh:
		return nil
	case <-t.closeCh:
		return nil
	default:
	}
	return t.installVIP(ips)
}

func (t *L3Tunnel) finishConnect(nodeGroupID string, call *l3TunnelConnectCall, conn *l3TunnelConn, err error) {
	t.connsMu.Lock()
	if t.connecting[nodeGroupID] != call {
		t.connsMu.Unlock()
		if conn != nil {
			_ = conn.Close()
		}
		return
	}
	delete(t.connecting, nodeGroupID)
	if err == nil {
		select {
		case <-t.closeCh:
			err = net.ErrClosed
		default:
			t.conns[nodeGroupID] = conn
		}
	}
	call.conn = conn
	call.err = err
	close(call.done)
	t.connsMu.Unlock()
	if err != nil && conn != nil {
		_ = conn.Close()
	} else if err == nil {
		go t.forwardFromConn(nodeGroupID, conn)
	}
}

// A configured region may fall back to the major node. A retired region may not.
// Caller holds BestNodesRWMutex for reading.
func (c *Client) regionConfiguredLocked(group string) bool {
	if group == "" || group == c.MajorNodeGroup || c.resourceSnapshot == nil {
		return true
	}
	if _, ok := c.NodeGroups[group]; ok {
		return true
	}
	for _, r := range c.resourceSnapshot.IPResources {
		if r.NodeGroupID == group {
			return true
		}
	}
	for _, rules := range c.resourceSnapshot.DomainResources {
		for _, r := range rules {
			if r.NodeGroupID == group {
				return true
			}
		}
	}
	return false
}
