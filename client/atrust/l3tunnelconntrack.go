package atrust

import (
	"container/list"
	"encoding/binary"
	"errors"
	"net"
	"sync"
	"time"

	"github.com/mythologyli/zju-connect/internal/zctcpip"
)

const (
	defaultConntrackMaxEntries = 16384
	defaultPendingPacketLimit  = 1024
	tcpOutboundSynTTL          = 120 * time.Second
	tcpInboundSynTTL           = 60 * time.Second
	tcpSynAckTTL               = 60 * time.Second
	tcpResetTTL                = 10 * time.Second
	tcpInboundFirstClosedTTL   = 120 * time.Second
	tcpOutboundFirstClosedTTL  = 30 * time.Second
	tcpEstablishedTTL          = 6 * time.Hour
	udpConntrackTTL            = 180 * time.Second
	icmpConntrackTTL           = 30 * time.Second
	defaultConntrackTTL        = 90 * time.Second
)

const (
	tcpStateReset               = 0
	tcpStateInboundSyn          = 1
	tcpStateOutboundSyn         = 2
	tcpStateSynAck              = 3
	tcpStateEstablished         = 4
	tcpStateInboundFin          = 5
	tcpStateInboundFirstClosed  = 7
	tcpStateOutboundFin         = 9
	tcpStateOutboundFirstClosed = 10
)

var errConntrackEvicted = errors.New("l3-tunnel conntrack evicted")
var errPendingPacketCacheFull = errors.New("l3-tunnel pending packet cache full")

type conntrackAuthJob struct {
	conntrack *conntrack
	meta      packetMeta
}

type conntrack struct {
	domain       l3Domain
	key          string
	authID       uint64
	connectToken string
	appID        string
	nodeGroupID  string
	authCh       chan struct{}
	authErr      error
	authStarted  uint32
	authTimeouts int
	authMeta     packetMeta
	authDeadline time.Time
	authRetryAt  time.Time
	sendMu       sync.Mutex
	pending      [][]byte
	lastSeen     time.Time
	expiresAt    time.Time
	tcpState     uint8
	tcpSeq       uint32
	tcpTTL       time.Duration
	lruElement   *list.Element
}

type conntrackMgr struct {
	mu         sync.Mutex
	nextAuthID uint64
	byKey      map[string]*conntrack
	byID       map[uint64]*conntrack
	lru        list.List
	ttl        time.Duration
	maxEntries int
	now        func() time.Time
	closed     bool
}

func newConntrackMgr() *conntrackMgr {
	return &conntrackMgr{
		byKey:      make(map[string]*conntrack),
		byID:       make(map[uint64]*conntrack),
		maxEntries: defaultConntrackMaxEntries,
		now:        time.Now,
	}
}

func (m *conntrackMgr) getByKey(key string) *conntrack {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.byKey[key]
}

func (m *conntrackMgr) getByID(authID uint64) *conntrack {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.byID[authID]
}

func (m *conntrackMgr) getByAuthResponseIP(ip authIP) *conntrack {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, ct := range m.byKey {
		meta := ct.authMeta
		if meta.proto == ip.Protocol && authIPType(meta.atype) == ip.Atype && meta.srcPort == ip.SrcPort && meta.dstPort == ip.DestPort &&
			meta.srcIP.Equal(net.ParseIP(ip.SrcAddr)) && meta.dstIP.Equal(net.ParseIP(ip.DestAddr)) {
			return ct
		}
	}
	return nil
}

func (m *conntrackMgr) getOrCreate(key, appID, nodeGroupID string) *conntrack {
	return m.flowForPacket(packetMeta{key: key}, appID, nodeGroupID)
}

func (m *conntrackMgr) flowForPacket(meta packetMeta, appID, nodeGroupID string) *conntrack {
	key := meta.key
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	m.removeExpiredLocked(now)
	if ct := m.byKey[key]; ct != nil {
		if ct.appID == appID && ct.nodeGroupID == nodeGroupID && ct.domain == meta.domain {
			ct.lastSeen = now
			m.lru.MoveToBack(ct.lruElement)
			return ct
		}
		m.removeLocked(ct, errConntrackEvicted)
	}
	m.nextAuthID++
	ct := &conntrack{
		domain:      meta.domain,
		authMeta:    meta,
		key:         key,
		authID:      m.nextAuthID,
		appID:       appID,
		nodeGroupID: nodeGroupID,
		authCh:      make(chan struct{}),
		lastSeen:    now,
		expiresAt:   now.Add(defaultConntrackTTL),
	}
	if m.closed {
		ct.authErr = net.ErrClosed
		close(ct.authCh)
		return ct
	}
	if len(m.byKey) >= m.maxEntries {
		m.removeOldestLocked()
	}
	ct.lruElement = m.lru.PushBack(ct)
	m.byKey[key] = ct
	m.byID[ct.authID] = ct
	return ct
}

func (m *conntrackMgr) observePacket(key string, packet []byte, incoming bool) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	ct := m.byKey[key]
	if ct == nil {
		return false
	}
	now := m.now()
	ct.lastSeen = now
	m.lru.MoveToBack(ct.lruElement)
	meta, body, err := innerIPPacket(packet)
	if err != nil {
		ct.expiresAt = now.Add(defaultConntrackTTL)
		return true
	}
	ct.authMeta.proto = meta.proto
	switch byte(meta.proto) {
	case zctcpip.TCP:
		tcpPacket := zctcpip.TCPPacket(body)
		if !tcpPacket.Valid() {
			ct.expiresAt = now.Add(defaultConntrackTTL)
			return true
		}
		direction := 0
		if incoming {
			direction = 1
		}
		ct.observeTCP(tcpPacket, direction)
		ct.expiresAt = now.Add(ct.tcpTTL)
	case zctcpip.UDP:
		ct.expiresAt = now.Add(udpConntrackTTL)
	case zctcpip.ICMP, zctcpip.ICMPv6:
		ct.expiresAt = now.Add(icmpConntrackTTL)
	default:
		ct.expiresAt = now.Add(defaultConntrackTTL)
	}
	return true
}

func (ct *conntrack) observeTCP(packet zctcpip.TCPPacket, direction int) {
	flags := packet.Flags()
	if flags&zctcpip.TCPRst != 0 {
		ct.tcpState = tcpStateReset
		ct.tcpTTL = tcpResetTTL
		return
	}
	if ct.tcpTTL == 0 {
		ct.tcpTTL = defaultConntrackTTL
	}
	sequence := binary.BigEndian.Uint32(packet[4:8])
	acknowledgment := binary.BigEndian.Uint32(packet[8:12])

	switch ct.tcpState {
	case tcpStateReset:
		if flags&zctcpip.TCPSyn == 0 {
			return
		}
		ct.tcpSeq = sequence
		if direction == 1 {
			ct.tcpState = tcpStateInboundSyn
			ct.tcpTTL = tcpInboundSynTTL
		} else {
			ct.tcpState = tcpStateOutboundSyn
			ct.tcpTTL = tcpOutboundSynTTL
		}
	case tcpStateInboundSyn:
		if direction != 0 || flags&zctcpip.TCPSyn == 0 {
			return
		}
		if flags&zctcpip.TCPAck != 0 && acknowledgment == ct.tcpSeq+1 {
			ct.tcpState = tcpStateEstablished
			ct.tcpTTL = tcpEstablishedTTL
			return
		}
		ct.tcpState = tcpStateSynAck
		ct.tcpSeq = sequence
		ct.tcpTTL = tcpSynAckTTL
	case tcpStateOutboundSyn:
		if direction == 1 && flags&(zctcpip.TCPSyn|zctcpip.TCPAck) == zctcpip.TCPSyn|zctcpip.TCPAck && acknowledgment == ct.tcpSeq+1 {
			ct.tcpState = tcpStateSynAck
			ct.tcpSeq = sequence
			ct.tcpTTL = tcpSynAckTTL
		}
	case tcpStateSynAck:
		if direction == 0 && flags&zctcpip.TCPAck != 0 && acknowledgment == ct.tcpSeq+1 {
			ct.tcpState = tcpStateEstablished
			ct.tcpTTL = tcpEstablishedTTL
			return
		}
		ct.observeTCPFin(flags, direction)
	case tcpStateEstablished:
		ct.observeTCPFin(flags, direction)
	case tcpStateInboundFin:
		if direction == 0 && flags&zctcpip.TCPFin != 0 {
			ct.tcpState = tcpStateInboundFirstClosed
			ct.tcpTTL = tcpInboundFirstClosedTTL
		}
	case tcpStateOutboundFin:
		if direction == 1 && flags&zctcpip.TCPFin != 0 {
			ct.tcpState = tcpStateOutboundFirstClosed
			ct.tcpTTL = tcpOutboundFirstClosedTTL
		}
	}
}

func (ct *conntrack) observeTCPFin(flags uint16, direction int) {
	if flags&zctcpip.TCPFin == 0 {
		return
	}
	if direction == 1 {
		ct.tcpState = tcpStateInboundFin
	} else {
		ct.tcpState = tcpStateOutboundFin
	}
}

func (m *conntrackMgr) markAuth(authID uint64, token string, err error) {
	_, _, _ = m.completeAuth(authID, token, err)
}

func (m *conntrackMgr) completeAuth(authID uint64, token string, err error) (*conntrack, packetMeta, [][]byte) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ct := m.byID[authID]
	if ct == nil {
		return nil, packetMeta{}, nil
	}
	select {
	case <-ct.authCh:
		return nil, packetMeta{}, nil
	default:
	}
	packets := ct.pending
	ct.pending = nil
	ct.authDeadline = time.Time{}
	authMeta := ct.authMeta
	if token != "" {
		ct.connectToken = token
	}
	ct.authErr = err
	close(ct.authCh)
	if err != nil {
		m.removeIndexesLocked(ct)
		return ct, authMeta, nil
	}
	return ct, authMeta, packets
}

func (m *conntrackMgr) cachePacket(ct *conntrack, meta packetMeta, packet []byte) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.byKey[ct.key] != ct {
		select {
		case <-ct.authCh:
			return false, ct.authErr
		default:
			return false, errConntrackEvicted
		}
	}
	select {
	case <-ct.authCh:
		return false, ct.authErr
	default:
	}
	if len(ct.pending) >= defaultPendingPacketLimit {
		return false, errPendingPacketCacheFull
	}
	ct.authMeta = meta
	copyOfPacket := append([]byte(nil), packet...)
	ct.pending = append(ct.pending, copyOfPacket)
	return true, nil
}

func (m *conntrackMgr) authResult(ct *conntrack) (string, error, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	select {
	case <-ct.authCh:
		return ct.connectToken, ct.authErr, true
	default:
		return "", nil, false
	}
}

func (m *conntrackMgr) nextAuthBatch(limit int) ([]conntrackAuthJob, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	jobs := make([]conntrackAuthJob, 0, limit)
	more := false
	for element := m.lru.Front(); element != nil; element = element.Next() {
		ct := element.Value.(*conntrack)
		if ct.authStarted != 0 || len(ct.pending) == 0 || m.now().Before(ct.authRetryAt) {
			continue
		}
		if len(jobs) >= limit {
			more = true
			break
		}
		ct.authStarted = 1
		jobs = append(jobs, conntrackAuthJob{conntrack: ct, meta: ct.authMeta})
	}
	return jobs, more
}

func (m *conntrackMgr) releaseUnsentAuth(jobs []conntrackAuthJob) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, job := range jobs {
		ct := job.conntrack
		if m.byID[ct.authID] == ct && ct.authDeadline.IsZero() && len(ct.pending) != 0 {
			ct.authStarted = 0
		}
	}
}

func (m *conntrackMgr) markAuthSent(authID uint64, deadline time.Time) {
	m.mu.Lock()
	// A fast retry response can release the reservation before Write returns.
	if ct := m.byID[authID]; ct != nil && ct.authStarted != 0 {
		select {
		case <-ct.authCh:
		default:
			ct.authDeadline = deadline
		}
	}
	m.mu.Unlock()
}

func (m *conntrackMgr) expireAuth(now time.Time, err error) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	expired := 0
	for element := m.lru.Front(); element != nil; {
		next := element.Next()
		ct := element.Value.(*conntrack)
		if !ct.authDeadline.IsZero() && !now.Before(ct.authDeadline) {
			ct.authTimeouts++
			if ct.authTimeouts < defaultAuthMaxAttempts {
				ct.authStarted = 0
				ct.authDeadline = time.Time{}
				ct.authRetryAt = now
			} else {
				m.removeLocked(ct, err)
				expired++
			}
		}
		element = next
	}
	return expired
}

func (m *conntrackMgr) retryAuth(authID uint64, status byte, code int64) (time.Duration, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ct := m.byID[authID]
	if ct == nil {
		return 0, false
	}
	select {
	case <-ct.authCh:
		return 0, false
	default:
	}
	delay := defaultAuthRetryWait
	if status == authImmediateRetryStatus {
		delay = 0
	} else if status == 0x86 && code == 10000008 && ct.authMeta.proto == int(zctcpip.UDP) && ct.authRetryAt.IsZero() {
		// On a fresh session a concurrent UDP authorization may be deferred.
		// Retry once sooner, then retain the normal busy backoff for this flow.
		delay = time.Second
	}
	ct.authStarted = 0
	ct.authDeadline = time.Time{}
	ct.authRetryAt = m.now().Add(delay)
	return delay, true
}

func (m *conntrackMgr) remove(key string) {
	m.mu.Lock()
	if ct := m.byKey[key]; ct != nil {
		m.removeLocked(ct, errConntrackEvicted)
	}
	m.mu.Unlock()
}

func (m *conntrackMgr) removeExpired() {
	m.mu.Lock()
	m.removeExpiredLocked(m.now())
	m.mu.Unlock()
}

func (m *conntrackMgr) removeExpiredLocked(now time.Time) {
	for element := m.lru.Front(); element != nil; {
		next := element.Next()
		ct := element.Value.(*conntrack)
		expiresAt := ct.expiresAt
		if m.ttl > 0 {
			expiresAt = ct.lastSeen.Add(m.ttl)
		}
		if !now.Before(expiresAt) {
			m.removeLocked(ct, errConntrackEvicted)
		}
		element = next
	}
}

func (m *conntrackMgr) removeOldestLocked() {
	if element := m.lru.Front(); element != nil {
		m.removeLocked(element.Value.(*conntrack), errConntrackEvicted)
	}
}

func (m *conntrackMgr) discard(ct *conntrack, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.byID[ct.authID] == ct {
		m.removeLocked(ct, err)
	}
}

func (m *conntrackMgr) removeLocked(ct *conntrack, err error) {
	m.removeIndexesLocked(ct)
	ct.pending = nil
	select {
	case <-ct.authCh:
	default:
		ct.authErr = err
		close(ct.authCh)
	}
}

func (m *conntrackMgr) removeIndexesLocked(ct *conntrack) {
	if m.byKey[ct.key] == ct {
		delete(m.byKey, ct.key)
	}
	if m.byID[ct.authID] == ct {
		delete(m.byID, ct.authID)
	}
	if ct.lruElement != nil {
		m.lru.Remove(ct.lruElement)
		ct.lruElement = nil
	}
}

func (m *conntrackMgr) close() {
	m.mu.Lock()
	m.closed = true
	for _, ct := range m.byKey {
		m.removeLocked(ct, net.ErrClosed)
	}
	m.mu.Unlock()
}
