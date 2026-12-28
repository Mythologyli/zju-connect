package atrust

import (
	"crypto/tls"
	"encoding/json"
	"net"
	"slices"
	"testing"
	"time"
)

func TestInterruptedAuthBatchOnlyResumesUnsentFlows(t *testing.T) {
	m := newConntrackMgr()
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	first := &l3TunnelConn{closeCh: make(chan struct{}), tlsConn: tls.Client(left, &tls.Config{}), conntrackMgr: m}
	var ids []uint64
	for port := uint16(23001); port < 23005; port++ {
		p := makeUDPPacket(port, 443)
		meta, err := buildPacketMeta(p)
		if err != nil {
			t.Fatal(err)
		}
		meta.key = connTrackKey(meta)
		if err := first.WritePacket(meta, "app", "g", p); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, m.getByKey(meta.key).authID)
	}
	var attempts []uint64
	write := func(frame []byte) error {
		var req authRequestIP
		if err := json.Unmarshal(frame[4:], &req); err != nil {
			t.Fatal(err)
		}
		attempts = append(attempts, req.ConntrackHash)
		if len(attempts) == 2 {
			return net.ErrClosed
		}
		return nil
	}
	first.writeFrameHook = write
	if first.dispatchPendingAuth() || !slices.Equal(attempts, ids[:2]) {
		t.Fatalf("expected disconnect on second request, got %v", attempts)
	}

	// A new regional transport shares the flow table with its predecessor.
	next := &l3TunnelConn{conntrackMgr: m, writeFrameHook: write}
	if !next.dispatchPendingAuth() || !slices.Equal(attempts, ids) {
		t.Fatalf("attempts after reconnect = %v, want %v", attempts, ids)
	}
	if m.getByID(ids[1]) != nil {
		t.Fatal("failed request retained after uncertain write")
	}

	denied, err := json.Marshal(authResponseIP{Data: authResponseIPData{ConntrackHash: ids[2]}})
	if err != nil {
		t.Fatal(err)
	}
	next.handleAuthResp(1, denied)
	if m.getByID(ids[2]) != nil || !next.dispatchPendingAuth() || !slices.Equal(attempts, ids) {
		t.Fatal("application rejection must discard the flow without replay")
	}
	if ct := m.getByID(ids[3]); ct == nil || len(ct.pending) != 1 || ct.authDeadline.IsZero() {
		t.Fatal("unsent flow lost its buffered packet or new response deadline")
	}
}

func TestBusyReplyBeforeAuthWriteReturnsKeepsServerDelay(t *testing.T) {
	now := time.Unix(1000, 0)
	m := newConntrackMgr()
	m.now = func() time.Time { return now }
	ct := m.getOrCreate("flow", "app", "group")
	if _, err := m.cachePacket(ct, packetMeta{key: ct.key}, []byte{1}); err != nil {
		t.Fatal(err)
	}
	if jobs, _ := m.nextAuthBatch(1); len(jobs) != 1 {
		t.Fatal("missing initial authentication")
	}
	reply, err := json.Marshal(authResponseIP{Data: authResponseIPData{ConntrackHash: ct.authID}})
	if err != nil {
		t.Fatal(err)
	}
	// The reader can process the reply before the writer installs its timer.
	conn := &l3TunnelConn{conntrackMgr: m}
	conn.handleAuthResp(authRetryStatusMin, reply)
	m.markAuthSent(ct.authID, now.Add(defaultAuthTimeout))

	retryAt := now.Add(defaultAuthRetryWait)
	now = now.Add(defaultAuthTimeout)
	m.expireAuth(now, errL3TunnelAuthTimeout)
	if jobs, _ := m.nextAuthBatch(1); len(jobs) != 0 || ct.authTimeouts != 0 || !ct.authRetryAt.Equal(retryAt) {
		t.Fatal("late write completion overrode the server's retry delay")
	}
	now = retryAt
	if jobs, _ := m.nextAuthBatch(1); len(jobs) != 1 || jobs[0].conntrack != ct {
		t.Fatal("busy request did not resume after the server's retry delay")
	}
}

func TestSuccessfulLastAuthAttemptCancelsDeadline(t *testing.T) {
	now := time.Unix(1000, 0)
	m := newConntrackMgr()
	m.now = func() time.Time { return now }
	ct := m.getOrCreate("flow", "app", "group")
	if _, err := m.cachePacket(ct, packetMeta{key: ct.key}, []byte{1}); err != nil {
		t.Fatal(err)
	}
	for attempt := 1; attempt <= defaultAuthMaxAttempts; attempt++ {
		if jobs, _ := m.nextAuthBatch(1); len(jobs) != 1 || jobs[0].conntrack != ct {
			t.Fatalf("missing attempt %d", attempt)
		}
		m.markAuthSent(ct.authID, now.Add(defaultAuthTimeout))
		if attempt == defaultAuthMaxAttempts {
			m.markAuth(ct.authID, "token", nil)
			if _, ok := m.retryAuth(ct.authID, authImmediateRetryStatus, 0); ok {
				t.Fatal("late retry response re-opened a completed flow")
			}
		}
		now = now.Add(defaultAuthTimeout)
		if expired := m.expireAuth(now, errL3TunnelAuthTimeout); expired != 0 {
			t.Fatalf("attempt %d evicted the flow", attempt)
		}
	}
	if token, err, done := m.authResult(ct); !done || err != nil || token != "token" || m.getByID(ct.authID) != ct {
		t.Fatal("completed flow did not retain its authorization")
	}
}
