package atrust

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"github.com/mythologyli/zju-connect/client"
	"github.com/mythologyli/zju-connect/client/atrust/auth"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

func TestReviewVIP(t *testing.T) {
	c := newSessionTestClient()
	defer c.Close()
	c.BestNodes = map[string]string{"g": "new"}
	c.nodeRevision = 2
	c.setIP(net.IPv4(20, 0, 0, 1))
	calls := 0
	c.SetIPUpdateHandler(func(net.IP) error { calls++; return nil })
	tr := &L3Tunnel{client: c, ip: net.IPv4(20, 0, 0, 1)}
	o := &l3TunnelConn{reader: bufio.NewReader(bytes.NewReader([]byte{l3Version, 0xd0, 0x53, 0, 0, 0, l3Version, 0, 0, 1, 20, 0, 0, 9, 0, 0})), onVIP: tr.updateVIP}
	if err := o.readTunnelAuthResponse(); err != nil {
		t.Fatal(err)
	}
	published := tr.publishCurrent("g", &l3TunnelConnectCall{addr: "old", revision: 1}, o)
	ip, _ := c.IP()
	if published || calls != 0 || ip.String() != "20.0.0.1" {
		t.Fatal("published", published, "callback count", calls, "final VIP", ip)
	}
}
func TestReviewRecheck(t *testing.T) {
	c := newSessionTestClient()
	defer c.Close()
	poll, resources, checks := 0, 0, 0
	m := sessionMonitor{poll: func(ctx context.Context, _ string) (auth.EventBatch, error) {
		poll++
		if poll == 1 {
			return auth.EventBatch{ResourcesChanged: true}, nil
		}
		c.lifecycleCancel()
		return auth.EventBatch{}, ctx.Err()
	}, resources: func(context.Context) (auth.LoginResult, error) {
		resources++
		return auth.LoginResult{SID: "sid"}, auth.ErrSessionRecheck
	}, refresh: func(context.Context) (auth.LoginResult, error) {
		checks++
		c.lifecycleCancel()
		return auth.LoginResult{}, nil
	}}
	m.run(c)
	if resources != 1 || checks != 1 {
		t.Fatal("resource denials", resources, "rechecks before next poll", checks)
	}
}
func TestReviewRemoved(t *testing.T) {
	c := newSessionTestClient()
	defer c.Close()
	c.BestNodes = map[string]string{"main": "primary"}
	c.MajorNodeGroup = "main"
	c.resourceSnapshot = &client.ResourceSnapshot{}
	old := &l3TunnelConn{addr: "gone", closeCh: make(chan struct{}), tlsConn: tls.Client(&trackingNetConn{closed: make(chan struct{})}, &tls.Config{})}
	tr := &L3Tunnel{client: c, conns: map[string]*l3TunnelConn{"obsolete": old}, closeCh: make(chan struct{}), reconnectInterval: time.Millisecond}
	defer tr.Close()
	called := make(chan string, 1)
	tr.connect = func(_ context.Context, addr string, _ *conntrackMgr) (*l3TunnelConn, error) {
		called <- addr
		return nil, errNoRegionalNode
	}
	go tr.forwardFromConn("obsolete", old)
	tr.evictStaleConns(c.BestNodes, "main")
	select {
	case addr := <-called:
		t.Fatal("removed group reconnect target", addr)
	case <-time.After(100 * time.Millisecond):
		t.Log("no retry")
	}
}
func TestReviewRetry(t *testing.T) {
	c := newSessionTestClient()
	defer c.Close()
	c.BestNodes = map[string]string{"g": "primary"}
	tr := &L3Tunnel{client: c, closeCh: make(chan struct{}), reconnectInterval: time.Millisecond}
	defer tr.Close()
	attempts := 0
	tr.connect = func(_ context.Context, addr string, _ *conntrackMgr) (*l3TunnelConn, error) {
		attempts++
		if attempts == 4 {
			return nil, errNoRegionalNode
		}
		return nil, &l3HandshakeRejection{code: 75500001}
	}
	_, err := tr.getConn("g")
	var reject *l3HandshakeRejection
	if attempts != 1 || !errors.As(err, &reject) || reject.code != 75500001 || errors.Is(err, auth.ErrSessionInvalid) {
		t.Fatal(attempts, err)
	}
}
func TestReviewBlockedHeartbeat(t *testing.T) {
	c := &l3TunnelConn{closeCh: make(chan struct{}), heartbeatInterval: 5 * time.Millisecond, heartbeatMissLimit: 2, tlsConn: tls.Client(&trackingNetConn{closed: make(chan struct{})}, &tls.Config{})}
	c.writeMu.Lock()
	go c.heartbeatLoop()
	select {
	case <-c.closeCh:
	case <-time.After(time.Second):
		t.Error("watchdog blocked")
	}
	t.Log("misses in 16 periods", atomic.LoadInt32(&c.heartbeatMisses))
	c.Close()
	c.writeMu.Unlock()
}
func TestRetireIdleQueue(t *testing.T) {
	q := make(chan queuedL3Packet, 1)
	c := &L3Conn{queues: map[string]chan queuedL3Packet{"region": q}}
	q <- queuedL3Packet{}
	if c.retireIdleQueue("region", q) {
		t.Fatal("lost queued data")
	}
	<-q
	if !c.retireIdleQueue("region", q) || len(c.queues) != 0 {
		t.Fatal("retained empty queue")
	}
	c.queues["region"] = make(chan queuedL3Packet, 1)
	c.retireIdleQueue("region", q)
	if len(c.queues) != 1 {
		t.Fatal("removed new queue")
	}
}
