// The following code part comes from go-shadowsocks2
// Original code can be found at https://github.com/shadowsocks/go-shadowsocks2
// This code is covered by the Apache License 2.0. See https://github.com/shadowsocks/go-shadowsocks2/blob/master/LICENSE

package service

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"sync"
	"time"

	"github.com/mythologyli/zju-connect/client"
	"github.com/mythologyli/zju-connect/dial"
	"github.com/mythologyli/zju-connect/internal/hook_func"
	"github.com/mythologyli/zju-connect/log"
	"github.com/shadowsocks/go-shadowsocks2/core"
	"github.com/shadowsocks/go-shadowsocks2/socks"
)

const udpBufSize = 64 * 1024
const udpTimeout = 5 * time.Minute
const udpNATLimit = 1024
const udpNATPeerLimit = 64

func parseURL(s string) (addr, cipher, password string, err error) {
	u, err := url.Parse(s)
	if err != nil {
		return
	}

	addr = u.Host
	if u.User != nil {
		cipher = u.User.Username()
		password, _ = u.User.Password()
	}
	return
}

func ServeShadowsocks(dialer *dial.Dialer, url string) error {
	addr, cipher, password, err := parseURL(url)
	if err != nil {
		return err
	}

	ciph, err := core.PickCipher(cipher, []byte{}, password)
	if err != nil {
		return err
	}

	log.Printf("Shadowsocks server listening on %s", addr)

	tcpListener, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	defer tcpListener.Close()
	udpPacketConn, err := net.ListenPacket("udp", addr)
	if err != nil {
		return err
	}

	lifetime, cancel := context.WithCancel(context.Background())
	defer cancel()
	defer udpPacketConn.Close()
	stop := func() { cancel(); _ = tcpListener.Close(); _ = udpPacketConn.Close() }
	if !hook_func.RegisterTerminalFunc("CloseShadowsocksListener", func(ctx context.Context) error {
		log.Println("Closing Shadowsocks listener...")
		stop()
		return nil
	}) {
		return nil
	}
	dial := serviceDial(lifetime, dialer.Dial)
	exited := make(chan error, 2)
	go func() { exited <- tcpRemote(serviceListener{tcpListener, lifetime}, ciph.StreamConn, dial) }()
	go func() { exited <- udpRemote(udpPacketConn, ciph.PacketConn, dial) }()
	first := <-exited
	stop()
	return errors.Join(first, <-exited)
}

func tcpRemote(l net.Listener, shadow func(net.Conn) net.Conn, dial client.DialContextFunc) error {
	for {
		c, err := l.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				log.Println("Shadowsocks TCP server closed")
				return nil
			}

			return fmt.Errorf("accept Shadowsocks TCP: %w", err)
		}

		go func() {
			defer c.Close()
			sc := shadow(c)

			tgt, err := socks.ReadAddr(sc)
			if err != nil {
				log.Printf("failed to get target address from %v: %v", c.RemoteAddr(), err)
				// drain c to avoid leaking server behavioral features
				// see https://www.ndss-symposium.org/ndss-paper/detecting-probe-resistant-proxies/
				_, err = io.Copy(io.Discard, c)
				if err != nil {
					log.Printf("discard error: %v", err)
				}
				return
			}

			rc, err := dial(context.Background(), "tcp", tgt.String())
			if err != nil {
				log.Printf("failed to connect to target: %v", err)
				return
			}
			defer rc.Close()

			log.Printf("[SS][TCP] %s <-> %s", c.RemoteAddr(), tgt)
			if err = relay(sc, rc); err != nil {
				log.DebugPrintf("SS TCP relay error: %v", err)
			}
		}()
	}
}

// relay copies between left and right bidirectionally
func relay(left, right net.Conn) error {
	var err, err1 error
	var wg sync.WaitGroup
	var wait = 5 * time.Second
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, err1 = io.Copy(right, left)
		_ = right.SetReadDeadline(time.Now().Add(wait)) // unblock read on right
	}()
	_, err = io.Copy(left, right)
	_ = left.SetReadDeadline(time.Now().Add(wait)) // unblock read on left
	wg.Wait()
	if err1 != nil && !errors.Is(err1, os.ErrDeadlineExceeded) { // requires Go 1.15+
		return err1
	}
	if err != nil && !errors.Is(err, os.ErrDeadlineExceeded) {
		return err
	}
	return nil
}

// Listen on addr for encrypted packets and basically do UDP NAT.
func udpRemote(c net.PacketConn, shadow func(net.PacketConn) net.PacketConn, dial client.DialContextFunc) error {
	raw := c
	c = shadow(c)
	ctx, cancel := context.WithCancel(context.Background())
	nm := newNATMap(udpTimeout)
	senders := newUDPSendQueue(ctx)
	defer func() {
		cancel()
		_ = raw.Close()
		nm.closeAll()
		// Only send workers can create reply workers. Drain in that order.
		senders.wg.Wait()
		nm.replies.Wait()
	}()
	buf := make([]byte, udpBufSize)

	for {
		n, raddr, err := c.ReadFrom(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				log.Println("Shadowsocks UDP server closed")
				return nil
			}

			var socketErr *net.OpError
			if errors.As(err, &socketErr) && !socketErr.Temporary() && !recoverableUDPError(err) {
				return fmt.Errorf("read Shadowsocks UDP: %w", err)
			}
			log.Printf("UDP remote read error: %v", err)
			continue
		}

		targetAddr := socks.SplitAddr(buf[:n])
		if targetAddr == nil {
			log.Printf("failed to split target address from packet: %q", buf[:n])
			continue
		}

		peer, ok := raddr.(*net.UDPAddr)
		if !ok || peer == nil {
			continue
		}
		// A slow dial must not block other senders.
		// Copy the payload before the next receive reuses the buffer.
		key := udpNATKey{peer: peer.String(), target: targetAddr.String()}
		payload := append([]byte(nil), buf[len(targetAddr):n]...)
		if !senders.enqueue(peer.AddrPort(), func() {
			nm.forward(ctx, c, peer, dial, key, payload)
		}) {
			log.DebugPrintf("Shadowsocks UDP sender queue full for %s", key.peer)
		}
	}
}

type udpSendQueue struct {
	ctx     context.Context
	mu      sync.Mutex
	pending map[netip.AddrPort][]func()
	count   int
	wg      sync.WaitGroup
}

func newUDPSendQueue(ctx context.Context) *udpSendQueue {
	return &udpSendQueue{ctx: ctx, pending: make(map[netip.AddrPort][]func())}
}

func (q *udpSendQueue) enqueue(src netip.AddrPort, job func()) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	waiting, busy := q.pending[src]
	if q.ctx.Err() != nil || q.count >= 4*udpForwardQueueSize || len(waiting) >= udpForwardQueueSize {
		return false
	}
	q.pending[src] = append(waiting, job)
	q.count++
	if !busy {
		q.wg.Go(func() { q.process(src) })
	}
	return true
}

func (q *udpSendQueue) process(src netip.AddrPort) {
	for {
		q.mu.Lock()
		batch := q.pending[src]
		if len(batch) == 0 {
			delete(q.pending, src)
			q.mu.Unlock()
			return
		}
		q.pending[src] = nil
		q.mu.Unlock()
		for _, job := range batch {
			job()
		}
		q.mu.Lock()
		q.count -= len(batch)
		q.mu.Unlock()
	}
}

func (m *udpNATMap) forward(ctx context.Context, c net.PacketConn, raddr net.Addr, dial client.DialContextFunc, key udpNATKey, payload []byte) {
	if ctx.Err() != nil {
		return
	}
	targetConn := m.Get(key)
	if targetConn == nil {
		if !m.canAdd(key.peer) {
			return
		}
		remote, err := dial(ctx, "udp", key.target)
		if err != nil {
			log.Printf("UDP remote listen error: %v", err)
			return
		}
		targetConn = remote
		if !m.Set(key, targetConn) {
			_ = targetConn.Close()
			return
		}
		m.replies.Go(func() {
			_ = udpServerToClientCopy(c, raddr, targetConn, m.timeout)
			m.delIf(key, targetConn)
			_ = targetConn.Close()
		})
	}
	log.Printf("[SS][UDP] %s <-> %s", raddr, key.target)
	if _, err := targetConn.Write(payload); err != nil {
		log.Printf("UDP remote write error: %v", err)
	}
}

type udpNATKey struct{ peer, target string }

// Packet NAT table
type udpNATMap struct {
	sync.RWMutex
	replies sync.WaitGroup
	m       map[udpNATKey]net.Conn
	perPeer map[string]int
	timeout time.Duration
}

func newNATMap(timeout time.Duration) *udpNATMap {
	m := &udpNATMap{}
	m.m = make(map[udpNATKey]net.Conn)
	m.perPeer = make(map[string]int)
	m.timeout = timeout
	return m
}

func (m *udpNATMap) Get(key udpNATKey) net.Conn {
	m.RLock()
	defer m.RUnlock()
	return m.m[key]
}

func (m *udpNATMap) canAdd(peer string) bool {
	m.RLock()
	defer m.RUnlock()
	return m.m != nil && len(m.m) < udpNATLimit && m.perPeer[peer] < udpNATPeerLimit
}

func (m *udpNATMap) closeAll() {
	m.Lock()
	conns := m.m
	m.m = nil
	m.perPeer = nil
	m.Unlock()
	for _, conn := range conns {
		_ = conn.Close()
	}
}

func (m *udpNATMap) Set(key udpNATKey, targetConn net.Conn) bool {
	m.Lock()
	defer m.Unlock()

	if m.m == nil || m.m[key] != nil || len(m.m) >= udpNATLimit || m.perPeer[key.peer] >= udpNATPeerLimit {
		return false
	}
	m.m[key] = targetConn
	m.perPeer[key.peer]++
	return true
}

func (m *udpNATMap) Del(key udpNATKey) net.Conn {
	return m.delIf(key, nil)
}

func (m *udpNATMap) delIf(key udpNATKey, expected net.Conn) net.Conn {
	m.Lock()
	defer m.Unlock()

	targetConn, ok := m.m[key]
	if expected != nil && targetConn != expected {
		return nil
	}
	if ok {
		delete(m.m, key)
		m.perPeer[key.peer]--
		if m.perPeer[key.peer] == 0 {
			delete(m.perPeer, key.peer)
		}
		return targetConn
	}
	return nil
}

func udpServerToClientCopy(c net.PacketConn, peer net.Addr, targetConn net.Conn, timeout time.Duration) error {
	buf := make([]byte, udpBufSize)

	for {
		_ = targetConn.SetReadDeadline(time.Now().Add(timeout))
		n, err := targetConn.Read(buf)
		if err != nil {
			return err
		}

		// server -> client: add original packet source
		srcAddr := socks.ParseAddr(targetConn.RemoteAddr().String())
		if len(srcAddr)+n > len(buf) {
			continue
		}
		copy(buf[len(srcAddr):], buf[:n])
		copy(buf, srcAddr)
		_, err = c.WriteTo(buf[:len(srcAddr)+n], peer)

		if err != nil {
			return err
		}
	}
}
