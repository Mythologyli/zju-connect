package atrust

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/mythologyli/zju-connect/client"
	"github.com/mythologyli/zju-connect/client/atrust/auth"
	"github.com/mythologyli/zju-connect/internal/ipresource"
)

func TestSessionRecheckRetriesUntilSuccessWithoutPeriodicRefresh(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newSessionTestClient()
		defer c.Close()
		var attempts []time.Time
		err := c.startSessionMonitor(sessionMonitor{
			initialCheck: true,
			refresh: func(context.Context) (auth.LoginResult, error) {
				attempts = append(attempts, time.Now())
				if len(attempts) == 1 {
					return auth.LoginResult{}, errors.New("temporary outage")
				}
				return auth.LoginResult{SID: "new"}, nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(5 * time.Minute)
		c.Close()
		if len(attempts) != 2 || attempts[1].Sub(attempts[0]) != time.Minute {
			t.Fatalf("unexpected retry schedule: %v", attempts)
		}
		if sid, err := c.sessionSID(); sid != "new" || err != nil {
			t.Fatal("refresh did not recover")
		}
	})
}

func TestSessionRecheckAtReportDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newSessionTestClient()
		defer c.Close()
		var polls, reports, refreshes int
		err := c.startSessionMonitor(sessionMonitor{
			report: func(context.Context, netip.Addr) (auth.LoginResult, error) {
				reports++
				sid, _ := c.sessionSID()
				if reports == 2 && sid != "new" {
					t.Error("second report ran before the pending session check")
				}
				return auth.LoginResult{SID: sid}, nil
			},
			poll: func(ctx context.Context, _ string) (auth.EventBatch, error) {
				polls++
				if polls > 1 {
					return auth.EventBatch{}, auth.ErrEventsUnsupported
				}
				<-ctx.Done()
				return auth.EventBatch{Recheck: true}, auth.ErrSessionRecheck
			},
			refresh: func(context.Context) (auth.LoginResult, error) {
				refreshes++
				return auth.LoginResult{SID: "new"}, nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Minute + time.Second)
		c.Close()
		if refreshes != 1 || reports != 2 {
			t.Fatalf("refreshes=%d reports=%d", refreshes, reports)
		}
	})
}

func TestIPv6PreparationStopsWithClient(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newSessionTestClient()
		defer c.Close()
		c.l3AddressFamilies = true
		c.ipResources = []client.IPResource{{IPMin: net.ParseIP("2001:db8::1"), Protocol: "udp", NodeGroupID: "g"}}
		// Keep the regional operation in flight independently of its waiter.
		call := &l3TunnelConnectCall{done: make(chan struct{})}
		c.l3Tunnel = &L3Tunnel{client: c, closeCh: make(chan struct{}), connecting: map[string]*l3TunnelConnectCall{"g": call}}
		c.prepareIPv6Regions()
		done := make(chan struct{})
		go func() { c.ipv6Workers.Wait(); close(done) }()
		synctest.Wait()
		select {
		case <-done:
			t.Fatal("did not wait for IPv6 preparation")
		default:
		}
		c.lifecycleCancel()
		synctest.Wait()
		select {
		case <-done:
		default:
			t.Fatal("preparation ignored lifecycle cancellation")
		}
	})
}

func TestCloseCancelsTCPDialAndBusinessHandshake(t *testing.T) {
	for _, stage := range []string{"dial", "business handshake"} {
		t.Run(stage, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c := newSessionTestClient()
				defer c.Close()
				c.underlayDialer = blockingUnderlayDialer{}
				c.BestNodes = map[string]string{"g": "node"}
				addr := &net.TCPAddr{IP: net.ParseIP("192.0.2.9"), Port: 443}
				c.resourceIndex = ipresource.New([]client.IPResource{{IPMin: addr.IP, IPMax: addr.IP, PortMin: 443, PortMax: 443, Protocol: "tcp", AppID: "app", NodeGroupID: "g"}})
				var conn, server net.Conn
				if stage == "business handshake" {
					c.tcpTunnelZeroRTT = true

					conn, server = net.Pipe()
					defer server.Close()

				}
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				result := make(chan error, 1)
				go func() {
					if conn != nil {
						_, err := c.dialTCP(ctx, addr, func(context.Context, string) (net.Conn, error) { return conn, nil })
						result <- err
						return
					}
					_, err := c.DialTCP(ctx, addr)
					result <- err
				}()
				if server != nil {
					// Confirm that the transport received the handshake,
					// then withhold its reply until Close cancels the read.
					_ = server.SetReadDeadline(time.Now().Add(time.Second))
					if n, err := server.Read(make([]byte, 4096)); err != nil || n == 0 {
						t.Fatalf("missing request: n=%d err=%v", n, err)
					}
				}
				synctest.Wait()
				select {
				case err := <-result:
					t.Fatalf("premature dial result: %v", err)
				default:
				}
				c.Close()
				synctest.Wait()
				select {
				case err := <-result:
					if !errors.Is(err, context.Canceled) && !errors.Is(err, net.ErrClosed) {
						t.Fatal(err)
					}
				default:
					t.Fatal("in-flight TCP dial survived close")
				}
				if ctx.Err() != nil {
					t.Fatal("client close canceled the caller context")
				}
			})
		})
	}
}

func TestResourceEventRetriesIndependently(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newSessionTestClient()
		defer c.Close()
		polls := 0
		var updates atomic.Int32
		m := sessionMonitor{poll: func(ctx context.Context, cursor string) (auth.EventBatch, error) {
			polls++
			if polls == 1 {
				return auth.EventBatch{ResourcesChanged: true, Cursor: "1"}, nil
			}
			return auth.EventBatch{}, auth.ErrEventsUnsupported
		},
			resources: func(context.Context) (auth.LoginResult, error) {
				if updates.Add(1) == 1 {
					return auth.LoginResult{SID: "rotated"}, errors.New("bad policy")
				}
				return auth.LoginResult{SID: "ok"}, nil
			}}
		if err := c.startSessionMonitor(m); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if sid, _ := c.sessionSID(); sid != "rotated" || updates.Load() != 1 {
			t.Fatal("event or cookie lost")
		}
		time.Sleep(time.Minute)
		synctest.Wait()
		if sid, _ := c.sessionSID(); sid != "ok" || updates.Load() != 2 {
			t.Fatal("no independent retry")
		}
	})
}

func TestRefreshPreparesNewIPv6Region(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newSessionTestClient()
		defer c.Close()
		c.l3AddressFamilies = true
		call := &l3TunnelConnectCall{done: make(chan struct{})}
		c.l3Tunnel = &L3Tunnel{client: c, closeCh: make(chan struct{}), connecting: map[string]*l3TunnelConnectCall{"group": call}}
		c.SetIPv6UpdateHandler(func(net.IP) error { return nil })
		if err := c.refreshResources(t.Context(), resourcePolicyForTest("a.example", "2001:db8::1", 443), nil); err != nil {
			t.Fatal(err)
		}
		// Only L3 rules need a VIP.
		c.ipv6Workers.Wait()
		if err := c.refreshResources(t.Context(), []byte(strings.Replace(string(resourcePolicyForTest("a.example", "2001:db8::1", 443)), "tcp", "udp", 1)), nil); err != nil {
			t.Fatal(err)
		}
		done := make(chan struct{})
		go func() { c.ipv6Workers.Wait(); close(done) }()
		synctest.Wait()
		select {
		case <-done:
			t.Fatal("no IPv6 worker")
		default:
		}
		c.lifecycleCancel()
		<-done
	})
}
