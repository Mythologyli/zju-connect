package atrust

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"github.com/mythologyli/zju-connect/client/atrust/auth"
)

func TestSetupControllerHijackClosesSession(t *testing.T) {
	revoke := make(chan struct{})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/public/manifest":
			fmt.Fprint(w, `{"code":0}`)
		case "/controller/v1/public/events":
			sid, err := r.Cookie("sid")
			if err != nil || sid.Value != "initial" {
				t.Error("missing session cookie")
			}
			select {
			case <-r.Context().Done():
				return
			case <-revoke:
				fmt.Fprint(w, `{"code":0,"data":{"id":"42","events":[{"event":"logout","data":{"type":"cookieHijacking"}}]}}`)
			}
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	addr := srv.Listener.Addr().(*net.TCPAddr)
	c := NewClient(ClientOptions{UnderlayDialer: &loopbackSetupDialer{}, Session: SessionOptions{SID: "initial", DeviceID: "dev"}})
	defer c.Close()
	saved := make(chan []byte, 2)
	events := make(chan auth.SecurityEvent, 1)
	_, err := c.Setup(SetupOptions{TCPOnly: true, ServerAddress: addr.IP.String(), ServerPort: addr.Port,
		ResourceData:    resourcePolicyForTest("test.invalid", "192.0.2.20", 80),
		SaveClientData:  func(b []byte) error { saved <- b; return nil },
		OnSecurityEvent: func(e auth.SecurityEvent) { events <- e },
	})
	if err != nil {
		t.Fatal(err)
	}
	<-saved
	c.l3TunnelMu.Lock()
	c.l3Tunnel = &L3Tunnel{closeCh: make(chan struct{})}
	c.l3TunnelMu.Unlock()
	c.BestNodesRWMutex.Lock()
	c.tcpTunnelZeroRTT = true
	c.BestNodes = map[string]string{"group": "local"}
	c.BestNodesRWMutex.Unlock()
	local, peer := net.Pipe()
	defer peer.Close()
	closed := make(chan error, 1)
	go func() {
		_ = peer.SetDeadline(time.Now().Add(5 * time.Second))
		var h [7]byte
		if _, err := io.ReadFull(peer, h[:]); err != nil {
			closed <- err
			return
		}
		if _, err := io.CopyN(io.Discard, peer, int64(binary.BigEndian.Uint16(h[5:]))+10); err != nil {
			closed <- err
			return
		}
		data := []byte(`{"code":0}`)
		reply := append([]byte{5, 0x81, 0x53, 0, 0, byte(len(data))}, data...)
		if _, err := peer.Write(append(reply, 5, 0, 1, 1, 127, 0, 0, 1, 1, 1)); err != nil {
			closed <- err
			return
		}
		_, err := peer.Read(h[:1])
		closed <- err
	}()
	target := &net.TCPAddr{IP: net.ParseIP("192.0.2.20"), Port: 80}
	conn, err := c.dialTCP(t.Context(), target, func(context.Context, string) (net.Conn, error) { return local, nil })
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	close(revoke)
	select {
	case err := <-c.SessionFailure():
		if !errors.Is(err, auth.ErrSessionHijacked) || !errors.Is(err, auth.ErrSessionInvalid) {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no revocation")
	}
	if sid, err := c.sessionSID(); sid != "" || !errors.Is(err, auth.ErrSessionHijacked) {
		t.Fatal("old session retained")
	}
	if _, err := c.DialTCP(t.Context(), target); !errors.Is(err, auth.ErrSessionHijacked) {
		t.Fatal("dial after revocation", err)
	}
	select {
	case <-c.l3Tunnel.closeCh:
	default:
		t.Fatal("L3 tunnel left open")
	}
	if err := <-closed; !errors.Is(err, io.EOF) {
		t.Fatalf("active TCP peer: %v", err)
	}
	select {
	case e := <-events:
		if e != auth.SessionHijacked {
			t.Fatal(e)
		}
	default:
		t.Fatal("missing notice")
	}
	var stored auth.ClientAuthData
	select {
	case b := <-saved:
		if err := json.Unmarshal(b, &stored); err != nil {
			t.Fatal(err)
		}
	default:
		t.Fatal("missing cleared snapshot")
	}
	if len(stored.Cookies) != 0 || stored.DeviceID != "dev" || len(stored.ServerVersionInfo) == 0 {
		t.Fatal("revocation did not clear only credentials")
	}
}

func TestSetupClearsOnlyRejectedControllerCookies(t *testing.T) {
	for _, code := range []int{75500001, 75500002, 10000008, 42} {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/public/manifest":
				fmt.Fprint(w, `{"code":0}`)
			case "/passport/v1/public/authConfig":
				fmt.Fprintf(w, `{"code":%d}`, code)
			default:
				t.Errorf("unexpected request: %s", r.URL.Path)
				http.NotFound(w, r)
			}
		}))
		addr := srv.Listener.Addr().(*net.TCPAddr)
		c := NewClient(ClientOptions{UnderlayDialer: &loopbackSetupDialer{}})
		before := auth.ClientAuthData{DeviceID: "dev", ServerVersionHost: "other.example", Cookies: []auth.Cookie{
			{Host: addr.String(), Scheme: "https", Name: "sid", Value: "rejected"},
			{Host: "other.example", Scheme: "https", Name: "sid", Value: "keep"},
		}}
		data, err := json.Marshal(before)
		if err != nil {
			t.Fatal(err)
		}
		var saved auth.ClientAuthData
		var calls int
		_, err = c.Setup(SetupOptions{TCPOnly: true, ServerAddress: addr.IP.String(), ServerPort: addr.Port,
			ClientData:     data,
			SaveClientData: func(b []byte) error { calls++; return json.Unmarshal(b, &saved) },
		})
		c.Close()
		srv.Close()
		if code == 42 {
			if err == nil || errors.Is(err, auth.ErrSessionInvalid) || calls != 0 {
				t.Errorf("transient failure erased saved state: %v", err)
			}
			continue
		}
		if !errors.Is(err, auth.ErrSessionInvalid) || calls != 1 || len(saved.Cookies) != 1 || saved.Cookies[0] != before.Cookies[1] || saved.DeviceID != "dev" || saved.ServerVersionHost != "other.example" {
			t.Errorf("code %d: rejected credentials not isolated: %v", code, err)
		}
	}
}

func TestSessionMonitorRechecksWithoutReportLoop(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := NewClient(ClientOptions{Session: SessionOptions{SID: "old"}})
		defer c.Close()
		var refreshes, reports int
		err := c.startSessionMonitor(sessionMonitor{
			initialCheck: true,
			refresh: func(ctx context.Context) (auth.LoginResult, error) {
				refreshes++
				return auth.LoginResult{SID: fmt.Sprint(refreshes)}, nil
			},
			report: func(ctx context.Context, addr netip.Addr) (auth.LoginResult, error) {
				reports++
				if refreshes == 0 {
					t.Error("report occurred before the initial check")
				}
				if reports > 3 {
					return auth.LoginResult{}, auth.ErrSessionInvalid
				}
				return auth.LoginResult{}, auth.ErrSessionRecheck
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Minute + time.Second)
		c.Close()
		if refreshes != 3 || reports != 2 {
			t.Fatalf("refreshes=%d reports=%d", refreshes, reports)
		}
	})
}

func TestSessionMonitorOrdersChecksAndHandlesOutage(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := NewClient(ClientOptions{Session: SessionOptions{SID: "old"}})
		defer c.Close()
		ip := netip.MustParseAddr("192.0.2.3")
		polls, refreshes, reports := 0, 0, 0
		err := c.startSessionMonitor(sessionMonitor{
			interval: time.Hour,
			refresh: func(ctx context.Context) (auth.LoginResult, error) {
				refreshes++
				return auth.LoginResult{SID: "new"}, nil
			},
			report: func(ctx context.Context, addr netip.Addr) (auth.LoginResult, error) {
				reports++
				sid, _ := c.sessionSID()
				if reports == 1 && (addr.IsValid() || sid != "old") || reports == 2 && (addr != ip || sid != "new") {
					t.Error("report not scoped to current session")
				}
				return auth.LoginResult{SID: sid}, nil
			},
			poll: func(ctx context.Context, cursor string) (auth.EventBatch, error) {
				polls++
				switch polls {
				case 1:
					return auth.EventBatch{Cursor: "next", Recheck: true, AccessIP: ip}, nil
				case 2:
					if cursor != "" {
						t.Error("reused cursor after SID rotation")
					}
					return auth.EventBatch{Cursor: "keep"}, nil
				case 3:
					return auth.EventBatch{}, errors.New("temporary failure")
				case 4:
					if cursor != "keep" {
						t.Error("lost cursor")
					}
					return auth.EventBatch{}, auth.ErrEventsUnsupported
				}
				t.Error("unexpected poll")
				return auth.EventBatch{}, auth.ErrEventsUnsupported
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Minute + 5*time.Second)
		// Join the writer before reading the counters. A virtual clock
		// advance by itself does not synchronize with a subsequent write.
		c.Close()
		if polls != 4 || refreshes != 1 || reports != 3 {
			t.Fatalf("polls=%d refreshes=%d reports=%d", polls, refreshes, reports)
		}
		if sid, err := c.sessionSID(); sid != "new" || err != nil {
			t.Fatal("network error invalidated session")
		}
	})
}
