package auth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestRefreshUsesLatestCookiesAndCSRF(t *testing.T) {
	calls := 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Method != "GET" || r.URL.Path != "/passport/v1/public/authConfig" || r.URL.Query().Get("needTicket") != "0" || r.URL.Query().Has("mod") {
			t.Errorf("unexpected refresh request: %s %s", r.Method, r.URL)
		}
		cookie, err := r.Cookie("sid")
		if err != nil || cookie.Value != fmt.Sprintf("sid-%d", calls-1) {
			t.Errorf("cookie = %v, %v", cookie, err)
		}
		if got := r.Header.Get("x-csrf-token"); got != fmt.Sprintf("csrf-%d", calls-1) {
			t.Errorf("csrf = %q", got)
		}
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: fmt.Sprintf("sid-%d", calls), Path: "/"})
		fmt.Fprintf(w, `{"code":0,"data":{"isLogin":1,"security":{"csrfToken":"csrf-%d"}}}`, calls)
	}))
	defer server.Close()
	s := newTLSTestSession(server)
	s.Restore("device", "sid-0", nil)
	s.csrfToken = "csrf-0"
	for i := 1; i <= 2; i++ {
		result, err := s.Refresh(context.Background())
		if err != nil || result.SID != fmt.Sprintf("sid-%d", i) {
			t.Fatalf("refresh %d = %+v, %v", i, result, err)
		}
		if len(result.Cookies) != 1 || result.Cookies[0].Value != result.SID {
			t.Fatalf("persisted cookies = %+v", result.Cookies)
		}
	}
}

func TestRefreshRejectsInvalidResponses(t *testing.T) {
	for _, tt := range []struct {
		name      string
		status    int
		body      string
		deleteSID bool
		invalid   bool
	}{
		{"logged out", 200, `{"code":0,"data":{"isLogin":0}}`, false, true},
		{"permission denied", 200, `{"code":10000004}`, false, false},
		{"expired session", 200, `{"code":75500002}`, false, true},
		{"unauthorized", 401, `{}`, false, true},
		{"forbidden", 403, `{}`, false, false},
		{"server error", 503, `{"code":0,"data":{"isLogin":1}}`, false, false},
		{"business error", 200, `{"code":123,"data":{"isLogin":1}}`, false, false},
		{"missing code", 200, `{"data":{"isLogin":1}}`, false, false},
		{"missing login state", 200, `{"code":0,"data":{}}`, false, false},
		{"bad JSON", 200, `{`, false, false},
		{"deleted cookie", 200, `{"code":0,"data":{"isLogin":1}}`, true, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tt.deleteSID {
					http.SetCookie(w, &http.Cookie{Name: "sid", Path: "/", MaxAge: -1})
				}
				w.WriteHeader(tt.status)
				fmt.Fprint(w, tt.body)
			}))
			defer server.Close()
			s := newTLSTestSession(server)
			s.Restore("device", "old", nil)
			result, err := s.Refresh(context.Background())
			if tt.name == "permission denied" || tt.name == "forbidden" {
				if snap, e := s.Snapshot(); !errors.Is(err, ErrSessionRecheck) || e != nil || snap.SID != "old" {
					t.Fatalf("denied refresh changed session: %v %v", err, e)
				}
			}
			if err == nil || result.SID != "" || errors.Is(err, ErrSessionInvalid) != tt.invalid {
				t.Fatalf("refresh = %+v, %v", result, err)
			}
		})
	}
}

func TestSnapshotAfterResourceResponseAndRestorePrecedence(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie("sid")
		if err != nil || cookie.Value != "explicit" {
			t.Errorf("cookie = %v, %v", cookie, err)
		}
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: "resource-sid", Path: "/"})
		fmt.Fprint(w, `{"code":0,"data":{}}`)
	}))
	defer server.Close()
	host := strings.TrimPrefix(server.URL, "https://")
	s := newTLSTestSession(server)
	s.Restore("device", "explicit", []Cookie{{Host: host, Scheme: "https", Name: "sid", Value: "stale"}})
	if _, err := s.ClientResource(); err != nil {
		t.Fatal(err)
	}
	result, err := s.Snapshot()
	if err != nil || result.SID != "resource-sid" {
		t.Fatalf("snapshot = %+v, %v", result, err)
	}
}

func TestRefreshCancellation(t *testing.T) {
	started := make(chan struct{})
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-r.Context().Done()
	}))
	defer server.Close()
	s := newTLSTestSession(server)
	s.Restore("device", "sid", nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := s.Refresh(ctx); done <- err }()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("request did not arrive")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("error = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("refresh did not cancel")
	}
}

func TestSnapshotRetainsCookieScopeAndExpiry(t *testing.T) {
	const host = "vpn.example"
	origin := &url.URL{Scheme: "https", Host: host, Path: "/auth/login"}
	expiry := time.Now().Add(time.Hour).Truncate(time.Second)
	s := NewSession(host, nil)
	s.Restore("device", "sid", nil)
	s.client.Jar.SetCookies(origin, []*http.Cookie{
		{Name: "scoped", Value: "value", Secure: true, HttpOnly: true, Expires: expiry, SameSite: http.SameSiteStrictMode},
		{Name: "removed", Value: "old", Path: "/"},
	})
	s.client.Jar.SetCookies(origin, []*http.Cookie{{Name: "removed", Path: "/", MaxAge: -1}})
	snapshot, err := s.Snapshot()
	if err != nil || len(snapshot.Cookies) != 2 {
		t.Fatalf("snapshot=%+v err=%v", snapshot, err)
	}
	for _, c := range snapshot.Cookies {
		if c.Name == "scoped" && (c.Path != "/auth" || c.Expires != expiry.Unix() || !c.Secure || !c.HTTPOnly || c.SameSite != http.SameSiteStrictMode) {
			t.Fatalf("scoped cookie=%+v", c)
		}
	}
	resumed := NewSession(host, nil)
	snapshot.Cookies = append(snapshot.Cookies, Cookie{Name: "expired", Value: "old", Host: host, Scheme: "https", Path: "/", Expires: time.Now().Add(-time.Hour).Unix()})
	resumed.Restore("device", "", snapshot.Cookies)
	root := resumed.client.Jar.Cookies(&url.URL{Scheme: "https", Host: host, Path: "/"})
	scoped := resumed.client.Jar.Cookies(origin)
	if len(root) != 1 || root[0].Name != "sid" || len(scoped) != 2 {
		t.Fatalf("root=%v scoped=%v", root, scoped)
	}
}

func TestExplicitSIDOverridesScopedCookies(t *testing.T) {
	s := NewSession("vpn.example", nil)
	saved := []Cookie{{Host: "vpn.example", Scheme: "https", Path: "/passport", Name: "sid", Value: "old"}, {Host: "vpn.example", Scheme: "https", Path: "/passport", Name: "pref", Value: "preserve"}}
	s.Restore("dev", "new", saved)
	got := s.client.Jar.Cookies(&url.URL{Scheme: "https", Host: "vpn.example", Path: "/passport/v1/public/authConfig"})
	if len(got) != 2 || got[0].Name != "pref" || got[1].Value != "new" || saved[0].Value != "old" {
		t.Fatal("unexpected cookie precedence or input mutation")
	}
}
