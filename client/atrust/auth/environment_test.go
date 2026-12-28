package auth

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
)

func TestEndpointOSFamily(t *testing.T) {
	for goos, want := range map[string]string{"windows": "Windows", "linux": "Linux", "darwin": "macOS", "android": "Android", "ios": "iOS", "unknown": ""} {
		if got := endpointOSFamily(goos); got != want {
			t.Errorf("GOOS %s: %q, want %q", goos, got, want)
		}
	}
}

func TestUserEnvironmentScopeAndDeduplication(t *testing.T) {
	var posts, gets atomic.Int32
	key := []byte("unit-test-only")
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sid, err := r.Cookie("sid")
		if err != nil || sid.Value == "" || r.Header.Get("x-csrf-token") != "csrf" {
			t.Error("missing session context")
		}
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
			return
		}
		if r.Header.Get("X-Request-Sig") != sangforHMAC(key, append([]byte(r.URL.RequestURI()), raw...)) {
			t.Error("request was not signed")
		}
		switch r.URL.Path {
		case "/controller/v1/public/endpointStrategy":
			gets.Add(1)
			if r.Method != "GET" || len(raw) != 0 || r.URL.Query().Has("ticket") {
				t.Error("wrong strategy request")
			}
			fmt.Fprint(w, `{"code":0,"data":{"env":[{"name":"endpoint.device_id","type":"var"},{"name":"endpoint.os.family","type":"var"},{"name":"endpoint.mac_addresses","type":"var"}],"reportItems":[{"name":"endpoint.os.hostname","type":"var"},{"name":"other","type":"exec","bindId":"check","command":"untrusted"}]}}`)
		case "/controller/v1/user/reportEnv":
			n := posts.Add(1)
			if n == 1 {
				http.SetCookie(w, &http.Cookie{Name: "sid", Value: "rotated", Path: "/"})
			}
			if r.Method != "POST" || strings.Contains(string(raw), "untrusted") || strings.Contains(string(raw), "ticket") {
				t.Error("unexpected report contents")
			}
			var report struct {
				Device string `json:"deviceId"`
				IP     string `json:"accessIp"`
				Env    struct {
					Endpoint struct {
						ID   string            `json:"device_id"`
						Macs []string          `json:"mac_addresses"`
						OS   map[string]string `json:"os"`
					} `json:"endpoint"`
				} `json:"env"`
				Failed []string `json:"failure"`
			}
			if err := json.Unmarshal(raw, &report); err != nil {
				t.Error(err)
				return
			}
			wantFailures := []string{"endpoint.mac_addresses", "endpoint.os.hostname", "other.check"}
			family := endpointOSFamily(runtime.GOOS)
			if family == "" {
				wantFailures = append(wantFailures, "endpoint.os.family")
				slices.Sort(wantFailures)
			}
			if report.Device != "dev" || report.Env.Endpoint.ID != "dev" || report.Env.Endpoint.OS["family"] != family || len(report.Env.Endpoint.Macs) != 0 || !slices.Equal(report.Failed, wantFailures) {
				t.Error("unexpected policy result")
			}
			if (n == 1 && report.IP != "") || (n > 1 && report.IP != "2001:db8::1") {
				t.Error("access IP not updated")
			}
			fmt.Fprint(w, `{"code":0}`)
		default:
			t.Errorf("unexpected path: %s", r.URL.Path)
		}
	}))
	defer server.Close()
	s := newTLSTestSession(server)
	s.Restore("dev", "first", nil)
	s.signKey = key
	s.csrfToken = "csrf"
	if _, err := s.ReportEnvironment(t.Context(), netip.Addr{}); err == nil || gets.Load() != 0 {
		t.Fatal("report without a verified configuration")
	}
	s.verifiedConfig = true
	ip := netip.MustParseAddr("2001:db8::1")
	for _, addr := range []netip.Addr{{}, {}, ip, ip} {
		if snap, err := s.ReportEnvironment(t.Context(), addr); err != nil || snap.SID != "rotated" {
			t.Fatalf("report did not preserve the rotated session: %v", err)
		}
	}
	if posts.Load() != 2 {
		t.Fatalf("report count=%d", posts.Load())
	}
	s.Restore("dev", "second", nil)
	if _, err := s.ReportEnvironment(t.Context(), ip); !errors.Is(err, ErrEnvironmentUnavailable) {
		t.Fatalf("reused a previous session's policy key: %v", err)
	}
	s.signKey, s.csrfToken, s.verifiedConfig = key, "csrf", true
	if _, err := s.ReportEnvironment(t.Context(), ip); err != nil || posts.Load() != 3 {
		t.Fatalf("new session report: %v", err)
	}
}

func TestEnvironmentSignatureHeaders(t *testing.T) {
	key := []byte("test")
	const body = `{"code":0}`
	sig := sangforHMAC(key, []byte(body))
	for _, tc := range []struct {
		name   string
		values []string
		ok     bool
	}{
		{"absent over TLS", nil, true},
		{"single", []string{sig}, true},
		{"lowercase", []string{strings.ToLower(sig)}, true},
		{"empty", []string{""}, false},
		{"empty then signature", []string{"", sig}, false},
		{"signature then invalid", []string{sig, "bad"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				for _, v := range tc.values {
					w.Header().Add("X-Response-Sig", v)
				}
				fmt.Fprint(w, body)
			}))
			defer srv.Close()
			s := newTLSTestSession(srv)
			s.ticket = "local-test"
			s.signKey = key
			err := s.reportEnv()
			if (err == nil) != tc.ok || err != nil && !errors.Is(err, ErrSessionRecheck) {
				t.Fatalf("header verification: %v", err)
			}
		})
	}
}

func TestUserEnvironmentRetryAndRevocation(t *testing.T) {
	for _, test := range []struct {
		body            string
		status          int
		badSig, invalid bool
	}{
		{`{"code":10000004}`, 200, false, false}, {`{"code":75500002}`, 200, false, true},
		{`{"code":75500001}`, 200, false, true},
		{`{}`, 401, false, false}, {`{}`, 403, false, false}, {`{}`, 500, false, false},
		{`{"code":0}`, 200, true, false}, {`{}`, 200, false, false}, {`{"code":42}`, 200, false, false},
	} {
		var posts atomic.Int32
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == "GET" {
				fmt.Fprint(w, `{"code":0,"data":{"env":[{"name":"endpoint.device_id"}]}}`)
				return
			}
			if posts.Add(1) == 1 {
				http.SetCookie(w, &http.Cookie{Name: "sid", Value: "rejected", Path: "/"})
				if test.badSig {
					w.Header().Set("X-Response-Sig", "invalid")
				}
				w.WriteHeader(test.status)
				fmt.Fprint(w, test.body)
				return
			}
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "new", Path: "/"})
			fmt.Fprint(w, `{"code":0}`)
		}))
		s := newTLSTestSession(srv)
		s.Restore("dev", "old", nil)
		s.signKey = []byte("test")
		s.verifiedConfig = true
		_, err := s.ReportEnvironment(t.Context(), netip.Addr{})
		if err == nil || errors.Is(err, ErrSessionInvalid) != test.invalid {
			t.Errorf("status=%d: %v", test.status, err)
		}
		denied := test.status == 401 || test.status == 403 || test.body == `{"code":10000004}` || test.badSig
		if errors.Is(err, ErrSessionRecheck) != denied {
			t.Errorf("status=%d recheck classification: %v", test.status, err)
		}
		if test.invalid {
			if _, err := s.Snapshot(); !errors.Is(err, ErrSessionInvalid) || s.verifiedConfig || len(s.signKey) != 0 {
				t.Error("revoked session retained credentials")
			}
		} else {
			if got, err := s.Snapshot(); err != nil || got.SID != "old" {
				t.Error("failed report replaced session")
			}
			if test.badSig {
				if _, err := s.ReportEnvironment(t.Context(), netip.Addr{}); !errors.Is(err, ErrEnvironmentUnavailable) || posts.Load() != 1 {
					t.Fatal("sent a report after failed verification")
				}
				s.verifiedConfig = true // Simulate a successful configuration recheck.
			}
			if got, err := s.ReportEnvironment(t.Context(), netip.Addr{}); err != nil || got.SID != "new" || posts.Load() != 2 {
				t.Errorf("retry: %v", err)
			}
		}
		srv.Close()
	}
}
