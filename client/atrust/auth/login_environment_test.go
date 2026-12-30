package auth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
)

func TestLoginEnvironmentTransitions(t *testing.T) {
	const loginToken = "login-only+/=&"
	for _, tc := range []struct {
		name     string
		method   LoginMethod
		need     string
		expected int32
	}{
		{"CAS", CASLogin{Domain: "local", Ticket: "cas-callback"}, "true", 1},
		{"OAuth", HTTPSOauth2Login{Domain: "local", Code: "oauth-callback"}, "1", 1},
		{"no login report", CASLogin{Domain: "local", Ticket: "cas-callback"}, "false", 0},
		{"disabled flag", HTTPSOauth2Login{Domain: "local", Code: "oauth-callback"}, "0", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var loginGets, loginReports, onlineGets, onlineReports atomic.Int32
			var conf atomic.Value
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				query := r.URL.Query()
				switch r.URL.Path {
				case "/passport/v1/public/authConfig":
					fmt.Fprintf(w, `{"code":0,"data":{"isLogin":0,"antiMITMAttackData":%s,"authServerInfoList":[{"loginDomain":"local","authType":%q}]}}`, conf.Load().(string), tc.method.AuthType())
				case "/passport/v1/auth/cas", "/passport/v1/auth/httpsOauth2":
					data := fmt.Sprintf(`{"ticket":%q,"env":{"need":%s,"timing":"auth login"}}`, loginToken, tc.need)
					w.Header().Set("Location", "https://"+r.Host+"/portal/shortcut.html?data="+url.QueryEscape(data))
					w.WriteHeader(http.StatusFound)
				case endpointStrategyPath:
					if r.Method != "GET" || r.Header.Get("X-Request-Sig") == "" {
						t.Error("missing signed strategy request")
					}
					if query.Has("ticket") {
						if query.Get("ticket") != loginToken || query.Get("timing") != "auth login" {
							t.Error("missing or malformed login parameters")
						}
						loginGets.Add(1)
					} else {
						if query.Has("timing") {
							t.Error("unexpected timing after login")
						}
						onlineGets.Add(1)
					}
					fmt.Fprint(w, `{"code":0,"data":{"env":[{"name":"endpoint.os.arch","type":"var"},{"name":"unavailable","type":"custom"}]}}`)
				case publicReportPath, userReportPath:
					var report struct {
						Ticket   string   `json:"ticket"`
						DeviceID string   `json:"deviceId"`
						Failure  []string `json:"failure"`
						Env      struct {
							Endpoint struct {
								OS   map[string]string `json:"os"`
								MACs []string          `json:"mac_addresses"`
							} `json:"endpoint"`
						} `json:"env"`
					}
					if err := json.NewDecoder(r.Body).Decode(&report); err != nil {
						t.Error(err)
						return
					}
					if query.Has("ticket") || query.Has("timing") || r.Method != "POST" || r.Header.Get("X-Request-Sig") == "" || report.DeviceID != "dev" || len(report.Failure) != 1 || report.Failure[0] != "unavailable" || report.Env.Endpoint.OS["arch"] == "" || len(report.Env.Endpoint.MACs) > 0 {
						t.Error("report did not match policy")
					}
					if r.URL.Path == publicReportPath {
						loginReports.Add(1)
						if report.Ticket != loginToken {
							t.Error("login report lacks ticket")
						}
					} else {
						onlineReports.Add(1)
						if report.Ticket != "" {
							t.Error("login token in online request")
						}
					}
					fmt.Fprint(w, `{"code":0}`)
				case "/passport/v1/auth/authCheck":
					if loginReports.Load() != tc.expected {
						t.Error("wrong report count at authCheck")
					}
					http.SetCookie(w, &http.Cookie{Name: "sid", Value: "session", Path: "/"})
					fmt.Fprint(w, `{"code":0,"data":{}}`)
				case "/passport/v1/user/onlineInfo":
					fmt.Fprint(w, `{"code":0,"data":{"username":"local"}}`)
				default:
					t.Errorf("unexpected path: %s", r.URL.Path)
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()
			conf.Store(signedAntiMITMJSON(t, 1, base64.StdEncoding.EncodeToString(srv.Certificate().Raw), ""))
			s := newTLSTestSession(srv)
			result, err := s.Login(tc.method, LoginOptions{DeviceID: "dev", MACAddresses: []string{"legacy-only"}})
			if err != nil || result.SID != "session" || s.ticket != "" || s.loginEnv.Need != nil {
				t.Fatalf("login state: %v", err)
			}
			if _, err = s.ReportEnvironment(t.Context(), netip.Addr{}); err != nil {
				t.Fatal(err)
			}
			if loginGets.Load() != tc.expected || loginReports.Load() != tc.expected || onlineGets.Load() != 1 || onlineReports.Load() != 1 {
				t.Fatal("incorrect login/online request counts")
			}
		})
	}
}

func TestLoginEnvironmentSensitiveRequests(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.URL.Path != endpointStrategyPath {
			t.Error("unexpected callback or redirect")
		}
		w.Header().Set("Location", "/not-allowed")
		w.WriteHeader(http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	s := newTLSTestSession(srv)
	for _, bad := range []string{
		"https://other.invalid/passport/v1/auth/cas?ticket=secret",
		"http://" + s.baseHost + "/passport/v1/auth/cas?ticket=secret",
		"https://" + s.baseHost + "/bad?ticket=secret",
		"https://user@" + s.baseHost + "/passport/v1/auth/cas?ticket=secret",
	} {
		if err := s.cas(bad); err == nil || strings.Contains(err.Error(), "secret") {
			t.Error("invalid callback was accepted or logged")
		}
	}
	s.ticket = "private-ticket"
	need := reportRequired(true)
	s.loginEnv = loginEnvironment{Need: &need, Timing: "test"}
	if err := s.reportEnv(); !errors.Is(err, ErrEnvironmentUnavailable) || calls.Load() != 0 {
		t.Fatal("unverified policy was requested")
	}
	s.verifiedConfig = true
	s.signKey = []byte("unit-test")
	if err := s.reportEnv(); err == nil || strings.Contains(err.Error(), s.ticket) || calls.Load() != 1 {
		t.Fatal("login policy followed a redirect or leaked ticket")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	err := s.environmentRequest(ctx, endpointStrategyPath, url.Values{"ticket": {s.ticket}}, nil, &environmentPolicy{})
	if !errors.Is(err, context.Canceled) || strings.Contains(err.Error(), s.ticket) {
		t.Fatal("request error did not redact ticket or retain cancellation")
	}
}

func TestLoginEnvironmentLegacyReportUsesConfiguredMACs(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(r.Body)
		if err != nil || r.URL.Path != publicReportPath || !strings.Contains(string(b), `"mac_addresses":["legacy"]`) {
			t.Error("legacy report changed or disclosed host addresses")
		}
		fmt.Fprint(w, `{"code":0}`)
	}))
	defer srv.Close()
	s := newTLSTestSession(srv)
	s.ticket = "test"
	s.macAddresses = []string{"legacy"}
	if err := s.reportEnv(); err != nil {
		t.Fatal(err)
	}
}

func TestLoginEnvironmentLegacyReportAppliesOverrides(t *testing.T) {
	var gotBody []byte
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var err error
		gotBody, err = io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		fmt.Fprint(w, `{"code":0}`)
	}))
	defer srv.Close()
	s := newTLSTestSession(srv)
	s.deviceID = "dev"
	s.ticket = "test"
	s.macAddresses = []string{"legacy"}
	s.SetEnvOverrides(map[string]string{
		"endpoint.device.type":   "desktop",
		"endpoint.mac_addresses": `["11:22:33:44:55:66"]`,
		"endpoint.os.family":     "Linux",
	})
	if err := s.reportEnv(); err != nil {
		t.Fatal(err)
	}
	var report struct {
		Env struct {
			Endpoint struct {
				DeviceID string            `json:"device_id"`
				Device   map[string]string `json:"device"`
				OS       map[string]string `json:"os"`
				MACs     []string          `json:"mac_addresses"`
			} `json:"endpoint"`
		} `json:"env"`
	}
	if err := json.Unmarshal(gotBody, &report); err != nil {
		t.Fatal(err)
	}
	if report.Env.Endpoint.DeviceID != "dev" ||
		report.Env.Endpoint.Device["type"] != "desktop" ||
		report.Env.Endpoint.OS["family"] != "Linux" ||
		len(report.Env.Endpoint.MACs) != 1 || report.Env.Endpoint.MACs[0] != "11:22:33:44:55:66" {
		t.Fatalf("unexpected legacy report: %s", string(gotBody))
	}
}
