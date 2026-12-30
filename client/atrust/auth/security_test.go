package auth

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

func TestAntiMITMReplyStatus(t *testing.T) {
	for _, tc := range []struct {
		name, code, status string
		want               error
		ok                 bool
	}{
		{"ok", "0", "1", nil, true},
		{"missing code", "", "1", nil, false},
		{"missing status", "0", "", nil, false},
		{"disabled", "0", "0", nil, false},
		{"unknown", "11234567", "1", nil, false},
		{"permission denied", "10000004", "1", ErrSessionRecheck, false},
		{"attack", "10000008", "1", ErrMITMDetected, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := antiMITMAttackData{Enable: 1, Ticket: "local-test", DevicePubKeyMod: "123", DevicePubKeyExp: "10001", Challenge: "local"}
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var request struct {
					Nonce string `json:"nonce"`
				}
				if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
					t.Error(err)
					return
				}
				code, status := "", ""
				if tc.code != "" {
					code = `"code":` + tc.code + ","
				}
				if tc.status != "" {
					status = `,"antiMITMEnable":` + tc.status
				}
				body := []byte(fmt.Sprintf(`{%s"data":{"nonce":%q%s}}`, code, request.Nonce, status))
				w.Header().Set("X-Response-Sig", sangforHMAC(sangforSignatureKey(data), body))
				w.Write(body)
			}))
			defer server.Close()
			err := newTLSTestSession(server).performAntiMITMRequest(data, "")
			if (err == nil) != tc.ok || tc.want != nil && !errors.Is(err, tc.want) {
				t.Fatalf("error=%v", err)
			}
		})
	}
}

func TestRefreshCommitsOnlyVerifiedRotation(t *testing.T) {
	certificates := make(chan string, 2)
	certificates <- "different"
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sid, err := r.Cookie("sid")
		if err != nil || sid.Value != "old" || r.Header.Get("x-csrf-token") != "csrf-old" {
			t.Error("unverified state reused")
		}
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: "new", Path: "/"})
		if r.URL.Query().Get("needTicket") != "0" || r.Header.Get("x-sdp-rid") != base64.StdEncoding.EncodeToString([]byte(r.Host)) || r.Header.Get("x-sdp-traceid") == "" {
			t.Error("missing controller identity or refresh metadata")
		}
		cert := <-certificates
		fmt.Fprintf(w, `{"code":0,"data":{"isLogin":1,"csrfToken":"csrf-new","antiMITMAttackData":%s}}`, signedAntiMITMJSON(t, 1, cert, ""))
	}))
	defer server.Close()
	s := newTLSTestSession(server)
	s.Restore("device", "old", nil)
	s.csrfToken = "csrf-old"
	var events []SecurityEvent
	s.OnSecurityEvent = func(e SecurityEvent) { events = append(events, e) }
	certificates <- base64.StdEncoding.EncodeToString(server.Certificate().Raw)
	close(certificates)
	if _, err := s.Refresh(t.Context()); err == nil || errors.Is(err, ErrSessionInvalid) {
		t.Fatalf("verification error=%v", err)
	}
	if snap, err := s.Snapshot(); err != nil || snap.SID != "old" || s.csrfToken != "csrf-old" || !slices.Equal(events, []SecurityEvent{CheckFailed}) {
		t.Fatal("verification failure modified session or lost notice")
	}
	if snap, err := s.Refresh(t.Context()); err != nil || snap.SID != "new" || s.csrfToken != "csrf-new" || !s.verifiedConfig {
		t.Fatalf("verified refresh failed: %v", err)
	}
}

// SDP-ONE 2.5.16 can return explicit empty device key strings, with
// both the encrypted challenge and the configuration signature present.
func signedDisabledConfig(t *testing.T) string {
	t.Helper()
	d := antiMITMAttackData{
		Challenge:          "test-only-synthetic",
		EncryptedChallenge: "13192EE6EB20B2DA89647A323DF52578AC2F8F5E6EE33A5E650FB4B4E8D8DB40",
		Ticket:             "fixture",
	}
	raw, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	d.raw = raw
	d.MITMSignature, err = sangforMITMSignature(d)
	if err != nil {
		t.Fatal(err)
	}
	raw, err = json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestDisabledConfigRequiresExplicitFields(t *testing.T) {
	good := signedDisabledConfig(t)
	var d antiMITMAttackData
	if err := json.Unmarshal([]byte(good), &d); err != nil || !d.disabledWithoutKey {
		t.Fatalf("valid disabled format: %v", err)
	}
	for _, field := range []string{"enable", "devicePubKeyMod", "devicePubKeyExp", "rsaCert", "sm2encCert"} {
		for _, replacement := range []string{"", "null", "1"} {
			var m map[string]json.RawMessage
			if err := json.Unmarshal([]byte(good), &m); err != nil {
				t.Fatal(err)
			}
			if replacement == "" {
				delete(m, field)
			} else if replacement == "1" && field != "enable" {
				m[field] = json.RawMessage(`"nonempty"`)
			} else {
				m[field] = json.RawMessage(replacement)
			}
			raw, err := json.Marshal(m)
			if err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(raw, &d); err != nil || d.disabledWithoutKey {
				t.Errorf("field %s changed to %q accepted or failed to decode: %v", field, replacement, err)
			}
		}
	}
}

func TestDisabledConfigVerifiesChallengeAndSignature(t *testing.T) {
	good := signedDisabledConfig(t)
	for _, tc := range []struct {
		name   string
		config string
		ok     bool
	}{
		{"disabled", good, true},
		{"missing status", strings.Replace(good, `"enable":0,`, "", 1), false},
		{"null status", strings.Replace(good, `"enable":0`, `"enable":null`, 1), false},
		{"missing key field", strings.Replace(good, `"devicePubKeyExp":"",`, "", 1), false},
		{"null key field", strings.Replace(good, `"devicePubKeyExp":""`, `"devicePubKeyExp":null`, 1), false},
		{"partial key", strings.Replace(good, `"devicePubKeyMod":""`, `"devicePubKeyMod":"ab"`, 1), false},
		{"no challenge", `{"enable":0,"devicePubKeyMod":"","devicePubKeyExp":""}`, false},
		{"bad challenge", strings.Replace(good, "13192EE6", "03192EE6", 1), false},
		{"bad signature", strings.Replace(good, `"mitmSig":"`, `"mitmSig":"0`, 1), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				http.SetCookie(w, &http.Cookie{Name: "sid", Value: "rotated", Path: "/"})
				fmt.Fprintf(w, `{"code":0,"data":{"isLogin":0,"antiMITMAttackData":%s}}`, tc.config)
			}))
			defer srv.Close()
			s := newTLSTestSession(srv)
			_, _, err := s.authConfig(false, true)
			if tc.ok {
				if err != nil || !s.verifiedConfig || s.antiMITMActive || s.SecurityRecheckPending() {
					t.Fatalf("expected verified disabled configuration, got %v", err)
				}
				var d antiMITMAttackData
				if err := json.Unmarshal([]byte(tc.config), &d); err != nil {
					t.Fatal(err)
				}
				if err := s.checkAntiMITMAuthConfig(t.Context(), &http.Response{}, d, ""); err == nil {
					t.Fatal("accepted keyless configuration without TLS")
				}
				return
			}
			if !errors.Is(err, ErrSessionRecheck) || s.verifiedConfig {
				t.Fatalf("invalid disabled configuration accepted: %v", err)
			}
			if sid, _ := sessionCookies(s); sid != "" {
				t.Fatal("invalid configuration rotated cookie")
			}
		})
	}
}

func TestRefreshRequiresVerifiedChangeToActiveProtection(t *testing.T) {
	configs := make(chan string, 7)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cookie, _ := r.Cookie("sid")
		sid := "untrusted"
		if cookie != nil && cookie.Value == "original" {
			sid = "accepted"
		}
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: sid, Path: "/"})
		fmt.Fprintf(w, `{"code":0,"data":{"isLogin":1,"csrfToken":"rotated"%s}}`, <-configs)
	}))
	defer srv.Close()
	const key = `,"antiMITMAttackData":`
	configs <- key + signedAntiMITMJSON(t, 1, base64.StdEncoding.EncodeToString(srv.Certificate().Raw), "")
	configs <- ""
	configs <- key + "null"
	configs <- key + `{"enable":0}`
	configs <- key + signedDisabledConfig(t)
	configs <- key + signedAntiMITMJSON(t, 0, "", "")
	configs <- ""
	close(configs)
	s := newTLSTestSession(srv)
	s.Restore("device", "original", nil)
	if _, err := s.Refresh(t.Context()); err != nil || !s.antiMITMActive {
		t.Fatalf("initial protection state: %v", err)
	}
	s.csrfToken = "keep"
	for i := 0; i < 4; i++ {
		if _, err := s.Refresh(t.Context()); !errors.Is(err, ErrSessionRecheck) || errors.Is(err, ErrSessionInvalid) || !s.antiMITMActive || s.verifiedConfig || s.csrfToken != "keep" {
			t.Fatalf("unverified change %d was accepted or revoked the SID: %v", i, err)
		}
		if snap, err := s.Snapshot(); err != nil || snap.SID != "accepted" || !s.SecurityRecheckPending() {
			t.Fatalf("unverified change %d rotated SID or lost recheck", i)
		}
	}
	if _, err := s.Refresh(t.Context()); err != nil || s.antiMITMActive || !s.verifiedConfig {
		t.Fatalf("verified deactivation: %v", err)
	}
	if _, err := s.Refresh(t.Context()); err != nil || s.verifiedConfig {
		t.Fatalf("unprotected legacy session: %v", err)
	}
}

func TestAuthConfigLoginWarningAndCachedSessionProtection(t *testing.T) {
	bad := signedAntiMITMJSON(t, 1, "different", "")
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		loggedIn := 0
		if _, err := r.Cookie("sid"); err == nil {
			loggedIn = 1
		}
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: "new", Path: "/"})
		fmt.Fprintf(w, `{"code":0,"data":{"isLogin":%d,"antiMITMAttackData":%s}}`, loggedIn, bad)
	}))
	defer srv.Close()
	s := newTLSTestSession(srv)
	var events []SecurityEvent
	s.OnSecurityEvent = func(event SecurityEvent) { events = append(events, event) }
	if _, _, err := s.authConfig(false, true); err != nil || !s.SecurityRecheckPending() {
		t.Fatalf("password flow should request one diagnostic recheck: %v", err)
	}
	s.Restore("dev", "old", nil)
	if _, _, err := s.authConfig(false, true); err == nil || errors.Is(err, ErrSessionInvalid) {
		t.Fatalf("restored session accepted unverified changes: %v", err)
	}
	if got, err := s.Snapshot(); err != nil || got.SID != "old" || !slices.Equal(events, []SecurityEvent{CheckFailed, CheckFailed}) {
		t.Fatal("restored SID was lost or warning missing")
	}
}

func TestSessionResourceErrorDoesNotRotateCookies(t *testing.T) {
	for _, code := range []int{codePermissionDenied, codeSessionInvalid, codeSessionTimeout, 42} {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "rejected", Path: "/"})
			fmt.Fprintf(w, `{"code":%d}`, code)
		}))
		s := newTLSTestSession(srv)
		s.Restore("dev", "old", nil)
		_, err := s.ClientResource()
		srv.Close()
		revoked := code == codeSessionInvalid || code == codeSessionTimeout
		snap, snapshotErr := s.Snapshot()
		if err == nil || errors.Is(err, ErrSessionInvalid) != revoked || errors.Is(snapshotErr, ErrSessionInvalid) != revoked || !revoked && snap.SID != "old" {
			t.Errorf("resource error %d changed the session incorrectly: %v", code, err)
		}
	}
}

func TestPublicEnvironmentResponse(t *testing.T) {
	for _, tc := range []struct {
		status int
		body   string
		ok     bool
	}{
		{200, `{"code":0}`, true}, {200, `{"code":43,"message":"sensitive"}`, false}, {200, `{}`, false}, {403, `{}`, false},
	} {
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/controller/v1/public/reportEnv" || r.Method != "POST" || r.Header.Get("X-Request-Sig") == "" {
				t.Error("invalid environment request")
			}
			w.WriteHeader(tc.status)
			fmt.Fprint(w, tc.body)
		}))
		s := newTLSTestSession(server)
		s.ticket = "local-test"
		s.deviceID = "device"
		s.signKey = []byte("unit-test")
		err := s.reportEnv()
		server.Close()
		if (err == nil) != tc.ok || err != nil && strings.Contains(err.Error(), "sensitive") {
			t.Errorf("status %d: %v", tc.status, err)
		}
	}
}
