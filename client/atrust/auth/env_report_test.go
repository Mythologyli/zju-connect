package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
)

func TestClientEnvFingerprintIncludesStrategyItems(t *testing.T) {
	session := NewSession("vpn.example.com", nil)
	session.deviceID = "0123456789abcdef0123456789abcdef"
	session.macAddresses = []string{"02:00:00:00:00:00"}

	strategy := &endpointStrategyData{
		Env: []endpointStrategyItem{
			{Name: "endpoint.function.check_application", BindID: "bindId_1"},
			{Name: "endpoint.function.antivirus_exist_any", BindID: "bindId_2"},
			{Name: "endpoint.function.process_running"},
		},
	}

	env := session.clientEnvFingerprint(strategy)

	for _, key := range []string{
		"endpoint.device_id",
		"endpoint.mac_addresses",
		"endpoint.atrust_client.version",
		"endpoint.device.type",
		"endpoint.sandboxType",
	} {
		if _, ok := env[key]; !ok {
			t.Fatalf("fingerprint missing standard key %q", key)
		}
	}

	// Detailed device information must stay opt-in.
	for _, private := range []string{
		"endpoint.os.hostname",
		"endpoint.client_ips",
		"endpoint.os.version",
		"endpoint.os.arch",
		"endpoint.device_model",
	} {
		if _, ok := env[private]; ok {
			t.Fatalf("fingerprint must not contain private key %q without opt-in", private)
		}
	}

	if env["endpoint.device_id"] != session.deviceID {
		t.Fatalf("device_id = %v, want %s", env["endpoint.device_id"], session.deviceID)
	}
	if env["endpoint.atrust_client.version"] != clientVersion {
		t.Fatalf("atrust_client.version = %v, want %s", env["endpoint.atrust_client.version"], clientVersion)
	}
	if env["endpoint.sandboxType"] != "None" {
		t.Fatalf("sandboxType = %v, want None", env["endpoint.sandboxType"])
	}

	if got := env["endpoint.function.check_application.bindId_1"]; got != false {
		t.Fatalf("strategy item with bindId = %v, want false", got)
	}
	if got := env["endpoint.function.antivirus_exist_any.bindId_2"]; got != false {
		t.Fatalf("strategy item with bindId = %v, want false", got)
	}
	if got := env["endpoint.function.process_running"]; got != false {
		t.Fatalf("strategy item without bindId = %v, want false", got)
	}
}

func TestClientEnvFingerprintWithoutStrategy(t *testing.T) {
	session := NewSession("vpn.example.com", nil)
	env := session.clientEnvFingerprint(nil)
	if len(env) == 0 {
		t.Fatal("fingerprint without strategy should still contain standard keys")
	}
}

func TestClientEnvFingerprintOptInReportsACLFields(t *testing.T) {
	session := NewSession("vpn.example.com", nil)
	session.deviceID = "0123456789abcdef0123456789abcdef"
	session.reportACLFields = true

	env := session.clientEnvFingerprint(nil)

	for _, key := range []string{
		"endpoint.client_ips",
		"endpoint.os.family",
		"endpoint.os.version",
		"endpoint.os.arch",
		"endpoint.os.sub_os",
	} {
		if _, ok := env[key]; !ok {
			t.Fatalf("opt-in fingerprint missing ACL key %q", key)
		}
	}

	// Dashboard-only fields must stay out even with the option enabled.
	for _, key := range []string{
		"endpoint.os.hostname",
		"endpoint.device_model",
		"endpoint.device_brand",
		"endpoint.security.is_firewall_enabled",
		"endpoint.uem_client.version",
		"endpoint.edr_agentid",
	} {
		if _, ok := env[key]; ok {
			t.Fatalf("dashboard-only key %q must never be reported", key)
		}
	}
}

func TestEndpointStrategyRequestAndSignature(t *testing.T) {
	var mu sync.Mutex
	var gotPath string
	var gotSig string

	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		gotPath = r.URL.Path + "?" + r.URL.RawQuery
		gotSig = r.Header.Get("X-Request-Sig")
		mu.Unlock()

		if r.URL.Query().Get("timing") != "pre-login" || r.URL.Query().Get("ticket") != "ticket-1" {
			t.Errorf("query = %v", r.URL.RawQuery)
		}
		fmt.Fprint(w, `{"code":0,"data":{"env":[{"name":"endpoint.function.check_application","bindId":"bindId_9"}],"interval":60,"ticket":"ticket-1"}}`)
	}))
	defer server.Close()

	session := newTLSTestSession(server)
	session.signKey = []byte("test-key")

	strategy, err := session.endpointStrategy("pre-login", "ticket-1")
	if err != nil {
		t.Fatalf("endpointStrategy() error = %v", err)
	}
	if len(strategy.Env) != 1 || strategy.Env[0].BindID != "bindId_9" {
		t.Fatalf("strategy = %+v", strategy)
	}

	mac := hmac.New(sha256.New, session.signKey)
	mac.Write([]byte(gotPath))
	if want := strings.ToUpper(hex.EncodeToString(mac.Sum(nil))); gotSig != want {
		t.Fatalf("X-Request-Sig = %q, want %q", gotSig, want)
	}
}

func TestReportClientEnvPayloadAndSignature(t *testing.T) {
	var mu sync.Mutex
	var gotBody []byte
	var gotPath string
	var gotSig string

	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		gotBody, _ = io.ReadAll(r.Body)
		gotPath = r.URL.Path + "?" + r.URL.RawQuery
		gotSig = r.Header.Get("X-Request-Sig")
		fmt.Fprint(w, `{"code":0,"message":"OK"}`)
	}))
	defer server.Close()

	session := newTLSTestSession(server)
	session.deviceID = "0123456789abcdef0123456789abcdef"
	session.signKey = []byte("test-key")

	strategy := &endpointStrategyData{Env: []endpointStrategyItem{
		{Name: "endpoint.function.check_application", BindID: "bindId_7"},
	}}
	if err := session.reportClientEnv("pre-login", "ticket-2", strategy); err != nil {
		t.Fatalf("reportClientEnv() error = %v", err)
	}

	var payload clientEnvReport
	if err := json.Unmarshal(gotBody, &payload); err != nil {
		t.Fatalf("payload not valid json: %v", err)
	}
	if payload.Ticket != "ticket-2" || payload.Timing != "pre-login" {
		t.Fatalf("ticket/timing = %q/%q", payload.Ticket, payload.Timing)
	}
	if payload.DeviceID != session.deviceID {
		t.Fatalf("deviceId = %q", payload.DeviceID)
	}
	if got := payload.Env["endpoint.function.check_application.bindId_7"]; got != false {
		t.Fatalf("strategy key = %v, want false", got)
	}
	if _, ok := payload.Env["endpoint.device_id"]; !ok {
		t.Fatal("payload missing endpoint.device_id")
	}

	mac := hmac.New(sha256.New, session.signKey)
	mac.Write([]byte(gotPath))
	mac.Write(gotBody)
	if want := strings.ToUpper(hex.EncodeToString(mac.Sum(nil))); gotSig != want {
		t.Fatalf("X-Request-Sig = %q, want %q", gotSig, want)
	}
}

// TestLoginReportsClientEnvBeforeAuthCheck walks a full password login and
// asserts the client env report reaches the gateway before authCheck, which
// is what gateways with trusted-endpoint enforcement require.
func TestLoginReportsClientEnvBeforeAuthCheck(t *testing.T) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var order []string
	envReports := 0

	record := func(step string) func() {
		return func() {
			mu.Lock()
			order = append(order, step)
			mu.Unlock()
		}
	}

	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/passport/v1/public/authConfig":
			record("authConfig")()
			fmt.Fprintf(w, `{"code":0,"data":{"isLogin":0,"security":{"csrfToken":"csrf"},"authServerInfoList":[{"loginDomain":"","authId":"1","authType":"auth/psw"}],"pubKey":%q,"pubKeyExp":%q,"antiReplayRand":"rand","antiMITMAttackData":{"enable":0,"devicePubKeyMod":"MOD","devicePubKeyExp":"10001","ticket":"pre-login-ticket"}}}`,
				privateKey.PublicKey.N.Text(16), strconv.Itoa(privateKey.PublicKey.E))
		case r.URL.Path == "/controller/v1/public/endpointStrategy":
			record("endpointStrategy")()
			fmt.Fprint(w, `{"code":0,"data":{"env":[{"name":"endpoint.function.check_application","bindId":"bindId_1"}],"interval":60}}`)
		case r.URL.Path == "/controller/v1/public/reportEnv":
			record("reportEnv")()
			mu.Lock()
			envReports++
			mu.Unlock()

			body, _ := io.ReadAll(r.Body)
			var payload struct {
				Env    map[string]any `json:"env"`
				Ticket string         `json:"ticket"`
				Timing string         `json:"timing"`
			}
			if err := json.Unmarshal(body, &payload); err != nil {
				t.Errorf("reportEnv body not valid json: %v", err)
			}
			if payload.Timing != "pre-login" {
				t.Errorf("reportEnv timing = %q, want pre-login", payload.Timing)
			}
			if _, ok := payload.Env["endpoint.device_id"]; !ok {
				t.Error("reportEnv env missing endpoint.device_id (browser layout?)")
			}
			if _, ok := payload.Env["endpoint.device.type"]; !ok {
				t.Error("reportEnv env missing endpoint.device.type (browser layout?)")
			}
			fmt.Fprint(w, `{"code":0,"message":"OK"}`)
		case r.URL.Path == "/passport/v1/auth/psw":
			record("psw")()
			fmt.Fprint(w, `{"code":0,"message":"ok","data":{"ticket":"psw-ticket","graphCheckCodeEnable":0,"nextService":"auth/authCheck"}}`)
		case r.URL.Path == "/passport/v1/auth/authCheck":
			record("authCheck")()
			fmt.Fprint(w, `{"code":0,"message":"ok","data":{"nextService":""}}`)
		case r.URL.Path == "/passport/v1/user/onlineInfo":
			record("onlineInfo")()
			fmt.Fprint(w, `{"code":0,"data":{"username":"student"}}`)
		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL)
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	session := newTLSTestSession(server)
	result, err := session.Login(PasswordLogin{Username: "student", Password: "password"}, LoginOptions{
		DeviceID:   "0123456789abcdef0123456789abcdef",
		TOTPSecret: "",
	})
	if err != nil {
		t.Fatalf("Login() error = %v", err)
	}
	if result.Username != "student" {
		t.Fatalf("Username = %q", result.Username)
	}

	mu.Lock()
	defer mu.Unlock()
	if envReports == 0 {
		t.Fatal("login flow never reported the client env")
	}

	wantOrder := []string{"authConfig", "endpointStrategy", "reportEnv", "authConfig", "psw", "reportEnv", "authCheck", "onlineInfo"}
	if len(order) < len(wantOrder) {
		t.Fatalf("request order = %v, want at least %v", order, wantOrder)
	}
	for i, want := range wantOrder {
		if order[i] != want {
			t.Fatalf("request order = %v, want %v at step %d", order, want, i)
		}
	}
}

// TestLoginFallsBackToBrowserEnvReport covers gateways that only accept the
// nested browser layout: the client report fails and the browser one wins.
func TestLoginFallsBackToBrowserEnvReport(t *testing.T) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	flatAttempts, browserAttempts := 0, 0

	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/passport/v1/public/authConfig":
			fmt.Fprintf(w, `{"code":0,"data":{"isLogin":0,"security":{"csrfToken":"csrf"},"authServerInfoList":[{"loginDomain":"","authId":"1","authType":"auth/psw"}],"pubKey":%q,"pubKeyExp":%q,"antiReplayRand":"rand","antiMITMAttackData":{"enable":0,"devicePubKeyMod":"MOD","devicePubKeyExp":"10001","ticket":"pre-login-ticket"}}}`,
				privateKey.PublicKey.N.Text(16), strconv.Itoa(privateKey.PublicKey.E))
		case "/controller/v1/public/endpointStrategy":
			fmt.Fprint(w, `{"code":0,"data":{"env":[],"interval":60}}`)
		case "/controller/v1/public/reportEnv":
			body, _ := io.ReadAll(r.Body)
			var payload map[string]any
			if err := json.Unmarshal(body, &payload); err != nil {
				t.Errorf("reportEnv body invalid: %v", err)
				return
			}
			if env, ok := payload["env"].(map[string]any); ok {
				if _, flat := env["endpoint.device_id"]; flat {
					// Gateway that only knows the browser layout rejects the
					// desktop-client layout; the login must fall back.
					mu.Lock()
					flatAttempts++
					mu.Unlock()
					fmt.Fprint(w, `{"code":-1,"message":"unsupported"}`)
					return
				}
				if endpoint, ok := env["endpoint"].(map[string]any); ok {
					if device, ok := endpoint["device"].(map[string]any); ok {
						if device["type"] == "browser" {
							mu.Lock()
							browserAttempts++
							mu.Unlock()
							fmt.Fprint(w, `{"code":0,"message":"OK"}`)
							return
						}
					}
				}
			}
			fmt.Fprint(w, `{"code":-1,"message":"unsupported"}`)
		case "/passport/v1/auth/psw":
			fmt.Fprint(w, `{"code":0,"message":"ok","data":{"ticket":"psw-ticket","graphCheckCodeEnable":0,"nextService":"auth/authCheck"}}`)
		case "/passport/v1/auth/authCheck":
			fmt.Fprint(w, `{"code":0,"message":"ok","data":{"nextService":""}}`)
		case "/passport/v1/user/onlineInfo":
			fmt.Fprint(w, `{"code":0,"data":{"username":"student"}}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	session := newTLSTestSession(server)
	result, err := session.Login(PasswordLogin{Username: "student", Password: "password"}, LoginOptions{
		DeviceID: "0123456789abcdef0123456789abcdef",
	})
	if err != nil {
		t.Fatalf("Login() error = %v", err)
	}
	if result.Username != "student" {
		t.Fatalf("Username = %q", result.Username)
	}

	mu.Lock()
	defer mu.Unlock()
	if flatAttempts == 0 {
		t.Fatal("client layout was never tried")
	}
	if browserAttempts == 0 {
		t.Fatal("login never fell back to the browser env report")
	}
}

func TestAuthCheckHintWithoutOptIn(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"code":73700002,"message":"acl check not passed('L000001'): EndpointVarsNotFound","data":{}}`)
	}))
	defer server.Close()

	session := newTLSTestSession(server)
	session.csrfToken = "csrf"

	_, err := session.authCheck()
	if err == nil {
		t.Fatal("authCheck should fail")
	}
	if !strings.Contains(err.Error(), "report-acl-fields") {
		t.Fatalf("error should hint at the opt-in option, got: %v", err)
	}

	session.reportACLFields = true
	_, err = session.authCheck()
	if err == nil || strings.Contains(err.Error(), "hint") {
		t.Fatalf("opt-in error should not carry the hint, got: %v", err)
	}
}
