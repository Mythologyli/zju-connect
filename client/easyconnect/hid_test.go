package easyconnect

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/mythologyli/zju-connect/client/authchallenge"
)

func testHIDOptions() HIDOptions {
	return HIDOptions{
		MACAddress: "02:AB:00:00:00:01", Hostname: "TEST-PC",
	}
}

func hidTestClient(t *testing.T, options HIDOptions, handler http.HandlerFunc) *Client {
	t.Helper()
	server := httptest.NewTLSServer(handler)
	t.Cleanup(server.Close)
	c := NewClient(Options{Server: strings.TrimPrefix(server.URL, "https://"), Auth: AuthOptions{HID: options}, SessionID: "provisional"})
	c.httpClient = server.Client()
	t.Cleanup(c.Close)
	return c
}

func TestHIDResponses(t *testing.T) {
	for _, tt := range []struct {
		name    string
		body    string
		status  int
		pending bool
		ok      bool
	}{
		{"approved", `<Auth><ErrorCode>1</ErrorCode><Result>1</Result><NextAuth>-1</NextAuth><TwfID>authorized</TwfID></Auth>`, 200, false, true},
		{"submitted", `<Auth><ErrorCode>20200</ErrorCode><Result>0</Result><Message>submitted</Message></Auth>`, 200, true, false},
		{"already pending", `<Auth><ErrorCode>20202</ErrorCode><Result>0</Result><Note><![CDATA[waiting for approval]]></Note></Auth>`, 200, true, false},
		{"rejected", `<Auth><ErrorCode>20046</ErrorCode><Result>0</Result><Note>Failed to verify hardware ID!</Note><TwfID>private-token</TwfID></Auth>`, 200, false, false},
		{"expired", `<Auth><ErrorCode>20026</ErrorCode><Result>0</Result></Auth>`, 200, false, false},
		{"missing result", `<Auth><ErrorCode>1</ErrorCode><TwfID>private-token</TwfID></Auth>`, 200, false, false},
		{"malformed XML", `<Auth><Result>1`, 200, false, false},
		{"wrong root", `<html><Result>1</Result></html>`, 200, false, false},
		{"HTTP error", `<Auth><Result>1</Result></Auth>`, 503, false, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := hidTestClient(t, testHIDOptions(), func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Query().Get("apiversion") != "1" || r.URL.Query().Get("manual_submit") != "1" {
					t.Errorf("missing HID query parameters: %s", r.URL)
				}
				if r.Header.Get("Cookie") != "TWFID=provisional" {
					t.Error("HID request did not preserve session")
				}
				if r.URL.Path == "/por/hardid.csp" {
					fmt.Fprint(w, `<Auth><ErrorCode>1</ErrorCode><Result>2</Result><ADMIN_HINT>helpdesk</ADMIN_HINT></Auth>`)
					return
				}
				if r.URL.Path != "/por/login_hid.csp" || r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
					t.Errorf("unexpected HID request: %s %s", r.Method, r.URL)
				}
				if err := r.ParseForm(); err != nil {
					t.Error(err)
				}
				want, _ := testHIDOptions().form()
				want.Set("ignore", "0")
				if !reflect.DeepEqual(r.PostForm, want) {
					t.Errorf("HID form = %v, want %v", r.PostForm, want)
				}
				w.WriteHeader(tt.status)
				fmt.Fprint(w, tt.body)
			})
			err := c.loginHID(new(bool))
			if (err == nil) != tt.ok || errors.Is(err, ErrHIDApprovalPending) != tt.pending {
				t.Fatalf("error = %v, success=%t, pending=%t", err, tt.ok, tt.pending)
			}
			if tt.pending {
				var pending *HIDApprovalPendingError
				if !errors.As(err, &pending) || pending.AdminHint != "helpdesk" {
					t.Fatalf("missing pending status / administrator hint: %v", err)
				}
			}
			if err != nil && strings.Contains(err.Error(), "private-token") {
				t.Fatal("authentication error leaked session XML")
			}
			if tt.ok && c.twfID != "authorized" {
				t.Fatal("approved session was not updated")
			}
		})
	}
}

func TestMissingMACIsReportedOnlyWhenHIDIsRequired(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	for _, needsHID := range []bool{false, true} {
		t.Run(fmt.Sprintf("needsHID=%t", needsHID), func(t *testing.T) {
			var requests atomic.Int32
			c := hidTestClient(t, HIDOptions{}, func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				switch r.URL.Path {
				case "/por/login_auth.csp":
					fmt.Fprintf(w, `<Auth><ErrorCode>1</ErrorCode><TwfID>initial</TwfID><RSA_ENCRYPT_KEY>%X</RSA_ENCRYPT_KEY></Auth>`, key.N)
				case "/por/login_psw.csp":
					if needsHID {
						fmt.Fprint(w, `<Auth><ErrorCode>1</ErrorCode><Result>2</Result><NextService>auth/hid</NextService></Auth>`)
					} else {
						fmt.Fprint(w, `<Auth><ErrorCode>1</ErrorCode><Result>1</Result><TwfID>authorized</TwfID></Auth>`)
					}
				default:
					t.Errorf("missing MAC must not query or submit hardware identity: %s", r.URL)
				}
			})
			c.username, c.password, c.twfID = "test-user", "test-password", ""
			err := c.requestTwfID("")
			if needsHID {
				if err == nil || !strings.Contains(err.Error(), "HID approval and authentication") || !strings.Contains(err.Error(), "-hid-mac") || c.twfID != "" {
					t.Fatalf("missing-MAC response = %v, session retained=%t", err, c.twfID != "")
				}
			} else if err != nil || c.twfID != "authorized" {
				t.Fatalf("ordinary password authentication requires no MAC: %v", err)
			}
			if requests.Load() != 2 {
				t.Fatalf("requests = %d, want 2", requests.Load())
			}
		})
	}
}

func TestPasswordHIDFlowDoesNotReuseProvisionalSession(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	var passwordRequests atomic.Int32
	var approve atomic.Bool
	c := hidTestClient(t, testHIDOptions(), func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/por/login_auth.csp":
			fmt.Fprintf(w, `<Auth><ErrorCode>1</ErrorCode><TwfID>initial-session</TwfID><RSA_ENCRYPT_KEY>%X</RSA_ENCRYPT_KEY><RSA_ENCRYPT_EXP>65537</RSA_ENCRYPT_EXP><CSRF_RAND_CODE>csrf-test</CSRF_RAND_CODE><RndImg>0</RndImg></Auth>`, key.N)
		case "/por/login_psw.csp":
			passwordRequests.Add(1)
			if r.Header.Get("Cookie") != "TWFID=initial-session" || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
				t.Error("password request session or content type missing")
			}
			cipher, err := hex.DecodeString(r.FormValue("svpn_password"))
			if err != nil {
				t.Error(err)
			}
			plain, err := rsa.DecryptPKCS1v15(rand.Reader, key, cipher)
			if err != nil || string(plain) != "test-password_csrf-test" || r.FormValue("svpn_req_randcode") != "csrf-test" {
				t.Error("incorrect encrypted password / anti-replay field")
			}
			fmt.Fprint(w, `<Auth><ErrorCode>1</ErrorCode><Result>2</Result><NextAuth>4</NextAuth><NextService><![CDATA[auth/hid]]></NextService><TwfID>factor-session</TwfID></Auth>`)
		case "/por/hardid.csp":
			if r.Header.Get("Cookie") != "TWFID=factor-session" {
				t.Error("HID configuration did not use rotated password session")
			}
			fmt.Fprint(w, `<Auth><ErrorCode>1</ErrorCode><Result>2</Result></Auth>`)
		case "/por/login_hid.csp":
			if approve.Load() {
				fmt.Fprint(w, `<Auth><ErrorCode>1</ErrorCode><Result>2</Result><NextService>auth/sms</NextService><TwfID>sms-session</TwfID></Auth>`)
			} else {
				fmt.Fprint(w, `<Auth><ErrorCode>20202</ErrorCode><Result>0</Result></Auth>`)
			}
		case "/por/login_sms.csp":
			if r.Header.Get("Cookie") != "TWFID=sms-session" {
				t.Error("SMS did not use session from HID response")
			}
			fmt.Fprint(w, `<Auth><USER_PHONE>masked-phone</USER_PHONE></Auth>`)
		case "/por/login_sms1.csp":
			if r.FormValue("svpn_inputsms") != "123456" {
				t.Error("incorrect SMS form encoding")
			}
			fmt.Fprint(w, `<Auth><ErrorCode>1</ErrorCode><Result>1</Result><NextAuth>-1</NextAuth><TwfID>fully-authorized</TwfID></Auth>`)
		default:
			t.Errorf("pending flow must not request tokens/resources: %s", r.URL)
		}
	})
	c.username, c.password, c.twfID = "test-user", "test-password", ""
	for attempt := 0; attempt < 2; attempt++ {
		if err := c.ensureSession(); !errors.Is(err, ErrHIDApprovalPending) {
			t.Fatalf("login error = %v", err)
		}
		if c.twfID != "" {
			t.Fatal("pending login retained a provisional session")
		}
	}
	if passwordRequests.Load() != 2 {
		t.Fatal("retry skipped authentication")
	}
	approve.Store(true)
	c.challengeHandler = authchallenge.HandlerFuncs{Code: func(challenge authchallenge.CodeChallenge) (authchallenge.CodeResponse, error) {
		if challenge.Kind != authchallenge.CodeSMS {
			t.Errorf("unexpected challenge: %s", challenge.Kind)
		}
		return authchallenge.CodeResponse{Code: "123456"}, nil
	}}
	if err := c.ensureSession(); err != nil {
		t.Fatalf("password -> HID -> SMS flow: %v", err)
	}
	if c.twfID != "fully-authorized" || passwordRequests.Load() != 3 {
		t.Fatal("subsequent authentication factor was not completed")
	}
}

func TestAuthenticationFactorDispatch(t *testing.T) {
	for _, tt := range []struct {
		name, result, service, next, code string
		want                              error
	}{
		{"HID service", "2", "auth/hid", "", "1", errHIDRequired},
		{"HID number", "2", "", "4", "1", errHIDRequired},
		{"SMS", "2", "auth/sms", "2", "1", errSMSRequired},
		{"TOTP", "2", "auth/token", "7", "1", errTOTPRequired},
		{"certificate", "2", "", "0", "1", errCertRequired},
		{"legacy SMS without result", "", "", "2", "", errSMSRequired},
		{"legacy token service", "2", "token", "7", "1", errTOTPRequired},
		{"legacy certificate without result", "", "cert", "0", "1", errCertRequired},
		{"known service takes precedence", "2", "auth/sms", "7", "1", errSMSRequired},
		{"finished", "1", "", "-1", "1", nil},
		{"legacy finished", "1", "", "", "", nil},
		{"relogin finished", "1", "", "-1", "20021", nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := NewClient(Options{})
			t.Cleanup(c.Close)
			err := c.handleAuthResponse(authResponse{Result: tt.result, ErrorCode: tt.code, NextService: tt.service, NextAuth: tt.next})
			if !errors.Is(err, tt.want) {
				t.Fatalf("error = %v, want %v", err, tt.want)
			}
		})
	}
	c := NewClient(Options{})
	t.Cleanup(c.Close)
	for _, reply := range []authResponse{
		{Result: "0", NextService: "auth/hid", ErrorCode: "20046"},
		{Result: "0", ErrorCode: "20021"},
		{Result: "1", NextService: "auth/unknown", ErrorCode: "1"},
		{Result: "2", NextAuth: "-1", ErrorCode: "1"},
		{Result: "2", NextService: "auth/unknown", NextAuth: "4", ErrorCode: "1"},
		{NextAuth: "4", ErrorCode: "1"},
		{},
	} {
		if err := c.handleAuthResponse(reply); err == nil || errors.Is(err, errHIDRequired) {
			t.Fatalf("invalid/unsupported response was accepted: %+v", reply)
		}
	}
}
