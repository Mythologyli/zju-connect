package easyconnect

import (
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
)

func TestHIDRegistrationFlow(t *testing.T) {
	for _, tt := range []struct {
		name, authType, loginCode, submitCode string
		register                              bool
		wantLogins, wantSubmissions           int32
		wantError                             string
		wantPending, wantRequired             bool
	}{
		{name: "verification requires opt in", authType: "2", loginCode: "20046", wantLogins: 1, wantError: "-hid-register", wantRequired: true},
		{name: "direct registration requires opt in", authType: "1", wantError: "-hid-register", wantRequired: true},
		{name: "submit after rejection", authType: "2", loginCode: "20046", register: true, submitCode: "20200", wantLogins: 1, wantSubmissions: 1, wantPending: true},
		{name: "direct submission", authType: "1", register: true, submitCode: "20200", wantSubmissions: 1, wantPending: true},
		{name: "pending does not register again", authType: "2", loginCode: "20202", register: true, wantLogins: 1, wantPending: true},
		{name: "already pending submission", authType: "2", loginCode: "20046", register: true, submitCode: "20202", wantLogins: 1, wantSubmissions: 1, wantPending: true},
		{name: "approved record is not login success", authType: "2", loginCode: "20046", register: true, submitCode: "20203", wantLogins: 1, wantSubmissions: 1, wantError: "20203"},
		{name: "capacity limit", authType: "2", loginCode: "20046", register: true, submitCode: "20205", wantLogins: 1, wantSubmissions: 1, wantError: "20205"},
		{name: "invalid parameter", authType: "2", loginCode: "20046", register: true, submitCode: "20210", wantLogins: 1, wantSubmissions: 1, wantError: "20210"},
		{name: "submission rejected", authType: "2", loginCode: "20046", register: true, submitCode: "20046", wantLogins: 1, wantSubmissions: 1, wantError: "20046"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			options := testHIDOptions()
			options.Register = tt.register
			var logins, submissions atomic.Int32
			c := hidTestClient(t, options, func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/por/hardid.csp":
					fmt.Fprintf(w, `<Auth><ErrorCode>1</ErrorCode><Result>%s</Result><TwfID>register-session</TwfID></Auth>`, tt.authType)
				case "/por/login_hid.csp":
					logins.Add(1)
					if r.FormValue("hid") != "3EF96F2439D01059F419D5256CA4F037" || r.FormValue("ignore") != "0" {
						t.Error("login did not submit the MAC-derived fingerprint with ignore=0")
					}
					fmt.Fprintf(w, `<Auth><ErrorCode>%s</ErrorCode><Result>0</Result><TwfID>login-session</TwfID></Auth>`, tt.loginCode)
				case "/por/submithid.csp":
					submissions.Add(1)
					if r.URL.RawQuery != "apiversion=1" || r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
						t.Errorf("unexpected registration request: %s %s", r.Method, r.URL)
					}
					wantCookie := "TWFID=register-session"
					if tt.authType == "2" {
						wantCookie = "TWFID=login-session"
					}
					if r.Header.Get("Cookie") != wantCookie {
						t.Error("registration did not preserve session rotation")
					}
					if err := r.ParseForm(); err != nil {
						t.Error(err)
					}
					want := url.Values{"hid": {"3EF96F2439D01059F419D5256CA4F037"}, "hostname": {"VEVTVC1QQw=="}, "macaddress": {"02-ab-00-00-00-01"}}
					if !reflect.DeepEqual(r.PostForm, want) {
						t.Errorf("registration form = %v, want %v", r.PostForm, want)
					}
					fmt.Fprintf(w, `<Auth><ErrorCode>%s</ErrorCode><Result>0</Result><Message>registration result</Message></Auth>`, tt.submitCode)
				default:
					t.Errorf("unexpected request: %s", r.URL)
				}
			})
			err := c.loginHID(new(bool))
			if err == nil || (tt.wantError != "" && !strings.Contains(err.Error(), tt.wantError)) {
				t.Fatalf("error = %v, want %q", err, tt.wantError)
			}
			if errors.Is(err, ErrHIDApprovalPending) != tt.wantPending || errors.Is(err, ErrHIDRegistrationRequired) != tt.wantRequired {
				t.Fatalf("incorrect error classification: %v", err)
			}
			// Pending replies must return without a timer, retry or polling request.
			if logins.Load() != tt.wantLogins || submissions.Load() != tt.wantSubmissions {
				t.Fatalf("logins/submissions = %d/%d, want %d/%d", logins.Load(), submissions.Load(), tt.wantLogins, tt.wantSubmissions)
			}
		})
	}
}

func TestHIDRegistrationIsNotRepeatedAcrossFactors(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	for _, authType := range []string{"1", "2"} {
		t.Run("type="+authType, func(t *testing.T) {
			options := testHIDOptions()
			options.Register = true
			var submissions atomic.Int32
			c := hidTestClient(t, options, func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/por/login_auth.csp":
					fmt.Fprintf(w, `<Auth><ErrorCode>1</ErrorCode><TwfID>initial</TwfID><RSA_ENCRYPT_KEY>%X</RSA_ENCRYPT_KEY><RSA_ENCRYPT_EXP>65537</RSA_ENCRYPT_EXP><CSRF_RAND_CODE>test-csrf</CSRF_RAND_CODE><RndImg>0</RndImg></Auth>`, key.N)
				case "/por/login_psw.csp":
					fmt.Fprint(w, `<Auth><ErrorCode>1</ErrorCode><Result>2</Result><NextService>auth/hid</NextService></Auth>`)
				case "/por/hardid.csp":
					fmt.Fprintf(w, `<Auth><ErrorCode>1</ErrorCode><Result>%s</Result></Auth>`, authType)
				case "/por/submithid.csp":
					submissions.Add(1)
					fmt.Fprint(w, `<Auth><ErrorCode>1</ErrorCode><Result>2</Result><NextService>auth/hid</NextService></Auth>`)
				case "/por/login_hid.csp":
					if r.FormValue("ignore") != "0" {
						t.Error("HID recheck must use ignore=0")
					}
					fmt.Fprint(w, `<Auth><ErrorCode>20046</ErrorCode><Result>0</Result></Auth>`)
				default:
					t.Errorf("unexpected request: %s", r.URL)
				}
			})
			c.username, c.password, c.twfID = "test-user", "test-password", ""
			// A new password login may apply again, but factor reentry cannot.
			for attempt := int32(1); attempt <= 2; attempt++ {
				err := c.requestTwfID("")
				if err == nil || !strings.Contains(err.Error(), "20046") || errors.Is(err, ErrHIDRegistrationRequired) {
					t.Fatalf("post-registration rejection = %v", err)
				}
				if submissions.Load() != attempt || c.twfID != "" {
					t.Fatalf("attempt %d: registrations=%d, provisional session retained=%t", attempt, submissions.Load(), c.twfID != "")
				}
			}
		})
	}
}
