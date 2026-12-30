package auth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mythologyli/zju-connect/client/authchallenge"
)

func TestGatewayResponseErrors(t *testing.T) {
	actions := []struct {
		name      string
		run       func(*Session) error
		needsCode bool
	}{
		{"trust", func(s *Session) error { return s.TrustDevice([]string{"device"}) }, true},
		{"untrust", func(s *Session) error { return s.UntrustDevice([]string{"device"}) }, true},
		{"query", func(s *Session) error { _, e := s.QueryDevice(); return e }, true},
		{"authCheck", func(s *Session) error { _, e := s.authCheck(); return e }, true},
		{"resource", func(s *Session) error { _, e := s.ClientResource(); return e }, false},
		{"graphCode", func(s *Session) error { _, e := s.checkCode(); return e }, false},
	}
	for _, a := range actions {
		for _, tt := range []struct {
			name      string
			status    int
			truncated bool
		}{
			{"HTTP error", http.StatusForbidden, false},
			{"missing code", http.StatusOK, false},
			{"truncated response", http.StatusOK, true},
		} {
			if tt.name == "missing code" && !a.needsCode {
				continue
			}
			t.Run(a.name+"/"+tt.name, func(t *testing.T) {
				server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if tt.truncated {
						w.Header().Set("Content-Length", "100")
					}
					w.WriteHeader(tt.status)
					if tt.truncated {
						fmt.Fprint(w, `{"code":0}`)
					} else {
						fmt.Fprint(w, `{}`)
					}
				}))
				defer server.Close()
				if err := a.run(newTLSTestSession(server)); err == nil {
					t.Fatal("accepted invalid response")
				}
			})
		}
	}
}

func TestSMSPhoneLookupRequiresConfiguredNumber(t *testing.T) {
	for _, test := range []struct {
		data string
		ok   bool
	}{
		{`{"phoneNumber":["","  "]}`, false},
		{`{"phoneNumber":[],"maskIdentifierValue":"***1234"}`, true},
	} {
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprintf(w, `{"code":0,"data":%s}`, test.data) }))
		numbers, err := newTLSTestSession(server).phoneNumber("")
		server.Close()
		if (err == nil) != test.ok || (test.ok && len(numbers) != 1) {
			t.Fatalf("data=%s numbers=%v err=%v", test.data, numbers, err)
		}
	}
}

func TestCaptchaRejectsGatewayErrorPage(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "image/png")
		fmt.Fprint(w, `{"code":1}`)
	}))
	defer server.Close()
	if _, err := newTLSTestSession(server).checkCode(); err == nil {
		t.Fatal("accepted JSON as captcha")
	}
}

func TestUnsupportedGatewayStepsAndChallengeCancellation(t *testing.T) {
	s := &Session{}
	for service, reason := range map[string]string{"auth/modifyPwd": "password change", "auth/sangforId": "Sangfor ID", "auth/other": "no handler"} {
		err := s.continueAuth(authStep{Service: service})
		var unsupported *UnsupportedAuthStepError
		if !errors.As(err, &unsupported) || unsupported.Service != service || !strings.Contains(unsupported.Reason, reason) {
			t.Fatalf("service=%s error=%v", service, err)
		}
	}
	s.challengeHandler = authchallenge.HandlerFuncs{Code: func(authchallenge.CodeChallenge) (authchallenge.CodeResponse, error) {
		return authchallenge.CodeResponse{}, context.Canceled
	}}
	err := s.continueAuth(authStep{Service: "auth/totp"})
	var unsupported *UnsupportedAuthStepError
	if !errors.Is(err, context.Canceled) || errors.As(err, &unsupported) {
		t.Fatalf("challenge cancellation became %v", err)
	}
}

func TestQueryDeviceChecksStatusFields(t *testing.T) {
	for _, tt := range []struct {
		data string
		ok   bool
	}{
		{`{"selfId":"device","deviceTrusted":false}`, true},
		{`{"selfId":"device"}`, false},
		{`{"deviceTrusted":true}`, false},
	} {
		t.Run(tt.data, func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprintf(w, `{"code":0,"data":%s}`, tt.data) }))
			defer server.Close()
			state, err := newTLSTestSession(server).QueryDevice()
			if (err == nil) != tt.ok {
				t.Fatalf("state=%v error=%v", state, err)
			}
			if tt.ok && (state.SelfID != "device" || state.DeviceTrusted) {
				t.Fatalf("wrong device state: %+v", state)
			}
		})
	}
}
