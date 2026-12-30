package easyconnect

import (
	"encoding/pem"
	"encoding/xml"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// M7.6.8R2 returns a profile redirect even after successful certificate login (#110).
const certProfileRedirect = `<Auth>
	<Note><![CDATA[Location=/por/perinfo.csp?pwp_errorcode=16]]></Note>
	<Message><![CDATA[Login successfully!]]></Message>
	<Result>0</Result>
	<TwfID>rotated</TwfID>
	<pwpErrorCode>16</pwpErrorCode>
	<ErrorCode>1</ErrorCode>
	<CurAuth>0</CurAuth>
</Auth>`

func TestLoginCertProfileRedirect(t *testing.T) {
	variant := func(old, replacement string) string {
		return strings.Replace(certProfileRedirect, old, replacement, 1)
	}
	for _, tt := range []struct {
		name, response string
		wantStep       error
		reject         bool
	}{
		{name: "M7.6.8R2", response: certProfileRedirect},
		{name: "alternate success message", response: variant("Login successfully!", "Auth cert suc")},
		{name: "missing success message", response: variant("Login successfully!", ""), reject: true},
		{name: "different redirect code", response: variant("<pwpErrorCode>16", "<pwpErrorCode>17"), reject: true},
		{name: "gateway error", response: variant("<ErrorCode>1", "<ErrorCode>20026"), reject: true},
		{name: "pending numeric factor", response: variant("</Auth>", "<NextAuth>4</NextAuth></Auth>"), reject: true},
		{name: "pending named factor", response: variant("</Auth>", "<NextService>auth/hid</NextService></Auth>"), reject: true},
		{
			name:     "continue with HID",
			response: `<Auth><Result>2</Result><NextService>auth/hid</NextService><TwfID>rotated</TwfID></Auth>`,
			wantStep: errHIDRequired,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			mux := http.NewServeMux()
			server := httptest.NewTLSServer(mux)
			t.Cleanup(server.Close)
			mux.HandleFunc("POST /com/server.crt", func(w http.ResponseWriter, r *http.Request) {
				if err := pem.Encode(w, &pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}); err != nil {
					t.Error(err)
				}
			})
			mux.HandleFunc("POST /por/login_cert.csp", func(w http.ResponseWriter, r *http.Request) {
				if got := r.Header.Get("Cookie"); got != "TWFID=provisional" {
					t.Errorf("certificate login cookie = %q", got)
				}
				fmt.Fprint(w, tt.response)
			})

			c := NewClient(Options{Server: strings.TrimPrefix(server.URL, "https://"), SessionID: "provisional"})
			t.Cleanup(c.Close)
			err := c.loginCert()
			if tt.reject {
				if err == nil || !strings.Contains(err.Error(), "authentication failed") {
					t.Fatalf("expected authentication failure, got %v", err)
				}
				if c.twfID != "provisional" {
					t.Fatal("rejected certificate response replaced the session")
				}
				return
			}
			if !errors.Is(err, tt.wantStep) {
				t.Fatalf("loginCert() = %v, want %v", err, tt.wantStep)
			}
			if c.twfID != "rotated" {
				t.Fatalf("TWFID = %q, want rotated", c.twfID)
			}
		})
	}
}

func TestProfileRedirectRequiresCertificateLogin(t *testing.T) {
	var reply authResponse
	if err := xml.Unmarshal([]byte(certProfileRedirect), &reply); err != nil {
		t.Fatal(err)
	}
	c := NewClient(Options{})
	t.Cleanup(c.Close)
	if err := c.handleAuthResponse(reply); err == nil || c.twfID != "" {
		t.Fatalf("generic authentication accepted a certificate redirect: error = %v, TWFID = %q", err, c.twfID)
	}
}
