package auth

import (
	"net/url"
	"testing"
)

func TestValidateHTTPSOauth2CallbackURL(t *testing.T) {
	tests := []struct {
		name    string
		rawURL  string
		wantErr bool
	}{
		{
			name:    "oauth2 code query parameter",
			rawURL:  "https://vpn.example.com/passport/v1/auth/httpsOauth2?sfDomain=custom&code=oauth-code",
			wantErr: false,
		},
		{
			name:    "cas ticket query parameter",
			rawURL:  "https://vpn.example.com/passport/v1/auth/httpsOauth2?sfDomain=customOAuth50120&ticket=ST-12345-sso.example.com",
			wantErr: false,
		},
		{
			name:    "missing both code and ticket",
			rawURL:  "https://vpn.example.com/passport/v1/auth/httpsOauth2?sfDomain=custom",
			wantErr: true,
		},
		{
			name:    "wrong path",
			rawURL:  "https://vpn.example.com/passport/v1/auth/other?ticket=ST-12345",
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			u, err := url.Parse(tc.rawURL)
			if err != nil {
				t.Fatalf("url.Parse: %v", err)
			}
			err = validateHTTPSOauth2CallbackURL(u)
			if (err != nil) != tc.wantErr {
				t.Fatalf("validateHTTPSOauth2CallbackURL(%q) err = %v, wantErr = %v", tc.rawURL, err, tc.wantErr)
			}
		})
	}
}
