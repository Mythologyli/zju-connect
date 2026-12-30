package easyconnect

import (
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// Keep authentication responses structured: raw XML can contain session tokens.
type authResponse struct {
	XMLName      xml.Name `xml:"Auth"`
	ErrorCode    string   `xml:"ErrorCode"`
	PwpErrorCode string   `xml:"pwpErrorCode"`
	Result       string   `xml:"Result"`
	NextAuth     string   `xml:"NextAuth"`
	NextService  string   `xml:"NextService"`
	Message      string   `xml:"Message"`
	Note         string   `xml:"Note"`
	AdminHint    string   `xml:"ADMIN_HINT"`
	TwfID        string   `xml:"TwfID"`
	RSAKey       string   `xml:"RSA_ENCRYPT_KEY"`
	RSAExponent  string   `xml:"RSA_ENCRYPT_EXP"`
	CSRFRandCode string   `xml:"CSRF_RAND_CODE"`
	RandomImage  string   `xml:"RndImg"`
	VPNVersion   string   `xml:"VPNVERSION"`
}

func (r authResponse) failure(stage string) error {
	message := strings.TrimSpace(r.Note)
	if message == "" {
		message = strings.TrimSpace(r.Message)
	}
	if r.AdminHint != "" {
		message += "; administrator: " + r.AdminHint
	}
	return fmt.Errorf("%s failed (code %s, result %s): %s", stage, r.ErrorCode, r.Result, message)
}

func (c *Client) requestAuth(ctx context.Context, path string, form url.Values) (authResponse, error) {
	var reply authResponse
	method := http.MethodGet
	var body io.Reader
	if form != nil {
		method = http.MethodPost
		body = strings.NewReader(form.Encode())
	}
	req, err := http.NewRequestWithContext(ctx, method, "https://"+c.server+path, body)
	if err != nil {
		return reply, err
	}
	if c.twfID != "" {
		req.Header.Set("Cookie", "TWFID="+c.twfID)
	}
	req.Header.Set("User-Agent", "EasyConnect_windows")
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return reply, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return reply, fmt.Errorf("authentication request: HTTP %d", resp.StatusCode)
	}
	const maxAuthResponse = 1 << 20
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxAuthResponse+1))
	if err != nil {
		return reply, err
	}
	if len(data) > maxAuthResponse {
		return reply, fmt.Errorf("authentication response exceeds %d bytes", maxAuthResponse)
	}
	if err := xml.Unmarshal(data, &reply); err != nil {
		return reply, fmt.Errorf("parse authentication response: %w", err)
	}
	return reply, nil
}

func (r authResponse) hasError() bool {
	// The portal also treats 20021 (relogin) as success, subject to Result.
	return r.ErrorCode != "" && r.ErrorCode != "1" && r.ErrorCode != "20021"
}

func (r authResponse) hasNextAuth() bool {
	next := strings.TrimSpace(r.NextAuth)
	return strings.TrimSpace(r.NextService) != "" || (next != "" && next != "-1")
}

func (r authResponse) nextFactor() error {
	service := strings.TrimSpace(r.NextService)
	next := strings.TrimSpace(r.NextAuth)
	switch service {
	case "auth/hid":
		return errHIDRequired
	case "auth/sms":
		return errSMSRequired
	case "auth/token":
		return errTOTPRequired
	case "auth/cert":
		return errCertRequired
	case "":
		if next == "4" {
			return errHIDRequired
		}
	}
	// Legacy SMS, token and certificate challenges can use a different
	// service name. Never infer HID from an unknown service.
	switch next {
	case "2":
		return errSMSRequired
	case "7":
		return errTOTPRequired
	case "0":
		return errCertRequired
	}
	return nil
}

// A TWFID issued before the final factor is provisional, not an authorized session.
func (c *Client) handleAuthResponse(reply authResponse) error {
	if reply.hasError() {
		return reply.failure("authentication")
	}
	factor := reply.nextFactor()
	// Older gateways can request a legacy factor without a Result.
	// A missing Result must never authorize a session or start HID.
	legacyChallenge := reply.Result == "" && factor != nil && factor != errHIDRequired
	if reply.Result != "1" && reply.Result != "2" && !legacyChallenge {
		return reply.failure("authentication")
	}
	if factor == nil && (reply.Result != "1" || reply.hasNextAuth()) {
		return fmt.Errorf("unsupported authentication step: service=%q next_auth=%q result=%q", reply.NextService, reply.NextAuth, reply.Result)
	}
	if reply.TwfID != "" {
		c.twfID = reply.TwfID
	}
	return factor
}

// Leave message-only replies to the endpoint's legacy success checks.
// Explicit failures and further challenges must go through handleAuthResponse.
func parseAuthStep(data []byte) (authResponse, bool) {
	var reply authResponse
	if err := xml.Unmarshal(data, &reply); err != nil {
		return authResponse{}, false
	}
	return reply, reply.Result != "" || reply.hasError() || reply.hasNextAuth()
}
