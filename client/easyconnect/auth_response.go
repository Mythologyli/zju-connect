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

// A TWFID issued before the final factor is provisional, not an authorized session.
func (c *Client) handleAuthResponse(reply authResponse) error {
	// The portal also treats 20021 (relogin) as success, subject to Result.
	if reply.ErrorCode != "" && reply.ErrorCode != "1" && reply.ErrorCode != "20021" {
		return reply.failure("authentication")
	}
	if reply.Result != "1" && reply.Result != "2" {
		return reply.failure("authentication")
	}
	if reply.TwfID != "" {
		c.twfID = reply.TwfID
	}
	service := strings.TrimSpace(reply.NextService)
	next := strings.TrimSpace(reply.NextAuth)
	// Prefer named services; fall back to numeric factors used by older gateways.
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
		if reply.Result == "1" && (next == "" || next == "-1") {
			return nil
		}
		switch next {
		case "4":
			return errHIDRequired
		case "2":
			return errSMSRequired
		case "7":
			return errTOTPRequired
		case "0":
			return errCertRequired
		}
	}
	return fmt.Errorf("unsupported authentication step: service=%q next_auth=%q result=%q", service, next, reply.Result)
}

// Legacy SMS/token/certificate endpoints sometimes use message-only success
// replies. Preserve those below, but dispatch explicit next factors first.
func (c *Client) continueAuth(data []byte) (bool, error) {
	var reply authResponse
	if err := xml.Unmarshal(data, &reply); err != nil {
		return false, nil
	}
	if reply.Result != "" || (reply.ErrorCode != "" && reply.ErrorCode != "1" && reply.ErrorCode != "20021") || reply.NextService != "" || (reply.NextAuth != "" && reply.NextAuth != "-1") {
		return true, c.handleAuthResponse(reply)
	}
	return false, nil
}
