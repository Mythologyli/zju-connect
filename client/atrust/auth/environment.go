package auth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"runtime"
	"slices"
)

var ErrEnvironmentUnavailable = errors.New("aTrust environment report requires verified authentication configuration")

type loginTicket struct {
	Ticket string           `json:"ticket"`
	Env    loginEnvironment `json:"env"`
}

type loginEnvironment struct {
	Need   *reportRequired `json:"need"`
	Timing string          `json:"timing"`
}

// Older gateways omit need. Only an explicit false disables their default
// pre-login report. Some Passport versions encode booleans as 0 or 1.
type reportRequired bool

func (v *reportRequired) UnmarshalJSON(raw []byte) error {
	switch string(raw) {
	case "1", "true":
		*v = true
	case "0", "false":
		*v = false
	default:
		return errors.New("invalid aTrust login environment requirement")
	}
	return nil
}

const (
	endpointStrategyPath = "/controller/v1/public/endpointStrategy"
	publicReportPath     = "/controller/v1/public/reportEnv"
	userReportPath       = "/controller/v1/user/reportEnv"
)

// The online checker asks for named variables. Never execute expressions,
// programs or arbitrary checks supplied by the gateway.
type environmentItem struct {
	Name   string `json:"name"`
	Type   string `json:"type"`
	BindID string `json:"bindId"`
}
type environmentPolicy struct {
	Env         []environmentItem `json:"env"`
	ReportItems []environmentItem `json:"reportItems"`
}

// Use the case-sensitive endpoint.os.family values from the PDP policy.
func endpointOSFamily(goos string) string {
	switch goos {
	case "windows":
		return "Windows"
	case "darwin":
		return "macOS"
	case "linux":
		return "Linux"
	case "android":
		return "Android"
	case "ios":
		return "iOS"
	default:
		return ""
	}
}

func (s *Session) environmentBody(policy environmentPolicy, access netip.Addr, ticket string) ([]byte, error) {
	if s.deviceID == "" {
		return nil, errors.New("aTrust environment requires a device identity")
	}
	endpoint := map[string]any{"device_id": s.deviceID}
	osInfo := map[string]string{}
	failed := make([]string, 0)
	for _, item := range append(policy.Env, policy.ReportItems...) {
		if item.Name == "" {
			return nil, errors.New("aTrust endpoint policy missing item name")
		}
		if (item.Type == "" || item.Type == "var") && item.BindID == "" {
			switch item.Name {
			case "endpoint.device_id":
				continue
			case "endpoint.os.family":
				if family := endpointOSFamily(runtime.GOOS); family != "" {
					osInfo["family"] = family
					continue
				}
			case "endpoint.os.arch":
				osInfo["arch"] = runtime.GOARCH
				continue
			}
		}
		name := item.Name
		if item.BindID != "" {
			name += "." + item.BindID
		}
		failed = append(failed, name)
	}
	if len(osInfo) > 0 {
		endpoint["os"] = osInfo
	}
	ip := ""
	if access.IsValid() {
		ip = access.String()
	}
	slices.Sort(failed)
	payload := map[string]any{
		"deviceId": s.deviceID, "accessIp": ip,
		"env":     map[string]any{"endpoint": endpoint},
		"failure": slices.Compact(failed),
	}
	if ticket != "" {
		payload["ticket"] = ticket
	}
	return json.Marshal(payload)
}

// reportEnv handles the primary authentication response. Only the login
// strategy uses the ticket in its query. Online checks use the cookie jar.
func (s *Session) reportEnv() error {
	if s.loginEnv.Need != nil && !*s.loginEnv.Need {
		return nil
	}
	if s.ticket == "" {
		return errors.New("aTrust login environment requires a ticket")
	}
	var body []byte
	var err error
	if s.loginEnv.Need != nil && s.loginEnv.Timing != "" {
		if !s.verifiedConfig || len(s.signKey) == 0 {
			return ErrEnvironmentUnavailable
		}
		var policy environmentPolicy
		query := url.Values{"timing": {s.loginEnv.Timing}, "ticket": {s.ticket}}
		if err := s.environmentRequest(s.ctx, endpointStrategyPath, query, nil, &policy); err != nil {
			return err
		}
		body, err = s.environmentBody(policy, netip.Addr{}, s.ticket)
	} else {
		// Keep the original login report for gateways without a timing hint.
		body, err = json.Marshal(map[string]any{
			"ticket": s.ticket, "deviceId": s.deviceID,
			"env": map[string]any{"endpoint": map[string]any{
				"device_id": s.deviceID, "device": map[string]string{"type": "browser"},
				"mac_addresses": s.macAddresses,
			}},
		})
	}
	if err != nil {
		return err
	}
	return s.environmentRequest(s.ctx, publicReportPath, nil, body, nil)
}

// ReportEnvironment runs in the serialized online session, never with a
// pre-login ticket. A change is acknowledged only after a successful report.
func (s *Session) ReportEnvironment(ctx context.Context, access netip.Addr) (LoginResult, error) {
	if !s.verifiedConfig || len(s.signKey) == 0 {
		return LoginResult{}, ErrEnvironmentUnavailable
	}
	return s.update(ctx, func(next *Session) error {
		var policy environmentPolicy
		if err := next.environmentRequest(ctx, endpointStrategyPath, nil, nil, &policy); err != nil {
			return err
		}
		if len(policy.Env)+len(policy.ReportItems) == 0 {
			next.lastReport = nil
			return nil
		}
		body, err := next.environmentBody(policy, access, "")
		if err != nil {
			return err
		}
		snapshot, err := next.Snapshot()
		if err != nil {
			return err
		}
		if next.lastReportSID == snapshot.SID && bytes.Equal(next.lastReport, body) {
			return nil
		}
		if err := next.environmentRequest(ctx, userReportPath, nil, body, nil); err != nil {
			return err
		}
		// A successful POST may itself rotate the session cookie. Cache the
		// report against the SID that update will publish to the monitor.
		next.lastReportSID, _ = sessionCookies(next)
		next.lastReport = body
		return nil
	})
}

func (s *Session) environmentRequest(ctx context.Context, path string, params url.Values, body []byte, policy *environmentPolicy) error {
	uri := path + "?" + WithSharedParams(params).Encode()
	method := http.MethodGet
	if body != nil {
		method = http.MethodPost
	}
	req, err := http.NewRequestWithContext(ctx, method, s.baseURL+uri, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", UserAgent)
	if body != nil {
		req.Header.Set("Content-Type", "application/json;charset=utf-8")
	}
	req.Header.Set("x-csrf-token", s.csrfToken)
	req.Header.Set("x-sdp-traceid", s.randSdpId())
	req.Header.Set("X-Request-Sig", sangforHMAC(s.signKey, append([]byte(uri), body...)))
	resp, err := s.request(req)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return fmt.Errorf("%s HTTP %d: %w", path, resp.StatusCode, ErrSessionRecheck)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s HTTP %d", path, resp.StatusCode)
	}
	const maxResponse = 1 << 20
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if err != nil {
		return err
	}
	if len(raw) > maxResponse {
		return errors.New("aTrust environment response too large")
	}
	// Environment endpoints on some versions omit the header. Only a
	// TLS connection can carry such a response.
	signatures := resp.Header.Values("X-Response-Sig")
	if len(signatures) == 0 && resp.TLS == nil {
		s.notify(CheckFailed)
		return fmt.Errorf("%w: unsigned environment response without TLS", errUnverifiedConfig)
	}
	if len(signatures) != 0 && !validResponseSignature(signatures, s.signKey, raw) {
		s.notify(CheckFailed)
		return fmt.Errorf("%w: environment response signature mismatch", errUnverifiedConfig)
	}
	var result struct {
		Code *int            `json:"code"`
		Data json.RawMessage `json:"data"`
	}
	if json.Unmarshal(raw, &result) != nil || result.Code == nil {
		return fmt.Errorf("invalid %s response", path)
	}
	switch *result.Code {
	case 0:
	case codeServerMITM:
		s.notify(MITMDetected)
		return ErrMITMDetected
	case codePermissionDenied:
		return ErrSessionRecheck
	case codeSessionTimeout, codeSessionInvalid:
		return ErrSessionInvalid
	default:
		return fmt.Errorf("%s failed with code %d", path, *result.Code)
	}
	if policy != nil && (bytes.Equal(result.Data, []byte("null")) || json.Unmarshal(result.Data, policy) != nil) {
		return errors.New("invalid aTrust endpoint strategy")
	}
	return nil
}
