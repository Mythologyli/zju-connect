package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"time"

	"github.com/mythologyli/zju-connect/log"
)

var (
	ErrSessionHijacked   = fmt.Errorf("aTrust controller reported session hijacking: %w", ErrSessionInvalid)
	ErrMITMDetected      = fmt.Errorf("aTrust controller reported a man-in-the-middle attack: %w", ErrSessionInvalid)
	ErrEventsUnsupported = errors.New("aTrust event channel unavailable")
)

// SecurityEvent describes a local check or an authenticated controller notice.
// It never contains the controller's free-form event payload or session token.
type SecurityEvent string

const (
	CheckFailed     SecurityEvent = "MITMCheckMsg"
	MITMDetected    SecurityEvent = "ExistMITMAttack"
	SessionHijacked SecurityEvent = "cookieHijacking"
	LoggedOut       SecurityEvent = "logout"
)

func (s *Session) notify(event SecurityEvent) {
	log.Printf("aTrust security event: %s", event)
	if s.OnSecurityEvent != nil {
		s.OnSecurityEvent(event)
	}
}

// EventBatch carries only the actions understood by this client. Multiple
// notifications in one response need at most one refresh and one environment update.
type EventBatch struct {
	Cursor           string
	Recheck          bool
	AccessIP         netip.Addr
	PolicyChanged    bool
	ResourcesChanged bool
}

func (s *Session) PollEvents(ctx context.Context, cursor string) (EventBatch, error) {
	if cursor == "" {
		cursor = "0"
	}
	// Desktop Core uses 110 seconds on the server and 15 seconds of HTTP slack.
	params := WithSharedParams(url.Values{"timeout": {"110000"}, "fromId": {cursor}})
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.baseURL+"/controller/v1/public/events?"+params.Encode(), nil)
	if err != nil {
		return EventBatch{}, err
	}
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("x-csrf-token", s.csrfToken)
	req.Header.Set("x-sdp-rid", s.rid)
	req.Header.Set("x-sdp-traceid", s.randSdpId())

	// Long polling must not race the login/refresh cookie writer. Use the
	// cookies applicable to this path, without accepting stale Set-Cookie.
	client := *s.client
	for _, cookie := range client.Jar.Cookies(req.URL) {
		req.AddCookie(cookie)
	}
	client.Jar = nil
	client.Timeout = 125 * time.Second
	resp, err := s.send(&client, req)
	if err != nil {
		return EventBatch{}, err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound, http.StatusMethodNotAllowed, http.StatusNotImplemented:
		return EventBatch{}, ErrEventsUnsupported
	case http.StatusUnauthorized, http.StatusForbidden:
		// A denied subscription alone does not prove that the SID expired.
		return EventBatch{Recheck: true}, fmt.Errorf("aTrust events HTTP %d: %w", resp.StatusCode, ErrSessionRecheck)
	default:
		return EventBatch{}, fmt.Errorf("aTrust events HTTP %d", resp.StatusCode)
	}
	const maxBody = 1 << 20
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return EventBatch{}, err
	}
	if len(body) > maxBody {
		return EventBatch{}, errors.New("aTrust events response too large")
	}
	batch, err := s.decodeEvents(body)
	if errors.Is(err, ErrSessionInvalid) {
		s.clearCredentials()
	}
	return batch, err
}

func (s *Session) decodeEvents(body []byte) (EventBatch, error) {
	var response struct {
		Code *int `json:"code"`
		Data struct {
			ID            json.RawMessage `json:"id"`
			OnlineTimeout *int64          `json:"onlineTimeout"`
			Events        []struct {
				Name string          `json:"event"`
				Data json.RawMessage `json:"data"`
			} `json:"events"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &response); err != nil || response.Code == nil {
		return EventBatch{}, errors.New("invalid aTrust events response")
	}
	switch *response.Code {
	case 0:
	case codeServerMITM:
		s.notify(MITMDetected)
		return EventBatch{}, ErrMITMDetected
	case codePermissionDenied:
		return EventBatch{Recheck: true}, ErrSessionRecheck
	case codeSessionTimeout, codeSessionInvalid:
		return EventBatch{}, ErrSessionInvalid
	default:
		return EventBatch{}, fmt.Errorf("aTrust events failed with code %d", *response.Code)
	}

	var batch EventBatch
	var terminal SecurityEvent
	for _, event := range response.Data.Events {
		switch event.Name {
		case "logout":
			var reason struct {
				Type string `json:"type"`
			}
			_ = json.Unmarshal(event.Data, &reason)
			if reason.Type == "passportTokenOffline" || reason.Type == "passportTokenTimeout" {
				batch.Recheck = true
			} else if reason.Type == "cookieHijacking" {
				terminal = SessionHijacked
			} else if terminal == "" {
				terminal = LoggedOut
			}
		case "ExistMITMAttack":
			// Core reports this topic separately from forced logout.
			s.notify(MITMDetected)
		case "antiMITMCheck", "offline":
			batch.Recheck = true
		case "clientIpChanged":
			var data struct {
				IP string `json:"ip"`
			}
			if json.Unmarshal(event.Data, &data) == nil {
				if ip, err := netip.ParseAddr(data.IP); err == nil && ip.Zone() == "" {
					batch.AccessIP = ip.Unmap()
				}
			}
		case "UserPolicyChanged":
			batch.ResourcesChanged = true
		case "ACLPolicyChanged":
			batch.PolicyChanged = true
		}
	}
	// Passport uses -1 for an invalid session. Zero can be returned without
	// an online record and is not itself a forced logout in desktop Core.
	if timeout := response.Data.OnlineTimeout; terminal == "" && timeout != nil && *timeout < 0 {
		terminal = LoggedOut
	}
	if terminal != "" {
		s.notify(terminal)
		switch terminal {
		case SessionHijacked:
			return EventBatch{}, ErrSessionHijacked
		}
		return EventBatch{}, ErrSessionInvalid
	}
	// IDs are opaque. Do not round a large numeric cursor through float64.
	if err := json.Unmarshal(response.Data.ID, &batch.Cursor); err != nil {
		var n uint64
		if json.Unmarshal(response.Data.ID, &n) == nil {
			batch.Cursor = string(response.Data.ID)
		}
	}
	if len(batch.Cursor) == 0 || len(batch.Cursor) > 1024 {
		return EventBatch{}, errors.New("invalid aTrust event cursor")
	}
	return batch, nil
}
