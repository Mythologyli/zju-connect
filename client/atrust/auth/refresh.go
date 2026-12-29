package auth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
)

var ErrSessionInvalid = errors.New("aTrust session is invalid; reauthentication required")

// A denied capability is not proof of logout. Recheck the session on the
// authentication endpoint before discarding a working tunnel or saved cookies.
var ErrSessionRecheck = errors.New("aTrust session recheck required")

var errUnverifiedConfig = fmt.Errorf("aTrust integrity check failed: %w", ErrSessionRecheck)

const (
	codePermissionDenied = 10000004
	codeServerMITM       = 10000008
	codeSessionTimeout   = 75500001
	codeSessionInvalid   = 75500002
)

// Restore initializes the control-plane session when tunnel credentials were
// supplied directly. A supplied SID takes precedence over persisted cookies.
func (s *Session) Restore(deviceID, sid string, cookies []Cookie) {
	s.clearCredentials()
	s.deviceID = deviceID
	env, _ := json.Marshal(map[string]string{"deviceId": deviceID})
	s.env = base64.StdEncoding.EncodeToString(env)
	if sid != "" {
		// A more specific persisted path would shadow the supplied session.
		cookies = slices.DeleteFunc(slices.Clone(cookies), func(c Cookie) bool {
			return c.Name == "sid" && (c.Value != sid || c.Path != "" && c.Path != "/" || c.Domain != "")
		})
	}
	s.restoreCookies(cookies)
	if sid != "" {
		if restoredSID, _ := sessionCookies(s); restoredSID != sid {
			s.client.Jar.SetCookies(&url.URL{Host: s.baseHost, Scheme: "https"}, []*http.Cookie{{Name: "sid", Value: sid, Path: "/", Secure: true, HttpOnly: true}})
		}
	}
}

// Never carry a prior session's checks, secrets or report cache into a new
// login. Retain the configured transport, identity and notification handler.
func (s *Session) clearCredentials() {
	client := *s.client
	client.Jar = newSessionCookieJar(s.baseHost)
	*s = Session{
		ctx: s.ctx, client: &client, baseHost: s.baseHost, baseURL: s.baseURL, rid: s.rid,
		OnSecurityEvent: s.OnSecurityEvent,
		deviceID:        s.deviceID, env: s.env, macAddresses: s.macAddresses,
		envOverrides: maps.Clone(s.envOverrides),
		response:     make(map[string]json.RawMessage),
	}
}

// Snapshot must be taken after the last HTTP response, which may replace sid.
func (s *Session) Snapshot() (LoginResult, error) {
	sid, cookies := sessionCookies(s)
	if sid == "" {
		return LoginResult{}, ErrSessionInvalid
	}
	return LoginResult{SID: sid, Cookies: cookies}, nil
}

// Refresh maintains an existing session; it never starts an interactive login.
// Calls on the same Session must be serialized with login and other requests.
func (s *Session) Refresh(ctx context.Context) (LoginResult, error) {
	return s.update(ctx, func(next *Session) error {
		_, _, err := next.authConfigContext(ctx, false, false, true)
		return err
	})
}

func (s *Session) staged() Session {
	// net/http installs Set-Cookie before the body is verified. Stage the
	// rotation so a rejected response cannot affect subsequent requests.
	next := *s
	client := *s.client
	client.Jar = newSessionCookieJar(s.baseHost)
	next.client = &client
	_, cookies := sessionCookies(s)
	next.restoreCookies(cookies)
	return next
}

func (s *Session) rejectUpdate(err error) {
	switch {
	case errors.Is(err, ErrSessionInvalid):
		s.clearCredentials()
	case errors.Is(err, errUnverifiedConfig):
		// Keep the prior SID and protection requirement, but stop collecting
		// endpoint details until a later configuration passes verification.
		s.verifiedConfig = false
		s.recheckPending = true
	}
}

func (s *Session) update(ctx context.Context, f func(*Session) error) (LoginResult, error) {
	next := s.staged()
	if err := f(&next); err != nil {
		s.rejectUpdate(err)
		return LoginResult{}, err
	}
	snapshot, err := next.Snapshot()
	if err != nil {
		s.clearCredentials()
		return LoginResult{}, err
	}
	if err := ctx.Err(); err != nil {
		return LoginResult{}, err
	}
	if err := s.ctx.Err(); err != nil {
		return LoginResult{}, err
	}
	*s = next
	return snapshot, nil
}
