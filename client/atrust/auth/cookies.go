package auth

import (
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
)

// The standard jar omits paths and expiry from Cookies. Keep the controller's
// Set-Cookie attributes alongside it so restoring a session retains that scope.
type sessionCookieJar struct {
	*cookiejar.Jar
	controller string
	mu         sync.Mutex
	saved      []Cookie
}

func sameControllerHost(a, b string) bool {
	return strings.EqualFold(strings.TrimSuffix(a, ":443"), strings.TrimSuffix(b, ":443"))
}

func newSessionCookieJar(host string) *sessionCookieJar {
	jar, _ := cookiejar.New(nil)
	return &sessionCookieJar{Jar: jar, controller: host}
}

func (j *sessionCookieJar) SetCookies(u *url.URL, cookies []*http.Cookie) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.Jar.SetCookies(u, cookies)
	if u.Scheme != "https" || !sameControllerHost(u.Host, j.controller) {
		return
	}

	now := time.Now()
	for _, c := range cookies {
		path := c.Path
		if !strings.HasPrefix(path, "/") {
			path = "/"
			if strings.HasPrefix(u.Path, "/") {
				if last := strings.LastIndexByte(u.Path, '/'); last > 0 {
					path = u.Path[:last]
				}
			}
		}
		// Ask the underlying jar whether it accepted this value. Invalid domain
		// attributes never become new persisted entries.
		domain := strings.TrimPrefix(strings.ToLower(c.Domain), ".")
		host := strings.ToLower(u.Hostname())
		if domain == "" || domain == host {
			domain = host
		}
		match := func(saved Cookie) bool {
			savedDomain := strings.TrimPrefix(strings.ToLower(saved.Domain), ".")
			if savedDomain == "" {
				savedDomain = host
			}
			return saved.Name == c.Name && saved.Path == path && savedDomain == domain
		}
		expires := c.Expires
		if c.MaxAge > 0 {
			expires = now.Add(time.Duration(c.MaxAge) * time.Second)
		}
		if c.MaxAge < 0 || !expires.IsZero() && !expires.After(now) {
			j.saved = slices.DeleteFunc(j.saved, match)
			continue
		}
		checkURL := *u
		checkURL.Path, checkURL.RawPath = path, ""
		if !slices.ContainsFunc(j.Jar.Cookies(&checkURL), func(actual *http.Cookie) bool { return actual.Name == c.Name && actual.Value == c.Value }) {
			continue
		}
		entry := Cookie{Host: j.controller, Scheme: u.Scheme, Name: c.Name, Value: c.Value, Path: path, Domain: c.Domain, Secure: c.Secure, HTTPOnly: c.HttpOnly, SameSite: c.SameSite, Quoted: c.Quoted}
		if !expires.IsZero() {
			entry.Expires = expires.Unix()
		}
		if i := slices.IndexFunc(j.saved, match); i >= 0 {
			j.saved[i] = entry
		} else {
			j.saved = append(j.saved, entry)
		}
	}
}

func (j *sessionCookieJar) snapshot() (string, []Cookie) {
	j.mu.Lock()
	defer j.mu.Unlock()
	now := time.Now().Unix()
	j.saved = slices.DeleteFunc(j.saved, func(c Cookie) bool { return c.Expires != 0 && c.Expires <= now })
	sid := ""
	for _, c := range j.Jar.Cookies(&url.URL{Host: j.controller, Scheme: "https", Path: "/"}) {
		if c.Name == "sid" {
			sid = c.Value
		}
	}
	return sid, slices.Clone(j.saved)
}

func (s *Session) restoreCookies(cookies []Cookie) {
	for _, saved := range cookies {
		if !saved.BelongsToController(s.baseHost) {
			continue
		}
		path := saved.Path
		if path == "" {
			path = "/"
		} // Original snapshot format only stored root cookies.
		c := &http.Cookie{Name: saved.Name, Value: saved.Value, Path: path, Domain: saved.Domain, Secure: saved.Secure, HttpOnly: saved.HTTPOnly, SameSite: saved.SameSite, Quoted: saved.Quoted}
		if saved.Expires != 0 {
			c.Expires = time.Unix(saved.Expires, 0)
		}
		s.client.Jar.SetCookies(&url.URL{Host: saved.Host, Scheme: saved.Scheme, Path: path}, []*http.Cookie{c})
	}
}
