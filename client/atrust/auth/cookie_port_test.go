package auth

import (
	"net/http"
	"net/url"
	"testing"
)

func TestDefaultPortCookiePersistence(t *testing.T) {
	for _, host := range []string{"controller.example", "[2001:db8::1]"} {
		j := newSessionCookieJar(host)
		for _, port := range []string{":443", ":444"} {
			j.SetCookies(&url.URL{Scheme: "https", Host: host + port, Path: "/"}, []*http.Cookie{{Name: "session", Value: port, Path: "/"}})
		}
		_, saved := j.snapshot()
		if len(saved) != 1 || saved[0].Value != ":443" {
			t.Fatal("incorrect default port scope")
		}
	}
}
