package auth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestSecurityEventActions(t *testing.T) {
	for _, tc := range []struct {
		name, data string
		want       EventBatch
		err        error
		notices    []SecurityEvent
	}{
		{"expired", `{"onlineTimeout":-1,"events":[]}`, EventBatch{}, ErrSessionInvalid, []SecurityEvent{LoggedOut}},
		{"zero", `{"onlineTimeout":0,"events":[],"id":"0"}`, EventBatch{Cursor: "0"}, nil, nil},
		{"null timeout", `{"onlineTimeout":null,"events":[],"id":0}`, EventBatch{Cursor: "0"}, nil, nil},
		{"unknown", `{"events":[{"event":"updateEvent","data":"other"}],"id":"42-99"}`, EventBatch{Cursor: "42-99"}, nil, nil},
		{"logout", `{"events":[{"event":"logout","data":{"type":"admin","message":"sensitive"}}]}`, EventBatch{}, ErrSessionInvalid, []SecurityEvent{LoggedOut}},
		{"hijack", `{"onlineTimeout":0,"events":[{"event":"logout","data":{"type":"cookieHijacking"}},{"event":"logout"}]}`, EventBatch{}, ErrSessionHijacked, []SecurityEvent{SessionHijacked}},
		{"offline token", `{"events":[{"event":"logout","data":{"type":"passportTokenTimeout"}}],"id":"new"}`, EventBatch{Cursor: "new", Recheck: true}, nil, nil},
		{"recheck", `{"id":9007199254740993,"events":[{"event":"antiMITMCheck"},{"event":"antiMITMCheck"}]}`, EventBatch{Cursor: "9007199254740993", Recheck: true}, nil, nil},
		{"alert", `{"id":"123","events":[{"event":"ExistMITMAttack"}]}`, EventBatch{Cursor: "123"}, nil, []SecurityEvent{MITMDetected}},
		{"resource change", `{"id":3,"events":[{"event":"UserPolicyChanged"}]}`, EventBatch{Cursor: "3", ResourcesChanged: true}, nil, nil},
		{"change", `{"id":2,"events":[{"event":"clientIpChanged","data":{"ip":"2001:db8::1"}},{"event":"ACLPolicyChanged"}]}`, EventBatch{Cursor: "2", AccessIP: netip.MustParseAddr("2001:db8::1"), PolicyChanged: true}, nil, nil},
		{"bad address", `{"id":2,"events":[{"event":"clientIpChanged","data":{"ip":"arbitrary.example"}}]}`, EventBatch{Cursor: "2"}, nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var notices []SecurityEvent
			s := &Session{OnSecurityEvent: func(e SecurityEvent) { notices = append(notices, e) }}
			got, err := s.decodeEvents([]byte(`{"code":0,"data":` + tc.data + `}`))
			if got != tc.want || !errors.Is(err, tc.err) || !slices.Equal(notices, tc.notices) {
				t.Fatalf("batch=%+v err=%v notices=%v", got, err, notices)
			}
			if tc.err != nil && !errors.Is(err, ErrSessionInvalid) {
				t.Fatalf("missing session invalid classification: %v", err)
			}
		})
	}
}
func TestInvalidEventsDoNotLogoutOrAdvanceCursor(t *testing.T) {
	for _, body := range []string{`{}`, `{"code":0,"data":{"id":null}}`, `{"code":0,"data":{"id":-1}}`, `{"code":0,"data":{"id":1.5}}`, `{"code":123,"data":{"onlineTimeout":0}}`, `{"code":0,"data":{"id":"x","events":{}}}`} {
		batch, err := (&Session{}).decodeEvents([]byte(body))
		if err == nil || errors.Is(err, ErrSessionInvalid) || batch != (EventBatch{}) {
			t.Fatalf("%s: %+v %v", body, batch, err)
		}
	}
}
func TestPollEventsDistinguishesDeniedAndExpired(t *testing.T) {
	for _, code := range []int{codePermissionDenied, codeSessionTimeout, codeSessionInvalid} {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprintf(w, `{"code":%d}`, code)
		}))
		s := newTLSTestSession(srv)
		s.Restore("device", "old", nil)
		batch, err := s.PollEvents(t.Context(), "")
		srv.Close()
		if code == codePermissionDenied {
			if snap, snapErr := s.Snapshot(); !batch.Recheck || !errors.Is(err, ErrSessionRecheck) || snapErr != nil || snap.SID != "old" {
				t.Errorf("permission denied changed the active session: %v", err)
			}
		} else if _, snapErr := s.Snapshot(); !errors.Is(err, ErrSessionInvalid) || !errors.Is(snapErr, ErrSessionInvalid) {
			t.Errorf("expired SID was not revoked: %v", err)
		}
	}
}

func TestPollEventsCookieIsolationAndCancellation(t *testing.T) {
	started := make(chan struct{})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sid, err := r.Cookie("sid")
		if err != nil || sid.Value != "old" || r.Method != "GET" || r.URL.Path != "/controller/v1/public/events" || r.URL.Query().Get("timeout") != "110000" {
			t.Errorf("bad event request: %v", err)
		}
		if r.URL.Query().Get("fromId") != "0" {
			if r.URL.Query().Get("fromId") != "a+b:1" {
				t.Error("cursor changed")
			}
			close(started)
			<-r.Context().Done()
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: "stale", Path: "/"})
		fmt.Fprint(w, `{"code":0,"data":{"id":"a+b:1","events":[]}}`)
	}))
	defer srv.Close()
	s := newTLSTestSession(srv)
	s.Restore("device", "old", nil)
	b, err := s.PollEvents(t.Context(), "")
	if err != nil || b.Cursor != "a+b:1" {
		t.Fatalf("%+v %v", b, err)
	}
	if snap, err := s.Snapshot(); err != nil || snap.SID != "old" {
		t.Fatal("poll replaced active session")
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := s.PollEvents(ctx, b.Cursor); done <- err }()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("no poll")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("poll did not stop")
	}
}
func TestEventsRejectRedirectAndOversize(t *testing.T) {
	for _, status := range []int{200, 302, 401, 403, 404, 500} {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/controller/v1/public/events" {
				t.Error("unexpected redirect")
			}
			w.Header().Set("Location", "/unexpected")
			w.WriteHeader(status)
			if status == 200 {
				fmt.Fprint(w, strings.Repeat(" ", 1<<20), `{"code":0,"data":{"id":"x"}}`)
			}
		}))
		s := newTLSTestSession(srv)
		s.Restore("device", "sid", nil)
		b, err := s.PollEvents(t.Context(), "")
		srv.Close()
		if err == nil || errors.Is(err, ErrSessionInvalid) || b.Recheck != (status == 401 || status == 403) || errors.Is(err, ErrEventsUnsupported) != (status == 404) {
			t.Fatalf("%d: %+v %v", status, b, err)
		}
	}
}
