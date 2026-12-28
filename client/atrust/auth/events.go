package auth

import (
	"errors"
	"fmt"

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
