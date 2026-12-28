package auth

import (
	"fmt"
	"net/url"

	"github.com/mythologyli/zju-connect/client/authchallenge"
)

type CASLogin struct {
	Domain string
	Ticket string
}

func (m CASLogin) AuthType() string {
	return "auth/cas"
}

func (m CASLogin) LoginDomain() string {
	return m.Domain
}

func (m CASLogin) login(s *Session, authInfo AuthInfo) error {
	return s.loginAuthCas(authInfo.LoginURL, m.Domain, m.Ticket)
}

func (s *Session) loginAuthCas(loginURL, loginDomain, ticket string) error {
	callback := s.casCallbackFromTicket(loginDomain, ticket)
	if ticket == "" {
		var err error
		callback, err = s.interactiveCas(loginURL)
		if err != nil {
			return err
		}
	}

	if err := s.cas(callback); err != nil {
		return err
	}
	_, _, err := s.authConfig(true, false)
	return err
}

func (s *Session) casCallbackFromTicket(loginDomain, ticket string) string {
	params := url.Values{
		"sfDomain": {loginDomain},
		"ticket":   {ticket},
	}
	return s.baseURL + "/passport/v1/auth/cas?" + params.Encode()
}

func (s *Session) interactiveCas(loginURL string) (string, error) {
	response, err := s.challengeHandler.HandleExternalLogin(authchallenge.ExternalLoginChallenge{
		Kind:     authchallenge.ExternalLoginCAS,
		LoginURL: loginURL,
		Message:  "Please enter the callback url:",
	})
	if err != nil {
		return "", err
	}

	callbackURL, err := url.Parse(response.CallbackURL)
	if err != nil {
		return "", fmt.Errorf("invalid portal callback URL")
	}
	if err := validateCASCallbackURL(callbackURL); err != nil {
		return "", err
	}
	return response.CallbackURL, nil
}

func validateCASCallbackURL(callbackURL *url.URL) error {
	if callbackURL.Path != "/passport/v1/auth/cas" {
		return fmt.Errorf("invalid callback url: path not match")
	}
	queries := callbackURL.Query()
	if queries.Get("ticket") == "" {
		return fmt.Errorf("invalid callback url: ticket not found")
	}
	return nil
}

func (s *Session) cas(callback string) error {
	return s.portalCallback(callback, validateCASCallbackURL)
}
