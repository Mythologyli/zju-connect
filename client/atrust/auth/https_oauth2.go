package auth

import (
	"fmt"
	"net/url"

	"github.com/mythologyli/zju-connect/client/authchallenge"
)

type HTTPSOauth2Login struct {
	Domain   string
	Code     string
	Callback string
}

func (m HTTPSOauth2Login) AuthType() string {
	return "auth/httpsOauth2"
}

func (m HTTPSOauth2Login) LoginDomain() string {
	return m.Domain
}

func (m HTTPSOauth2Login) login(s *Session, authInfo AuthInfo) error {
	return s.loginAuthHttpsOauth2(authInfo.LoginURL, m.Domain, m.Code, m.Callback)
}

func (s *Session) loginAuthHttpsOauth2(loginURL, loginDomain, code, callback string) error {
	if callback == "" && code != "" {
		callback = s.httpsOauth2CallbackFromCode(loginDomain, code)
	}
	if callback == "" {
		var err error
		callback, err = s.interactiveHttpsOauth2(loginURL)
		if err != nil {
			return err
		}
	}

	if err := s.httpsOauth2(callback); err != nil {
		return err
	}

	_, _, err := s.authConfig(true, false)
	return err
}

func (s *Session) httpsOauth2CallbackFromCode(loginDomain, code string) string {
	params := url.Values{
		"sfDomain": {loginDomain},
		"code":     {code},
		"state":    {"null"},
	}
	return s.baseURL + "/passport/v1/auth/httpsOauth2?" + params.Encode()
}

func (s *Session) interactiveHttpsOauth2(loginURL string) (string, error) {
	response, err := s.challengeHandler.HandleExternalLogin(authchallenge.ExternalLoginChallenge{
		Kind:     authchallenge.ExternalLoginOAuth2,
		LoginURL: loginURL,
		Message:  "Please enter the callback URL:",
	})
	if err != nil {
		return "", err
	}

	callbackURL, err := url.Parse(response.CallbackURL)
	if err != nil {
		return "", fmt.Errorf("invalid portal callback URL")
	}
	if err := validateHTTPSOauth2CallbackURL(callbackURL); err != nil {
		return "", err
	}

	return response.CallbackURL, nil
}

func validateHTTPSOauth2CallbackURL(callbackURL *url.URL) error {
	if callbackURL.Path != "/passport/v1/auth/httpsOauth2" {
		return fmt.Errorf("invalid callback url: path not match")
	}
	queries := callbackURL.Query()
	if queries.Get("code") == "" {
		return fmt.Errorf("invalid callback url: code not found")
	}
	return nil
}

func (s *Session) httpsOauth2(callback string) error {
	return s.portalCallback(callback, validateHTTPSOauth2CallbackURL)
}
