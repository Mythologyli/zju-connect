package auth

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/mythologyli/zju-connect/client/authchallenge"
	"github.com/mythologyli/zju-connect/log"
)

func (s *Session) ServerVersionInfo() ([]byte, error) {
	log.Println("Perform GET /public/manifest")

	req, err := http.NewRequest(http.MethodGet, s.baseURL+"/public/manifest", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", UserAgent)

	resp, err := s.request(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("aTrust server manifest returned HTTP status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if _, err := ParseServerVersionInfo(body); err != nil {
		return nil, err
	}
	log.DebugPrintf("Received server manifest: %d bytes", len(body))
	return body, nil
}

func (s *Session) authConfig(mod, needTicket bool) (int, []AuthInfo, error) {
	next := s.staged()
	loggedIn, methods, err := next.authConfigContext(s.ctx, mod, needTicket, false)
	if err == nil {
		*s = next
	} else {
		s.rejectUpdate(err)
	}
	return loggedIn, methods, err
}

func (s *Session) authConfigContext(ctx context.Context, mod, needTicket, refresh bool) (int, []AuthInfo, error) {
	log.Println("Perform GET /passport/v1/public/authConfig")

	params := WithSharedParams(nil)
	if mod {
		params.Set("mod", "1")
	}
	if needTicket {
		params.Set("needTicket", "1")
	} else if refresh {
		params.Set("needTicket", "0")
	}

	u := s.baseURL + "/passport/v1/public/authConfig"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u+"?"+params.Encode(), nil)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("x-csrf-token", s.csrfToken)
	req.Header.Set("x-sdp-rid", s.rid)
	req.Header.Set("x-sdp-traceid", s.randSdpId())

	resp, err := s.request(req)
	if err != nil {
		return 0, nil, err
	}

	defer func(Body io.ReadCloser) {
		_ = Body.Close()
	}(resp.Body)
	if resp.StatusCode == http.StatusForbidden {
		return 0, nil, fmt.Errorf("%w: authConfig HTTP %d", ErrSessionRecheck, resp.StatusCode)
	}
	if resp.StatusCode == http.StatusUnauthorized {
		return 0, nil, fmt.Errorf("%w: authConfig HTTP %d", ErrSessionInvalid, resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		return 0, nil, fmt.Errorf("authConfig HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return 0, nil, err
	}
	log.DebugPrintf("Received auth config: %d bytes", len(body))

	var re struct {
		Code *int `json:"code"`
		Data struct {
			AuthServerInfoList []AuthInfo `json:"authServerInfoList"`
			IsLogin            *int       `json:"isLogin"`
			CSRF               string     `json:"csrfToken"`
			Security           struct {
				CSRF string `json:"csrfToken"`
			} `json:"security"`
			PubKey         string             `json:"pubKey"`
			PubKeyExp      string             `json:"pubKeyExp"`
			AntiReplayRand string             `json:"antiReplayRand"`
			AntiMITM       antiMITMAttackData `json:"antiMITMAttackData"`
		} `json:"data"`
	}
	err = json.Unmarshal(body, &re)
	if err != nil {
		return 0, nil, err
	}
	if re.Code != nil && *re.Code != 0 {
		if *re.Code == codeServerMITM {
			s.notify(MITMDetected)
			return 0, nil, ErrMITMDetected
		}
		if *re.Code == codePermissionDenied {
			return 0, nil, fmt.Errorf("%w: authConfig code %d", ErrSessionRecheck, *re.Code)
		}
		if *re.Code == codeSessionTimeout || *re.Code == codeSessionInvalid {
			return 0, nil, fmt.Errorf("%w: authConfig code %d", ErrSessionInvalid, *re.Code)
		}
		return 0, nil, fmt.Errorf("authConfig failed with code %d", *re.Code)
	}
	if refresh && (re.Code == nil || re.Data.IsLogin == nil) {
		return 0, nil, fmt.Errorf("authConfig response missing code or isLogin")
	}
	if refresh && *re.Data.IsLogin != 1 {
		return 0, nil, ErrSessionInvalid
	}
	responseCSRFToken := re.Data.CSRF
	if responseCSRFToken == "" {
		responseCSRFToken = re.Data.Security.CSRF
	}
	verified := false
	present := len(re.Data.AntiMITM.raw) != 0 && !bytes.Equal(re.Data.AntiMITM.raw, []byte("null"))
	if !present && s.antiMITMActive {
		s.notify(CheckFailed)
		return 0, nil, fmt.Errorf("%w: missing anti-MITM configuration", errUnverifiedConfig)
	}
	if present {
		if err := s.checkAntiMITMAuthConfig(ctx, resp, re.Data.AntiMITM, responseCSRFToken); err != nil {
			if ctx.Err() != nil {
				return 0, nil, ctx.Err()
			}
			if s.ctx.Err() != nil {
				return 0, nil, s.ctx.Err()
			}
			if errors.Is(err, ErrMITMDetected) {
				s.notify(MITMDetected)
				return 0, nil, err
			}
			if errors.Is(err, ErrSessionInvalid) {
				return 0, nil, err
			}
			// A local diagnostic is distinct from a controller revocation.
			// Keep the desktop password caller's warning behavior, but never
			// commit an unverified rotation to an existing session.
			log.Printf("aTrust anti-MITM check failed: %v", err)
			s.notify(CheckFailed)
			existingSession := refresh || re.Data.IsLogin != nil && *re.Data.IsLogin == 1
			// A claimed "off" state is not permission to skip a bad
			// challenge or signature, even on the first login.
			if s.antiMITMActive || existingSession || re.Data.AntiMITM.Enable <= 0 {
				return 0, nil, fmt.Errorf("%w: %w", errUnverifiedConfig, err)
			}
		} else {
			verified = true
		}
	}
	if err := ctx.Err(); err != nil {
		return 0, nil, err
	}

	s.verifiedConfig = verified
	s.antiMITMActive = verified && re.Data.AntiMITM.Enable == 1
	s.recheckPending = present && !verified
	s.csrfToken = responseCSRFToken
	s.pubKey = re.Data.PubKey
	s.pubKeyExp = re.Data.PubKeyExp
	s.antiReplayRand = re.Data.AntiReplayRand
	s.signKey = sangforSignatureKey(re.Data.AntiMITM)

	isLogin := 0
	if re.Data.IsLogin != nil {
		isLogin = *re.Data.IsLogin
	}
	return isLogin, re.Data.AuthServerInfoList, nil
}

func (s *Session) checkAntiMITMAuthConfig(ctx context.Context, resp *http.Response, data antiMITMAttackData, csrfToken string) error {
	if data.disabledWithoutKey && (s.antiMITMActive || resp.TLS == nil) {
		return fmt.Errorf("aTrust anti-MITM configuration requires a device key")
	}
	if err := verifySangforChallenge(data); err != nil {
		return err
	}
	if err := verifySangforMITMSignature(data); err != nil {
		return err
	}
	if data.Enable != 0 && data.Enable != 1 {
		return fmt.Errorf("aTrust anti-MITM unknown protection status")
	}
	if data.Enable != 1 {
		return nil
	}
	if resp.TLS == nil {
		return fmt.Errorf("aTrust anti-MITM verification failed: response was not received over TLS")
	}
	if err := verifySangforCertificateIdentity(resp.TLS.PeerCertificates, data); err != nil {
		return err
	}
	if data.AntiMITMRequest {
		return nil
	}
	return s.performAntiMITMRequestContext(ctx, data, csrfToken)
}

// Each signed response must carry one unambiguous value. An empty
// field is different from an endpoint that never sends this header.
func validResponseSignature(signatures []string, key, body []byte) bool {
	if len(signatures) != 1 || len(key) == 0 {
		return false
	}
	expected := sangforHMAC(key, body)
	return subtle.ConstantTimeCompare([]byte(strings.ToUpper(signatures[0])), []byte(expected)) == 1
}

func (s *Session) performAntiMITMRequest(data antiMITMAttackData, csrfToken string) error {
	return s.performAntiMITMRequestContext(context.Background(), data, csrfToken)
}

func (s *Session) performAntiMITMRequestContext(ctx context.Context, data antiMITMAttackData, csrfToken string) error {
	nonce, err := sangforNonce()
	if err != nil {
		return fmt.Errorf("aTrust anti-MITM request failed: generate nonce: %w", err)
	}
	if data.Ticket == "" {
		return fmt.Errorf("aTrust anti-MITM request missing ticket")
	}
	ticket, _ := json.Marshal(data.Ticket)
	payload := []byte(fmt.Sprintf("\n            {\n                \"nonce\": \"%s\",\n                \"ticket\": %s\n            }\n        ", nonce, ticket))

	params := WithSharedParams(nil)
	if s.deviceID != "" {
		params.Set("mobileId", s.deviceID)
	}
	u := s.baseURL + "/controller/v1/public/antiMITMRequest"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u+"?"+params.Encode(), bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("x-csrf-token", csrfToken)
	req.Header.Set("x-sdp-rid", s.rid)
	req.Header.Set("x-sdp-traceid", s.randSdpId())

	resp, err := s.request(req)
	if err != nil {
		return fmt.Errorf("aTrust anti-MITM request failed: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("aTrust anti-MITM request failed: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("aTrust anti-MITM request failed with HTTP status %d", resp.StatusCode)
	}

	var result struct {
		Code *int `json:"code"`
		Data struct {
			Nonce          string `json:"nonce"`
			AntiMITMEnable *int   `json:"antiMITMEnable"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &result); err != nil {
		return fmt.Errorf("aTrust anti-MITM request failed: invalid response: %w", err)
	}
	if result.Data.Nonce != nonce {
		return fmt.Errorf("aTrust anti-MITM request nonce mismatch")
	}
	if !validResponseSignature(resp.Header.Values("X-Response-Sig"), sangforSignatureKey(data), body) {
		return fmt.Errorf("aTrust anti-MITM response signature mismatch")
	}
	if result.Code == nil {
		return fmt.Errorf("aTrust anti-MITM response missing code")
	}
	switch *result.Code {
	case 0:
		if result.Data.AntiMITMEnable == nil || *result.Data.AntiMITMEnable != 1 {
			return fmt.Errorf("aTrust anti-MITM response missing or inconsistent protection status")
		}
	case codePermissionDenied:
		return fmt.Errorf("aTrust anti-MITM request denied: %w", ErrSessionRecheck)
	case codeSessionTimeout, codeSessionInvalid:
		return fmt.Errorf("aTrust anti-MITM request denied: %w", ErrSessionInvalid)
	case codeServerMITM:
		return ErrMITMDetected
	default:
		return fmt.Errorf("aTrust anti-MITM request failed with code %d", *result.Code)
	}
	return nil
}

func readOKResponse(resp *http.Response) ([]byte, error) {
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("aTrust request returned HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(resp.Body)
}

func (s *Session) reportEnv() error {
	log.Println("Perform POST /controller/v1/public/reportEnv")

	u := s.baseURL + "/controller/v1/public/reportEnv"

	if s.ticket == "" {
		return fmt.Errorf("ticket is empty")
	}

	payload := map[string]interface{}{
		"ticket":   s.ticket,
		"deviceId": s.deviceID,
		"env": map[string]interface{}{
			"endpoint": map[string]interface{}{
				"device_id": s.deviceID,
				"device": map[string]interface{}{
					"type": "browser",
				},
				"mac_addresses": s.macAddresses,
			},
		},
	}
	body, _ := json.Marshal(payload)
	log.DebugPrintf("Sending report env: %s", string(body))
	req, _ := http.NewRequest("POST", u+"?"+WithSharedParams(nil).Encode(), bytes.NewReader(body))
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("Content-Type", "application/json;charset=utf-8")
	req.Header.Set("x-csrf-token", s.csrfToken)
	req.Header.Set("x-sdp-traceid", s.randSdpId())
	req.Header.Set("X-Request-Sig", sangforHMAC(s.signKey, append([]byte("/controller/v1/public/reportEnv?"+WithSharedParams(nil).Encode()), body...)))

	resp, err := s.request(req)
	if err != nil {
		return err
	}
	defer func(Body io.ReadCloser) {
		_ = Body.Close()
	}(resp.Body)
	body, _ = io.ReadAll(resp.Body)
	log.DebugPrintf("Received report env: %s", string(body))

	var re struct {
		Code int `json:"code"`
	}

	err = json.Unmarshal(body, &re)
	if err != nil {
		return err
	}
	log.DebugPrintf("Parsed report env: %+v", re)

	if re.Code != 0 {
		log.Printf("reportEnv failed with code %d: %s", re.Code, string(body))
		return fmt.Errorf("reportEnv failed with code %d", re.Code)
	}

	return nil
}

type smsMode uint8

const (
	smsModeUnknown smsMode = iota
	smsWithoutAuthID
	smsWithAuthID
)

type authServiceInfo struct {
	AuthID   string `json:"authId"`
	AuthType string `json:"authType"`
	SubType  string `json:"subType"`
}

type authStepData struct {
	SubType         string            `json:"subType"`
	NextService     string            `json:"nextService"`
	NextServiceList []authServiceInfo `json:"nextServiceList"`
}

type authStep struct {
	Service string
	AuthID  string
	SMSMode smsMode
}

func authStepFromData(data authStepData) authStep {
	step := authStep{Service: data.NextService}

	var selected *authServiceInfo
	for i := range data.NextServiceList {
		service := &data.NextServiceList[i]
		if step.Service != "" && service.AuthType == step.Service {
			selected = service
			break
		}
	}
	if selected == nil && len(data.NextServiceList) > 0 {
		selected = &data.NextServiceList[0]
	}

	subtype := data.SubType
	if selected != nil {
		if selected.SubType != "" && (selected.AuthType == "" || selected.AuthType == "auth/token") {
			subtype = selected.SubType
		}
		step.AuthID = selected.AuthID
		switch step.Service {
		case "":
			step.Service = selected.AuthType
		case "auth/token":
			switch selected.AuthType {
			case "auth/totp", "auth/radius", "auth/challenge":
				step.Service = selected.AuthType

			}
		}
	}

	if step.Service == "auth/token" && subtype == "totp" {
		step.Service = "auth/totp"
	}
	if step.Service == "auth/sendSms" {
		step.Service = "auth/sms"
	}

	// Some older gateways omit authType and only return an authId. This was
	// historically the response shape for SMS secondary authentication.
	if step.Service == "" && step.AuthID != "" {
		step.Service = "auth/sms"
	}

	if step.Service == "auth/sms" {
		if step.AuthID == "" {
			step.SMSMode = smsWithoutAuthID
		} else {
			step.SMSMode = smsWithAuthID
		}
	}

	return step
}

func (s *Session) authCheck() (authStep, error) {
	log.Println("Perform GET /passport/v1/auth/authCheck")

	u := s.baseURL + "/passport/v1/auth/authCheck"
	req, _ := http.NewRequest("GET", u+"?"+WithSharedParams(nil).Encode(), nil)
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("x-csrf-token", s.csrfToken)
	req.Header.Set("x-sdp-traceid", s.randSdpId())

	resp, err := s.request(req)
	if err != nil {
		return authStep{}, err
	}
	defer func(Body io.ReadCloser) {
		_ = Body.Close()
	}(resp.Body)
	body, err := readOKResponse(resp)
	if err != nil {
		return authStep{}, err
	}
	log.DebugPrintf("Received auth check: %d bytes", len(body))

	var ac struct {
		Code    *int         `json:"code"`
		Message string       `json:"message"`
		Data    authStepData `json:"data"`
	}
	err = json.Unmarshal(body, &ac)
	if err != nil {
		return authStep{}, err
	}

	if ac.Code == nil {
		return authStep{}, fmt.Errorf("authCheck response missing code")
	}
	if *ac.Code != 0 {
		return authStep{}, fmt.Errorf("authCheck failed with code %d: %s", *ac.Code, ac.Message)
	}

	return authStepFromData(ac.Data), nil
}

func (s *Session) phoneNumber(authID string) ([]string, error) {
	log.Println("Perform GET /passport/v1/public/phoneNumber")

	u := s.baseURL + "/passport/v1/public/phoneNumber"
	params := WithSharedParams(nil)
	if authID != "" {
		params.Set("authId", authID)
	}
	req, _ := http.NewRequest("GET", u+"?"+params.Encode(), nil)
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("x-csrf-token", s.csrfToken)
	req.Header.Set("x-sdp-traceid", s.randSdpId())

	resp, err := s.request(req)
	if err != nil {
		return nil, err
	}
	defer func(Body io.ReadCloser) {
		_ = Body.Close()
	}(resp.Body)
	body, err := readOKResponse(resp)
	if err != nil {
		return nil, err
	}

	var re struct {
		Code    *int   `json:"code"`
		Message string `json:"message"`
		Data    struct {
			PhoneNumber         json.RawMessage `json:"phoneNumber"`
			MaskIdentifierValue string          `json:"maskIdentifierValue"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &re); err != nil {
		return nil, err
	}
	if re.Code == nil {
		return nil, fmt.Errorf("phoneNumber response missing code")
	}
	if *re.Code != 0 {
		return nil, fmt.Errorf("phoneNumber failed with code %d: %s", *re.Code, re.Message)
	}

	phoneNumbers, err := parsePhoneNumbers(re.Data.PhoneNumber)
	if err != nil {
		return nil, err
	}
	if len(phoneNumbers) == 0 && strings.TrimSpace(re.Data.MaskIdentifierValue) != "" {
		phoneNumbers = append(phoneNumbers, re.Data.MaskIdentifierValue)
	}
	if len(phoneNumbers) == 0 {
		return nil, fmt.Errorf("no phone number configured for SMS authentication")
	}
	return phoneNumbers, nil
}

func parsePhoneNumbers(raw json.RawMessage) ([]string, error) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return nil, nil
	}

	if raw[0] == '[' {
		var phoneNumbers []string
		if err := json.Unmarshal(raw, &phoneNumbers); err != nil {
			return nil, fmt.Errorf("parse phoneNumber list: %w", err)
		}
		nonempty := phoneNumbers[:0]
		for _, number := range phoneNumbers {
			if strings.TrimSpace(number) != "" {
				nonempty = append(nonempty, number)
			}
		}
		return nonempty, nil
	}

	var phoneNumber string
	if err := json.Unmarshal(raw, &phoneNumber); err != nil {
		return nil, fmt.Errorf("parse phoneNumber: %w", err)
	}
	if strings.TrimSpace(phoneNumber) == "" {
		return nil, nil
	}
	return []string{phoneNumber}, nil
}

func (s *Session) authSms(step authStep) error {
	log.Println("Perform GET /passport/v1/auth/sms")
	u := s.baseURL + "/passport/v1/auth/sms"
	params := WithSharedParams(url.Values{
		"action": {"sendsms"},
	})
	switch step.SMSMode {
	case smsWithAuthID:
		if step.AuthID == "" {
			return fmt.Errorf("SMS authentication requires authId")
		}
		params.Set("isPrevEffect", "0")
		params.Set("taskId", "")
		params.Set("authId", step.AuthID)
	case smsWithoutAuthID:
		// The stateful SMS flow does not use authId.
	default:
		return fmt.Errorf("unknown SMS authentication mode")
	}
	req, _ := http.NewRequest("GET", u+"?"+params.Encode(), nil)
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("x-csrf-token", s.csrfToken)
	req.Header.Set("x-sdp-traceid", s.randSdpId())

	resp, err := s.request(req)
	if err != nil {
		return err
	}
	defer func(Body io.ReadCloser) {
		_ = Body.Close()
	}(resp.Body)
	body, err := readOKResponse(resp)
	if err != nil {
		return err
	}
	log.DebugPrintf("Received send sms: %d bytes", len(body))

	var re struct {
		Code    *int   `json:"code"`
		Message string `json:"message"`
		Data    struct {
			Tips string `json:"tips"`
		}
	}
	err = json.Unmarshal(body, &re)
	if err != nil {
		return err
	}

	if re.Code == nil {
		return fmt.Errorf("authSms response missing code")
	}
	if *re.Code != 0 && *re.Code != 75500401 {
		log.Printf("authSms failed with code %d: %s", *re.Code, re.Message)
		return fmt.Errorf("authSms failed with code %d: %s", *re.Code, re.Message)
	}

	log.Printf("%s: %s", re.Message, re.Data.Tips)

	return nil
}

func (s *Session) smsCheckCode(step authStep) (authStep, error) {
	log.Println("Perform POST /passport/v1/auth/sms")

	challenge := authchallenge.CodeChallenge{
		Kind:                 authchallenge.CodeSMS,
		Message:              "Please enter the SMS verification code:",
		CanSkipSecondaryAuth: true,
	}
	response, err := s.challengeHandler.HandleCodeChallenge(challenge)
	if err != nil {
		return authStep{}, fmt.Errorf("complete secondary SMS challenge: %w", err)
	}
	return s.secondarySMSCheckCodeImpl(step, response.Code, response.SkipSecondaryAuth)
}

func (s *Session) secondarySMSCheckCodeImpl(step authStep, code string, skipSecondaryAuth bool) (authStep, error) {
	u := s.baseURL + "/passport/v1/auth/sms"
	params := WithSharedParams(url.Values{
		"action": {"checkcode"},
	})

	skipSecondaryAuthStr := "0"
	if skipSecondaryAuth {
		skipSecondaryAuthStr = "1"
	}

	var req *http.Request
	switch step.SMSMode {
	case smsWithoutAuthID:
		form := url.Values{
			"code":              {code},
			"skipSecondaryAuth": {skipSecondaryAuthStr},
		}
		req, _ = http.NewRequest("POST", u+"?"+params.Encode(), strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	case smsWithAuthID:
		if step.AuthID == "" {
			return authStep{}, fmt.Errorf("SMS authentication requires authId")
		}
		payload := map[string]any{
			"isPrevEffect":      false,
			"code":              code,
			"skipSecondaryAuth": skipSecondaryAuthStr,
			"taskId":            "",
			"authId":            step.AuthID,
		}
		bdy, _ := json.Marshal(payload)
		req, _ = http.NewRequest("POST", u+"?"+params.Encode(), bytes.NewReader(bdy))
		req.Header.Set("Content-Type", "application/json;charset=utf-8")
	default:
		return authStep{}, fmt.Errorf("unknown SMS authentication mode")
	}
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("x-csrf-token", s.csrfToken)
	req.Header.Set("x-sdp-traceid", s.randSdpId())

	resp, err := s.request(req)
	if err != nil {
		return authStep{}, err
	}
	defer func(Body io.ReadCloser) {
		_ = Body.Close()
	}(resp.Body)
	body, err := readOKResponse(resp)
	if err != nil {
		return authStep{}, err
	}
	log.DebugPrintf("Received sms check: %d bytes", len(body))

	var re struct {
		Code    *int         `json:"code"`
		Message string       `json:"message"`
		Data    authStepData `json:"data"`
	}
	err = json.Unmarshal(body, &re)
	if err != nil {
		return authStep{}, err
	}

	if re.Code == nil {
		return authStep{}, fmt.Errorf("secondarySMSCheckCodeImpl response missing code")
	}
	if *re.Code != 0 {
		log.Printf("smsCheckCode failed with code %d", *re.Code)
		return authStep{}, fmt.Errorf("smsCheckCode failed with code %d: %s", *re.Code, re.Message)
	}

	return authStepFromData(re.Data), nil
}

func (s *Session) onlineInfo() (string, error) {
	log.Println("Perform GET /passport/v1/user/onlineInfo")

	u := s.baseURL + "/passport/v1/user/onlineInfo"
	req, _ := http.NewRequest("GET", u+"?"+WithSharedParams(nil).Encode(), nil)
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("x-csrf-token", s.csrfToken)
	req.Header.Set("x-sdp-traceid", s.randSdpId())

	resp, err := s.request(req)
	if err != nil {
		return "", err
	}
	defer func(Body io.ReadCloser) {
		_ = Body.Close()
	}(resp.Body)
	if resp.StatusCode == http.StatusUnauthorized {
		return "", ErrSessionInvalid
	}
	body, err := readOKResponse(resp)
	if err != nil {
		return "", err
	}
	log.DebugPrintf("Received online info: %d bytes", len(body))

	var re struct {
		Code *int `json:"code"`
		Data struct {
			Username string `json:"username"`
		}
	}

	err = json.Unmarshal(body, &re)
	if err != nil {
		return "", err
	}

	if re.Code == nil {
		return "", fmt.Errorf("onlineInfo response missing code")
	}
	if *re.Code == codeSessionTimeout || *re.Code == codeSessionInvalid {
		return "", ErrSessionInvalid
	}
	if *re.Code != 0 {
		log.Printf("onlineInfo failed with code %d", *re.Code)
		return "", fmt.Errorf("onlineInfo failed with code %d", *re.Code)
	}

	return re.Data.Username, nil
}

func (s *Session) ClientResource() ([]byte, error) {
	var body []byte
	_, err := s.update(s.ctx, func(next *Session) error {
		var err error
		body, err = next.clientResource()
		return err
	})
	if err != nil {
		return nil, err
	}
	return body, nil
}

func (s *Session) clientResource() ([]byte, error) {
	log.Println("Perform POST /controller/v1/user/clientResource")

	u := s.baseURL + "/controller/v1/user/clientResource"
	payload := map[string]interface{}{
		"resourceType": map[string]interface{}{
			"sdpPolicy":       struct{}{},
			"appList":         struct{}{},
			"favoriteAppList": struct{}{},
			"featureCenter":   struct{}{},
			"uemSpace": map[string]interface{}{
				"params": map[string]string{"action": "login"},
			},
		},
	}
	bdy, _ := json.Marshal(payload)
	req, _ := http.NewRequest("POST", u+"?"+WithSharedParams(nil).Encode(), bytes.NewReader(bdy))
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("Content-Type", "application/json;charset=utf-8")
	req.Header.Set("x-csrf-token", s.csrfToken)
	req.Header.Set("x-sdp-traceid", s.randSdpId())

	resp, err := s.request(req)
	if err != nil {
		return nil, err
	}
	defer func(Body io.ReadCloser) {
		_ = Body.Close()
	}(resp.Body)
	if resp.StatusCode == http.StatusUnauthorized {
		return nil, ErrSessionInvalid
	}
	body, err := readOKResponse(resp)
	if err != nil {
		return nil, err
	}
	log.DebugPrintf("Received client resource: %d bytes", len(body))
	var status struct {
		Code *int `json:"code"`
	}
	if json.Unmarshal(body, &status) != nil || status.Code == nil {
		return nil, errors.New("invalid aTrust resource response")
	}
	switch *status.Code {
	case 0:
		return body, nil
	case codeServerMITM:
		s.notify(MITMDetected)
		return nil, ErrMITMDetected
	case codeSessionTimeout, codeSessionInvalid:
		return nil, ErrSessionInvalid
	case codePermissionDenied:
		return nil, ErrSessionRecheck
	default:
		return nil, fmt.Errorf("clientResource failed with code %d", *status.Code)
	}
}

func (s *Session) checkCode() ([]byte, error) {
	log.Println("Perform GET /passport/v1/public/checkCode")

	u := s.baseURL + "/passport/v1/public/checkCode"
	params := WithSharedParams(url.Values{
		"rnd": {strconv.FormatInt(time.Now().UnixMilli(), 10)},
	})
	req, _ := http.NewRequest("GET", u+"?"+params.Encode(), nil)
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("Accept", "image/webp,image/apng,image/*,*/*;q=0.8")

	resp, err := s.request(req)
	if err != nil {
		return nil, err
	}
	defer func(Body io.ReadCloser) {
		_ = Body.Close()
	}(resp.Body)
	body, err := readOKResponse(resp)
	if err != nil {
		return nil, err
	}
	contentType := http.DetectContentType(body)
	if !strings.HasPrefix(contentType, "image/") {
		return nil, fmt.Errorf("invalid captcha image: detected %s", contentType)
	}
	switch contentType {
	case "image/png", "image/jpeg", "image/gif":
		if _, _, err := decodeImageSize(body); err != nil {
			return nil, fmt.Errorf("invalid captcha image: %w", err)
		}
	}
	log.DebugPrintf("Received check code image: %d bytes", len(body))

	return body, nil
}

// CAS and OAuth return to the configured HTTPS controller. Validate the
// origin before attaching any of the session's authentication headers.
func (s *Session) portalCallback(callback string, validate func(*url.URL) error) error {
	req, err := http.NewRequest(http.MethodGet, callback, nil)
	if err != nil || req.URL.Scheme != "https" || req.URL.User != nil || !sameControllerHost(req.URL.Host, s.baseHost) {
		return errors.New("invalid aTrust controller callback URL")
	}
	if err := validate(req.URL); err != nil {
		return err
	}
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("x-csrf-token", s.csrfToken)
	req.Header.Set("x-sdp-traceid", s.randSdpId())
	resp, err := s.request(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		return fmt.Errorf("invalid callback status code: %d", resp.StatusCode)
	}
	ticket, err := parsePortalTicketFromRedirect(resp.Header.Get("Location"), s.baseHost)
	if err != nil {
		return err
	}
	s.ticket, s.loginEnv = ticket.Ticket, ticket.Env
	return nil
}

func parsePortalTicketFromRedirect(redirectLocation, baseHost string) (loginTicket, error) {
	redirectURL, err := url.Parse(redirectLocation)
	if err != nil {
		return loginTicket{}, errors.New("invalid portal redirect URL")
	}
	log.DebugPrintf("Received redirect to host %s", redirectURL.Hostname())
	if redirectURL.Scheme != "https" {
		return loginTicket{}, fmt.Errorf("invalid redirect url: scheme not https")
	}
	if redirectURL.User != nil || !sameControllerHost(redirectURL.Host, baseHost) {
		return loginTicket{}, fmt.Errorf("invalid redirect url: host not match")
	}
	if redirectURL.Path != "/portal/shortcut.html" {
		return loginTicket{}, fmt.Errorf("invalid redirect url: path not match")
	}
	queries := redirectURL.Query()
	if queries.Get("data") == "" {
		return loginTicket{}, fmt.Errorf("invalid redirect url: data not found")
	}

	var tk loginTicket
	if err := json.Unmarshal([]byte(queries.Get("data")), &tk); err != nil {
		return loginTicket{}, errors.New("invalid portal login data")
	}

	if tk.Ticket == "" {
		return loginTicket{}, fmt.Errorf("invalid portal data: ticket not found")
	}
	return tk, nil
}
