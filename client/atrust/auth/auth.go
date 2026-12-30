package auth

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	mathrand "math/rand"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/mythologyli/zju-connect/client"
	"github.com/mythologyli/zju-connect/client/authchallenge"
	"github.com/mythologyli/zju-connect/log"
)

const (
	UserAgent    = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) aTrustTray/2.4.10.50 Chrome/83.0.4103.94 Electron/9.0.2 Safari/537.36 aTrustTray-Linux-Plat-Ubuntu-x64 SPCClientType"
	maxAttempts  = 5
	maxAuthSteps = 8
)

var sharedParams = url.Values{
	"clientType": {"SDPClient"},
	"platform":   {"Linux"},
	"lang":       {"en-US"},
}

func WithSharedParams(extra url.Values) url.Values {
	combined := make(url.Values, len(sharedParams)+len(extra))
	for k, v := range sharedParams {
		combined[k] = append([]string(nil), v...)
	}

	for k, v := range extra {
		for _, val := range v {
			// notice: not Add()
			combined.Set(k, val)
		}
	}

	return combined
}

type Cookie struct {
	Host     string        `json:"host"`
	Scheme   string        `json:"scheme"`
	Name     string        `json:"name"`
	Value    string        `json:"value"`
	Path     string        `json:"path,omitempty"`
	Domain   string        `json:"domain,omitempty"`
	Expires  int64         `json:"expires,omitempty"`
	Secure   bool          `json:"secure,omitempty"`
	HTTPOnly bool          `json:"http_only,omitempty"`
	SameSite http.SameSite `json:"same_site,omitempty"`
	Quoted   bool          `json:"quoted,omitempty"`
}

type ClientAuthData struct {
	Cookies           []Cookie        `json:"cookies"`
	DeviceID          string          `json:"device_id"`
	MACAddresses      []string        `json:"mac_addresses,omitempty"`
	ServerVersionHost string          `json:"server_version_host,omitempty"`
	ServerVersionInfo json.RawMessage `json:"server_version_info,omitempty"`
}

// BelongsToController uses the same host and scheme rules as cookie restore.
func (c Cookie) BelongsToController(host string) bool {
	return c.Scheme == "https" && sameControllerHost(c.Host, host)
}

type ServerVersionInfo struct {
	Code int `json:"code"`
	Data struct {
		Capacities struct {
			ReportEnv struct {
				Version string `json:"version"`
			} `json:"reportEnv"`
			ClientResource struct {
				TunV6 struct {
					Version string `json:"version"`
				} `json:"tunv6"`
				Version string `json:"version"`
			} `json:"clientResource"`
			SpaSupportIPv6 struct {
				Version string `json:"version"`
			} `json:"spaSupportIPv6"`
			Tun0RTT struct {
				Version string `json:"version"`
			} `json:"tun0rtt"`
			ZeroRTT struct {
				Version string `json:"version"`
			} `json:"zeroRTT"`
		} `json:"capacities"`
		Options struct {
			Tun0RTT struct {
				Enable bool `json:"enable"`
			} `json:"tun0rtt"`
		} `json:"options"`
	} `json:"data"`
}

func ParseServerVersionInfo(data []byte) (ServerVersionInfo, error) {
	var info ServerVersionInfo
	if err := json.Unmarshal(data, &info); err != nil {
		return info, fmt.Errorf("failed to parse aTrust server manifest: %w", err)
	}
	if info.Code != 0 {
		return info, fmt.Errorf("aTrust server manifest failed with code %d", info.Code)
	}
	return info, nil
}

func (i ServerVersionInfo) TCPTunnelZeroRTT() bool {
	return (i.Data.Capacities.Tun0RTT.Version != "" || i.Data.Capacities.ZeroRTT.Version != "") && i.Data.Options.Tun0RTT.Enable
}

type Session struct {
	// OnSecurityEvent runs synchronously. Handlers must not re-enter the session.
	OnSecurityEvent func(SecurityEvent)
	verifiedConfig  bool
	antiMITMActive  bool
	recheckPending  bool
	lastReport      []byte
	lastReportSID   string

	ctx          context.Context
	client       *http.Client
	deviceID     string
	macAddresses []string
	envOverrides map[string]string
	signKey      []byte
	username     string
	totpSecret   string

	baseHost string
	baseURL  string

	rid            string
	env            string
	csrfToken      string
	pubKey         string
	pubKeyExp      string
	antiReplayRand string
	ticket         string
	loginEnv       loginEnvironment
	nextStep       authStep

	response         map[string]json.RawMessage
	challengeHandler authchallenge.Handler
}

// SecurityRecheckPending requests one non-interactive check after login if
// the password flow encountered a local anti-MITM diagnostic.
func (s *Session) SecurityRecheckPending() bool { return s.recheckPending }

func NewSession(server string, tlsKeyLogWriter io.Writer, dialContext ...client.DialContextFunc) *Session {
	return NewSessionContext(context.Background(), server, tlsKeyLogWriter, dialContext...)
}

func NewSessionContext(ctx context.Context, server string, tlsKeyLogWriter io.Writer, dialContext ...client.DialContextFunc) *Session {
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true,
			KeyLogWriter:       tlsKeyLogWriter,
		},
	}
	if len(dialContext) > 0 && dialContext[0] != nil {
		tr.DialContext = dialContext[0]
	}
	jar := newSessionCookieJar(server)
	// Authentication metadata and device reports belong to the controller.
	// Never replay their headers or bodies to a redirect target, including on 307.
	httpClient := &http.Client{Transport: tr, Jar: jar, Timeout: 20 * time.Second, CheckRedirect: stopRedirect}

	return &Session{
		ctx:      ctx,
		client:   httpClient,
		baseHost: server,
		baseURL:  "https://" + server,
		rid:      base64.StdEncoding.EncodeToString([]byte(server)),
		response: make(map[string]json.RawMessage),
	}
}

// WithContext hands authentication state to a new request lifetime. Stop
// using the previous session after handoff. Refresh commits a new cookie jar.
func (s Session) WithContext(ctx context.Context) *Session {
	s.ctx = ctx
	return &s
}

func (s *Session) request(req *http.Request) (*http.Response, error) {
	return s.send(s.client, req)
}

func stopRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

func (s *Session) send(client *http.Client, req *http.Request) (*http.Response, error) {
	if err := s.ctx.Err(); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(req.Context())
	stop := context.AfterFunc(s.ctx, cancel)

	resp, err := client.Do(req.WithContext(ctx))
	if err != nil {
		stop()
		cancel()
		// Keep credentials and event cursors in the URL out of diagnostics.
		if requestErr, ok := err.(*url.Error); ok {
			return nil, requestErr.Err
		}
		return nil, err
	}

	resp.Body = &releaseOnClose{ReadCloser: resp.Body, release: func() { stop(); cancel() }}
	return resp, nil
}

type releaseOnClose struct {
	io.ReadCloser
	release func()
}

func (b *releaseOnClose) Close() error {
	err := b.ReadCloser.Close()
	b.release()
	return err
}

type AuthInfo struct {
	LoginDomain string `json:"loginDomain"`
	AuthID      string `json:"authId"`
	AuthType    string `json:"authType"`
	AuthName    string `json:"authName"`
	SubType     string `json:"subType"`
	LoginURL    string `json:"loginUrl"`
}

type LoginOptions struct {
	DeviceID         string
	MACAddresses     []string
	EnvOverrides     map[string]string
	Cookies          []Cookie
	TOTPSecret       string
	ChallengeHandler authchallenge.Handler
}

func (s *Session) SetEnvOverrides(overrides map[string]string) {
	s.envOverrides = maps.Clone(overrides)
}

type LoginResult struct {
	Username string
	SID      string
	Cookies  []Cookie
}

type LoginMethod interface {
	AuthType() string
	LoginDomain() string
	login(*Session, AuthInfo) error
}

func (s *Session) randSdpId(n ...int) string {
	length := 8
	if len(n) > 0 {
		length = n[0]
	}
	hexes := make([]byte, length)
	for i := 0; i < length; i++ {
		hexes[i] = "0123456789abcdef"[mathrand.Intn(16)]
	}
	return string(hexes)
}

func (s *Session) withGraphCheckCode(process func(string) (int, error), graphCodeFile string) error {
	graphCheckCodeEnable, err := process("")
	if err != nil {
		return err
	}

	for attempt := 1; graphCheckCodeEnable == 1 && attempt <= maxAttempts; attempt++ {
		if attempt > 1 {
			log.Printf("Captcha attempt %d/%d", attempt, maxAttempts)
		}

		imgData, err := s.checkCode()
		if err != nil {
			return err
		}

		_, _, err = s.authConfig(false, true)
		if err != nil {
			return err
		}

		captchaResponse, err := s.challengeHandler.HandleClickCaptcha(authchallenge.ClickCaptchaChallenge{
			Image:      imgData,
			OutputPath: graphCodeFile,
			Message:    "Please enter the graph check code JSON:",
		})
		if err != nil {
			return fmt.Errorf("complete aTrust captcha challenge: %w", err)
		}
		graphCheckCode, err := graphCheckCodeFromResponse(captchaResponse, imgData)
		if err != nil {
			return fmt.Errorf("encode aTrust captcha response: %w", err)
		}

		log.DebugPrintf("graphCheckCode submitted")

		graphCheckCodeEnable, err = process(graphCheckCode)
		if err != nil {
			return err
		}

		if graphCheckCodeEnable == 0 {
			return nil
		}

		log.Printf("Captcha verification failed (attempt %d/%d), retrying with new captcha...", attempt, maxAttempts)
	}

	if graphCheckCodeEnable != 0 {
		return fmt.Errorf("captcha verification failed after %d attempts", maxAttempts)
	}
	return nil
}

func (s *Session) GetAuthInfoList() ([]AuthInfo, error) {
	_, list, err := s.authConfig(false, true)
	return list, err
}

// UnsupportedAuthStepError identifies a required gateway step the client cannot complete.
type UnsupportedAuthStepError struct {
	Service string
	Reason  string
}

func (e *UnsupportedAuthStepError) Error() string {
	return fmt.Sprintf("unsupported next authentication service %q: %s", e.Service, e.Reason)
}

func (s *Session) continueAuth(step authStep) error {
	for attempt := 0; step.Service != ""; attempt++ {
		if attempt == maxAuthSteps {
			return fmt.Errorf("authentication chain exceeded %d steps", maxAuthSteps)
		}
		log.DebugPrintf("Continue authentication: service=%s smsMode=%d", step.Service, step.SMSMode)

		var err error
		switch step.Service {
		case "auth/authCheck":
			step, err = s.authCheck()
		case "auth/sms":
			step, err = s.completeSMS(step)
		case "auth/customSms":
			step, err = s.completeCustomSMS()
		case "auth/totp":
			step, err = s.completeTOTP()
		case "auth/radius":
			step, err = s.completeRadius("auth/token")
		case "auth/challenge":
			step, err = s.completeRadius("auth/challenge")
		case "auth/accessCheck":
			step, err = s.accessCheck()
		case "auth/preEnhancedAuth", "auth/enhancedConfirm", "auth/enhancedDone":
			step, err = s.completeEnhancedAuth(step)
		case "auth/bindAuthDevice":
			step, err = s.bindAuthDevice()
		case "auth/token":
			return fmt.Errorf("token authentication type is missing")
		default:
			reason := "the client has no handler for this gateway step"
			switch step.Service {
			case "auth/modifyPwd":
				reason = "the gateway requires a password change, which this client cannot complete"
			case "auth/sangforId":
				reason = "the gateway requires Sangfor ID authentication, which this client cannot complete"
			}
			return &UnsupportedAuthStepError{Service: step.Service, Reason: reason}
		}
		if err != nil {
			return err
		}
	}

	return nil
}

func (s *Session) completeSMS(step authStep) (authStep, error) {
	switch step.SMSMode {
	case smsWithAuthID:
		// HITSZ-style gateways refresh the ticket-bearing auth config before
		// querying the phone number and sending the SMS.
		if _, _, err := s.authConfig(true, true); err != nil {
			return authStep{}, err
		}
	case smsWithoutAuthID:
		// SARI-style gateways refresh auth config after sending the SMS.
	default:
		return authStep{}, fmt.Errorf("unknown SMS authentication mode")
	}

	phoneNumbers, err := s.phoneNumber(step.AuthID)
	if err != nil {
		log.Printf("Warning: failed to get phone number: %v", err)
	} else if len(phoneNumbers) > 0 {
		log.Printf("Phone number: %s", strings.Join(phoneNumbers, ", "))
	}

	if err := s.authSms(step); err != nil {
		return authStep{}, err
	}

	if step.SMSMode == smsWithoutAuthID {
		if _, _, err := s.authConfig(true, true); err != nil {
			return authStep{}, err
		}
	}

	return s.smsCheckCode(step)
}

func (s *Session) Login(method LoginMethod, opts LoginOptions) (LoginResult, error) {
	s.restoreCookies(opts.Cookies)

	s.deviceID = opts.DeviceID
	s.macAddresses = opts.MACAddresses
	if opts.EnvOverrides != nil {
		s.envOverrides = maps.Clone(opts.EnvOverrides)
	}
	s.totpSecret = opts.TOTPSecret
	s.challengeHandler = opts.ChallengeHandler
	if s.challengeHandler == nil {
		s.challengeHandler = authchallenge.NewCLIHandler(authchallenge.CLIOptions{})
	}
	s.env = base64.StdEncoding.EncodeToString([]byte(`{"deviceId":"` + opts.DeviceID + `"}`))

	isLogin, authInfoList, err := s.authConfig(false, true)
	if err != nil {
		return LoginResult{}, err
	}
	if isLogin == 1 {
		log.Println("Already logged in")
		username, err := s.onlineInfo()
		if err != nil {
			return LoginResult{}, err
		}
		sid, cookies := sessionCookies(s)
		return LoginResult{
			Username: username,
			SID:      sid,
			Cookies:  cookies,
		}, nil
	}

	if method == nil {
		return LoginResult{}, fmt.Errorf("login method is nil, but user is not logged in")
	}
	var foundAuthInfo *AuthInfo
	for _, authInfo := range authInfoList {
		if authInfo.AuthType == method.AuthType() && authInfo.LoginDomain == method.LoginDomain() {
			foundAuthInfo = &authInfo
			break
		}
	}
	if foundAuthInfo == nil {
		log.Printf("Gateway advertised %d authentication methods", len(authInfoList))
		return LoginResult{}, fmt.Errorf("auth type/login domain combination not found: auth type: %s, login domain: %s", method.AuthType(), method.LoginDomain())
	}

	log.Printf("Starting login with auth type: %s, login domain: %s", method.AuthType(), method.LoginDomain())
	s.nextStep = authStep{}
	s.ticket, s.loginEnv = "", loginEnvironment{}
	err = method.login(s, *foundAuthInfo)
	if err != nil {
		return LoginResult{}, err
	}

	err = s.reportEnv()
	s.ticket, s.loginEnv = "", loginEnvironment{}
	if err != nil {
		return LoginResult{}, err
	}

	step := s.nextStep
	if step.Service == "" {
		step.Service = "auth/authCheck"
	}
	err = s.continueAuth(step)
	if err != nil {
		return LoginResult{}, err
	}

	username, err := s.onlineInfo()
	if err != nil {
		return LoginResult{}, err
	}

	sid, cookies := sessionCookies(s)
	return LoginResult{
		Username: username,
		SID:      sid,
		Cookies:  cookies,
	}, nil
}

func sessionCookies(s *Session) (string, []Cookie) {
	jar := s.client.Jar.(*sessionCookieJar)
	return jar.snapshot()
}
