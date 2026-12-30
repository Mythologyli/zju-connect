package easyconnect

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	"github.com/mythologyli/zju-connect/client/authchallenge"
	"github.com/mythologyli/zju-connect/log"
	"github.com/pquerna/otp/totp"
	utls "github.com/refraction-networking/utls"
)

var errSMSRequired = errors.New("SMS code required")
var errTOTPRequired = errors.New("TOTP required")
var errCertRequired = errors.New("cert required")
var errNotFound = errors.New("not found")

func (c *Client) requestTwfID(graphCodeFile string) (err error) {
	// login_auth issues a provisional ID. Never reuse it as an authenticated
	// session after a failed, canceled, or pending login.
	defer func() {
		if err != nil {
			c.twfID = ""
		}
	}()
	err = c.loginAuthAndPsw(graphCodeFile)
	hidRegistrationAttempted := false
	for step := 0; err != nil && step < 8; step++ {
		switch {
		case errors.Is(err, errSMSRequired):
			err = c.loginSMS()
		case errors.Is(err, errTOTPRequired):
			err = c.loginTOTP()
		case errors.Is(err, errCertRequired):
			err = c.loginCert()
		case errors.Is(err, errHIDRequired):
			err = c.loginHID(&hidRegistrationAttempted)
		default:
			return err
		}
	}
	if errors.Is(err, errSMSRequired) || errors.Is(err, errTOTPRequired) || errors.Is(err, errCertRequired) || errors.Is(err, errHIDRequired) {
		return fmt.Errorf("too many authentication steps: %w", err)
	}
	return err
}

func (c *Client) loginAuthAndPsw(graphCodeFile string) error {
	auth, err := c.requestAuth(c.lifecycleCtx, "/por/login_auth.csp?apiversion=1", nil)
	if err != nil {
		return err
	}
	if auth.ErrorCode != "" && auth.ErrorCode != "1" {
		return auth.failure("authentication initialization")
	}
	if auth.TwfID == "" || auth.RSAKey == "" {
		return errors.New("authentication initialization is missing TWFID or RSA key")
	}
	c.twfID = auth.TwfID
	if auth.VPNVersion != "" {
		log.Printf("VPN server version: %s", auth.VPNVersion)
	}
	exponent := 65537
	if auth.RSAExponent != "" {
		exponent, err = strconv.Atoi(auth.RSAExponent)
		if err != nil || exponent < 3 || exponent%2 == 0 {
			return errors.New("invalid authentication RSA exponent")
		}
	}
	modulus, ok := new(big.Int).SetString(auth.RSAKey, 16)
	if !ok || modulus.Sign() <= 0 {
		return errors.New("invalid authentication RSA modulus")
	}
	password := c.password
	if auth.CSRFRandCode != "" {
		password += "_" + auth.CSRFRandCode
	}
	encryptedPassword, err := rsa.EncryptPKCS1v15(rand.Reader, &rsa.PublicKey{N: modulus, E: exponent}, []byte(password))
	if err != nil {
		return err
	}
	randCode := ""
	if auth.RandomImage == "1" {
		req, err := http.NewRequestWithContext(c.lifecycleCtx, http.MethodGet, "https://"+c.server+"/por/rand_code.csp?apiversion=1", nil)
		if err != nil {
			return err
		}
		req.Header.Set("Cookie", "TWFID="+c.twfID)
		req.Header.Set("User-Agent", "EasyConnect_windows")
		resp, err := c.httpClient.Do(req)
		if err != nil {
			return err
		}
		captchaImage, readErr := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if readErr != nil {
			return readErr
		}
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("captcha request: HTTP %d", resp.StatusCode)
		}
		challenge := authchallenge.TextCaptchaChallenge{
			Image: captchaImage, OutputPath: graphCodeFile, Message: "Please enter rand code:",
		}
		captchaResponse, err := c.challengeHandler.HandleTextCaptcha(challenge)
		if err != nil {
			return fmt.Errorf("complete EasyConnect captcha challenge: %w", err)
		}
		if err := challenge.Validate(captchaResponse); err != nil {
			return fmt.Errorf("invalid EasyConnect captcha response: %w", err)
		}
		randCode = captchaResponse.Code
	}
	form := url.Values{
		"svpn_rand_code":    {randCode},
		"mitm":              {""}, // Retain the legacy field alongside the portal's name.
		"mitm_result":       {""},
		"svpn_req_randcode": {auth.CSRFRandCode},
		"svpn_name":         {c.username},
		"svpn_password":     {hex.EncodeToString(encryptedPassword)},
	}
	reply, err := c.requestAuth(c.lifecycleCtx, "/por/login_psw.csp?anti_replay=1&encrypt=1&type=cs&apiversion=1", form)
	if err != nil {
		return err
	}
	return c.handleAuthResponse(reply)
}

func (c *Client) loginSMS() error {
	addr := "https://" + c.server + "/por/login_sms.csp?apiversion=1"
	log.Printf("SMS request: %s", addr)
	req, err := http.NewRequestWithContext(c.lifecycleCtx, http.MethodPost, addr, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Cookie", "TWFID="+c.twfID)
	req.Header.Set("User-Agent", "EasyConnect_windows")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}

	var buf bytes.Buffer
	buf.Reset()
	_, err = io.Copy(&buf, resp.Body)
	if err != nil {
		return err
	}
	defer func(Body io.ReadCloser) {
		_ = Body.Close()
	}(resp.Body)

	log.DebugPrintf("SMS request response: %s", buf.String())

	if !strings.Contains(buf.String(), "验证码已发送到您的手机") && !strings.Contains(buf.String(), "请输入验证码：") && !strings.Contains(buf.String(), "<USER_PHONE>") {
		return errors.New("unexpected SMS response: " + buf.String())
	}

	log.Printf("SMS code is sent or still valid")

	codeResponse, err := c.challengeHandler.HandleCodeChallenge(authchallenge.CodeChallenge{
		Kind:    authchallenge.CodeSMS,
		Message: "Please enter your SMS code:",
	})
	if err != nil {
		return fmt.Errorf("complete EasyConnect SMS challenge: %w", err)
	}
	addr = "https://" + c.server + "/por/login_sms1.csp?apiversion=1"
	log.Printf("SMS Request: %s", addr)
	form := url.Values{
		"svpn_inputsms": {codeResponse.Code},
	}

	req, err = http.NewRequestWithContext(c.lifecycleCtx, http.MethodPost, addr, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Cookie", "TWFID="+c.twfID)
	req.Header.Set("User-Agent", "EasyConnect_windows")

	resp, err = c.httpClient.Do(req)
	if err != nil {
		return err
	}

	buf.Reset()
	_, err = io.Copy(&buf, resp.Body)
	if err != nil {
		return err
	}
	defer func(Body io.ReadCloser) {
		_ = Body.Close()
	}(resp.Body)

	if reply, ok := parseAuthStep(buf.Bytes()); ok {
		return c.handleAuthResponse(reply)
	}

	if !strings.Contains(buf.String(), "Auth sms suc") && !strings.Contains(buf.String(), "欢迎访问") {
		debug.PrintStack()
		return errors.New("SMS code verification failed: " + buf.String())
	}

	twfIDMatch := regexp.MustCompile(`<TwfID>(.*)</TwfID>`).FindSubmatch(buf.Bytes())
	if twfIDMatch != nil {
		c.twfID = string(twfIDMatch[1])
		log.Printf("Update TWFID: %s", c.twfID)
	}
	log.Print("SMS code verification success")

	return nil
}

func (c *Client) loginTOTP() error {
	var totpCode string
	var err error
	if c.totpSecret == "" {
		challenge := authchallenge.CodeChallenge{
			Kind:    authchallenge.CodeTOTP,
			Message: "Please enter your TOTP code:",
		}
		var response authchallenge.CodeResponse
		response, err = c.challengeHandler.HandleCodeChallenge(challenge)
		totpCode = response.Code
	} else {
		totpCode, err = totp.GenerateCode(c.totpSecret, time.Now())
		log.Println("Generated TOTP code")
	}
	if err != nil {
		return err
	}

	addr := "https://" + c.server + "/por/login_token.csp"
	log.Printf("TOTP Request: %s", addr)
	form := url.Values{
		"svpn_inputtoken": {totpCode},
	}
	req, err := http.NewRequestWithContext(c.lifecycleCtx, http.MethodPost, addr, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Cookie", "TWFID="+c.twfID)
	req.Header.Set("User-Agent", "EasyConnect_windows")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}

	var buf bytes.Buffer
	buf.Reset()
	_, err = io.Copy(&buf, resp.Body)
	if err != nil {
		return err
	}
	defer func(Body io.ReadCloser) {
		_ = Body.Close()
	}(resp.Body)

	if reply, ok := parseAuthStep(buf.Bytes()); ok {
		return c.handleAuthResponse(reply)
	}

	if !strings.Contains(buf.String(), "Totp auth succ") {
		debug.PrintStack()
		return errors.New("TOTP verification failed: " + buf.String())
	}

	c.twfID = string(regexp.MustCompile(`<TwfID>(.*)</TwfID>`).FindSubmatch(buf.Bytes())[1])
	log.Print("TOTP verification success")

	return nil
}

func (c *Client) loginCert() error {
	addr := "https://" + c.server + "/com/server.crt"
	log.Printf("Get server cert: %s", addr)
	req, err := http.NewRequestWithContext(c.lifecycleCtx, http.MethodPost, addr, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Cookie", "TWFID="+c.twfID)
	req.Header.Set("User-Agent", "EasyConnect_windows")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}

	var buf bytes.Buffer
	buf.Reset()
	_, err = io.Copy(&buf, resp.Body)
	if err != nil {
		return err
	}
	defer func(Body io.ReadCloser) {
		_ = Body.Close()
	}(resp.Body)

	caCertPool := x509.NewCertPool()
	ok := caCertPool.AppendCertsFromPEM(buf.Bytes())
	if !ok {
		return errors.New("failed to parse server certificate")
	}

	c.setHTTPTransport(&tls.Config{
		InsecureSkipVerify: true,
		Renegotiation:      tls.RenegotiateOnceAsClient,
		Certificates:       []tls.Certificate{c.tlsCert},
		RootCAs:            caCertPool,
	})

	addr = "https://" + c.server + "/por/login_cert.csp?anti_replay=1&encrypt=1&type=cs"
	log.Printf("Cert Request: %s", addr)
	req, err = http.NewRequestWithContext(c.lifecycleCtx, http.MethodPost, addr, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Cookie", "TWFID="+c.twfID)
	req.Header.Set("User-Agent", "EasyConnect_windows")

	resp, err = c.httpClient.Do(req)
	if err != nil {
		return err
	}

	buf.Reset()
	_, err = io.Copy(&buf, resp.Body)
	if err != nil {
		return err
	}
	defer func(Body io.ReadCloser) {
		_ = Body.Close()
	}(resp.Body)

	if reply, ok := parseAuthStep(buf.Bytes()); ok {
		// M7.6.8R2 can report a profile redirect as Result=0 after a
		// successful certificate login (#110). Never skip another factor.
		if reply.Result == "0" && reply.PwpErrorCode == "16" && !reply.hasNextAuth() &&
			(reply.ErrorCode == "" || reply.ErrorCode == "1") && certSuccessMessage(reply.Message) {
			reply.Result = "1"
			log.Print("Cert verification success (server returned pwpErrorCode=16, profile redirect ignored)")
		}
		return c.handleAuthResponse(reply)
	}

	response := buf.String()
	if !strings.Contains(response, "<Result>1</Result>") && !certSuccessMessage(response) {
		debug.PrintStack()
		return errors.New("Cert verification failed: " + response)
	}

	twfIDMatch := regexp.MustCompile(`<TwfID>(.*)</TwfID>`).FindSubmatch(buf.Bytes())
	if twfIDMatch != nil {
		c.twfID = string(twfIDMatch[1])
		log.Printf("Update TWFID: %s", c.twfID)
	}

	if strings.Contains(response, "<pwpErrorCode>16</pwpErrorCode>") {
		log.Print("Cert verification success (server returned pwpErrorCode=16, profile redirect ignored)")
	} else {
		log.Print("Cert verification success")
	}

	return nil
}

func certSuccessMessage(message string) bool {
	return strings.Contains(message, "Login successfully") || strings.Contains(message, "Auth cert suc")
}

func (c *Client) requestConfig() (string, error) {
	addr := "https://" + c.server + "/por/conf.csp"
	log.Printf("Request: %s", addr)

	req, err := http.NewRequestWithContext(c.lifecycleCtx, http.MethodGet, addr, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Cookie", "TWFID="+c.twfID)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", err
	}

	var buf bytes.Buffer
	_, err = io.Copy(&buf, resp.Body)
	if err != nil {
		return "", err
	}
	defer func(Body io.ReadCloser) {
		_ = Body.Close()
	}(resp.Body)

	return buf.String(), nil
}

// requestUpdateSession pings /por/update_session.csp to keep the server-side
// session alive. The official EasyConnect client calls this periodically;
// without it, sangfor servers with strict idle policies (e.g. HUST) close
// the session, which the tunnel layer surfaces as a "broken pipe" →
// "unexpected handshake reply" kick cascade.
func (c *Client) requestUpdateSession(ctx context.Context) error {
	u := url.URL{
		Scheme: "https",
		Host:   c.server,
		Path:   "/por/update_session.csp",
	}
	q := url.Values{}
	q.Set("twfid", c.twfID)
	q.Set("apiversion", "1")
	u.RawQuery = q.Encode()

	req, err := http.NewRequestWithContext(ctx, "GET", u.String(), nil)
	if err != nil {
		return err
	}
	req.Header.Set("Cookie", "TWFID="+c.twfID)
	req.Header.Set("User-Agent", "EasyConnect_Linux_Ubuntu")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer func(Body io.ReadCloser) {
		_ = Body.Close()
	}(resp.Body)

	if resp.StatusCode != http.StatusOK {
		if resp.StatusCode == http.StatusNotFound {
			return errNotFound
		}
		return fmt.Errorf("update_session: unexpected status %d", resp.StatusCode)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}

	// Successful body looks like:
	//   <Auth><Message>success</Message><ErrorCode>1</ErrorCode><TwfID>...</TwfID></Auth>
	var reply struct {
		Message   string `xml:"Message"`
		ErrorCode string `xml:"ErrorCode"`
	}
	if err := xml.Unmarshal(body, &reply); err != nil {
		return fmt.Errorf("update_session: parse reply: %w", err)
	}
	if reply.Message != "success" || reply.ErrorCode != "1" {
		return fmt.Errorf("update_session: unexpected reply message=%q error_code=%q", reply.Message, reply.ErrorCode)
	}
	return nil
}

func (c *Client) requestResources() (string, error) {
	addr := "https://" + c.server + "/por/rclist.csp"
	log.Printf("Request: %s", addr)

	req, err := http.NewRequestWithContext(c.lifecycleCtx, http.MethodGet, addr, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Cookie", "TWFID="+c.twfID)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", err
	}

	var buf bytes.Buffer
	_, err = io.Copy(&buf, resp.Body)
	if err != nil {
		return "", err
	}
	defer func(Body io.ReadCloser) {
		_ = Body.Close()
	}(resp.Body)

	return buf.String(), nil
}

func (c *Client) requestToken() error {
	ctx, cancel := c.rawRequestContext()
	defer cancel()
	dialConn, err := c.dialContext(ctx, "tcp", c.server)
	if err != nil {
		return err
	}
	defer func(dialConn net.Conn) {
		_ = dialConn.Close()
	}(dialConn)
	conn := utls.UClient(dialConn, &utls.Config{
		InsecureSkipVerify: true,
		KeyLogWriter:       c.tlsKeyLogWriter,
	}, utls.HelloGolang)
	defer func(conn *utls.UConn) {
		_ = conn.Close()
	}(conn)
	clearDeadline, err := armConnectionContext(ctx, conn)
	if err != nil {
		return err
	}
	defer clearDeadline()
	if err := conn.HandshakeContext(ctx); err != nil {
		return err
	}

	// When establish an HTTPS connection to server and send a valid request with TWFID to it
	// The **TLS ServerHello SessionId** is the first part of token
	log.Printf("ECAgent request: /por/conf.csp & /por/rclist.csp")
	_, err = io.WriteString(
		conn,
		"GET /por/conf.csp HTTP/1.1\r\nHost: "+c.server+
			"\r\nCookie: TWFID="+c.twfID+
			"\r\n\r\nGET /por/rclist.csp HTTP/1.1\r\nHost: "+c.server+
			"\r\nCookie: TWFID="+c.twfID+"\r\n\r\n",
	)
	if err != nil {
		return err
	}

	sessionID := hex.EncodeToString(conn.HandshakeState.ServerHello.SessionId)
	log.Printf("Server session ID: %s", sessionID)

	buf := make([]byte, 8)
	n, err := conn.Read(buf)
	if n == 0 || err != nil {
		return fmt.Errorf("ECAgent request invalid: read %d bytes: %w", n, err)
	}

	c.token = (*[48]byte)([]byte(sessionID[:31] + "\x00" + c.twfID))

	log.Printf("Token: %s", hex.EncodeToString(c.token[:]))

	return nil
}

func (c *Client) requestIP() error {
	ctx, cancel := c.rawRequestContext()
	defer cancel()
	conn, err := c.tlsConn(ctx, "L3IP")
	if err != nil {
		return err
	}
	succeeded := false
	defer func() {
		if !succeeded {
			_ = conn.Close()
		}
	}()
	clearDeadline, err := armConnectionContext(ctx, conn)
	if err != nil {
		return err
	}
	defer clearDeadline()

	// Request IP Packet
	message := []byte{0x00, 0x00, 0x00, 0x00}
	message = append(message, c.token[:]...)
	message = append(message, []byte{0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff}...)

	n, err := conn.Write(message)
	if err != nil {
		return err
	}

	log.DebugPrintf("Request IP: wrote %d bytes", n)
	log.DebugDumpHex(message[:n])

	reply := make([]byte, 0x80)
	n, err = conn.Read(reply)
	if err != nil {
		return err
	}

	log.DebugPrintf("Request IP: read %d bytes", n)
	log.DebugDumpHex(reply[:n])

	if reply[0] != 0x00 {
		return errors.New("unexpected request IP reply")
	}

	c.ip = reply[4:8]
	c.ipReverse = []byte{c.ip[3], c.ip[2], c.ip[1], c.ip[0]}
	if c.underlayDialer != nil {
		c.underlayDialer.ExcludeIP(c.ip)
	}

	log.Printf("Client IP: %s", c.ip.String())

	// Request IP conn CAN NOT be closed, otherwise tx/rx handshake will fail
	c.setRequestIPConn(conn)
	succeeded = true

	return nil
}

func (c *Client) setRequestIPConn(conn net.Conn) {
	c.requestIPConnMu.Lock()
	if c.requestIPConn != nil {
		_ = c.requestIPConn.Close()
	}
	c.requestIPConn = conn
	c.requestIPConnMu.Unlock()

	c.requestIPKeepAlive.Do(func() {
		go c.requestIPKeepAliveLoop()
	})
}

func (c *Client) requestIPKeepAliveLoop() {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-c.lifecycleCtx.Done():
			return
		case <-ticker.C:
			c.requestIPConnMu.Lock()
			conn := c.requestIPConn
			c.requestIPConnMu.Unlock()
			runtime.KeepAlive(conn)
		}
	}
}
