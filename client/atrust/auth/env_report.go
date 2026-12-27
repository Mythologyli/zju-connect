package auth

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"runtime"
	"strings"

	"github.com/mythologyli/zju-connect/log"
)

// Real aTrust desktop clients report a flat endpoint fingerprint to
// /controller/v1/public/reportEnv before login. The check list comes from
// /controller/v1/public/endpointStrategy. Gateways that enforce trusted
// endpoints reject the later authCheck step otherwise (code 75500503: "The
// client is not installed, or login in web-only mode is performed").

type endpointStrategyItem struct {
	Name   string          `json:"name"`
	BindID string          `json:"bindId"`
	Args   json.RawMessage `json:"args"`
}

type endpointStrategyData struct {
	Env      []endpointStrategyItem `json:"env"`
	Interval int                    `json:"interval"`
	Ticket   string                 `json:"ticket"`
}

func (s *Session) endpointStrategy(timing, ticket string) (*endpointStrategyData, error) {
	log.Println("Perform GET /controller/v1/public/endpointStrategy")

	params := WithSharedParams(nil)
	if timing != "" {
		params.Set("timing", timing)
	}
	if ticket != "" {
		params.Set("ticket", ticket)
	}

	pathAndQuery := "/controller/v1/public/endpointStrategy?" + params.Encode()
	req, err := http.NewRequest(http.MethodGet, s.baseURL+pathAndQuery, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-Request-Sig", sangforHMAC(s.signKey, []byte(pathAndQuery)))
	req.Header.Set("x-sdp-traceid", s.randSdpId())

	resp, err := s.request(req)
	if err != nil {
		return nil, err
	}
	defer func(Body io.ReadCloser) {
		_ = Body.Close()
	}(resp.Body)
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	log.DebugPrintf("Received endpoint strategy: %s", string(body))

	var re struct {
		Code    int                  `json:"code"`
		Message string               `json:"message"`
		Data    endpointStrategyData `json:"data"`
	}
	if err := json.Unmarshal(body, &re); err != nil {
		return nil, err
	}
	if re.Code != 0 {
		log.Printf("endpointStrategy failed with code %d: %s", re.Code, re.Message)
		return nil, fmt.Errorf("endpointStrategy failed with code %d: %s", re.Code, re.Message)
	}

	return &re.Data, nil
}

type clientEnvReport struct {
	DeviceID string         `json:"deviceId"`
	AccessIP string         `json:"accessIp"`
	Env      map[string]any `json:"env"`
	Failure  []string       `json:"failure"`
	Ticket   string         `json:"ticket"`
	Timing   string         `json:"timing"`
}

// reportClientEnv posts the desktop-client-style endpoint report:
//
//	{"deviceId":..., "accessIp":"", "env":{"endpoint.device_id":...,
//	 "endpoint.function.<check>.<bindId>":false, ...}, "failure":[],
//	 "ticket":..., "timing":"pre-login"}
func (s *Session) reportClientEnv(timing, ticket string, strategy *endpointStrategyData) error {
	if ticket == "" {
		return fmt.Errorf("client env report requires a ticket")
	}

	report := clientEnvReport{
		DeviceID: s.deviceID,
		AccessIP: "",
		Env:      s.clientEnvFingerprint(strategy),
		Failure:  []string{},
		Ticket:   ticket,
		Timing:   timing,
	}
	return s.postClientEnvReport(report)
}

// postClientEnvReport submits a prepared endpoint report to the gateway.
func (s *Session) postClientEnvReport(report clientEnvReport) error {
	log.Println("Perform POST /controller/v1/public/reportEnv")

	body, err := json.Marshal(report)
	if err != nil {
		return err
	}
	log.DebugPrintf("Sending client env report: %s", string(body))

	pathAndQuery := "/controller/v1/public/reportEnv?" + WithSharedParams(nil).Encode()
	req, err := http.NewRequest(http.MethodPost, s.baseURL+pathAndQuery, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Request-Sig", sangforHMAC(s.signKey, append([]byte(pathAndQuery), body...)))
	req.Header.Set("x-sdp-traceid", s.randSdpId())

	resp, err := s.request(req)
	if err != nil {
		return err
	}
	defer func(Body io.ReadCloser) {
		_ = Body.Close()
	}(resp.Body)
	responseBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	log.DebugPrintf("Received client env report: %s", string(responseBody))

	var re struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(responseBody, &re); err != nil {
		return err
	}
	if re.Code != 0 {
		log.Printf("client env report failed with code %d: %s", re.Code, re.Message)
		return fmt.Errorf("client env report failed with code %d: %s", re.Code, re.Message)
	}

	return nil
}

// reportClientEnvironmentPreLogin performs the official client's pre-login
// sequence: fetch the endpoint strategy with the authConfig ticket, then
// report the client env against it. Failures are logged and swallowed.
// It returns the fetched strategy so the post-password report can reuse it.
func (s *Session) reportClientEnvironmentPreLogin() *endpointStrategyData {
	if s.envTicket == "" {
		log.DebugPrintf("Skip pre-login client env report: no authConfig ticket")
		return nil
	}

	strategy, err := s.endpointStrategy("pre-login", s.envTicket)
	if err != nil {
		log.Printf("Warning: pre-login endpoint strategy failed: %v", err)
		return nil
	}

	if err := s.reportClientEnv("pre-login", s.envTicket, strategy); err != nil {
		log.Printf("Warning: pre-login client env report failed: %v", err)
		return strategy
	}
	return strategy
}

// reportEnvAfterAuth reports the endpoint env with the ticket issued by the
// password authentication, like the desktop client does before authCheck.
// Gateways that reject the client layout fall back to the browser layout
// that earlier zju-connect releases used.
func (s *Session) reportEnvAfterAuth(strategy *endpointStrategyData) error {
	if s.ticket == "" {
		return fmt.Errorf("ticket is empty")
	}

	err := s.reportClientEnv("pre-login", s.ticket, strategy)
	if err == nil {
		return nil
	}

	log.Printf("Client env report failed, falling back to browser env report: %v", err)
	return s.reportEnv()
}

// clientEnvFingerprint builds the flat env map reported to gateways. The
// minimal set covers what login itself needs: the device identity the
// browser-layout report already exposes plus static constants. Detailed
// device information (hostname, LAN addresses, OS version/arch, hardware
// model) is privacy-sensitive and is only included when the user opts in
// via ReportDeviceInfo. Gateways with endpoint-compliance ACLs consume
// those variables in the authCheck stage and reject logins when they are
// missing (code 73700002: "acl check not passed: EndpointVarsNotFound"),
// so users of such gateways have to enable the option.
func (s *Session) clientEnvFingerprint(strategy *endpointStrategyData) map[string]any {
	env := map[string]any{
		"endpoint.device_id":             s.deviceID,
		"endpoint.mac_addresses":         s.macAddresses,
		"endpoint.atrust_client.version": clientVersion,
		"endpoint.device.type":           "PC",
		"endpoint.sandboxType":           "None",
	}

	if s.reportDeviceInfo {
		env["endpoint.os.hostname"] = clientHostname()
		env["endpoint.device_model"] = "PC"
		env["endpoint.client_ips"] = clientIPs()
		env["endpoint.domain_name"] = ""
		env["endpoint.os.family"] = clientOSFamily()
		env["endpoint.os.version"] = clientOSVersion()
		env["endpoint.os.arch"] = runtime.GOARCH
		env["endpoint.security.is_firewall_enabled"] = false
		env["endpoint.security.is_antivirus_enabled"] = false
		env["endpoint.security.is_domain"] = false
		env["endpoint.antivirus.is_latest"] = false
		env["endpoint.edr_agentid"] = ""
		env["endpoint.os.sub_os"] = clientOSFamily()
		env["endpoint.device_brand"] = ""
		env["endpoint.uem_client.version"] = clientVersion
		env["endpoint.uem_client.secure_events"] = []any{}
		env["endpoint.uem_client.application.skip_check_sandbox_web_resource"] = false
		env["endpoint.uem_client.application.skip_check_platform_sandbox_web_resource"] = false
		env["endpoint.uem_client.application.skip_check_virtualnet_web_resource"] = false
	}

	if strategy != nil {
		for _, item := range strategy.Env {
			key := item.Name
			if item.BindID != "" {
				key = item.Name + "." + item.BindID
			}
			if _, exists := env[key]; !exists {
				env[key] = false
			}
		}
	}

	return env
}

func clientHostname() string {
	hostname, err := os.Hostname()
	if err != nil || hostname == "" {
		return "localhost"
	}
	return hostname
}

func clientIPs() []string {
	addresses, err := net.InterfaceAddrs()
	if err != nil {
		return []string{"127.0.0.1"}
	}

	ips := make([]string, 0, len(addresses))
	for _, address := range addresses {
		if network, ok := address.(*net.IPNet); ok && !network.IP.IsLoopback() && network.IP.To4() != nil {
			ips = append(ips, network.IP.String())
		}
	}
	if len(ips) == 0 {
		ips = append(ips, "127.0.0.1")
	}
	return ips
}

func clientOSFamily() string {
	switch runtime.GOOS {
	case "darwin":
		return "macOS"
	case "windows":
		return "Windows"
	default:
		return "Linux"
	}
}

func clientOSVersion() string {
	if runtime.GOOS != "linux" {
		return ""
	}
	data, err := os.ReadFile("/etc/os-release")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		if value, found := strings.CutPrefix(line, "VERSION_ID="); found {
			return strings.Trim(value, `"`)
		}
	}
	return ""
}
