package atrust

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http/httptest"
	"os"
	"testing"
	"testing/synctest"

	"github.com/mythologyli/zju-connect/client/atrust/auth"
)

// Exercise Setup's real node probe and IP handshake without a live controller.
type ipSetupDialer struct {
	unavailableSetupDialer
	tls  *tls.Config
	code int
}

func (d ipSetupDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if address != "127.0.0.1:441" {
		return d.unavailableSetupDialer.DialContext(ctx, network, address)
	}
	local, peer := net.Pipe()
	go func() {
		defer peer.Close()
		conn := tls.Server(peer, d.tls)
		var header [3]byte
		if _, err := io.ReadFull(conn, header[:]); err != nil {
			return // TLS-only probe
		}
		switch header {
		case [3]byte{5, 1, 0x85}:
			_, _ = io.WriteString(conn, nodePingResult)
		case [3]byte{5, 1, 0xd0}:
			payload := []byte(fmt.Sprintf(`{"code":%d}`, d.code))
			_, _ = conn.Write(append([]byte{5, 0xd0, 0x53, 0, 0, byte(len(payload))}, payload...))
		}
	}()
	return local, nil
}

func TestSetupIPAuthClearsOnlyRejectedControllerSession(t *testing.T) {
	fixture := httptest.NewTLSServer(nil)
	defer fixture.Close()
	before := auth.ClientAuthData{DeviceID: "device", ServerVersionHost: "vpn.example", ServerVersionInfo: json.RawMessage(`{"code":0}`), Cookies: []auth.Cookie{
		{Host: "vpn.example", Scheme: "https", Name: "sid", Value: "initial"},
		{Host: "other.example", Scheme: "https", Name: "sid", Value: "keep"},
	}}
	data, err := json.Marshal(before)
	if err != nil {
		t.Fatal(err)
	}
	policy := []byte(`{"data":{"appList":{"data":{"config":{"nodeGroupConf":{"nodeGroupList":[{"id":"g","addressInfo":[{"address":"127.0.0.1","type":"wan"}]}]}}}}}}`)
	for _, code := range []int{10000004, 75500002} {
		t.Run(fmt.Sprint(code), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				dialer := ipSetupDialer{tls: &tls.Config{Certificates: fixture.TLS.Certificates}, code: code}
				c := NewClient(ClientOptions{UnderlayDialer: dialer, Session: SessionOptions{DeviceID: before.DeviceID, SID: "initial"}})
				defer c.Close()
				var saved auth.ClientAuthData
				var calls int
				_, err := c.Setup(SetupOptions{ServerAddress: "vpn.example", ServerPort: 443, ResourceData: policy, ClientData: data,
					SaveClientData: func(b []byte) error { calls++; return json.Unmarshal(b, &saved) },
				})
				if code == 10000004 {
					if !errors.Is(err, os.ErrPermission) || errors.Is(err, auth.ErrSessionInvalid) || calls != 0 {
						t.Fatalf("permission refusal: %v, saves=%d", err, calls)
					}
					return
				}
				if !errors.Is(err, auth.ErrSessionInvalid) || calls != 1 || len(saved.Cookies) != 1 || saved.Cookies[0] != before.Cookies[1] || saved.DeviceID != before.DeviceID {
					t.Fatalf("invalid session: %v, saves=%d", err, calls)
				}
			})
		})
	}
}
