package atrust

import (
	"bytes"
	"io"
	"net"
	"testing"
	"time"
)

func TestPolicyRefreshRevokesEstablishedTCP(t *testing.T) {
	c := &Client{}
	body := resourcePolicyForTest("vpn.test", "192.0.2.20", 80)
	apply := func(raw []byte) {
		t.Helper()
		if err := c.refreshResources(t.Context(), raw, nil); err != nil {
			t.Fatal(err)
		}
	}
	apply(body)
	c.BestNodes = map[string]string{"group": "node"}
	key := tcpTransportKey{node: "node", group: "group", revision: c.nodeRevision}
	local, peer := net.Pipe()
	defer peer.Close()
	conn := &tcpTunnelConn{tlsConn: local, raw: true}
	defer conn.Close()
	b := tcpBinding{addr: net.TCPAddr{IP: net.ParseIP("192.0.2.20"), Port: 80}, app: "app", group: "group", pretend: true}
	if !c.trackTCP(conn, key, b) {
		t.Fatal("registration failed")
	}
	apply(bytes.Replace(body, []byte("firstDNS"), []byte("unusedDNS"), 1))
	if key.revision == c.nodeRevision || len(c.activeTCP) != 1 {
		t.Fatal("unrelated policy change closed the connection")
	}
	apply(bytes.Replace(body, []byte(`"id":"app"`), []byte(`"id":"other"`), 1))
	if len(c.activeTCP) != 0 {
		t.Fatal("reassigned destination retained")
	}
	_ = peer.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := peer.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("revoked peer read: %v", err)
	}
	if c.trackTCP(conn, key, b) {
		t.Fatal("stale handshake accepted")
	}
}
