package atrust

import (
	"bytes"
	"errors"
	"github.com/mythologyli/zju-connect/client/atrust/auth"
	"testing"
)

func TestRegressionSecondAddress(t *testing.T) {
	stop := make(chan struct{})
	c := l3TunnelConn{vipRequestStop: stop, vipPending: []vipPendingPacket{{meta: packetMeta{atype: 6}}}}
	c.handleSecondVipResp(0, []byte("{"))
	stopped := false
	select {
	case <-stop:
		stopped = true
	default:
	}
	if stopped || len(c.vipPending) != 1 || c.hasRegionalAddress(6) {
		t.Fatal("malformed reply completed pending allocation")
	}
}
func TestRegressionIPStatus(t *testing.T) {
	body := []byte(`{"code":75500002}`)
	for _, status := range []byte{0, 1} {
		f := append([]byte{5, 0xd0, 0x53, status, 0, byte(len(body))}, body...)
		_, e := readIPTunnelResponses(bytes.NewReader(f))
		if !errors.Is(e, auth.ErrSessionInvalid) {
			t.Fatalf("status=%d: %v", status, e)
		}
	}
}
