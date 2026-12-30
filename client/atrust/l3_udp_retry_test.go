package atrust

import (
	"encoding/json"
	"testing"
	"time"
)

func TestUDPFirstAuthorizationRetry(t *testing.T) {
	for _, tc := range []struct {
		name          string
		proto, status byte
		code          int64
		want          time.Duration
	}{
		{"cold UDP", 17, 0x86, 10000008, time.Second},
		{"TCP", 6, 0x86, 10000008, defaultAuthRetryWait},
		{"different status", 17, 0x85, 10000008, defaultAuthRetryWait},
		{"different code", 17, 0x86, 1, defaultAuthRetryWait},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := newConntrackMgr()
			now := time.Unix(1000, 0)
			m.now = func() time.Time { return now }
			ct := m.getOrCreate("flow", "app", "group")
			if _, err := m.cachePacket(ct, packetMeta{key: ct.key, proto: int(tc.proto)}, makeUDPPacket(1234, 53)); err != nil {
				t.Fatal(err)
			}
			conn := l3TunnelConn{conntrackMgr: m, authWake: make(chan struct{}, 1)}
			body, err := json.Marshal(authResponseIP{Code: tc.code, Data: authResponseIPData{ConntrackHash: ct.authID}})
			if err != nil {
				t.Fatal(err)
			}
			for _, wait := range []time.Duration{tc.want, defaultAuthRetryWait} {
				jobs, _ := m.nextAuthBatch(1)
				if len(jobs) != 1 {
					t.Fatal("authorization not due")
				}
				m.markAuthSent(ct.authID, now.Add(defaultAuthTimeout))
				conn.handleAuthResp(tc.status, body)
				if got := ct.authRetryAt.Sub(now); got != wait || ct.authTimeouts != 0 {
					t.Fatalf("retry %v want %v, timeouts %d", got, wait, ct.authTimeouts)
				}
				now = now.Add(wait)
			}
		})
	}
}
