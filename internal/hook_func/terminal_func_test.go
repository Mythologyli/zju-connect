package hook_func

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

func TestNetworkSetupDNSPreservesZones(t *testing.T) {
	got, err := parseNetworkSetupDNS("192.0.2.3\r\n  fe80::1%en0\n2001:db8::7\n")
	if err != nil || !slices.Equal(got, []string{"192.0.2.3", "fe80::1%en0", "2001:db8::7"}) {
		t.Fatal(got, err)
	}
	got, err = parseNetworkSetupDNS("There aren't any DNS Servers set on Wi-Fi.\n")
	if err != nil || !slices.Equal(got, []string{"Empty"}) {
		t.Fatal(got, err)
	}
	if _, err := parseNetworkSetupDNS("192.0.2.3\nunexpected response"); err == nil {
		t.Fatal("silently discarded an unknown setting")
	}
}
func TestRestoreBeforeSlowTerminalHook(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		terminalMu.Lock()
		hooks, restore, begun := terminalFuncList, restoreFuncList, terminalBegin
		terminalFuncList, restoreFuncList, terminalBegin = nil, nil, false
		terminalMu.Unlock()
		defer func() {
			terminalMu.Lock()
			terminalFuncList, restoreFuncList, terminalBegin = hooks, restore, begun
			terminalMu.Unlock()
		}()
		var mu sync.Mutex
		var calls []string
		snapshot := func() []string {
			mu.Lock()
			defer mu.Unlock()
			return slices.Clone(calls)
		}
		hook := func(name string) TerminalFunc {
			return func(ctx context.Context) error {
				mu.Lock()
				calls = append(calls, name)
				mu.Unlock()
				if name == "restore" && ctx.Err() != nil {
					t.Error("restoration reached after cancellation")
				}
				if name == "slow" {
					time.Sleep(16 * time.Second)
				}
				return nil
			}
		}
		RegisterTerminalFunc("keylog", hook("keylog"))
		RegisterTerminalFunc("client", hook("client"))
		registerRestoreFunc("restore", hook("restore"))
		RegisterTerminalFunc("slow", hook("slow"))
		err := Shutdown(nil)
		synctest.Wait()
		if calls := snapshot(); !errors.Is(err, context.DeadlineExceeded) || !slices.Equal(calls, []string{"restore", "slow"}) {
			t.Fatalf("at exit %v %v", calls, err)
		}
		time.Sleep(2 * time.Second)
		synctest.Wait()
		if calls := snapshot(); !slices.Equal(calls, []string{"restore", "slow", "client", "keylog"}) {
			t.Fatal(calls)
		}
	})
}
