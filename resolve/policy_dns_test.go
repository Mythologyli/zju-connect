package resolve

import (
	"context"
	"errors"
	"github.com/mythologyli/zju-connect/client"
	"net"
	"testing"
	"testing/synctest"
	"time"
)

func TestPolicyDNSConcurrentServersHonorPriority(t *testing.T) {
	firstIP := net.ParseIP("192.0.2.1")
	secondIP := net.ParseIP("192.0.2.2")
	secondaryStarted := make(chan struct{})
	got, err := lookupPolicyDNS(context.Background(), time.Second, 2*time.Second, func(ctx context.Context) (net.IP, error) {
		select {
		case <-secondaryStarted:
			return firstIP, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}, func(context.Context) (net.IP, error) { close(secondaryStarted); return secondIP, nil })
	if err != nil || !got.Equal(firstIP) {
		t.Fatalf("preferred result: %v %v", got, err)
	}
	got, err = lookupPolicyDNS(context.Background(), time.Millisecond, time.Second, func(ctx context.Context) (net.IP, error) { <-ctx.Done(); return nil, ctx.Err() }, func(context.Context) (net.IP, error) { return secondIP, nil })
	if err != nil || !got.Equal(secondIP) {
		t.Fatalf("fallback after priority timeout: %v %v", got, err)
	}
}

func TestPolicyDNSDeadlinePreservesAvailableReply(t *testing.T) {
	for _, cancelParent := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			parent, cancel := context.WithCancel(t.Context())
			defer cancel()
			if cancelParent {
				time.AfterFunc(500*time.Millisecond, cancel)
			}
			ready := net.ParseIP("192.0.2.1")
			result, err := lookupPolicyDNS(parent, 2*time.Second, time.Second, func(ctx context.Context) (net.IP, error) { <-ctx.Done(); return nil, ctx.Err() }, func(context.Context) (net.IP, error) { return ready, nil })
			if cancelParent {
				if !errors.Is(err, context.Canceled) || result != nil {
					t.Fatalf("caller cancellation lost: %v %v", result, err)
				}
			} else if err != nil || !ready.Equal(result) {
				t.Fatalf("lost backup: %v %v", result, err)
			}
		})
	}
}

func TestChangedUpstreamDropsTCPPreference(t *testing.T) {
	r := NewResolver(nil, "192.0.2.1", "192.0.2.2", 60, nil, nil, true)
	defer r.Close()
	for _, update := range []func(){
		func() { r.SetUpstreams("192.0.2.2", "192.0.2.1", true, true) },
		func() { r.UpdatePolicy(&client.ResourceSnapshot{}, "192.0.2.3", "192.0.2.1", true, true) },
	} {
		r.preferTCPTemporarily()
		update()
		r.tcpLock.RLock()
		stale := r.useTCP || r.timer != nil
		r.tcpLock.RUnlock()
		if stale {
			t.Fatal("UDP failure on the old DNS server disabled UDP on a new server")
		}
	}
}
