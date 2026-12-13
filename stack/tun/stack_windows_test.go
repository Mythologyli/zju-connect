package tun

import (
	"errors"
	"net"
	"slices"
	"sync"
	"testing"
	"time"
)

const adapterIP = "10.254.253.254"

var networkPrefixes = []string{"10.9.8.16/28", "10.9.8.252/31", "10.0.0.0/8", "198.18.0.0/16"}

// nextHopRecorder stands in for the route to the next hop and keeps the adapter addresses it was asked to route.
// No test runs a command, so none of them can touch the route table.
type nextHopRecorder struct {
	mu      sync.Mutex
	through []string
	err     error
}

func recordNextHop(t *testing.T, err error) *nextHopRecorder {
	t.Helper()

	r := &nextHopRecorder{err: err}
	previous := addNextHopRoute
	addNextHopRoute = func(adapterIP string) error {
		// Slow enough for other routes to arrive while the first one is still being added.
		time.Sleep(20 * time.Millisecond)
		r.mu.Lock()
		defer r.mu.Unlock()
		r.through = append(r.through, adapterIP)
		return r.err
	}
	t.Cleanup(func() { addNextHopRoute = previous })
	return r
}

func (r *nextHopRecorder) routedThrough() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string{}, r.through...)
}

func testStack() *Stack {
	return &Stack{endpoint: &Endpoint{ip: net.ParseIP(adapterIP).To4()}}
}

func gatewayFor(t *testing.T, s *Stack, target string) string {
	t.Helper()

	_, ipv4Net, err := net.ParseCIDR(target)
	if err != nil {
		t.Fatalf("parse %s: %v", target, err)
	}
	return s.gateway(ipv4Net)
}

func TestGatewayTakesNetworkRoutesThroughNextHop(t *testing.T) {
	rec := recordNextHop(t, nil)
	s := testStack()

	for _, prefix := range networkPrefixes {
		if got := gatewayFor(t, s, prefix); got != nextHop {
			t.Errorf("gateway for %s = %s, want %s", prefix, got, nextHop)
		}
	}

	// One route to the next hop serves every network route.
	if through := rec.routedThrough(); !slices.Equal(through, []string{adapterIP}) {
		t.Errorf("routes to the next hop asked for: %q, want one through %s", through, adapterIP)
	}
}

func TestGatewayKeepsHostRoutesOnTheAdapter(t *testing.T) {
	rec := recordNextHop(t, nil)
	s := testStack()

	// A host route has no last address to lose, so it needs no next hop.
	for _, prefix := range []string{"1.2.3.4/32", "10.9.8.253/32"} {
		if got := gatewayFor(t, s, prefix); got != adapterIP {
			t.Errorf("gateway for %s = %s, want %s", prefix, got, adapterIP)
		}
	}
	if through := rec.routedThrough(); len(through) != 0 {
		t.Errorf("routes to the next hop asked for: %q, want none", through)
	}
}

func TestGatewayFallsBackToTheAdapterWithoutNextHop(t *testing.T) {
	rec := recordNextHop(t, errors.New("Access is denied."))
	s := testStack()

	// Without a route to the next hop, network routes are what they used to be: usable except for their last
	// address, and never bound to a physical interface by a gateway that nothing reaches.
	for _, prefix := range networkPrefixes {
		if got := gatewayFor(t, s, prefix); got != adapterIP {
			t.Errorf("gateway for %s = %s, want %s", prefix, got, adapterIP)
		}
	}
	if through := rec.routedThrough(); len(through) != 1 {
		t.Errorf("routes to the next hop asked for: %q, want one attempt", through)
	}
}

func TestGatewayRoutesNextHopOnceWhileRoutesAreAddedTogether(t *testing.T) {
	rec := recordNextHop(t, nil)
	s := testStack()
	_, network, err := net.ParseCIDR("10.9.8.16/28")
	if err != nil {
		t.Fatal(err)
	}

	// AddRoutes adds several routes at once, and all of them need the route to the next hop first.
	var done sync.WaitGroup
	for i := 0; i < 16; i++ {
		done.Add(1)
		go func() {
			defer done.Done()
			if got := s.gateway(network); got != nextHop {
				t.Errorf("gateway = %s, want %s", got, nextHop)
			}
		}()
	}
	done.Wait()

	if through := rec.routedThrough(); len(through) != 1 {
		t.Errorf("routes to the next hop asked for: %q, want one", through)
	}
}

func TestAddRouteRejectsWhatItCannotRoute(t *testing.T) {
	rec := recordNextHop(t, nil)
	s := testStack()

	for _, target := range []string{"2001:db8::1/128", "10.9.8.16", "not a prefix"} {
		if err := s.AddRoute(target); err == nil {
			t.Errorf("AddRoute(%s) succeeded", target)
		}
	}
	if through := rec.routedThrough(); len(through) != 0 {
		t.Errorf("routes to the next hop asked for: %q, want none", through)
	}
}
