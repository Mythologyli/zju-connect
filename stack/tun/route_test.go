package tun

import (
	"errors"
	"net/netip"
	"sync"
	"testing"
	"time"
)

// recordingAdd stands in for AddRoute: it counts its calls per target, and fails the routes named in failing.
type recordingAdd struct {
	mu      sync.Mutex
	calls   map[string]int
	failing map[string]bool
}

func (r *recordingAdd) add(target string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.calls == nil {
		r.calls = map[string]int{}
	}
	r.calls[target]++
	if r.failing[target] {
		return errors.New("The route addition failed: The object already exists.")
	}
	return nil
}

func (r *recordingAdd) callsTo(target string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.calls[target]
}

func prefixes(n int) []netip.Prefix {
	list := make([]netip.Prefix, 0, n)
	for i := 0; i < n; i++ {
		list = append(list, netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(i >> 8), byte(i), 0}), 24))
	}
	return list
}

func TestAddRoutesAddsEveryPrefixOnce(t *testing.T) {
	add := &recordingAdd{}

	if err := AddRoutes(prefixes(300), add.add); err != nil {
		t.Fatalf("AddRoutes: %v", err)
	}

	for _, prefix := range prefixes(300) {
		if got := add.callsTo(prefix.String()); got != 1 {
			t.Fatalf("%s was added %d times, want once", prefix, got)
		}
	}
	if len(add.calls) != 300 {
		t.Fatalf("%d different routes were added, want 300", len(add.calls))
	}
}

func TestAddRoutesTriesEveryRouteAfterAFailure(t *testing.T) {
	add := &recordingAdd{failing: map[string]bool{}}
	list := prefixes(50)
	for i, prefix := range list {
		if i%2 == 0 {
			add.failing[prefix.String()] = true
		}
	}

	err := addRoutesWithin(t, list, add.add)
	if err == nil || err.Error() != "25 of 50 routes could not be added" {
		t.Fatalf("error = %v, want one naming how many routes failed", err)
	}
	for _, prefix := range list {
		if got := add.callsTo(prefix.String()); got != 1 {
			t.Errorf("%s was tried %d times, want once: a failed route must not stop the others", prefix, got)
		}
	}
}

// addRoutesWithin runs AddRoutes and fails the test if it does not return within ten seconds, which is what
// happens when a failed route leaves the remaining ones unadded.
func addRoutesWithin(t *testing.T, list []netip.Prefix, add func(string) error) error {
	t.Helper()

	done := make(chan error, 1)
	go func() { done <- AddRoutes(list, add) }()
	select {
	case err := <-done:
		return err
	case <-time.After(10 * time.Second):
		t.Fatal("AddRoutes did not return: routes were left unadded")
		return nil
	}
}

func TestAddRoutesAddsNothing(t *testing.T) {
	add := &recordingAdd{}

	if err := AddRoutes([]netip.Prefix{}, add.add); err != nil {
		t.Fatalf("AddRoutes of no route: %v", err)
	}
	if len(add.calls) != 0 {
		t.Fatalf("routes added: %v", add.calls)
	}
}

// routesAtOnce is how many routes TestAddRoutesAddsSeveralRoutesAtOnce requires to be added at the same
// time: the speed of a whole policy depends on it.
const routesAtOnce = 8

// overlapAdd stands in for AddRoute and holds every call until routesAtOnce routes are being added at once,
// or for three seconds. So what it reports tells whether the routes are really added in parallel.
type overlapAdd struct {
	mu       sync.Mutex
	released *sync.Cond
	inside   int
	most     int
	together bool
	timedOut bool
}

func newOverlapAdd() *overlapAdd {
	r := &overlapAdd{}
	r.released = sync.NewCond(&r.mu)
	go func() {
		time.Sleep(3 * time.Second)
		r.mu.Lock()
		r.timedOut = true
		r.released.Broadcast()
		r.mu.Unlock()
	}()
	return r
}

func (r *overlapAdd) add(_ string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.inside++
	defer func() { r.inside-- }()
	if r.inside > r.most {
		r.most = r.inside
	}
	if r.inside >= routesAtOnce {
		r.together = true
	}
	for !r.together && !r.timedOut {
		r.released.Wait()
	}
	r.released.Broadcast()
	return nil
}

func TestAddRoutesAddsSeveralRoutesAtOnce(t *testing.T) {
	add := newOverlapAdd()

	if err := addRoutesWithin(t, prefixes(routesAtOnce), add.add); err != nil {
		t.Fatalf("AddRoutes: %v", err)
	}

	add.mu.Lock()
	defer add.mu.Unlock()
	if !add.together {
		t.Fatalf("at most %d of %d routes were being added at once", add.most, routesAtOnce)
	}
}
