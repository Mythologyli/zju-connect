package ippool

import (
	"net"
	"testing"
	"testing/synctest"
	"time"
)

func TestRealAnswersDoNotReplaceFakeIP(t *testing.T) {
	p, err := NewIPPool[int]("198.18.0.0/24")
	if err != nil {
		t.Fatal(err)
	}
	const host = "echo.example"
	// A lookup can precede or follow the first request for a synthetic address.
	for _, first := range []bool{false, true} {
		var fake net.IP
		if first {
			fake = p.GenerateIP(host, 10)
		}
		for _, s := range []string{"192.0.2.7", "2001:db8::7"} {
			real := net.ParseIP(s)
			if err = p.SetIPDomain(real, host, 11); err != nil {
				t.Fatal(err)
			}
			if name, rule, ok := p.GetDomain(real); !ok || name != host || rule != 11 {
				t.Fatal("missing reverse mapping", s)
			}
			got := p.GenerateIP(host, 10)
			if got.To4() == nil || got[0] != 198 || got[1] != 18 || fake != nil && !fake.Equal(got) {
				t.Fatalf("fake address changed from %v to %v", fake, got)
			}
			fake = got
		}
		if err = p.SetIPDomain(fake, "another.example", 20); err == nil {
			t.Fatal("allowed another host to steal an active fake address")
		}
		if name, _, _ := p.GetDomain(fake); name != host {
			t.Fatal("lost original identity")
		}
		p.ClearMappings()
		if _, _, ok := p.GetDomain(fake); ok {
			t.Fatal("stale fake mapping")
		}
		if next := p.GenerateIP(host, 12); next.Equal(fake) {
			t.Fatal("reused retired address")
		}
		p.ClearMappings()
	}
}
func TestFakeIPAllocationSkipsRealBindings(t *testing.T) {
	p, err := NewIPPool[int]("198.18.0.0/30")
	if err != nil {
		t.Fatal(err)
	}
	if err = p.SetIPDomain(net.ParseIP("198.18.0.2"), "real.example", 1); err != nil {
		t.Fatal(err)
	}
	if got := p.GenerateIP("fake.example", 2); !got.Equal(net.ParseIP("198.18.0.3")) {
		t.Fatal(got)
	}
	if got := p.GenerateIP("next.example", 3); got != nil {
		t.Fatal(got)
	}
	if _, err = NewIPPool[int]("2001:db8::/32"); err == nil {
		t.Fatal("unexpected IPv6 fake pool")
	}
}

func TestRetiredAddressQuarantine(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p, _ := NewIPPool[int]("198.18.0.0/30")
		old := p.GenerateIP("old", 1)
		p.ClearMappings()
		p.GenerateIP("second", 2)
		time.Sleep(SyntheticTTL - time.Second)
		if p.GenerateIP("early", 3) != nil {
			t.Fatal("reused before TTL")
		}
		time.Sleep(time.Second)
		if !old.Equal(p.GenerateIP("late", 4)) {
			t.Fatal("did not recycle expired address")
		}
	})
}
