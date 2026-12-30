//go:build !tun

package main

import (
	"errors"
	"testing"

	"inet.af/netaddr"
)

type routeRecorder struct {
	added, removed []string
	fail           bool
}

func (r *routeRecorder) AddRoute(s string) error { r.added = append(r.added, s); return nil }
func (r *routeRecorder) RemoveRoute(s string) error {
	r.removed = append(r.removed, s)
	if r.fail {
		return errors.New("busy")
	}
	return nil
}
func TestReconcileResourceRoutesRetriesRevocation(t *testing.T) {
	installed := map[string]bool{"192.0.2.0/24": true}
	var builder netaddr.IPSetBuilder
	builder.AddPrefix(netaddr.MustParseIPPrefix("203.0.113.0/24"))
	builder.AddPrefix(netaddr.MustParseIPPrefix("198.18.0.0/16"))
	wanted, err := builder.IPSet()
	if err != nil {
		t.Fatal(err)
	}
	r := &routeRecorder{fail: true}
	if reconcileResourceRoutes(r, installed, wanted, true) {
		t.Fatal("failed removal reported success")
	}
	r.fail = false
	if !reconcileResourceRoutes(r, installed, wanted, true) {
		t.Fatal("revocation retry failed")
	}
	if len(installed) != 1 || !installed["203.0.113.0/24"] || len(r.added) != 1 || len(r.removed) != 2 {
		t.Fatalf("installed=%v operations=%+v", installed, r)
	}
}

func TestDisabledDNSRefreshDropsPrimary(t *testing.T) {
	for _, name := range []string{"auto", "192.0.2.2"} {
		p, s, enabled, via := policyDNS(name, "auto", false, []string{"192.0.2.1", "192.0.2.3"})
		if p != "" || enabled || via || s != "114.114.114.114" {
			t.Fatal(p, s, enabled, via)
		}
	}
}

func TestPolicyDNSServerSelection(t *testing.T) {
	for _, test := range []struct {
		title, primary, secondary  string
		policy                     []string
		wantPrimary, wantSecondary string
		enabled, viaVPN            bool
	}{
		{"trim invalid and duplicates", "auto", "auto", []string{"", "bad", "0.0.0.0", "::", " 192.0.2.1 ", "::ffff:192.0.2.1", "2001:db8::1"}, "192.0.2.1", "2001:db8::1", true, true},
		{"duplicate primary", "auto", "auto", []string{"192.0.2.1", "192.0.2.1"}, "192.0.2.1", "114.114.114.114", true, false},
		{"no usable addresses", "auto", "auto", []string{"", "::"}, "", "114.114.114.114", false, false},
		{"explicit primary uses other policy IP", "192.0.2.2", "auto", []string{"192.0.2.1", "192.0.2.2"}, "192.0.2.2", "192.0.2.1", true, true},
		{"explicit secondary remains direct", "auto", "192.0.2.2", []string{"192.0.2.1", "192.0.2.2"}, "192.0.2.1", "192.0.2.2", true, false},
		{"empty secondary uses system", "auto", "", []string{"192.0.2.1", "192.0.2.2"}, "192.0.2.1", "", true, false},
	} {
		t.Run(test.title, func(t *testing.T) {
			p, s, enabled, viaVPN := policyDNS(test.primary, test.secondary, true, test.policy)
			if p != test.wantPrimary || s != test.wantSecondary || enabled != test.enabled || viaVPN != test.viaVPN {
				t.Fatalf("got %q %q %v %v", p, s, enabled, viaVPN)
			}
		})
	}
}
