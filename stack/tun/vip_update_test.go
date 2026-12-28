package tun

import (
	"errors"
	"net/netip"
	"slices"
	"testing"
)

func TestVIPMigration(t *testing.T) {
	old6 := netip.MustParseAddr("2001:db8::1")
	next6 := netip.MustParseAddr("2001:db8::2")
	ip4 := netip.MustParseAddr("192.0.2.1")
	for _, tc := range []struct {
		name                          string
		primary, previous, next, want netip.Addr
		fail                          string
		steps                         []string
	}{
		{"IPv6 primary", old6, old6, next6, next6, "", []string{"add new", "move DNS", "remove old"}},
		{"IPv4 becomes primary", old6, netip.Addr{}, ip4, ip4, "", []string{"add new", "move DNS"}},
		{"secondary IPv6", ip4, old6, next6, ip4, "", []string{"add new", "remove old"}},
		{"DNS migration fails", old6, old6, next6, old6, "move DNS", []string{"add new", "move DNS", "remove new"}},
		{"old removal fails", old6, old6, next6, old6, "remove old", []string{"add new", "move DNS", "remove old", "restore DNS", "remove new"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var steps []string
			step := func(name string) error {
				steps = append(steps, name)
				if name == tc.fail {
					return errors.New(name)
				}
				return nil
			}
			got, err := migrateVIP(tc.primary, tc.previous, tc.next,
				func(netip.Addr) error { return step("add new") },
				func(a netip.Addr) error {
					if a == tc.next {
						return step("remove new")
					}
					return step("remove old")
				},
				func(_, next netip.Addr) error {
					if next == tc.primary {
						return step("restore DNS")
					}
					return step("move DNS")
				})
			if got != tc.want || (err != nil) != (tc.fail != "") || !slices.Equal(steps, tc.steps) {
				t.Fatalf("primary=%v, error=%v, steps=%v", got, err, steps)
			}
		})
	}
}
