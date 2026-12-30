//go:build !tun

package main

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/mythologyli/zju-connect/client"
	"github.com/mythologyli/zju-connect/internal/hook_func"
	"github.com/mythologyli/zju-connect/log"
	"inet.af/netaddr"
)

type routeEditor interface {
	AddRoute(string) error
	RemoveRoute(string) error
}

// Reconcile only routes successfully installed by this instance.
func reconcileResourceRoutes(editor routeEditor, installed map[string]bool, set *netaddr.IPSet, fakeIP bool) bool {
	wanted := make(map[string]bool)
	if set != nil {
		for _, p := range set.Prefixes() {
			wanted[p.String()] = true
		}
	}
	if fakeIP {
		delete(wanted, "198.18.0.0/16")
	}
	ok := true
	for p := range wanted {
		if !installed[p] {
			if err := editor.AddRoute(p); err != nil {
				ok = false
				log.Printf("Add resource route %s: %v", p, err)
			} else {
				installed[p] = true
			}
		}
	}
	for p := range installed {
		if !wanted[p] {
			if err := editor.RemoveRoute(p); err != nil {
				ok = false
				log.Printf("Remove resource route %s: %v", p, err)
			} else {
				delete(installed, p)
			}
		}
	}
	return ok
}

type resourceSource interface {
	CurrentResourceSnapshot() *client.ResourceSnapshot
	ResourceChanges() <-chan struct{}
}

func watchResourceChanges(source resourceSource, apply func(*client.ResourceSnapshot) bool) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	if !hook_func.RegisterTerminalFunc("StopPolicyUpdates", func(shutdown context.Context) error {
		cancel()
		select {
		case <-done:
			return nil
		case <-shutdown.Done():
			return shutdown.Err()
		}
	}) {
		cancel()
		return
	}
	changes := source.ResourceChanges()
	go func() {
		defer close(done)
		for ctx.Err() == nil {
			var retry <-chan time.Time
			if current := source.CurrentResourceSnapshot(); current != nil && !apply(current) {
				retry = time.After(5 * time.Second)
			}
			select {
			case <-ctx.Done():
				return
			case _, open := <-changes:
				if !open {
					return
				}
			case <-retry:
			}
		}
	}()
}

// Keep the controller's preference order. Both VPN protocols can supply
// internal resolvers. User-selected secondary servers retain direct dialing.
func policyDNS(primary, secondary string, enabled bool, policy []string) (string, string, bool, bool) {
	var valid []string
	seen := make(map[netip.Addr]bool)
	for _, raw := range policy {
		addr, err := netip.ParseAddr(strings.TrimSpace(raw))
		addr = addr.Unmap()
		if err != nil || addr.Zone() != "" || addr.IsUnspecified() || seen[addr] {
			continue
		}
		seen[addr] = true
		valid = append(valid, addr.String())
	}
	primary, secondary = strings.TrimSpace(primary), strings.TrimSpace(secondary)
	if primary == "auto" {
		primary = ""
		if len(valid) > 0 {
			primary = valid[0]
		}
	}
	enabled = enabled && primary != ""
	if !enabled {
		primary = ""
	}
	if secondary != "auto" {
		return primary, secondary, enabled, false
	}
	if enabled && len(valid) > 1 {
		for _, candidate := range valid[1:] {
			if !net.ParseIP(primary).Equal(net.ParseIP(candidate)) {
				return primary, candidate, true, true
			}
		}
		// A manually chosen primary may itself be the second policy server.
		return primary, valid[0], true, true
	}
	return primary, "114.114.114.114", enabled, false
}
