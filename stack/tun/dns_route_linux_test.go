//go:build !android

package tun

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Only the fake ip command is on PATH. These tests need no network privileges.
func captureIPv6Commands(t *testing.T, fail string) func() string {
	t.Helper()
	dir := t.TempDir()
	logPath := filepath.Join(dir, "commands")
	script := "#!/bin/sh\necho \"$*\" >> \"$IP_LOG\"\n[ \"$2 $3\" != \"$FAIL_IP\" ]\n"
	if err := os.WriteFile(filepath.Join(dir, "ip"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	t.Setenv("IP_LOG", logPath)
	t.Setenv("FAIL_IP", fail)
	return func() string {
		b, err := os.ReadFile(logPath)
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(b))
	}
}

func TestLateIPv6DNSRoute(t *testing.T) {
	for _, tc := range []struct {
		name                         string
		hijack, initial, wantInstall bool
	}{
		{"late", true, false, true}, {"off", false, false, false}, {"initial", true, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			commands := captureIPv6Commands(t, "")
			s := &Stack{endpoint: &Endpoint{ip: net.IPv4(192, 0, 2, 1), ifceName: "tun-test"}, dnsHijack: tc.hijack}
			if tc.initial {
				s.endpoint.ip6 = net.ParseIP("2001:db8::1")
			}
			for _, host := range []string{"2001:db8::2", "2001:db8::2", "2001:db8::3"} {
				if err := s.updateIPv6(net.ParseIP(host)); err != nil {
					t.Fatal(err)
				}
			}
			got := commands()
			if strings.Count(got, "address replace") != 2 || !s.endpoint.ip6.Equal(net.ParseIP("2001:db8::3")) || !s.endpoint.ip.Equal(net.IPv4(192, 0, 2, 1)) {
				t.Fatal(got)
			}
			if !tc.wantInstall {
				if s.endpoint.removeDNS6 != nil || strings.Contains(got, "route ") || strings.Contains(got, "rule ") {
					t.Fatal(got)
				}
				return
			}
			if strings.Count(got, "route add") != 1 || strings.Count(got, "rule add") != 1 ||
				!strings.Contains(got, "default dev tun-test table 1897") ||
				!strings.Contains(got, "iif lo ipproto 17 dport 53 lookup 1897") || s.endpoint.removeDNS6 == nil {
				t.Fatal(got)
			}
			if err := s.endpoint.removeDNS6(); err != nil {
				t.Fatal(err)
			}
			lines := strings.Split(got, "\n")
			want := strings.Replace(lines[2], "rule add", "rule del", 1) + "\n" +
				strings.Replace(lines[1], "route add", "route del", 1)
			if !strings.HasSuffix(commands(), want) {
				t.Fatal("missing exact cleanup", commands())
			}
		})
	}
}

func TestLateIPv6DNSRollback(t *testing.T) {
	for _, failure := range []string{"route add", "rule add"} {
		t.Run(failure, func(t *testing.T) {
			commands := captureIPv6Commands(t, failure)
			s := &Stack{endpoint: &Endpoint{ip: net.IPv4(192, 0, 2, 1), ifceName: "tun-test"}, dnsHijack: true}
			addr := net.ParseIP("2001:db8::2")
			if err := s.updateIPv6(addr); err == nil || s.endpoint.ip6 != nil || s.endpoint.removeDNS6 != nil {
				t.Fatal("committed address after route failure", err)
			}
			got := commands()
			if !strings.HasSuffix(got, "-6 address del 2001:db8::2/128 dev tun-test") ||
				strings.Contains(got, "rule del") || strings.Contains(got, "route del") != (failure == "rule add") {
				t.Fatal("rollback must only remove owned state", got)
			}
			t.Setenv("FAIL_IP", "")
			if err := s.updateIPv6(addr); err != nil || !s.endpoint.ip6.Equal(addr) {
				t.Fatal("retry failed", err)
			}
		})
	}
}
