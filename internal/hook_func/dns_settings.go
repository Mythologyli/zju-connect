package hook_func

import (
	"errors"
	"net/netip"
	"strings"
)

// networksetup can return link-local addresses scoped to an interface.
// Keep each string unchanged so the original service can be restored.
func parseNetworkSetupDNS(out string) ([]string, error) {
	var previous []string
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "There aren't any DNS Servers set on ") {
			continue
		}
		if _, err := netip.ParseAddr(line); err != nil {
			return nil, errors.New("unrecognized networksetup DNS settings")
		}
		previous = append(previous, line)
	}
	if len(previous) == 0 {
		return []string{"Empty"}, nil
	}
	return previous, nil
}
