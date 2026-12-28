package tun

import (
	"errors"
	"net/netip"
)

// migrateVIP adds a usable replacement before moving DNS or deleting the previous address
// of the same family. An IPv4 VIP takes precedence while the IPv6 VIP stays assigned.
func migrateVIP(primary, previous, next netip.Addr, add, remove func(netip.Addr) error, moveDNS func(netip.Addr, netip.Addr) error) (netip.Addr, error) {
	if previous == next {
		return primary, nil
	}
	if err := add(next); err != nil {
		return primary, err
	}
	nextPrimary := primary
	if next.Is4() || !primary.Is4() {
		nextPrimary = next
	}
	moved := moveDNS != nil && primary != nextPrimary
	if moved {
		if err := moveDNS(primary, nextPrimary); err != nil {
			return primary, errors.Join(err, remove(next))
		}
	}
	if previous.IsValid() {
		if err := remove(previous); err != nil {
			if moved {
				err = errors.Join(err, moveDNS(nextPrimary, primary))
			}
			return primary, errors.Join(err, remove(next))
		}
	}
	return nextPrimary, nil
}
