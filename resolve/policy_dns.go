package resolve

import (
	"context"
	"errors"
	"net"
	"time"
)

// LookupIP represents both NODATA and NXDOMAIN as IsNotFound. Neither
// indicates a transport failure.
func dnsNotFound(err error) bool {
	var e *net.DNSError
	return errors.As(err, &e) && e.IsNotFound
}

// The controller's internal DNS servers can answer concurrently. Give the
// preferred answer its priority window, bounded by the whole query timeout.
func lookupPolicyDNS(parent context.Context, priority, timeout time.Duration, primary, secondary func(context.Context) (net.IP, error)) (net.IP, error) {
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	type result struct {
		ip  net.IP
		err error
	}
	start := func(f func(context.Context) (net.IP, error)) <-chan result {
		done := make(chan result, 1)
		go func() { ip, err := f(ctx); done <- result{ip, err} }()
		return done
	}
	first, second := start(primary), start(secondary)
	window := time.NewTimer(priority)
	defer window.Stop()
	var fallback result
	var firstErr error
	preferFirst := true
	for first != nil || second != nil {
		select {
		case r := <-first:
			if r.err == nil {
				if err := parent.Err(); err != nil {
					return nil, err
				}
				return r.ip, nil
			}
			first, firstErr, preferFirst = nil, r.err, false
		case fallback = <-second:
			second = nil
		case <-window.C:
			preferFirst = false
		case <-ctx.Done():
			// Honor cancellation from the caller. An internal priority or query
			// deadline, however, should not discard an answer we already have.
			if err := parent.Err(); err != nil {
				return nil, err
			}
			select {
			case r := <-first:
				if r.err == nil {
					return r.ip, nil
				}
				firstErr = r.err
			default:
			}
			if second != nil {
				select {
				case fallback = <-second:
				default:
					fallback.err = ctx.Err()
				}
			}
			first, second, preferFirst = nil, nil, false
		}
		if !preferFirst && second == nil && fallback.err == nil {
			if err := parent.Err(); err != nil {
				return nil, err
			}
			return fallback.ip, nil
		}
	}
	if err := parent.Err(); err != nil {
		return nil, err
	}
	// Give both policy servers a chance to return an address. If neither
	// does, preserve a confirmed miss even when the other server timed out.
	if dnsNotFound(firstErr) {
		return nil, firstErr
	}
	if dnsNotFound(fallback.err) {
		return nil, fallback.err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return nil, errors.Join(firstErr, fallback.err)
}
