package resolve

import (
	"context"
	"errors"
	"net"
	"time"
)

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
			default:
			}
			if second != nil {
				select {
				case fallback = <-second:
				default:
					return nil, ctx.Err()
				}
			}
			if fallback.err == nil {
				return fallback.ip, nil
			}
			return nil, ctx.Err()
		}
		if !preferFirst && second == nil && fallback.err == nil {
			if err := parent.Err(); err != nil {
				return nil, err
			}
			return fallback.ip, nil
		}
	}
	return nil, errors.Join(firstErr, fallback.err)
}
