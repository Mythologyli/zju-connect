package atrust

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"time"

	"github.com/mythologyli/zju-connect/client/atrust/auth"
	"github.com/mythologyli/zju-connect/log"
)

func (c *Client) SessionFailure() <-chan error { return c.sessionFailure }

func (c *Client) sessionSID() (string, error) {
	c.sessionMu.RLock()
	defer c.sessionMu.RUnlock()
	return c.SID, c.sessionErr
}

func (c *Client) setSessionSID(sid string, err error) {
	c.sessionMu.Lock()
	changed := c.SID != sid || err != nil
	if changed {
		c.tcpSessionRevision++
	}
	c.SID, c.sessionErr = sid, err
	c.sessionMu.Unlock()

}

// The monitor owns the control session. A poll cannot commit a late logout
// from the old SID after a rotation, or race a refresh updating the cookie jar.
type sessionMonitor struct {
	resources    func(context.Context) (auth.LoginResult, error)
	refresh      func(context.Context) (auth.LoginResult, error)
	poll         func(context.Context, string) (auth.EventBatch, error)
	report       func(context.Context, netip.Addr) (auth.LoginResult, error)
	data         auth.ClientAuthData
	save         func([]byte) error
	interval     time.Duration
	initialCheck bool
}

func (m *sessionMonitor) persist(cookies []auth.Cookie) {
	if m.save == nil || (cookies != nil && slices.Equal(cookies, m.data.Cookies)) {
		return
	}
	data := m.data
	data.Cookies = cookies
	encoded, err := json.Marshal(data)
	if err == nil {
		err = m.save(encoded)
	}
	if err != nil {
		log.Printf("Failed to save aTrust session state: %v", err)
	} else {
		m.data = data
	}
}

// A startup failure must not rewrite an unrelated controller's data or
// replace the user's saved device identity with a partially built setup.
func (m *sessionMonitor) clearRejectedCookies(host string, err error) {
	if m.save == nil || !errors.Is(err, auth.ErrSessionInvalid) {
		return
	}
	cookies := slices.DeleteFunc(slices.Clone(m.data.Cookies), func(cookie auth.Cookie) bool {
		return cookie.BelongsToController(host)
	})
	if len(cookies) != len(m.data.Cookies) {
		m.persist(cookies)
	}
}

func (c *Client) startSessionMonitor(m sessionMonitor) error {
	c.sessionMu.Lock()
	defer c.sessionMu.Unlock()
	if err := c.lifecycleCtx.Err(); err != nil {
		return err
	}
	if c.refreshDone != nil {
		return errors.New("aTrust session maintenance already running")
	}
	done := make(chan struct{})
	c.refreshDone = done
	go func() {
		defer close(done)
		if err := m.run(c); errors.Is(err, auth.ErrSessionInvalid) {
			c.setSessionSID("", err)
			c.lifecycleCancel()
			c.closeL3()
			m.persist(nil)
			select {
			case c.sessionFailure <- err:
			default:
			}
		}
	}()
	return nil
}

func earlier(a, b time.Time) time.Time {
	if a.IsZero() || !b.IsZero() && b.Before(a) {
		return b
	}
	return a
}

func (m *sessionMonitor) run(c *Client) error {
	ctx := c.lifecycleCtx
	var nextRefresh, nextPoll, nextReport, nextResources time.Time
	var accessIP netip.Addr
	var reportDenied bool
	var resourceRecheckAfter time.Time
	if m.initialCheck {
		nextRefresh = time.Now()
	} else if m.interval > 0 {
		nextRefresh = time.Now().Add(m.interval)
	}
	if m.report != nil {
		nextReport = time.Now()
	}
	cursor := ""
	retry := time.Second
	for ctx.Err() == nil {
		deadline := earlier(nextRefresh, earlier(nextReport, nextResources))
		if !deadline.IsZero() && !time.Now().Before(deadline) {
			refresh := deadline.Equal(nextRefresh)
			var snap auth.LoginResult
			var err error
			if refresh {
				snap, err = m.refresh(ctx)
				if err == nil && m.resources != nil {
					nextResources = time.Now()
				}
			} else if deadline.Equal(nextResources) {
				nextResources = time.Time{}
				snap, err = m.resources(ctx)
				if err == nil {
					resourceRecheckAfter = time.Time{}
				} else if errors.Is(err, auth.ErrSessionRecheck) && !time.Now().Before(resourceRecheckAfter) {
					// A successful refresh immediately fetches resources again. Bound
					// that cycle even when periodic maintenance is disabled.
					nextRefresh = time.Now()
					resourceRecheckAfter = nextRefresh.Add(time.Minute)
				}
				if errors.Is(err, auth.ErrSessionInvalid) {
					return err
				}
				if ctx.Err() != nil {
					return ctx.Err()
				}
				if err != nil {
					log.Printf("aTrust resource refresh failed: %v", err)
					nextResources = time.Now().Add(time.Minute)
					if snap.SID == "" {
						continue
					}
					// Persist the accepted cookie rotation independently of the policy retry.
					err = nil
				}
			} else {
				snap, err = m.report(ctx, accessIP)
				reportDenied = errors.Is(err, auth.ErrSessionRecheck)
				nextReport = time.Now().Add(time.Minute)
			}
			if errors.Is(err, auth.ErrSessionInvalid) {
				return err
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if refresh {
				// A disabled periodic timer must not discard a pending explicit
				// check after a transient failure. Stop retrying on success.
				delay := m.interval
				if err != nil && (delay <= 0 || delay > time.Minute) {
					delay = time.Minute
				}
				nextRefresh = time.Time{}
				if delay > 0 {
					nextRefresh = time.Now().Add(delay)
				}
			}
			if err != nil {
				if refresh {
					log.Printf("aTrust session refresh failed: %v", err)
					if m.report != nil {
						nextReport = time.Now().Add(time.Minute)
					}
				} else if errors.Is(err, auth.ErrEnvironmentUnavailable) {
					// Wait for new authentication material instead of trying
					// to report with a stale key every minute.
					nextReport = time.Time{}
				} else {
					log.Printf("aTrust environment update failed: %v", err)
					if reportDenied {
						nextRefresh = time.Now()
					}
				}
				continue
			}
			old, _ := c.sessionSID()
			if old != snap.SID {
				cursor = ""
			}
			// A denied report may trigger a refresh that rotates the SID.
			// Preserve its backoff to avoid an unbounded request loop.
			if refresh && m.report != nil && !reportDenied && (old != snap.SID || nextReport.IsZero()) {
				nextReport = time.Now()
			}
			c.setSessionSID(snap.SID, nil)
			m.persist(snap.Cookies)
			if refresh {
				log.Println("aTrust session refreshed")
			}
			continue
		}
		if m.poll == nil && deadline.IsZero() {
			return nil
		}
		if m.poll == nil || time.Now().Before(nextPoll) {
			until := deadline
			if m.poll != nil {
				until = earlier(until, nextPoll)
			}
			timer := time.NewTimer(time.Until(until))
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
			continue
		}

		// Bound the long poll by the next scheduled maintenance operation.
		pollCtx := ctx
		var cancel context.CancelFunc
		if !deadline.IsZero() {
			pollCtx, cancel = context.WithDeadline(ctx, deadline)
		}
		started := time.Now()
		batch, err := m.poll(pollCtx, cursor)
		expired := errors.Is(pollCtx.Err(), context.DeadlineExceeded)
		if cancel != nil {
			cancel()
		}
		if errors.Is(err, auth.ErrSessionInvalid) {
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if batch.Recheck {
			// A denial can arrive exactly as the next report becomes due.
			// Recheck first, even if the poll deadline also expired.
			nextRefresh = earlier(deadline, time.Now())
		}
		if errors.Is(err, auth.ErrEventsUnsupported) {
			log.Println("aTrust controller does not support session events")
			m.poll = nil
			continue
		}
		if err != nil {
			if expired {
				continue
			}
			if retry == time.Second {
				log.Printf("aTrust event channel interrupted: %v", err)
			}
			nextPoll = time.Now().Add(retry)
			retry = min(2*retry, time.Minute)
			continue
		}
		retry = time.Second
		nextPoll = started.Add(time.Second)
		cursor = batch.Cursor
		if batch.ResourcesChanged && m.resources != nil {
			nextResources = time.Now()
		}
		if m.report != nil && (batch.PolicyChanged || batch.AccessIP.IsValid() && batch.AccessIP != accessIP) {
			if batch.AccessIP.IsValid() {
				accessIP = batch.AccessIP
			}
			if !reportDenied {
				nextReport = time.Now()
			}
		}
	}
	return ctx.Err()
}
