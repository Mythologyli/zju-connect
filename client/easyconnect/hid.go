package easyconnect

import (
	"errors"
	"fmt"
)

var errHIDRequired = errors.New("hardware ID required")

// Official portal status meanings (jssdk/common/errcode.js):
// 20046: hardware verification failed; offer a terminal binding application.
// 20200: application submitted; login is not allowed until approval.
// 20202: a pending application already exists.
// 20203: an approved record already exists (not a final login success).
// 20205: the hardware fingerprint registration limit has been reached.
// 20210: invalid hardware fingerprint submission parameters.
// Pending states return immediately. Other errors retain their gateway code
// and message; 20046 alone identifies neither a format error nor a quota.
const (
	hidCodeVerificationFailed = "20046"
	hidCodeSubmitted          = "20200"
	hidCodeApprovalPending    = "20202"
)

// ErrHIDApprovalPending means the gateway has not authorized this device yet.
var ErrHIDApprovalPending = errors.New("hardware ID approval pending")

// ErrHIDRegistrationRequired means the gateway requires a binding application.
var ErrHIDRegistrationRequired = errors.New("hardware ID registration required")

// HIDApprovalPendingError carries the gateway's pending status without tokens.
type HIDApprovalPendingError struct {
	Code      string
	Message   string
	AdminHint string
}

func (e *HIDApprovalPendingError) Error() string {
	message := fmt.Sprintf("hardware ID approval pending (code %s): %s; run again with the same -hid-mac to check approval status", e.Code, e.Message)
	if e.AdminHint != "" {
		message += "; administrator: " + e.AdminHint
	}
	return message
}

func (e *HIDApprovalPendingError) Unwrap() error { return ErrHIDApprovalPending }

// registrationAttempted belongs to one password authentication attempt and
// survives repeated HID factors. No approval polling is performed.
func (c *Client) loginHID(registrationAttempted *bool) error {
	form, err := c.hid.form()
	if err != nil {
		return err
	}
	config, err := c.requestAuth(c.lifecycleCtx, "/por/hardid.csp?manual_submit=1&apiversion=1", nil)
	if err != nil {
		return fmt.Errorf("get hardware authentication configuration: %w", err)
	}
	if config.ErrorCode != "1" {
		return config.failure("hardware authentication configuration")
	}
	if config.TwfID != "" {
		c.twfID = config.TwfID
	}
	path := "/por/login_hid.csp?manual_submit=1&apiversion=1"
	switch config.Result {
	case "1": // The gateway requests registration directly; still require opt-in.
		if !c.hid.Register {
			return fmt.Errorf("%w: use -hid-register to apply for binding", ErrHIDRegistrationRequired)
		}
		if !*registrationAttempted {
			path = "/por/submithid.csp?apiversion=1"
			*registrationAttempted = true
		} else {
			form.Set("ignore", "0")
		}
	case "2":
		form.Set("ignore", "0")
	default:
		return fmt.Errorf("unsupported hardware authentication type %q", config.Result)
	}
	reply, err := c.requestAuth(c.lifecycleCtx, path, form)
	if err != nil {
		return fmt.Errorf("hardware authentication: %w", err)
	}
	if reply.TwfID != "" {
		c.twfID = reply.TwfID
	}
	if reply.ErrorCode == hidCodeVerificationFailed && !*registrationAttempted {
		if !c.hid.Register {
			return fmt.Errorf("%w (code %s): use -hid-register to apply for binding", ErrHIDRegistrationRequired, reply.ErrorCode)
		}
		*registrationAttempted = true
		// The registration endpoint takes only hid, hostname and macaddress,
		// without the login request's manual_submit query or ignore field.
		form.Del("ignore")
		reply, err = c.requestAuth(c.lifecycleCtx, "/por/submithid.csp?apiversion=1", form)
		if err != nil {
			return fmt.Errorf("submit hardware registration: %w", err)
		}
		if reply.TwfID != "" {
			c.twfID = reply.TwfID
		}
	}
	if reply.ErrorCode != hidCodeSubmitted && reply.ErrorCode != hidCodeApprovalPending {
		return c.handleAuthResponse(reply)
	}
	message := reply.Note
	if message == "" {
		message = reply.Message
	}
	adminHint := reply.AdminHint
	if adminHint == "" {
		adminHint = config.AdminHint
	}
	return &HIDApprovalPendingError{Code: reply.ErrorCode, Message: message, AdminHint: adminHint}
}
