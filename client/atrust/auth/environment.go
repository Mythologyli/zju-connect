package auth

import "errors"

type loginTicket struct {
	Ticket string           `json:"ticket"`
	Env    loginEnvironment `json:"env"`
}

type loginEnvironment struct {
	Need   *reportRequired `json:"need"`
	Timing string          `json:"timing"`
}

// Older gateways omit need. Only an explicit false disables their default
// pre-login report. Some Passport versions encode booleans as 0 or 1.
type reportRequired bool

func (v *reportRequired) UnmarshalJSON(raw []byte) error {
	switch string(raw) {
	case "1", "true":
		*v = true
	case "0", "false":
		*v = false
	default:
		return errors.New("invalid aTrust login environment requirement")
	}
	return nil
}
