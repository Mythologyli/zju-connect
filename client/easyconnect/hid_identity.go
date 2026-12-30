package easyconnect

import (
	"crypto/md5"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
	"unicode"
	"unicode/utf8"
)

// HIDOptions exposes device metadata only; the protocol fingerprint is derived
// internally. An empty Hostname uses the local system hostname.
type HIDOptions struct {
	MACAddress string
	Hostname   string
	Register   bool
}

func (o HIDOptions) form() (url.Values, error) {
	macAddress := strings.TrimSpace(o.MACAddress)
	if macAddress == "" {
		return nil, errors.New("gateway requires HID approval and authentication: provide -hid-mac to check the device status; add -hid-register to apply for binding")
	}
	mac, err := net.ParseMAC(macAddress)
	if err != nil || len(mac) != 6 {
		return nil, errors.New("hardware authentication requires a six-byte MAC address (-hid-mac)")
	}
	hostname := strings.TrimSpace(o.Hostname)
	if hostname == "" {
		hostname, err = os.Hostname()
		if err != nil {
			return nil, fmt.Errorf("get local hostname for hardware authentication: %w", err)
		}
	}
	if hostname == "" || len(hostname) > 255 || !utf8.ValidString(hostname) || strings.ContainsFunc(hostname, unicode.IsControl) {
		return nil, errors.New("hardware authentication requires a hostname of 1 to 255 UTF-8 bytes without control characters (-hid-hostname)")
	}
	// EasyConnect M7.6.8R2's MAC branch hashes the raw six address bytes, not
	// their formatted text, then uppercases the hex digest. This yields the
	// single 32-character primary HID used for both login and registration.
	// MD5 is required for wire compatibility, not as a cryptographic proof.
	// Native cached/disk-derived branches may produce a different identity.
	digest := md5.Sum(mac)
	return url.Values{
		"hid":        {strings.ToUpper(hex.EncodeToString(digest[:]))},
		"hostname":   {base64.StdEncoding.EncodeToString([]byte(hostname))},
		"macaddress": {strings.ReplaceAll(mac.String(), ":", "-")},
	}, nil
}
