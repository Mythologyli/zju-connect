package easyconnect

import (
	"encoding/base64"
	"os"
	"strings"
	"testing"
)

func TestHIDFromMAC(t *testing.T) {
	for _, mac := range []string{"02:ab:00:00:00:01", "02-AB-00-00-00-01", "02ab.0000.0001"} {
		t.Run(mac, func(t *testing.T) {
			form, err := (HIDOptions{MACAddress: mac, Hostname: "TEST-PC"}).form()
			if err != nil {
				t.Fatal(err)
			}
			// Known raw-byte fingerprint, not MD5 of the formatted address.
			if form.Get("hid") != "3EF96F2439D01059F419D5256CA4F037" || form.Get("macaddress") != "02-ab-00-00-00-01" || form.Get("hostname") != "VEVTVC1QQw==" {
				t.Fatalf("generated identity = %v", form)
			}
		})
	}
}

func TestHIDHostname(t *testing.T) {
	hostname, err := os.Hostname()
	if err != nil {
		t.Fatal(err)
	}
	options := testHIDOptions()
	options.Hostname = ""
	form, err := options.form()
	if err != nil || form.Get("hostname") != base64.StdEncoding.EncodeToString([]byte(hostname)) {
		t.Fatalf("default hostname: %v, %v", form, err)
	}
	options.Hostname = "测试电脑"
	form, err = options.form()
	if err != nil || form.Get("hostname") != "5rWL6K+V55S16ISR" {
		t.Fatalf("Unicode hostname: %v, %v", form, err)
	}
}

func TestHIDIdentityValidation(t *testing.T) {
	for _, options := range []HIDOptions{
		{},
		{MACAddress: "not-a-mac"},
		{MACAddress: "02:00:00:00:00:00:00:01"},
		{MACAddress: "02:00:00:00:00:01", Hostname: strings.Repeat("a", 256)},
		{MACAddress: "02:00:00:00:00:01", Hostname: "bad\x00host"},
		{MACAddress: "02:00:00:00:00:01", Hostname: "\xff"},
	} {
		if _, err := options.form(); err == nil {
			t.Fatalf("accepted invalid options: %+v", options)
		}
	}
}
