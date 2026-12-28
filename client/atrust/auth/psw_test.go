package auth

import (
	"crypto/rand"
	"crypto/rsa"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

func TestEncryptPKCS1v15Chunks(t *testing.T) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	plaintext := []byte(strings.Repeat("long-password-", 20))

	ciphertext, err := encryptPKCS1v15Chunks(&privateKey.PublicKey, plaintext)
	if err != nil {
		t.Fatal(err)
	}
	blockSize := privateKey.PublicKey.Size()
	if len(ciphertext)%blockSize != 0 || len(ciphertext) <= blockSize {
		t.Fatalf("expected multiple complete RSA blocks, got %d bytes", len(ciphertext))
	}

	decrypted := make([]byte, 0, len(plaintext))
	for offset := 0; offset < len(ciphertext); offset += blockSize {
		chunk, err := rsa.DecryptPKCS1v15(rand.Reader, privateKey, ciphertext[offset:offset+blockSize])
		if err != nil {
			t.Fatal(err)
		}
		decrypted = append(decrypted, chunk...)
	}
	if string(decrypted) != string(plaintext) {
		t.Fatal("decrypted chunks do not match the original plaintext")
	}
}

func TestPswImplReturnsAuthenticationError(t *testing.T) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"code":401,"message":"invalid credentials","data":{"graphCheckCodeEnable":0}}`)
	}))
	defer server.Close()

	session := newTLSTestSession(server)
	session.pubKey = privateKey.PublicKey.N.Text(16)
	session.pubKeyExp = strconv.Itoa(privateKey.PublicKey.E)
	session.antiReplayRand = "nonce"

	_, err = session.pswImpl("user", "password", "domain", "")
	if err == nil || !strings.Contains(err.Error(), "401: invalid credentials") {
		t.Fatalf("expected authentication error, got %v", err)
	}
}

func TestPswImplPreservesCaptchaChallenge(t *testing.T) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"code":401,"message":"captcha required","data":{"graphCheckCodeEnable":1}}`)
	}))
	defer server.Close()

	session := newTLSTestSession(server)
	session.pubKey = privateKey.PublicKey.N.Text(16)
	session.pubKeyExp = strconv.Itoa(privateKey.PublicKey.E)
	session.antiReplayRand = "nonce"

	graphCheckCodeEnable, err := session.pswImpl("user", "password", "domain", "")
	if err != nil || graphCheckCodeEnable != 1 {
		t.Fatalf("expected captcha challenge, got flag=%d err=%v", graphCheckCodeEnable, err)
	}
}

func TestPasswordRetainsSecondarySMSMode(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, id string
		mode     smsMode
	}{{"legacy", "", smsWithoutAuthID}, {"identified", "sms-id", smsWithAuthID}} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				fmt.Fprintf(w, `{"code":0,"data":{"ticket":"ticket","nextService":"auth/sms","nextServiceList":[{"authType":"auth/sms","authId":%q}]}}`, tc.id)
			}))
			defer server.Close()
			session := newTLSTestSession(server)
			session.pubKey, session.pubKeyExp = key.N.Text(16), strconv.Itoa(key.E)
			if _, err := session.pswImpl("user", "password", "domain", ""); err != nil {
				t.Fatal(err)
			}
			want := authStep{Service: "auth/sms", AuthID: tc.id, SMSMode: tc.mode}
			if session.nextStep != want {
				t.Fatalf("got %+v, want %+v", session.nextStep, want)
			}
		})
	}
}
