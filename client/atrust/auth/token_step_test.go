package auth

import (
	"encoding/json"
	"testing"
)

func TestRegressionTokenStep(t *testing.T) {
	for _, s := range []string{`{"nextService":"auth/token","subtype":"totp"}`, `{"nextService":"auth/token","nextServiceList":[{"authType":"auth/token","subType":"totp"}]}`, `{"nextServiceList":[{"authType":"auth/token","subType":"totp"}]}`} {
		var v authStepData
		if err := json.Unmarshal([]byte(s), &v); err != nil {
			t.Fatal(err)
		}
		if got := authStepFromData(v).Service; got != "auth/totp" {
			t.Fatalf("%s -> %s", s, got)
		}
	}
}
