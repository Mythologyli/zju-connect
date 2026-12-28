package atrust

import "testing"

func TestNormalizePolicyDomainPreservesWildcardBoundary(t *testing.T) {
	if got := normalizePolicyDomain("*.example.com"); got != ".example.com" {
		t.Fatalf("wildcard domain = %q", got)
	}
	if got := normalizePolicyDomain("api.*.example.com"); got != "api.*.example.com" {
		t.Fatalf("glob pattern lost during parsing: %q", got)
	}
}
