package kumi

import "testing"

const otherTenant = "1c6f3a2b-7d2e-4b8f-a011-3a7c9d4e5f60"

func usePlatformTenant(t *testing.T, tenantID string) {
	t.Helper()
	before := platformTenant
	UsePlatformTenant(tenantID)
	t.Cleanup(func() { UsePlatformTenant(before) })
}

func TestOnlyAPersonOfThePlatformIsAnOperator(t *testing.T) {
	usePlatformTenant(t, testTenant)
	for name, tc := range map[string]struct{ user, app, want string }{
		"the platform":                         {testTenant, testTenant, "operator"},
		"a customer":                           {otherTenant, otherTenant, "person"},
		"a customer in an app of the platform": {otherTenant, testTenant, "person"},
		"the platform in an app of a customer": {testTenant, otherTenant, "person"},
	} {
		if got := BuildPersonCaller(tc.user, tc.app); got != tc.want {
			t.Errorf("%s = %q, want %q", name, got, tc.want)
		}
	}
	usePlatformTenant(t, "")
	if got := BuildPersonCaller("", ""); got != "person" {
		t.Fatalf("without a platform tenant nobody is an operator: %q", got)
	}
}

func TestAnAppIsAServiceOnlyInThePlatform(t *testing.T) {
	usePlatformTenant(t, testTenant)
	for name, tc := range map[string]struct {
		service, tenant, want string
	}{
		"an app of the platform": {"", testTenant, "app"},
		"an app of a customer":   {"", otherTenant, "app"},
		"the Kanri":              {"kanri", testTenant, "service:kanri"},
		"the Kanri elsewhere":    {"kanri", otherTenant, ""},
		"a malformed name":       {"kanri:x", testTenant, ""},
	} {
		got, err := BuildAppCaller(tc.service, tc.tenant)
		if got != tc.want || (err != nil) != (tc.want == "") {
			t.Errorf("%s = %q, %v, want %q", name, got, err, tc.want)
		}
	}
}

func TestApplyTokenRuleRefusesATokenThatDoesNotSayWhoCalls(t *testing.T) {
	for _, caller := range []any{nil, "", "admin", "service:", []string{"person", "operator"}} {
		claims := buildAccessClaims("", "kura:read")
		claims[CallerClaim] = caller
		if err := ApplyTokenRule(claims); err == nil {
			t.Errorf("the caller %v was accepted", caller)
		}
	}
}
