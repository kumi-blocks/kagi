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

func TestAnAppIsAServiceOnlyInThePlatformOrByAConnection(t *testing.T) {
	usePlatformTenant(t, testTenant)
	for name, tc := range map[string]struct {
		service, tenant, want string
		connection            bool
	}{
		"an app of the platform":           {"", testTenant, "app", false},
		"an app of a customer":             {"", otherTenant, "app", false},
		"the Kanri":                        {"kanri", testTenant, "service:kanri", false},
		"the Kanri elsewhere":              {"kanri", otherTenant, "", false},
		"a connection of a customer":       {"kura", otherTenant, "service:kura", true},
		"a connection of a BYOC":           {"kura", testTenant, "service:kura", true},
		"a connection of nobody":           {"", otherTenant, "", true},
		"a malformed name":                 {"kanri:x", testTenant, "", false},
		"a malformed name in a connection": {"kura:x", otherTenant, "", true},
	} {
		got, err := BuildAppCaller(tc.service, tc.connection, tc.tenant)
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
