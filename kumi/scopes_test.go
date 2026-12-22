package kumi

import (
	"os"
	"testing"

	"github.com/kumi-blocks/libs/kumi-auth/go/auth"
	"github.com/kumi-blocks/libs/kumi-testkit/go/authtest"
)

func TestMain(m *testing.M) {
	UseScopeRule(func(string, auth.Caller, string) bool { return true })
	os.Exit(m.Run())
}

// TestApplyTokenRuleDropsWhatTheCallerMayNotHaveAnyMore follows ADR 42 rule 7: the grant was stored before the scope said
// who takes it.
func TestApplyTokenRuleDropsWhatTheCallerMayNotHaveAnyMore(t *testing.T) {
	before := scopeRule.Load()
	t.Cleanup(func() { scopeRule.Store(before) })
	UseScopeRule(func(scope string, caller auth.Caller, tenantID string) bool {
		return tenantID == testTenant && (scope == "kura:read" || caller == auth.CallerPerson)
	})
	const granted = "kagi:idps:write kura:read"
	for caller, want := range map[string]string{"app": "kura:read", "person": "kagi:idps:write kura:read"} {
		claims := buildAccessClaims("", granted)
		claims[CallerClaim] = caller
		if err := ApplyTokenRule(claims); err != nil {
			t.Fatal(err)
		}
		if claims["scope"] != want {
			t.Errorf("%s = %q, want %q", caller, claims["scope"], want)
		}
	}

	scopeRule.Store(nil)
	claims := buildAccessClaims("", granted)
	if err := ApplyTokenRule(claims); err != nil {
		t.Fatal(err)
	}
	if claims["scope"] != "" {
		t.Fatalf("a token got scopes without a rule: %q", claims["scope"])
	}
}

// TestOnlyTheCallerClaimTellsCallersApart keeps the rule of who calls in the scopes (ADR 42).
func TestOnlyTheCallerClaimTellsCallersApart(t *testing.T) {
	findings, err := authtest.FindCallerChecks(".", authtest.CallerCheckException{
		File: "caller.go", Function: "isPlatformTenant", Reason: "Signs the kind of caller, which every other code reads.",
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, finding := range findings {
		t.Error(finding)
	}
}

func TestEveryOpenRouteSaysWhy(t *testing.T) {
	for pattern, route := range ListOpenRoutes() {
		if route.Reason == "" || route.Class != auth.OpenPublic && route.Class != auth.OpenToken {
			t.Errorf("%s = %+v", pattern, route)
		}
	}
}
