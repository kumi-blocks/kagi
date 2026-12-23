package kumi

import (
	"errors"
	"reflect"
	"testing"
)

func TestApplyTokenRuleBindsTheAudienceToTheResource(t *testing.T) {
	claims := buildAccessClaims("", "nagare:subscriptions:read kura:ledgers:read kura:transactions:write")
	claims["aud"] = []any{"urn:kumi:kura"}

	if err := ApplyTokenRule(claims); err != nil {
		t.Fatal(err)
	}

	if !reflect.DeepEqual(claims["aud"], []string{"kura"}) {
		t.Fatalf("aud = %v", claims["aud"])
	}
	if claims["scope"] != "kura:ledgers:read kura:transactions:write" {
		t.Fatalf("scope = %q", claims["scope"])
	}
}

func TestApplyTokenRuleRefusesAnUnknownResource(t *testing.T) {
	for _, resource := range []string{"https://kura.example", "urn:kumi:", "urn:kumi:ledger", "urn:other:kura"} {
		claims := buildAccessClaims("", "kura:ledgers:read")
		claims["aud"] = []any{resource}
		if err := ApplyTokenRule(claims); !errors.Is(err, ErrInvalidTarget) {
			t.Errorf("resource %q: err = %v", resource, err)
		}
	}
}

func TestApplyTokenRuleLeavesTheAudienceOfAResourceWithoutScopes(t *testing.T) {
	claims := buildAccessClaims("", "kura:ledgers:read")
	claims["aud"] = []any{"urn:kumi:nagare"}

	if err := ApplyTokenRule(claims); err != nil {
		t.Fatal(err)
	}
	if claims["scope"] != "" || !reflect.DeepEqual(claims["aud"], []string{"nagare"}) {
		t.Fatalf("claims = %v", claims)
	}
	if err := CheckIssuedToken(claims, "urn:kumi:nagare"); !errors.Is(err, ErrInvalidTarget) {
		t.Fatalf("err = %v, want invalid target", err)
	}
}

func TestAScopeTheCatalogMarksAsMoneyNeedsABoundToken(t *testing.T) {
	before := moneyScopes.Load()
	t.Cleanup(func() { moneyScopes.Store(before) })
	UseMoneyScopes([]string{"mamori:decisions:write"})
	for _, scope := range []string{"mamori:decisions:write", "kura:transactions:write"} {
		claims := map[string]any{"scope": scope}
		if err := CheckMoneyBinding(claims, ""); !errors.Is(err, ErrUnboundMoney) {
			t.Errorf("%s unbound: %v", scope, err)
		}
		if err := CheckMoneyBinding(claims, "thumbprint"); err != nil {
			t.Errorf("%s bound: %v", scope, err)
		}
	}
	if err := CheckMoneyBinding(map[string]any{"scope": "mamori:policies:read"}, ""); err != nil {
		t.Errorf("a read: %v", err)
	}
}

func TestApplyTokenRuleDropsMoneyFromAPersonWithoutMFA(t *testing.T) {
	cases := []struct {
		name  string
		amr   any
		scope string
	}{
		{"password only", []any{"pwd"}, "kura:ledgers:read"},
		{"federated only", []any{"fed"}, "kura:ledgers:read"},
		{"no method", []any{}, "kura:ledgers:read"},
		{"with mfa", []any{"pwd", "otp", "mfa"}, "kura:holds:write kura:ledgers:read kura:transactions:write"},
		{"an app", nil, "kura:holds:write kura:ledgers:read kura:transactions:write"},
		{"tenant without mfa", []any{"pwd"}, "kura:holds:write kura:ledgers:read kura:transactions:write"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			claims := buildAccessClaims("", "kura:ledgers:read kura:transactions:write kura:holds:write")
			if tc.amr != nil {
				claims["amr"] = tc.amr
			}
			if tc.name == "tenant without mfa" {
				claims[MFAPolicyClaim] = MFAPolicyOptional
			}
			if err := ApplyTokenRule(claims); err != nil {
				t.Fatal(err)
			}
			if claims["scope"] != tc.scope {
				t.Fatalf("scope = %q, want %q", claims["scope"], tc.scope)
			}
		})
	}
}

func TestBuildAuthMethodsNamesTheFactors(t *testing.T) {
	cases := []struct {
		federated, second bool
		want              []string
	}{
		{false, false, []string{"pwd"}},
		{true, false, []string{"fed"}},
		{false, true, []string{"pwd", "otp", "mfa"}},
		{true, true, []string{"fed", "otp", "mfa"}},
	}
	for _, tc := range cases {
		if got := BuildAuthMethods(tc.federated, tc.second); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("BuildAuthMethods(%v, %v) = %v", tc.federated, tc.second, got)
		}
	}
	if ReadAuthMethods(map[string]any{}) != nil || !reflect.DeepEqual(ReadAuthMethods(map[string]any{"amr": []any{"pwd", "mfa"}}), []string{"pwd", "mfa"}) {
		t.Fatal("ReadAuthMethods")
	}
	if got := ReadAuthMethods(map[string]any{"amr": []any{}}); got == nil || len(got) != 0 {
		t.Fatalf("an empty amr is a person's token: %v", got)
	}
}

func TestReadAuthTime(t *testing.T) {
	for name, tc := range map[string]struct {
		claims map[string]any
		want   int64
	}{
		"a signed token":    {map[string]any{"auth_time": float64(1700000000)}, 1700000000},
		"an app's token":    {map[string]any{}, 0},
		"not a NumericDate": {map[string]any{"auth_time": "yesterday"}, 0},
	} {
		if got := ReadAuthTime(tc.claims); got != tc.want {
			t.Errorf("%s: %d, want %d", name, got, tc.want)
		}
	}
}
