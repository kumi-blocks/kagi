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

func TestCheckIssuedTokenRefusesMoneyWithoutBinding(t *testing.T) {
	unbound := map[string]any{"scope": "kura:ledgers:read kura:holds:write"}
	if err := CheckIssuedToken(unbound, ""); !errors.Is(err, ErrUnboundMoney) {
		t.Fatalf("err = %v", err)
	}
	bound := map[string]any{"scope": "kura:holds:write", "cnf": map[string]any{"jkt": "thumbprint"}}
	if err := CheckIssuedToken(bound, "urn:kumi:kura"); err != nil {
		t.Fatal(err)
	}
	if err := CheckIssuedToken(map[string]any{"scope": "kura:ledgers:read"}, ""); err != nil {
		t.Fatal(err)
	}
}

func TestCheckTokenTargetRefusesOnlyAResourceWithoutScope(t *testing.T) {
	if err := CheckTokenTarget(map[string]any{"scope": ""}, "urn:kumi:nagare"); !errors.Is(err, ErrInvalidTarget) {
		t.Fatalf("err = %v, want invalid target", err)
	}
	if err := CheckTokenTarget(map[string]any{"scope": ""}, ""); err != nil {
		t.Fatalf("no resource asked: %v", err)
	}
	if err := CheckTokenTarget(map[string]any{"scope": "kura:transactions:write"}, "urn:kumi:kura"); err != nil {
		t.Fatalf("a money scope is not the target rule's business: %v", err)
	}
}

func TestCheckMoneyBindingNeedsAKeyOnlyForMoney(t *testing.T) {
	money := map[string]any{"scope": "kura:ledgers:read kura:holds:write"}
	if err := CheckMoneyBinding(money, ""); !errors.Is(err, ErrUnboundMoney) {
		t.Fatalf("err = %v, want unbound money", err)
	}
	if err := CheckMoneyBinding(money, "thumbprint"); err != nil {
		t.Fatal(err)
	}
	if err := CheckMoneyBinding(map[string]any{"scope": "kura:ledgers:read"}, ""); err != nil {
		t.Fatal(err)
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

func TestReadResourceAudienceKnowsTheProducts(t *testing.T) {
	if audience, err := ReadResourceAudience("urn:kumi:kura"); err != nil || audience != "kura" {
		t.Fatalf("audience = %q, %v", audience, err)
	}
	if audience, err := ReadResourceAudience(""); err != nil || audience != "" {
		t.Fatalf("empty resource = %q, %v", audience, err)
	}
	if !IsDPoPAlgorithmAllowed("ES256") || IsDPoPAlgorithmAllowed("RS256") {
		t.Fatal("DPoP algorithms")
	}
}
