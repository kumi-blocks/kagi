package kumi

import (
	"encoding/json"
	"reflect"
	"testing"
)

const testTenant = "0b5e2f1a-6c1d-4a7e-9f00-2f6b8c3d4e5f"

func buildAccessClaims(scope string, granted any) map[string]any {
	claims := map[string]any{
		"tokenType": "access-token",
		"tid":       testTenant,
		"azp":       testTenant + ".console",
		"scope":     scope,
		"aud":       []string{"casdoor-client"},
		"iat":       int64(1_800_000_000),
	}
	if granted != nil {
		claims[ScopesClaim] = granted
	}
	return claims
}

func TestApplyTokenRuleGrantsAllScopesWhenNoneRequested(t *testing.T) {
	claims := buildAccessClaims("openid profile", "nagare:read kura:write kura:read")

	if err := ApplyTokenRule(claims); err != nil {
		t.Fatal(err)
	}

	if claims["scope"] != "kura:read kura:write nagare:read" {
		t.Fatalf("scope = %q", claims["scope"])
	}
	if !reflect.DeepEqual(claims["aud"], []string{"kura", "nagare"}) {
		t.Fatalf("aud = %v", claims["aud"])
	}
	if claims["client_id"] != testTenant+".console" {
		t.Fatalf("client_id = %v", claims["client_id"])
	}
	if _, ok := claims[ScopesClaim]; ok {
		t.Fatal("kumi_scopes must not reach the token")
	}
}

func TestApplyTokenRuleKeepsOnlyTheGrantedPartOfTheRequest(t *testing.T) {
	claims := buildAccessClaims("openid kura:read kagi:users:write", []string{"kura:read", "kura:write"})

	if err := ApplyTokenRule(claims); err != nil {
		t.Fatal(err)
	}

	if claims["scope"] != "kura:read" {
		t.Fatalf("scope = %q", claims["scope"])
	}
	if !reflect.DeepEqual(claims["aud"], []string{"kura"}) {
		t.Fatalf("aud = %v", claims["aud"])
	}
}

func TestApplyTokenRuleGrantsNothingWhenTheRequestIsOutsideTheGrant(t *testing.T) {
	claims := buildAccessClaims("kagi:users:write", "kura:read")

	if err := ApplyTokenRule(claims); err != nil {
		t.Fatal(err)
	}

	if claims["scope"] != "" {
		t.Fatalf("scope = %q", claims["scope"])
	}
	if !reflect.DeepEqual(claims["aud"], []string{}) {
		t.Fatalf("aud = %v", claims["aud"])
	}
}

func TestApplyTokenRuleRefusesATokenWithoutTenant(t *testing.T) {
	for _, tid := range []any{nil, "", "acme", []string{"a", "b"}} {
		claims := buildAccessClaims("", "kura:read")
		claims["tid"] = tid

		if err := ApplyTokenRule(claims); err == nil {
			t.Fatalf("tid %v was accepted", tid)
		}
	}
}

func TestApplyTokenRuleGrantsNothingToASubjectWithoutScopes(t *testing.T) {
	claims := buildAccessClaims("kura:read", nil)

	if err := ApplyTokenRule(claims); err != nil {
		t.Fatal(err)
	}

	if claims["scope"] != "" || !reflect.DeepEqual(claims["aud"], []string{}) {
		t.Fatalf("claims = %v", claims)
	}
}

func TestApplyTokenRuleLeavesAnAlreadySignedTokenAsItIs(t *testing.T) {
	claims := buildAccessClaims("kura:read", nil)
	claims["client_id"] = testTenant + ".console"
	claims["aud"] = []any{"kura"}

	if err := ApplyTokenRule(claims); err != nil {
		t.Fatal(err)
	}

	if claims["scope"] != "kura:read" || !reflect.DeepEqual(claims["aud"], []any{"kura"}) {
		t.Fatalf("claims changed: %v", claims)
	}
}

func TestApplyTokenRuleOnlyDropsTheScopesOfOtherTokens(t *testing.T) {
	claims := map[string]any{"tokenType": "id-token", ScopesClaim: "kura:read", "scope": "openid"}

	if err := ApplyTokenRule(claims); err != nil {
		t.Fatal(err)
	}

	if _, ok := claims[ScopesClaim]; ok || claims["scope"] != "openid" {
		t.Fatalf("claims = %v", claims)
	}
}

func TestApplyTokenRuleReadsTheAudienceMapFromTheEnvironment(t *testing.T) {
	t.Setenv(audienceEnv, "kura=kura-api")
	claims := buildAccessClaims("", "kura:read nagare:read")

	if err := ApplyTokenRule(claims); err != nil {
		t.Fatal(err)
	}

	if !reflect.DeepEqual(claims["aud"], []string{"kura-api"}) {
		t.Fatalf("aud = %v", claims["aud"])
	}
}

func TestApplyTokenRuleSendsTheKirokuScopesToKiroku(t *testing.T) {
	claims := buildAccessClaims("", "kiroku:audit:read kiroku:audit:verify kagi:users:read")

	if err := ApplyTokenRule(claims); err != nil {
		t.Fatal(err)
	}

	if !reflect.DeepEqual(claims["aud"], []string{"kagi", "kiroku"}) {
		t.Fatalf("aud = %v", claims["aud"])
	}
	if audience, err := ReadResourceAudience(ResourcePrefix + "kiroku"); err != nil || audience != "kiroku" {
		t.Fatalf("kiroku resource = %q, %v", audience, err)
	}
}

func TestApplyTokenRuleRefusesAMalformedAudienceMap(t *testing.T) {
	t.Setenv(audienceEnv, "kura")

	if err := ApplyTokenRule(buildAccessClaims("", "kura:read")); err == nil {
		t.Fatal("a malformed audience map was accepted")
	}
}

func TestBuildHeaderTypeTypesOnlyTheAccessToken(t *testing.T) {
	cases := map[string]string{"access-token": "at+jwt", "id-token": "JWT", "refresh-token": "JWT", "": "JWT"}
	for tokenType, want := range cases {
		if got := BuildHeaderType(map[string]any{"tokenType": tokenType}); got != want {
			t.Errorf("%q: typ = %q, want %q", tokenType, got, want)
		}
	}
}

func TestIsGrantAllowedKeepsOnlyTheKumiGrants(t *testing.T) {
	if got := ListAllowedGrantTypes(); !reflect.DeepEqual(got, []string{"authorization_code", "client_credentials", "refresh_token"}) {
		t.Fatalf("allowed = %v", got)
	}
	for _, grantType := range []string{"password", "token", "id_token", "urn:ietf:params:oauth:grant-type:token-exchange", "urn:ietf:params:oauth:grant-type:jwt-bearer", "urn:ietf:params:oauth:grant-type:device_code"} {
		if IsGrantAllowed(grantType) {
			t.Errorf("%s is allowed", grantType)
		}
	}
}

func TestApplyTokenRuleCapsTheAccessTokenLifetime(t *testing.T) {
	claims := buildAccessClaims("", "kura:read")
	claims["exp"] = json.Number("1800003600")
	if err := ApplyTokenRule(claims); err != nil {
		t.Fatal(err)
	}
	if claims["exp"] != int64(1_800_000_300) {
		t.Fatalf("exp = %v", claims["exp"])
	}

	claims = buildAccessClaims("", "kura:read")
	claims["exp"] = json.Number("1800000060")
	if err := ApplyTokenRule(claims); err != nil || claims["exp"] != json.Number("1800000060") {
		t.Fatalf("exp = %v, %v", claims["exp"], err)
	}

	claims = buildAccessClaims("", "kura:read")
	delete(claims, "iat")
	if err := ApplyTokenRule(claims); err == nil {
		t.Fatal("an access token without iat was accepted")
	}
}

func TestCapAccessTokenHoursKeepsFiveMinutesAtMost(t *testing.T) {
	cases := map[float64]float64{168: MaxAccessTokenHours, 0: MaxAccessTokenHours, -1: MaxAccessTokenHours, 0.05: 0.05}
	for hours, want := range cases {
		if got := CapAccessTokenHours(hours); got != want {
			t.Errorf("%v: got %v, want %v", hours, got, want)
		}
	}
}

func TestApplyTokenRuleGivesTheOldAndTheNewNameOfARenamedScope(t *testing.T) {
	RegisterScopeAliases(map[string][]string{"kura:balances:write": {"kura:limits:write"}})
	t.Cleanup(func() { RegisterScopeAliases(nil) })
	claims := buildAccessClaims("kura:balances:write", "kura:limits:write kura:ledgers:read")

	if err := ApplyTokenRule(claims); err != nil {
		t.Fatal(err)
	}

	if claims["scope"] != "kura:balances:write kura:limits:write" {
		t.Fatalf("scope = %q", claims["scope"])
	}
	if got := ResolveScopeAlias("kura:balances:write"); !reflect.DeepEqual(got, []string{"kura:limits:write"}) {
		t.Fatalf("alias = %v", got)
	}
}
