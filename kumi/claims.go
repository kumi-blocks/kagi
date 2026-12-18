package kumi

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"regexp"
	"slices"
	"sort"
	"strings"
)

const (
	ScopesClaim          = "kumi_scopes"
	audienceEnv          = "KUMI_SCOPE_AUDIENCES"
	defaultAudienceSpecs = "kura=kura,nagare=nagare,kanri=kanri,kagi=kagi,kiroku=kiroku"
)

const DeviceCodeGrantType = "urn:ietf:params:oauth:grant-type:device_code"

const (
	accessTokenType      = "at+jwt"
	defaultJwtHeaderType = "JWT"

	MaxAccessTokenSeconds = 300
	MaxAccessTokenHours   = float64(MaxAccessTokenSeconds) / 3600
)

var allowedGrantTypes = map[string]bool{
	"authorization_code": true,
	"client_credentials": true,
	"refresh_token":      true,
}

var tenantIdPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

func ApplyTokenRule(claims map[string]any) error {
	if !IsAccessToken(claims) {
		delete(claims, ScopesClaim)
		return nil
	}

	if !tenantIdPattern.MatchString(readString(claims["tid"])) {
		return fmt.Errorf("kumi: the access token has no valid tid, set the tid attribute of the application")
	}
	if err := capExpiration(claims); err != nil {
		return err
	}

	granted, ok := claims[ScopesClaim]
	if _, signed := claims["client_id"]; !ok && signed {
		return nil
	}
	delete(claims, ScopesClaim)

	requested := splitScopes(readString(claims["scope"]))
	scopes := intersectScopes(appendAliasTargets(requested), splitScopes(readString(granted)))
	scopes = dropUnprovenMoneyScopes(claims, appendRequestedAliases(scopes, requested))
	audiences, err := buildAudiences(scopes)
	if err != nil {
		return err
	}
	if resource, ok := readResource(claims); ok {
		audience, err := ReadResourceAudience(resource)
		if err != nil {
			return err
		}
		if scopes, err = keepAudienceScopes(scopes, audience); err != nil {
			return err
		}
		audiences = []string{audience}
	}
	claims["scope"] = strings.Join(scopes, " ")
	claims["aud"] = audiences
	claims["client_id"] = readString(claims["azp"])
	return nil
}

// CapAccessTokenHours keeps the access token lifetime of an application at most 5 minutes (ADR 03): a revoked
// credential or a stale decision lives no longer than that without the revocation event
func CapAccessTokenHours(hours float64) float64 {
	if hours <= 0 || hours > MaxAccessTokenHours {
		return MaxAccessTokenHours
	}
	return hours
}

func capExpiration(claims map[string]any) error {
	issuedAt, ok := readSeconds(claims["iat"])
	if !ok {
		return fmt.Errorf("kumi: the access token has no iat")
	}
	expiresAt, ok := readSeconds(claims["exp"])
	if !ok || expiresAt-issuedAt > MaxAccessTokenSeconds {
		claims["exp"] = issuedAt + MaxAccessTokenSeconds
	}
	return nil
}

func readSeconds(value any) (int64, bool) {
	switch v := value.(type) {
	case json.Number:
		f, err := v.Float64()
		return int64(f), err == nil
	case float64:
		return int64(v), true
	case int64:
		return v, true
	case int:
		return int64(v), true
	default:
		return 0, false
	}
}

func IsAccessToken(claims map[string]any) bool {
	return claims["tokenType"] == "access-token"
}

func IsIdToken(claims map[string]any) bool {
	return claims["tokenType"] == "id-token"
}

// BuildHeaderType answers the typ of the JWT header: at+jwt (RFC 9068) only on the access token, so that an id
// token, a refresh token or a logout token never passes as one
func BuildHeaderType(claims map[string]any) string {
	if IsAccessToken(claims) {
		return accessTokenType
	}
	return defaultJwtHeaderType
}

// IsGrantAllowed answers whether Kumi issues tokens for the grant; token-exchange, jwt-bearer, device_code,
// password and the implicit flow are refused for every application
func IsGrantAllowed(grantType string) bool {
	return allowedGrantTypes[grantType]
}

func ListAllowedGrantTypes() []string {
	res := make([]string, 0, len(allowedGrantTypes))
	for grantType := range allowedGrantTypes {
		res = append(res, grantType)
	}
	sort.Strings(res)
	return res
}

// scopeAliases are the old names of renamed scopes and the scopes each became, which Kagi registers from its catalog:
// for one version a client that asks an old name gets the new one and the old one (ADR 32 section 2.6).
var scopeAliases = map[string][]string{}

func RegisterScopeAliases(aliases map[string][]string) {
	scopeAliases = maps.Clone(aliases)
}

// ResolveScopeAlias answers the scopes an old name became, or nil.
func ResolveScopeAlias(scope string) []string {
	return scopeAliases[scope]
}

func appendAliasTargets(requested []string) []string {
	res := slices.Clone(requested)
	for _, scope := range requested {
		res = append(res, scopeAliases[scope]...)
	}
	return res
}

// appendRequestedAliases gives back each old name asked whose new scope the token carries.
func appendRequestedAliases(scopes []string, requested []string) []string {
	res := slices.Clone(scopes)
	for _, scope := range requested {
		if slices.ContainsFunc(scopeAliases[scope], func(target string) bool { return slices.Contains(scopes, target) }) &&
			!slices.Contains(res, scope) {
			res = append(res, scope)
		}
	}
	sort.Strings(res)
	return res
}

func intersectScopes(requested []string, granted []string) []string {
	asked := map[string]bool{}
	for _, scope := range requested {
		if strings.Contains(scope, ":") {
			asked[scope] = true
		}
	}

	res := []string{}
	seen := map[string]bool{}
	for _, scope := range granted {
		if seen[scope] || (len(asked) > 0 && !asked[scope]) {
			continue
		}
		seen[scope] = true
		res = append(res, scope)
	}
	sort.Strings(res)
	return res
}

func buildAudiences(scopes []string) ([]string, error) {
	prefixes, err := parseAudienceSpecs(readAudienceSpecs())
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	res := []string{}
	for _, scope := range scopes {
		audience, ok := prefixes[strings.SplitN(scope, ":", 2)[0]]
		if !ok || seen[audience] {
			continue
		}
		seen[audience] = true
		res = append(res, audience)
	}
	sort.Strings(res)
	return res, nil
}

func readAudienceSpecs() string {
	if specs := strings.TrimSpace(os.Getenv(audienceEnv)); specs != "" {
		return specs
	}
	return defaultAudienceSpecs
}

func parseAudienceSpecs(specs string) (map[string]string, error) {
	res := map[string]string{}
	for spec := range strings.SplitSeq(specs, ",") {
		prefix, audience, found := strings.Cut(strings.TrimSpace(spec), "=")
		if !found || prefix == "" || audience == "" {
			return nil, fmt.Errorf("kumi: invalid %s entry %q, expected prefix=audience", audienceEnv, spec)
		}
		res[prefix] = audience
	}
	return res, nil
}

func splitScopes(value string) []string {
	return strings.FieldsFunc(value, func(r rune) bool {
		return r == ' ' || r == ',' || r == '\n' || r == '\t'
	})
}

func readString(value any) string {
	switch v := value.(type) {
	case string:
		return v
	case []string:
		return strings.Join(v, " ")
	case []any:
		parts := make([]string, 0, len(v))
		for _, item := range v {
			if s, ok := item.(string); ok {
				parts = append(parts, s)
			}
		}
		return strings.Join(parts, " ")
	default:
		return ""
	}
}
