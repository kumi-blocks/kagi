package kumi

import (
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
)

const (
	ScopesClaim          = "kumi_scopes"
	audienceEnv          = "KUMI_SCOPE_AUDIENCES"
	defaultAudienceSpecs = "ledger=kura,webhooks=nagare,hashira=hashira,kagi=kagi"
)

var tenantIdPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

func ApplyTokenRule(claims map[string]any) error {
	if claims["tokenType"] != "access-token" {
		delete(claims, ScopesClaim)
		return nil
	}

	if !tenantIdPattern.MatchString(readString(claims["tid"])) {
		return fmt.Errorf("kumi: the access token has no valid tid, set the tid attribute of the application")
	}

	granted, ok := claims[ScopesClaim]
	if !ok {
		if _, signed := claims["client_id"]; signed {
			return nil
		}
		return fmt.Errorf("kumi: the access token has no %s, set the scopes of the user or the application", ScopesClaim)
	}
	delete(claims, ScopesClaim)

	scopes := intersectScopes(splitScopes(readString(claims["scope"])), splitScopes(readString(granted)))
	audiences, err := buildAudiences(scopes)
	if err != nil {
		return err
	}
	claims["scope"] = strings.Join(scopes, " ")
	claims["aud"] = audiences
	claims["client_id"] = readString(claims["azp"])
	return nil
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
