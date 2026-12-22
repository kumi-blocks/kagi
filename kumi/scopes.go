package kumi

import (
	"slices"
	"sync/atomic"

	"github.com/kumi-blocks/libs/kumi-auth/go/auth"
)

// ScopeRule says whether the caller of the tenant may have the scope, by the catalog of scopes (ADR 42)
type ScopeRule func(scope string, caller auth.Caller, tenantID string) bool

var scopeRule atomic.Pointer[ScopeRule]

// UseScopeRule sets the rule every access token is signed by; Kagi passes the one of its catalog. Without a rule no token
// carries a scope.
func UseScopeRule(rule ScopeRule) {
	scopeRule.Store(&rule)
}

// keepHeldScopes takes out of the grant what the caller may not have any more: the grant was stored before, by the
// catalog of then
func keepHeldScopes(claims map[string]any, caller auth.Caller, granted []string) []string {
	rule := scopeRule.Load()
	if rule == nil {
		return nil
	}
	return slices.DeleteFunc(granted, func(scope string) bool {
		return !(*rule)(scope, caller, readString(claims[TenantClaim]))
	})
}
