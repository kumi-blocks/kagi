package httpkit

import (
	"log/slog"
	"net/http"

	"github.com/kumi-blocks/libs/kumi-auth/go/auth"
	"github.com/kumi-blocks/libs/kumi-tenancy/go/tenancy"
)

const (
	ScopeUsersRead    auth.Permission = "kagi:users:read"
	ScopeUsersWrite   auth.Permission = "kagi:users:write"
	ScopeUsersMFA     auth.Permission = "kagi:users:mfa"
	ScopeAppsRead     auth.Permission = "kagi:apps:read"
	ScopeAppsWrite    auth.Permission = "kagi:apps:write"
	ScopeIdpsRead     auth.Permission = "kagi:idps:read"
	ScopeIdpsWrite    auth.Permission = "kagi:idps:write"
	ScopeAuditRead    auth.Permission = "kagi:audit:read"
	ScopeTenantsWrite auth.Permission = "kagi:tenants:write"
)

// RoutePermissions is keyed by the exact ServeMux pattern; a route missing here answers 403 (deny by default).
var RoutePermissions = map[string]auth.Permission{
	"POST /v1/users":                                ScopeUsersWrite,
	"GET /v1/users":                                 ScopeUsersRead,
	"GET /v1/users/{user_id}":                       ScopeUsersRead,
	"PUT /v1/users/{user_id}/access":                ScopeUsersWrite,
	"POST /v1/users/{user_id}/unlock":               ScopeUsersWrite,
	"POST /v1/users/{user_id}/disable":              ScopeUsersWrite,
	"POST /v1/users/{user_id}/mfa/reset":            ScopeUsersMFA,
	"POST /v1/apps":                                 ScopeAppsWrite,
	"GET /v1/apps":                                  ScopeAppsRead,
	"GET /v1/apps/{app_id}":                         ScopeAppsRead,
	"PUT /v1/apps/{app_id}/scopes":                  ScopeAppsWrite,
	"DELETE /v1/apps/{app_id}":                      ScopeAppsWrite,
	"POST /v1/identity-providers":                   ScopeIdpsWrite,
	"GET /v1/identity-providers":                    ScopeIdpsRead,
	"GET /v1/identity-providers/{provider_name}":    ScopeIdpsRead,
	"PUT /v1/identity-providers/{provider_name}":    ScopeIdpsWrite,
	"DELETE /v1/identity-providers/{provider_name}": ScopeIdpsWrite,
	"GET /v1/audit":                                 ScopeAuditRead,
	"POST /v1/tenants/{tenant_id}/admin-apps":       ScopeTenantsWrite,
}

// authenticatedOnly are routes any valid token of a usable tenant may call; unknown /v1/ routes answer 404 after
// authentication.
var authenticatedOnly = []string{"GET /v1/scopes", "/v1/"}

func NewRoutePolicy() (*auth.RoutePolicy, error) {
	return auth.NewRoutePolicy(RoutePermissions, authenticatedOnly...)
}

func NewAuthentication(verifier *auth.Verifier, resolver tenancy.Resolver, logger *slog.Logger) (func(http.Handler) http.Handler, error) {
	policy, err := NewRoutePolicy()
	if err != nil {
		return nil, err
	}
	return auth.NewMiddleware(verifier, policy, resolver, logger), nil
}
