package httpapi

import (
	"context"
	"log/slog"
	"net"
	"net/http"

	"github.com/kumi-blocks/libs/kumi-auth/go/auth"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/trace"

	"github.com/kumi-blocks/kagi/kagi/identity/command"
	"github.com/kumi-blocks/kagi/kagi/identity/domain"
	"github.com/kumi-blocks/kagi/kagi/identity/query"
	"github.com/kumi-blocks/kagi/kagi/platform/httpkit"
)

var identityTracer = otel.Tracer("github.com/kumi-blocks/kagi/kagi/identity/httpapi")

type UseCases struct {
	CreateUser              *command.CreateUser
	UpdateUserAccess        *command.UpdateUserAccess
	UnlockUser              *command.UnlockUser
	DisableUser             *command.DisableUser
	ResetUserMFA            *command.ResetUserMFA
	CreateApp               *command.CreateApp
	ReplaceAppScopes        *command.ReplaceAppScopes
	DeleteApp               *command.DeleteApp
	CreateAdminApp          *command.CreateAdminApp
	CreateIdentityProvider  *command.CreateIdentityProvider
	ReplaceIdentityProvider *command.ReplaceIdentityProvider
	DeleteIdentityProvider  *command.DeleteIdentityProvider
	Queries                 *query.Queries
	Catalog                 *domain.Catalog
}

type Routes struct {
	useCases UseCases
	logger   *slog.Logger
}

var _ httpkit.Routes = (*Routes)(nil)

func NewRoutes(useCases UseCases, logger *slog.Logger) *Routes {
	return &Routes{useCases: useCases, logger: logger}
}

func (rt *Routes) Register(mux *http.ServeMux, authenticate func(http.Handler) http.Handler) {
	handle := func(pattern, useCase string, fn func(w http.ResponseWriter, r *http.Request) error) {
		mux.Handle(pattern, authenticate(rt.wrap(useCase, fn)))
	}
	handle("POST /v1/users", "create_user", rt.createUser)
	handle("GET /v1/users", "list_users", rt.listUsers)
	handle("GET /v1/users/{user_id}", "get_user", rt.getUser)
	handle("PUT /v1/users/{user_id}/access", "update_user_access", rt.updateUserAccess)
	handle("POST /v1/users/{user_id}/unlock", "unlock_user", rt.unlockUser)
	handle("POST /v1/users/{user_id}/disable", "disable_user", rt.disableUser)
	handle("POST /v1/users/{user_id}/mfa/reset", "reset_user_mfa", rt.resetUserMFA)
	handle("POST /v1/apps", "create_app", rt.createApp)
	handle("GET /v1/apps", "list_apps", rt.listApps)
	handle("GET /v1/apps/{app_id}", "get_app", rt.getApp)
	handle("PUT /v1/apps/{app_id}/scopes", "replace_app_scopes", rt.replaceAppScopes)
	handle("DELETE /v1/apps/{app_id}", "delete_app", rt.deleteApp)
	handle("POST /v1/identity-providers", "create_identity_provider", rt.createIdentityProvider)
	handle("GET /v1/identity-providers", "list_identity_providers", rt.listIdentityProviders)
	handle("GET /v1/identity-providers/{provider_name}", "get_identity_provider", rt.getIdentityProvider)
	handle("PUT /v1/identity-providers/{provider_name}", "replace_identity_provider", rt.replaceIdentityProvider)
	handle("DELETE /v1/identity-providers/{provider_name}", "delete_identity_provider", rt.deleteIdentityProvider)
	handle("GET /v1/scopes", "get_scope_catalog", rt.getScopeCatalog)
	handle("GET /v1/audit", "list_audit", rt.listAudit)
	handle("POST /v1/tenants/{tenant_id}/admin-apps", "create_tenant_admin_app", rt.createTenantAdminApp)
}

func (rt *Routes) wrap(useCase string, fn func(w http.ResponseWriter, r *http.Request) error) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, span := identityTracer.Start(r.Context(), "handler."+useCase, trace.WithSpanKind(trace.SpanKindServer))
		defer span.End()
		r = r.WithContext(ctx)
		if err := fn(w, r); err != nil {
			httpkit.WriteError(w, r, rt.logger, err)
		}
	})
}

func (rt *Routes) respond(ctx context.Context, w http.ResponseWriter, status int, body any) error {
	if err := httpkit.WriteJSON(w, status, body); err != nil {
		rt.logger.WarnContext(ctx, "write response failed", "error", err)
	}
	return nil
}

// readActor is the caller of the audit entry: the token's subject and client, and the peer address.
func readActor(r *http.Request) domain.Actor {
	actor := domain.Actor{Channel: domain.ChannelAPI}
	if claims, ok := auth.FromContext(r.Context()); ok {
		actor.Subject, actor.ClientID = claims.Subject, claims.ClientID
	}
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		actor.IP = host
	}
	return actor
}
