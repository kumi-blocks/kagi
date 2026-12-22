package httpapi

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/kumi-blocks/libs/kumi-auth/go/auth"
	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"
	"github.com/kumi-blocks/libs/kumi-core/go/page"
	"github.com/kumi-blocks/libs/kumi-tenancy/go/tenancy"
	"go.opentelemetry.io/otel/trace"

	"github.com/kumi-blocks/kagi/kagi/identity/command"
	"github.com/kumi-blocks/kagi/kagi/identity/domain"
	"github.com/kumi-blocks/kagi/kagi/identity/errcodes"
	"github.com/kumi-blocks/kagi/kagi/identity/query"
)

type pageInput struct {
	Limit  string `query:"limit" doc:"Page size, 1 to 200"`
	Cursor string `query:"cursor" doc:"next_cursor of the previous page"`
}

func (in pageInput) toRequest() (page.Request, error) {
	return page.ParseRequest(in.Limit, in.Cursor, nil)
}

type userPath struct {
	UserID string `path:"user_id" format:"uuid" doc:"User id"`
}

func (p userPath) toID() ids.UUID { return parseID(p.UserID) }

func parseID(raw string) ids.UUID {
	id, _ := ids.Parse(raw)
	return id
}

type userBody struct {
	UserID                     string     `json:"user_id" format:"uuid"`
	Username                   string     `json:"username"`
	DisplayName                string     `json:"display_name,omitempty"`
	Email                      string     `json:"email,omitempty"`
	Enabled                    bool       `json:"enabled"`
	Locked                     bool       `json:"locked" doc:"Too many failed sign-ins within the lockout"`
	MFAEnrolled                bool       `json:"mfa_enrolled"`
	Federated                  bool       `json:"federated" doc:"Signs in through a federated identity provider"`
	Profiles                   []string   `json:"profiles"`
	Scopes                     []string   `json:"scopes"`
	EffectiveScopes            []string   `json:"effective_scopes" doc:"The scopes of the profiles plus the direct scopes"`
	CreatedAt                  time.Time  `json:"created_at"`
	TemporaryPassword          string     `json:"temporary_password,omitempty" doc:"Only in the answer of the create without a password, once"`
	TemporaryPasswordExpiresAt *time.Time `json:"temporary_password_expires_at,omitempty" doc:"While the first sign-in has not changed the temporary password: when it stops signing in"`
	BreakGlass                 bool       `json:"break_glass" doc:"Keeps the password when the tenant requires SSO, for the emergency access, which always asks the second factor"`
}

type userOutput struct {
	Body userBody
}

type userListOutput struct {
	Body struct {
		Data []userBody `json:"data"`
		Page page.Info  `json:"page"`
	}
}

type createUserInput struct {
	Body struct {
		Username          string   `json:"username" pattern:"^[a-zA-Z0-9][a-zA-Z0-9._@-]{0,99}$"`
		DisplayName       string   `json:"display_name,omitempty" maxLength:"100"`
		Email             string   `json:"email" format:"email" maxLength:"100" doc:"Required and unique among the people of every tenant: the console signs in by it"`
		Password          string   `json:"password,omitempty" required:"false" minLength:"1" maxLength:"200" doc:"For the tenant's own automation, checked against the tenant's password policy. Left out, Kagi issues a temporary password the first sign-in must change"`
		InitialCredential string   `json:"initial_credential,omitempty" required:"false" enum:"sso" doc:"sso: the person signs in through the tenant's provider and has no usable password; needs a provider on the console and an email in a verified domain of the tenant"`
		Profiles          []string `json:"profiles,omitempty" maxItems:"20"`
		Scopes            []string `json:"scopes,omitempty" maxItems:"200"`
	}
}

type createdUserOutput struct {
	CacheControl string `header:"Cache-Control"`
	Body         userBody
}

type updateUserAccessInput struct {
	UserID string `path:"user_id" format:"uuid" doc:"User id"`
	Body   struct {
		Profiles []string `json:"profiles" maxItems:"20"`
		Scopes   []string `json:"scopes" maxItems:"200"`
	}
}

type appPath struct {
	AppID string `path:"app_id" pattern:"^(admin|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$" doc:"App id"`
}

// AppBody is exported for the contract: huma leaves an unexported type out when the answer with the secret embeds it.
type AppBody struct {
	AppID     string    `json:"app_id"`
	Name      string    `json:"name"`
	ClientID  string    `json:"client_id" doc:"<tid>.<app_id>"`
	Scopes    []string  `json:"scopes"`
	Audiences []string  `json:"audiences" doc:"The blocks the scopes target"`
	CreatedAt time.Time `json:"created_at"`
	// PreviousSecretExpiresAt is absent when only the current secret works.
	PreviousSecretExpiresAt *time.Time `json:"previous_secret_expires_at,omitempty" doc:"Until when the secret from before the last rotation still works; absent when only the current one does"`
}

type appOutput struct {
	Body AppBody
}

type appWithSecretOutput struct {
	CacheControl string `header:"Cache-Control"`
	Body         struct {
		AppBody
		ClientSecret string `json:"client_secret" doc:"Answered only once"`
	}
}

type appListOutput struct {
	Body struct {
		Data []AppBody `json:"data"`
		Page page.Info `json:"page"`
	}
}

type createAppInput struct {
	Body struct {
		Name   string   `json:"name" minLength:"1" maxLength:"100"`
		Scopes []string `json:"scopes" maxItems:"200"`
	}
}

type rotateAppSecretInput struct {
	AppID string `path:"app_id" pattern:"^(admin|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$" doc:"App id"`
	Body  *struct {
		OverlapSeconds *int64 `json:"overlap_seconds,omitempty" minimum:"0" maximum:"604800" default:"86400" doc:"How long the current secret still works; 0 ends it at once"`
	} `required:"false"`
}

type replaceAppScopesInput struct {
	AppID string `path:"app_id" pattern:"^(admin|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$" doc:"App id"`
	Body  struct {
		Scopes []string `json:"scopes" maxItems:"200"`
	}
}

type providerPath struct {
	ProviderName string `path:"provider_name" pattern:"^[a-z][a-z0-9-]{0,29}$" doc:"Provider name"`
}

type providerRequest struct {
	Name         string `json:"name" pattern:"^[a-z][a-z0-9-]{0,29}$"`
	Type         string `json:"type" enum:"oidc,google,microsoft" doc:"The type of provider; GET /v1/identity-provider-types lists the fields each one takes"`
	DisplayName  string `json:"display_name,omitempty" maxLength:"100"`
	Issuer       string `json:"issuer,omitempty" maxLength:"200" pattern:"^https?://[^\\s]+$" doc:"oidc only: Kagi reads <issuer>/.well-known/openid-configuration on save and keeps the endpoints it answers; a private address needs KAGI_IDP_PRIVATE_HOSTS"`
	ClientID     string `json:"client_id" minLength:"1" maxLength:"100"`
	ClientSecret string `json:"client_secret,omitempty" minLength:"1" maxLength:"500" doc:"Write only; left out on a replace, the stored one stays"`
	DirectoryID  string `json:"directory_id,omitempty" pattern:"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$" doc:"microsoft only, required: the ID of the customer's directory (tenant), which the tid of every id token must match; a domain, common or organizations would take accounts of other directories (ADR 34)"`
}

func (r providerRequest) toDomain() domain.IdentityProvider {
	return domain.IdentityProvider{
		Name: r.Name, Type: domain.IdentityProviderType(r.Type), DisplayName: r.DisplayName, Issuer: r.Issuer,
		ClientID: r.ClientID, ClientSecret: r.ClientSecret, DirectoryID: r.DirectoryID,
	}
}

type providerBody struct {
	Name             string    `json:"name"`
	Type             string    `json:"type" enum:"oidc,google,microsoft"`
	DisplayName      string    `json:"display_name,omitempty"`
	Issuer           string    `json:"issuer,omitempty"`
	ClientID         string    `json:"client_id"`
	DirectoryID      string    `json:"directory_id,omitempty"`
	AuthorizationURL string    `json:"authorization_url,omitempty" doc:"oidc only: from the issuer's discovery document"`
	TokenURL         string    `json:"token_url,omitempty" doc:"oidc only: from the issuer's discovery document"`
	UserinfoURL      string    `json:"userinfo_url,omitempty" doc:"oidc only: from the issuer's discovery document"`
	RedirectURI      string    `json:"redirect_uri" doc:"The redirect URI to register at the provider"`
	CreatedAt        time.Time `json:"created_at"`
}

type providerFieldBody struct {
	Name     string `json:"name" enum:"issuer,client_id,client_secret,directory_id"`
	Required bool   `json:"required"`
	Secret   bool   `json:"secret" doc:"Written and never answered"`
}

type providerTypeBody struct {
	Type        string              `json:"type" enum:"oidc,google,microsoft"`
	DisplayName string              `json:"display_name"`
	Fields      []providerFieldBody `json:"fields"`
}

type providerTypesOutput struct {
	Body struct {
		Data        []providerTypeBody `json:"data"`
		RedirectURI string             `json:"redirect_uri" doc:"The redirect URI to register at the provider, the same for every type"`
	}
}

type providerOutput struct {
	Body providerBody
}

type providerListOutput struct {
	Body struct {
		Data []providerBody `json:"data"`
		Page page.Info      `json:"page"`
	}
}

type createProviderInput struct {
	Body providerRequest
}

type replaceProviderInput struct {
	ProviderName string `path:"provider_name" pattern:"^[a-z][a-z0-9-]{0,29}$" doc:"Provider name"`
	Body         providerRequest
}

type applyTenantStateInput struct {
	TenantID string `path:"tenant_id" format:"uuid" doc:"Tenant id, the tid of its tokens"`
	Body     struct {
		Status   string   `json:"status" enum:"provisioning,active,suspended,closed" doc:"Only active enables the organization, the console and the apps"`
		Products []string `json:"products" maxItems:"100" doc:"The products the tenant contracted and the extensions (nagare, kiroku) available to it, on or off"`
		Version  int64    `json:"version" minimum:"1" doc:"The Kanri version of this state; an older one than the applied is refused"`
	}
}

type tenantStateBody struct {
	TenantID string   `json:"tenant_id" format:"uuid"`
	Status   string   `json:"status" enum:"provisioning,active,suspended,closed"`
	Products []string `json:"products"`
	Version  int64    `json:"version" doc:"The applied Kanri version"`
}

type tenantStateOutput struct {
	Body tenantStateBody
}

// staleVersionProblem is the problem of TenantVersionBehind with the version Kagi applied, which the Kanri reads to
// count its own older state as applied.
type staleVersionProblem struct {
	errs.Problem
	AppliedVersion int64 `json:"applied_version"`
}

func (p *staleVersionProblem) Error() string             { return string(p.Code) + ": " + p.Detail }
func (p *staleVersionProblem) GetStatus() int            { return p.Status }
func (p *staleVersionProblem) ContentType(string) string { return errs.ProblemContentType }

type scopeLabelBody struct {
	En string `json:"en"`
	Pt string `json:"pt"`
}

type scopeBody struct {
	Name         string         `json:"name"`
	Description  string         `json:"description"`
	Label        scopeLabelBody `json:"label" doc:"The page of the console the scope serves, in English and Portuguese, as the product's contract names it (Kagi's own catalog for kagi scopes)"`
	PlatformOnly bool           `json:"platform_only" doc:"Granted only in the platform tenant; a customer tenant never sees it"`
	Money        bool           `json:"money" doc:"Moves money: the products ask a DPoP-bound token and, when the tenant requires it, the second factor"`
	StepUp       bool           `json:"step_up" doc:"A person's call needs a token that proves the second factor (amr mfa) when the tenant requires it; an app's passes"`
	FreshMFA     bool           `json:"fresh_mfa" doc:"A person's call needs a recent second factor (amr mfa and auth_time), whatever the tenant's policy; an app's is refused"`
	Separated    bool           `json:"separated" doc:"Out of every system profile; granted scope by scope"`
	Callers      []string       `json:"callers" doc:"The kinds of caller that may hold it (ADR 42): person, app, operator or service:<name>; empty while the product's contract does not declare them"`
	Tenant       string         `json:"tenant,omitempty" enum:"own,customers,installation" doc:"Whose data it acts on"`
	Grants       string         `json:"grants,omitempty" enum:"credential,invitation" doc:"What it gives to somebody else: a way to sign in, or an invitation sent only to the invited person"`
	Baseline     bool           `json:"baseline" doc:"Held by every person of the tenant whatever their profiles; no profile or person write grants or revokes it"`
}

type moduleBody struct {
	Module string      `json:"module"`
	Block  string      `json:"block" doc:"The audience of the module's scopes"`
	Scopes []scopeBody `json:"scopes"`
}

type profileRuleBody struct {
	Modules      []string `json:"modules" doc:"Modules whose scopes it takes; * or empty is every module"`
	Actions      []string `json:"actions" doc:"Actions it takes (read, write or an action of its own); * or empty is every action"`
	Marks        []string `json:"marks" doc:"When set, only the scopes with one of these marks"`
	ExcludeMarks []string `json:"exclude_marks" doc:"Scopes with one of these marks stay out"`
}

type profileBody struct {
	Name         string           `json:"name"`
	Description  string           `json:"description"`
	Scopes       []string         `json:"scopes" doc:"The expanded scopes"`
	PlatformOnly bool             `json:"platform_only" doc:"Has a platform-only scope, so it is granted only in the platform tenant"`
	Rule         *profileRuleBody `json:"rule,omitempty" doc:"How a system profile is built from the catalog"`
}

type scopeCatalogOutput struct {
	Body struct {
		Modules  []moduleBody  `json:"modules"`
		Profiles []profileBody `json:"profiles"`
	}
}

type auditEntryBody struct {
	ID    string `json:"id" format:"uuid"`
	Actor struct {
		Subject  string `json:"subject"`
		ClientID string `json:"client_id,omitempty"`
	} `json:"actor"`
	Action string `json:"action"`
	Target struct {
		Type string `json:"type" enum:"tenant,user,app,identity_provider,signing_key,messaging_provider,login_settings"`
		ID   string `json:"id"`
	} `json:"target"`
	Origin struct {
		Channel string `json:"channel" enum:"api,event,worker"`
		IP      string `json:"ip,omitempty"`
	} `json:"origin"`
	Result    string    `json:"result" enum:"success,failure"`
	ErrorCode string    `json:"error_code,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

type auditListOutput struct {
	Body struct {
		Data []auditEntryBody `json:"data"`
		Page page.Info        `json:"page"`
	}
}

type noContent struct{}

func (r registrar) registerUsers() {
	register(r, operation{
		id: "createUser", method: http.MethodPost, path: "/v1/users", summary: "Create a console user", tag: tagUsers,
		description: "Without a password Kagi issues a temporary one, answered only once: the user's first sign-in must change it " +
			"before temporary_password_expires_at, after which it no longer signs in. With initial_credential sso the person has " +
			"no usable password and the answer no credential: the first sign-in through the tenant's provider links them.",
		scope: "kagi:users:write", surface: surfaceWrite, status: http.StatusCreated,
		errors: []errs.Definition{errcodes.PasswordPolicyViolation, errcodes.ScopeNotInCatalog, errcodes.ScopePlatformOnly, errcodes.ScopeCallerRefused, errcodes.ScopeNotHeld, errcodes.EmailUnavailable, errs.Conflict},
	}, func(ctx context.Context, in *createUserInput) (*createdUserOutput, error) {
		b := in.Body
		user, err := r.uc.CreateUser.Execute(ctx, command.CreateUserInput{
			Actor: readActor(ctx), Username: b.Username, DisplayName: b.DisplayName, Email: b.Email, Password: b.Password,
			InitialCredential: b.InitialCredential, Profiles: b.Profiles, Scopes: b.Scopes,
		})
		if err != nil {
			return nil, err
		}
		out := &createdUserOutput{CacheControl: cacheNoStore, Body: toUser(r.uc.Queries.ToNewUserView(user))}
		if !user.TemporaryPasswordExpiresAt.IsZero() {
			out.Body.TemporaryPassword = user.Password
		}
		return out, nil
	})
	register(r, operation{
		id: "listUsers", method: http.MethodGet, path: "/v1/users", summary: "List the console users", tag: tagUsers,
		scope: "kagi:users:read", surface: surfaceQuery, errors: []errs.Definition{errs.InvalidCursor},
	}, func(ctx context.Context, in *pageInput) (*userListOutput, error) {
		req, err := in.toRequest()
		if err != nil {
			return nil, err
		}
		result, err := r.uc.Queries.ListUsers(ctx, req)
		if err != nil {
			return nil, err
		}
		out := &userListOutput{}
		out.Body.Data, out.Body.Page = mapList(result.Items, toUser), result.Info()
		return out, nil
	})
	register(r, operation{
		id: "getUser", method: http.MethodGet, path: "/v1/users/{user_id}", summary: "Get a console user", tag: tagUsers,
		scope: "kagi:users:read", surface: surfaceQuery, errors: []errs.Definition{errs.NotFound},
	}, func(ctx context.Context, in *userPath) (*userOutput, error) {
		user, err := r.uc.Queries.GetUser(ctx, in.toID())
		if err != nil {
			return nil, err
		}
		return &userOutput{Body: toUser(user)}, nil
	})
	register(r, operation{
		id: "updateUserAccess", method: http.MethodPut, path: "/v1/users/{user_id}/access", summary: "Replace the profiles and scopes of a user",
		description: "Taking the tenant-admin from the last enabled person who has it answers 409.",
		tag:         tagUsers, scope: "kagi:users:write", surface: surfaceWrite,
		errors: []errs.Definition{errcodes.ScopeNotInCatalog, errcodes.ScopePlatformOnly, errcodes.ScopeCallerRefused, errcodes.ScopeNotHeld, errcodes.LastTenantAdmin, errs.NotFound},
	}, func(ctx context.Context, in *updateUserAccessInput) (*userOutput, error) {
		user, err := r.uc.UpdateUserAccess.Execute(ctx, command.UpdateUserAccessInput{
			Actor: readActor(ctx), UserID: parseID(in.UserID), Profiles: orEmpty(in.Body.Profiles), Scopes: orEmpty(in.Body.Scopes),
		})
		if err != nil {
			return nil, err
		}
		view, err := r.uc.Queries.BuildUserView(ctx, user)
		if err != nil {
			return nil, err
		}
		return &userOutput{Body: toUser(view)}, nil
	})
	r.registerUserAction("unlockUser", "/v1/users/{user_id}/unlock", "Unlock a user", "kagi:users:status", func() userAction { return r.uc.UnlockUser.Execute })
	r.registerUserAction("disableUser", "/v1/users/{user_id}/disable", "Disable a user", "kagi:users:status", func() userAction { return r.uc.DisableUser.Execute }, errcodes.LastTenantAdmin, errcodes.LastBreakGlass)
	r.registerUserAction("enableUser", "/v1/users/{user_id}/enable", "Enable a disabled user", "kagi:users:status", func() userAction { return r.uc.EnableUser.Execute }, errcodes.ScopeNotHeld)
	r.registerUserAction("resetUserMfa", "/v1/users/{user_id}/mfa/reset", "Reset the MFA of a user", "kagi:users:mfa", func() userAction { return r.uc.ResetUserMFA.Execute }, errcodes.SelfMfaReset, errcodes.ScopeNotHeld)
}

type userAction func(ctx context.Context, in command.UserActionInput) (domain.User, error)

type federatedIdentityBody struct {
	Provider    string    `json:"provider" doc:"Name of the tenant's identity provider"`
	Issuer      string    `json:"issuer" doc:"Issuer of the provider's id tokens"`
	Subject     string    `json:"subject" doc:"The person's immutable subject at the provider: sub, or oid for a Microsoft directory"`
	EmailAtLink string    `json:"email_at_link" doc:"The email the provider confirmed when the subject was linked"`
	LastEmail   string    `json:"last_email" doc:"The email the provider answered at the last sign-in; Kagi never changes the person's email by it"`
	LinkedAt    time.Time `json:"linked_at"`
	LastSeenAt  time.Time `json:"last_seen_at"`
}

type federatedIdentityListOutput struct {
	Body struct {
		Items []federatedIdentityBody `json:"items" nullable:"false"`
	}
}

type federatedIdentityPath struct {
	UserID       string `path:"user_id" format:"uuid" doc:"User id"`
	ProviderName string `path:"provider_name" maxLength:"100" doc:"Name of the identity provider"`
}

type updateBreakGlassInput struct {
	UserID string `path:"user_id" format:"uuid" doc:"User id"`
	Body   struct {
		BreakGlass bool `json:"break_glass"`
	}
}

func (r registrar) registerFederatedIdentities() {
	register(r, operation{
		id: "updateUserBreakGlass", method: http.MethodPut, path: "/v1/users/{user_id}/break-glass", summary: "Mark or unmark the emergency access of a user",
		description: "In a tenant that requires SSO only the people with the mark sign in by password, always with the second factor. " +
			"Unmarking the last active tenant-admin with the mark and the second factor of such a tenant is last_break_glass. " + outranksDescription,
		tag: tagUsers, scope: "kagi:users:write", surface: surfaceWrite,
		errors: []errs.Definition{errs.NotFound, errcodes.ScopeNotHeld, errcodes.LastBreakGlass},
	}, func(ctx context.Context, in *updateBreakGlassInput) (*userOutput, error) {
		user, err := r.uc.UpdateUserBreakGlass.Execute(ctx, command.UpdateUserBreakGlassInput{
			Actor: readActor(ctx), UserID: parseID(in.UserID), BreakGlass: in.Body.BreakGlass,
		})
		if err != nil {
			return nil, err
		}
		view, err := r.uc.Queries.BuildUserView(ctx, user)
		if err != nil {
			return nil, err
		}
		return &userOutput{Body: toUser(view)}, nil
	})
	register(r, operation{
		id: "listFederatedIdentities", method: http.MethodGet, path: "/v1/users/{user_id}/federated-identities",
		summary: "List the links of a user to the provider's accounts", tag: tagUsers, scope: "kagi:users:read", surface: surfaceQuery,
		errors: []errs.Definition{errs.NotFound},
	}, func(ctx context.Context, in *userPath) (*federatedIdentityListOutput, error) {
		links, err := r.uc.FederatedIdentities.ListFederatedIdentities(ctx, in.toID())
		if err != nil {
			return nil, err
		}
		out := &federatedIdentityListOutput{}
		out.Body.Items = make([]federatedIdentityBody, 0, len(links))
		for _, l := range links {
			out.Body.Items = append(out.Body.Items, federatedIdentityBody{
				Provider: l.ProviderName, Issuer: l.Issuer, Subject: l.Subject, EmailAtLink: l.EmailAtLink, LastEmail: l.LastEmail,
				LinkedAt: l.LinkedAt, LastSeenAt: l.LastSeenAt,
			})
		}
		return out, nil
	})
	register(r, operation{
		id: "unlinkFederatedIdentity", method: http.MethodDelete, path: "/v1/users/{user_id}/federated-identities/{provider_name}",
		summary:     "Unlink a user from the provider's account",
		description: "The next sign-in through the provider links again by the rules of the first: a verified email in a verified domain. " + outranksDescription,
		tag:         tagUsers, scope: "kagi:users:write", surface: surfaceWrite, status: http.StatusNoContent,
		errors: []errs.Definition{errs.NotFound, errcodes.ScopeNotHeld},
	}, func(ctx context.Context, in *federatedIdentityPath) (*noContent, error) {
		return nil, r.uc.UnlinkFederatedIdentity.Execute(ctx, command.UnlinkFederatedIdentityInput{
			Actor: readActor(ctx), UserID: parseID(in.UserID), ProviderName: in.ProviderName,
		})
	})
}

func (r registrar) registerUserAction(id, path, summary, scope string, action func() userAction, extra ...errs.Definition) {
	register(r, operation{
		id: id, method: http.MethodPost, path: path, summary: summary, tag: tagUsers, scope: scope, surface: surfaceWrite,
		errors: append([]errs.Definition{errs.NotFound}, extra...),
	}, func(ctx context.Context, in *userPath) (*userOutput, error) {
		user, err := action()(ctx, command.UserActionInput{Actor: readActor(ctx), UserID: in.toID()})
		if err != nil {
			return nil, err
		}
		view, err := r.uc.Queries.BuildUserView(ctx, user)
		if err != nil {
			return nil, err
		}
		return &userOutput{Body: toUser(view)}, nil
	})
}

func (r registrar) registerApps() {
	register(r, operation{
		id: "createApp", method: http.MethodPost, path: "/v1/apps", summary: "Create an M2M app", tag: tagApps,
		scope: "kagi:apps:write", surface: surfaceWrite, status: http.StatusCreated,
		errors: []errs.Definition{errcodes.ScopeNotInCatalog, errcodes.ScopePlatformOnly, errcodes.ScopeCallerRefused, errcodes.ScopeNotHeld},
	}, func(ctx context.Context, in *createAppInput) (*appWithSecretOutput, error) {
		app, err := r.uc.CreateApp.Execute(ctx, command.CreateAppInput{Actor: readActor(ctx), Name: in.Body.Name, Scopes: orEmpty(in.Body.Scopes)})
		if err != nil {
			return nil, err
		}
		return r.toAppWithSecret(app), nil
	})
	register(r, operation{
		id: "listApps", method: http.MethodGet, path: "/v1/apps", summary: "List the M2M apps", tag: tagApps,
		scope: "kagi:apps:read", surface: surfaceQuery, errors: []errs.Definition{errs.InvalidCursor},
	}, func(ctx context.Context, in *pageInput) (*appListOutput, error) {
		req, err := in.toRequest()
		if err != nil {
			return nil, err
		}
		result, err := r.uc.Queries.ListApps(ctx, req)
		if err != nil {
			return nil, err
		}
		out := &appListOutput{}
		out.Body.Data, out.Body.Page = mapList(result.Items, r.toApp), result.Info()
		return out, nil
	})
	register(r, operation{
		id: "getApp", method: http.MethodGet, path: "/v1/apps/{app_id}", summary: "Get an M2M app", tag: tagApps,
		scope: "kagi:apps:read", surface: surfaceQuery, errors: []errs.Definition{errs.NotFound},
	}, func(ctx context.Context, in *appPath) (*appOutput, error) {
		app, err := r.uc.Queries.GetApp(ctx, in.AppID)
		if err != nil {
			return nil, err
		}
		return &appOutput{Body: r.toApp(app)}, nil
	})
	register(r, operation{
		id: "replaceAppScopes", method: http.MethodPut, path: "/v1/apps/{app_id}/scopes", summary: "Replace the scopes of an app", tag: tagApps,
		scope: "kagi:apps:write", surface: surfaceWrite,
		errors: []errs.Definition{errcodes.ScopeNotInCatalog, errcodes.ScopePlatformOnly, errcodes.ScopeCallerRefused, errcodes.ScopeNotHeld, errs.NotFound},
	}, func(ctx context.Context, in *replaceAppScopesInput) (*appOutput, error) {
		app, err := r.uc.ReplaceAppScopes.Execute(ctx, command.ReplaceAppScopesInput{Actor: readActor(ctx), AppID: in.AppID, Scopes: orEmpty(in.Body.Scopes)})
		if err != nil {
			return nil, err
		}
		return &appOutput{Body: r.toApp(app)}, nil
	})
	register(r, operation{
		id: "rotateAppSecret", method: http.MethodPost, path: "/v1/apps/{app_id}/secret/rotate", summary: "Issue a new secret for an app",
		description: "The new secret works from now on and is answered only here. The current one still works until " +
			"`previous_secret_expires_at`, so the app can switch without stopping. Rotating again ends any older secret at once. " +
			"A secret that ends at once, by this or by `overlap_seconds` 0, takes the app's access tokens with it.",
		tag: tagApps, scope: "kagi:apps:write", surface: surfaceWrite, errors: []errs.Definition{errcodes.ScopeNotHeld, errs.NotFound},
	}, func(ctx context.Context, in *rotateAppSecretInput) (*appWithSecretOutput, error) {
		overlap := domain.DefaultSecretOverlap
		if in.Body != nil && in.Body.OverlapSeconds != nil {
			overlap = time.Duration(*in.Body.OverlapSeconds) * time.Second
		}
		app, err := r.uc.RotateAppSecret.Execute(ctx, command.RotateAppSecretInput{Actor: readActor(ctx), AppID: in.AppID, Overlap: overlap})
		if err != nil {
			return nil, err
		}
		return r.toAppWithSecret(app), nil
	})
	register(r, operation{
		id: "endPreviousAppSecret", method: http.MethodDelete, path: "/v1/apps/{app_id}/secret/previous", summary: "End the previous secret of an app",
		description: "Ends the secret from before the last rotation without waiting for `previous_secret_expires_at`, and the app's access " +
			"tokens with it; the app gets others with its current secret.",
		tag: tagApps, scope: "kagi:apps:write", surface: surfaceWrite, status: http.StatusNoContent, errors: []errs.Definition{errs.NotFound},
	}, func(ctx context.Context, in *appPath) (*noContent, error) {
		return nil, r.uc.EndPreviousAppSecret.Execute(ctx, command.EndPreviousAppSecretInput{Actor: readActor(ctx), AppID: in.AppID})
	})
	register(r, operation{
		id: "deleteApp", method: http.MethodDelete, path: "/v1/apps/{app_id}", summary: "Delete an app", tag: tagApps,
		scope: "kagi:apps:write", surface: surfaceWrite, status: http.StatusNoContent, errors: []errs.Definition{errs.NotFound},
	}, func(ctx context.Context, in *appPath) (*noContent, error) {
		return nil, r.uc.DeleteApp.Execute(ctx, command.DeleteAppInput{Actor: readActor(ctx), AppID: in.AppID})
	})
}

func (r registrar) registerIdentityProviders() {
	register(r, operation{
		id: "listIdentityProviderTypes", method: http.MethodGet, path: "/v1/identity-provider-types", summary: "List the types of identity provider",
		description: "The types Kagi federates and the fields each one takes, for the console to show only those.",
		tag:         tagProviders, scope: "kagi:idps:read", surface: surfaceQuery,
	}, func(_ context.Context, _ *struct{}) (*providerTypesOutput, error) {
		out := &providerTypesOutput{}
		out.Body.RedirectURI = r.uc.ProviderRedirectURI
		out.Body.Data = mapList(domain.ListIdentityProviderKinds(), func(k domain.IdentityProviderKind) providerTypeBody {
			fields := mapList(k.Fields, func(f domain.IdentityProviderField) providerFieldBody {
				return providerFieldBody{Name: f.Name, Required: f.Required, Secret: f.Secret}
			})
			return providerTypeBody{Type: string(k.Type), DisplayName: k.DisplayName, Fields: fields}
		})
		return out, nil
	})
	register(r, operation{
		id: "createIdentityProvider", method: http.MethodPost, path: "/v1/identity-providers", summary: "Federate an identity provider",
		description: "An oidc provider is saved only when its issuer answers its discovery document (KAGI-0026 otherwise). " + signInChangeDescription,
		tag:         tagProviders, scope: "kagi:idps:write", surface: surfaceWrite, status: http.StatusCreated,
		errors: []errs.Definition{errs.Conflict, errcodes.ScopeNotHeld, domain.ErrIssuerDiscovery},
	}, func(ctx context.Context, in *createProviderInput) (*providerOutput, error) {
		provider, err := r.uc.CreateIdentityProvider.Execute(ctx, command.IdentityProviderInput{Actor: readActor(ctx), Provider: in.Body.toDomain()})
		if err != nil {
			return nil, err
		}
		return &providerOutput{Body: r.toProvider(provider)}, nil
	})
	register(r, operation{
		id: "listIdentityProviders", method: http.MethodGet, path: "/v1/identity-providers", summary: "List the identity providers",
		tag: tagProviders, scope: "kagi:idps:read", surface: surfaceQuery, errors: []errs.Definition{errs.InvalidCursor},
	}, func(ctx context.Context, in *pageInput) (*providerListOutput, error) {
		req, err := in.toRequest()
		if err != nil {
			return nil, err
		}
		result, err := r.uc.Queries.ListIdentityProviders(ctx, req)
		if err != nil {
			return nil, err
		}
		out := &providerListOutput{}
		out.Body.Data, out.Body.Page = mapList(result.Items, r.toProvider), result.Info()
		return out, nil
	})
	register(r, operation{
		id: "getIdentityProvider", method: http.MethodGet, path: "/v1/identity-providers/{provider_name}", summary: "Get an identity provider",
		tag: tagProviders, scope: "kagi:idps:read", surface: surfaceQuery, errors: []errs.Definition{errs.NotFound},
	}, func(ctx context.Context, in *providerPath) (*providerOutput, error) {
		provider, err := r.uc.Queries.GetIdentityProvider(ctx, in.ProviderName)
		if err != nil {
			return nil, err
		}
		return &providerOutput{Body: r.toProvider(provider)}, nil
	})
	register(r, operation{
		id: "replaceIdentityProvider", method: http.MethodPut, path: "/v1/identity-providers/{provider_name}", summary: "Replace an identity provider",
		description: signInChangeDescription, tag: tagProviders, scope: "kagi:idps:write", surface: surfaceWrite,
		errors: []errs.Definition{errs.NotFound, errcodes.ScopeNotHeld, domain.ErrIssuerDiscovery},
	}, func(ctx context.Context, in *replaceProviderInput) (*providerOutput, error) {
		if in.Body.Name != in.ProviderName {
			return nil, invalidField("body.name", "must match the path")
		}
		provider, err := r.uc.ReplaceIdentityProvider.Execute(ctx, command.IdentityProviderInput{Actor: readActor(ctx), Provider: in.Body.toDomain()})
		if err != nil {
			return nil, err
		}
		return &providerOutput{Body: r.toProvider(provider)}, nil
	})
	register(r, operation{
		id: "deleteIdentityProvider", method: http.MethodDelete, path: "/v1/identity-providers/{provider_name}", summary: "Remove an identity provider",
		description: signInChangeDescription, tag: tagProviders, scope: "kagi:idps:write", surface: surfaceWrite, status: http.StatusNoContent,
		errors: []errs.Definition{errs.NotFound, errcodes.ScopeNotHeld},
	}, func(ctx context.Context, in *providerPath) (*noContent, error) {
		return nil, r.uc.DeleteIdentityProvider.Execute(ctx, command.DeleteIdentityProviderInput{Actor: readActor(ctx), Name: in.ProviderName})
	})
}

func (r registrar) registerTenants() {
	const path = "/v1/tenants/{tenant_id}"
	register(r, operation{
		id: "applyTenantState", method: http.MethodPut, path: path, summary: "Apply the state of a tenant from the Kanri",
		description: "For the Kanri (ADR 21): creates the organization, the console and the admin app when " +
			"missing, enables them when the status is active and disables them otherwise, revoking every token of the tenant " +
			"when it leaves active, and keeps the products and extensions. The version already applied changes nothing; an older one answers " +
			"409 with applied_version.",
		tag: tagTenants, scope: "kagi:tenants:apply", surface: surfaceWrite, errors: []errs.Definition{errcodes.TenantVersionBehind, errs.Conflict},
	}, func(ctx context.Context, in *applyTenantStateInput) (*tenantStateOutput, error) {
		tenant, err := r.uc.ApplyTenantState.Execute(ctx, command.ApplyTenantStateInput{
			Actor: readActor(ctx), TenantID: parseID(in.TenantID), Status: domain.Status(in.Body.Status),
			Products: orEmpty(in.Body.Products), Version: in.Body.Version,
		})
		var stale *domain.StaleVersionError
		if errors.As(err, &stale) {
			return nil, buildStaleVersionProblem(ctx, "/v1/tenants/"+in.TenantID, stale)
		}
		if err != nil {
			return nil, err
		}
		return &tenantStateOutput{Body: tenantStateBody{
			TenantID: tenant.ID.String(), Status: string(tenant.Status), Products: orEmpty(tenant.Products), Version: tenant.Version,
		}}, nil
	})
	documentAppliedVersion(r.api.OpenAPI().Paths[path].Put)
}

func buildStaleVersionProblem(ctx context.Context, instance string, stale *domain.StaleVersionError) error {
	return &staleVersionProblem{Problem: errs.ToProblem(stale, instance, readTraceID(ctx)), AppliedVersion: stale.AppliedVersion}
}

func readTraceID(ctx context.Context) string {
	if sc := trace.SpanContextFromContext(ctx); sc.HasTraceID() {
		return sc.TraceID().String()
	}
	return ""
}

// documentAppliedVersion adds applied_version to the 409 problem the catalog documents for the operation.
func documentAppliedVersion(op *huma.Operation) {
	content := op.Responses[strconv.Itoa(http.StatusConflict)].Content[errs.ProblemContentType]
	content.Schema.AllOf = append(content.Schema.AllOf, &huma.Schema{Type: huma.TypeObject, Properties: map[string]*huma.Schema{
		"applied_version": {Type: huma.TypeInteger, Format: "int64", Description: "The version Kagi applied, with TenantVersionBehind"},
	}})
}

func (r registrar) registerCatalog() {
	register(r, operation{
		id: "getScopeCatalog", method: http.MethodGet, path: "/v1/scopes", summary: "Get the scope catalog and the profiles",
		description: "Any token of a usable tenant may read it. A customer tenant does not see the platform-only scopes and profiles.",
		tag:         tagCatalog, surface: surfaceQuery, open: "The console builds the forms of every tenant from the catalog, which has no data of the tenant.",
	}, func(ctx context.Context, _ *struct{}) (*scopeCatalogOutput, error) {
		tenant, err := tenancy.Require(ctx)
		if err != nil {
			return nil, err
		}
		return r.toScopeCatalog(r.uc.IsPlatform(tenant.ID)), nil
	})
	register(r, operation{
		id: "listAudit", method: http.MethodGet, path: "/v1/audit", summary: "List the audit log, newest first", tag: tagCatalog,
		description: "The changes to the tenant's identity and access, which Kagi keeps even while the tenant has Kiroku off (ADR 41). " +
			"While it is on, GET /kiroku/v1/entries?source=kagi answers them too and proves they were not changed.",
		scope: "kagi:audit:read", surface: surfaceQuery, errors: []errs.Definition{errs.InvalidCursor},
	}, func(ctx context.Context, in *pageInput) (*auditListOutput, error) {
		req, err := in.toRequest()
		if err != nil {
			return nil, err
		}
		result, err := r.uc.Queries.ListAudit(ctx, req)
		if err != nil {
			return nil, err
		}
		out := &auditListOutput{}
		out.Body.Data, out.Body.Page = mapList(result.Items, toAuditEntry), result.Info()
		return out, nil
	})
}

func toUser(v query.UserView) userBody {
	return userBody{
		UserID: v.ID.String(), Username: v.Username, DisplayName: v.DisplayName, Email: v.Email, Enabled: v.Enabled,
		Locked: v.Locked, MFAEnrolled: v.MFAEnrolled, Federated: v.Federated, Profiles: orEmpty(v.Profiles),
		Scopes: orEmpty(v.Scopes), EffectiveScopes: orEmpty(v.EffectiveScopes), CreatedAt: toTimestamp(v.CreatedAt),
		TemporaryPasswordExpiresAt: toOptionalTimestamp(&v.TemporaryPasswordExpiresAt), BreakGlass: v.BreakGlass,
	}
}

func (r registrar) toApp(app domain.App) AppBody {
	return AppBody{
		AppID: app.AppID, Name: app.DisplayName, ClientID: app.ClientID(), Scopes: orEmpty(app.Scopes),
		Audiences: orEmpty(r.uc.Catalog.ListAudiences(app.Scopes)), CreatedAt: toTimestamp(app.CreatedAt),
		PreviousSecretExpiresAt: toOptionalTimestamp(&app.PreviousSecretExpiresAt),
	}
}

func (r registrar) toAppWithSecret(app domain.App) *appWithSecretOutput {
	out := &appWithSecretOutput{CacheControl: cacheNoStore}
	out.Body.AppBody, out.Body.ClientSecret = r.toApp(app), app.ClientSecret
	return out
}

func (r registrar) toProvider(p domain.IdentityProvider) providerBody {
	return providerBody{
		Name: p.Name, Type: string(p.Type), DisplayName: p.DisplayName, Issuer: p.Issuer, ClientID: p.ClientID, DirectoryID: p.DirectoryID,
		AuthorizationURL: p.AuthorizationURL, TokenURL: p.TokenURL, UserinfoURL: p.UserinfoURL, RedirectURI: r.uc.ProviderRedirectURI,
		CreatedAt: toTimestamp(p.CreatedAt),
	}
}

func toAuditEntry(e domain.AuditEntry) auditEntryBody {
	out := auditEntryBody{ID: e.ID.String(), Action: e.Action, Result: string(e.Result), ErrorCode: e.ErrorCode, CreatedAt: toTimestamp(e.CreatedAt)}
	out.Actor.Subject, out.Actor.ClientID = e.Actor.Subject, e.Actor.ClientID
	out.Target.Type, out.Target.ID = string(e.TargetType), e.TargetID
	out.Origin.Channel, out.Origin.IP = string(e.Actor.Channel), e.Actor.IP
	return out
}

func (r registrar) toScopeCatalog(platform bool) *scopeCatalogOutput {
	out := &scopeCatalogOutput{}
	out.Body.Modules = mapList(r.uc.Catalog.ListModules(platform), func(m domain.Module) moduleBody {
		scopes := mapList(m.Scopes, func(s domain.ScopeEntry) scopeBody {
			return scopeBody{
				Name: s.Name, Description: s.Description, Label: scopeLabelBody{En: s.Label.En, Pt: s.Label.Pt},
				PlatformOnly: s.PlatformOnly, Money: s.Money, StepUp: s.StepUp, FreshMFA: s.FreshMFA, Separated: s.Separated, Baseline: s.Baseline,
				Callers: mapList(s.Callers, func(c auth.Caller) string { return string(c) }), Tenant: string(s.Tenant), Grants: string(s.Grants),
			}
		})
		return moduleBody{Module: m.Name, Block: m.Block, Scopes: scopes}
	})
	out.Body.Profiles = mapList(r.uc.Catalog.ListProfiles(platform), toProfile)
	return out
}

func toProfile(p domain.Profile) profileBody {
	out := profileBody{Name: p.Name, Description: p.Description, Scopes: orEmpty(p.Scopes), PlatformOnly: p.PlatformOnly}
	if p.Rule != nil {
		out.Rule = &profileRuleBody{
			Modules: orEmpty(p.Rule.Modules), Actions: orEmpty(p.Rule.Actions), Marks: orEmpty(p.Rule.Marks), ExcludeMarks: orEmpty(p.Rule.ExcludeMarks),
		}
	}
	return out
}

func mapList[T, B any](items []T, fn func(T) B) []B {
	out := make([]B, 0, len(items))
	for _, item := range items {
		out = append(out, fn(item))
	}
	return out
}

func toTimestamp(t time.Time) time.Time { return t.UTC().Truncate(time.Millisecond) }

func orEmpty(values []string) []string {
	if values == nil {
		return []string{}
	}
	return slices.Clone(values)
}

func invalidField(field, message string) error {
	return errs.New(errs.ValidationFailed, "the request has invalid fields").WithFields(errs.FieldError{Field: field, Code: errs.InvalidField.Code, Message: message})
}
