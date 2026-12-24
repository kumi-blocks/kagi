// Package httpapi is Kagi's /v1, code-first with huma (ADR 10, ADR 14): the Go types and the registrations are the
// contract, and the OpenAPI document, the route policy and the docs page come from them.
package httpapi

import (
	"context"
	"log/slog"
	"net/http"
	"strconv"

	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/adapters/humago"
	"github.com/kumi-blocks/libs/kumi-auth/go/auth"
	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"
	"github.com/kumi-blocks/libs/kumi-openapi/go/apierr"
	"go.opentelemetry.io/otel"

	"github.com/kumi-blocks/kagi/kagi/identity/command"
	"github.com/kumi-blocks/kagi/kagi/identity/domain"
	"github.com/kumi-blocks/kagi/kagi/identity/errcodes"
	"github.com/kumi-blocks/kagi/kagi/identity/query"
)

const (
	SecurityScheme = "bearerAuth"
	// ClientScheme is the console's signed assertion of /v1/sign-in, in the Kumi-Client-Assertion header (ADR 30).
	ClientScheme = "consoleClientAssertion"
	ClientHeader = "Kumi-Client-Assertion"
	surfaceKey   = "x-kumi-surface"
	surfaceQuery = "query"
	surfaceWrite = "write"
	cacheNoStore = "no-store"

	tagUsers       = "Users"
	tagApps        = "Apps"
	tagConnections = "Connections"
	tagProviders   = "Identity providers"
	tagTenants     = "Tenants"
	tagCatalog     = "Scopes and audit"
	tagMessaging   = "Messaging"
	tagLogin       = "Login settings"
	tagKeys        = "Signing keys"
	tagSignIn      = "Sign-in"
	tagProfiles    = "Profiles"
	tagOperators   = "Operators"
	tagRecovery    = "Recovery"
)

const (
	// outranksDescription and signInChangeDescription document the rules 9 and 10 of ADR 42.
	outranksDescription     = "It takes a caller who holds every scope the person holds."
	signInChangeDescription = "Only a person who holds every scope of the tenant-admin changes how the tenant signs in."
)

const (
	openKey   = "x-kumi-open"
	scopesKey = "x-kumi-scopes"
	module    = "kagi"
	// consoleReason is why the operations of the sign-in have no scope.
	consoleReason = "The sign-in of the console: nobody has a token yet, and the assertion of the console proves its client."
)

var identityTracer = otel.Tracer("github.com/kumi-blocks/kagi/kagi/identity/httpapi")

type UseCases struct {
	CreateUser              *command.CreateUser
	UpdateUserAccess        *command.UpdateUserAccess
	UnlockUser              *command.UnlockUser
	DisableUser             *command.DisableUser
	EnableUser              *command.EnableUser
	ConfirmOperator         *command.ConfirmOperator
	CreateProfile           *command.CreateProfile
	ReplaceProfile          *command.ReplaceProfile
	DeleteProfile           *command.DeleteProfile
	ResetUserMFA            *command.ResetUserMFA
	CreateApp               *command.CreateApp
	ReplaceAppScopes        *command.ReplaceAppScopes
	RotateAppSecret         *command.RotateAppSecret
	EndPreviousAppSecret    *command.EndPreviousAppSecret
	DeleteApp               *command.DeleteApp
	CreateConnection        *command.CreateConnection
	DeleteConnection        *command.DeleteConnection
	InviteFirstAdmin        *command.InviteFirstAdmin
	ConfirmInvitation       *command.ConfirmInvitation
	SaveRecoveryContact     *command.SaveRecoveryContact
	DeleteRecoveryContact   *command.DeleteRecoveryContact
	StartRecovery           *command.StartRecovery
	CancelRecovery          *command.CancelRecovery
	AcceptRecovery          *command.AcceptRecovery
	ResendInvitation        *command.ResendInvitation
	CancelInvitation        *command.CancelInvitation
	AcceptInvitation        *command.AcceptInvitation
	DiscoverSignIn          *command.DiscoverSignIn
	SignInWithPassword      *command.SignInWithPassword
	ChangeSignInPassword    *command.ChangeSignInPassword
	StartMfaSetup           *command.StartMfaSetup
	ConfirmMfaSetup         *command.ConfirmMfaSetup
	VerifySignInMfa         *command.VerifySignInMfa
	StartSsoSignIn          *command.StartSsoSignIn
	FinishSsoSignIn         *command.FinishSsoSignIn
	UnlinkFederatedIdentity *command.UnlinkFederatedIdentity
	UpdateSignInPolicy      *command.UpdateSignInPolicy
	UpdateUserBreakGlass    *command.UpdateUserBreakGlass
	RequestPasswordReset    *command.RequestPasswordReset
	ConfirmPasswordReset    *command.ConfirmPasswordReset
	ApplyTenantState        *command.ApplyTenantState
	CreateIdentityProvider  *command.CreateIdentityProvider
	ReplaceIdentityProvider *command.ReplaceIdentityProvider
	DeleteIdentityProvider  *command.DeleteIdentityProvider
	SaveMessagingProvider   *command.SaveMessagingProvider
	DeleteMessagingProvider *command.DeleteMessagingProvider
	TestMessagingProvider   *command.TestMessagingProvider
	UpdatePasswordRecovery  *command.UpdatePasswordRecovery
	UpdateBranding          *command.UpdateBranding
	ReplaceLogo             *command.ReplaceLogo
	DeleteLogo              *command.DeleteLogo
	UpdatePasswordPolicy    *command.UpdatePasswordPolicy
	UpdateMFAPolicy         *command.UpdateMFAPolicy
	ReplaceIPAllowlist      *command.ReplaceIPAllowlist
	UpdateSystemSettings    *command.UpdateSystemSettings
	ClaimIdentityDomain     *command.ClaimIdentityDomain
	VerifyIdentityDomain    *command.VerifyIdentityDomain
	DeleteIdentityDomain    *command.DeleteIdentityDomain
	ReleaseTenantDomain     *command.ReleaseTenantDomain
	SigningKeys             *command.SigningKeys
	Queries                 *query.Queries
	Invitations             *query.Invitations
	Operators               *query.Operators
	Recoveries              *query.Recoveries
	Logos                   *query.Logos
	Domains                 *query.Domains
	Connections             *query.Connections
	FederatedIdentities     *query.FederatedIdentities
	Catalog                 *domain.Catalog
	// IsPlatform says the tenant sees the platform-only scopes and profiles of the catalog.
	IsPlatform func(ids.UUID) bool
	// ProviderRedirectURI is where the identity providers send the person back, which the admin registers there.
	ProviderRedirectURI string
}

// NewConfig is the huma configuration of Kagi: OpenAPI 3.1, no docs, spec or schema routes of huma (apidocs serves
// them, embedded), no $schema link in bodies, the bearer scheme kumi-auth reads and the scopes of Kagi (ADR 42).
func NewConfig(scopes []domain.ScopeEntry) huma.Config {
	config := huma.DefaultConfig("Kumi Kagi API", "1.0.0")
	config.Info.Description = "Identities of a Kumi tenant: console users, M2M apps, federated identity providers, login settings and signing keys."
	config.Info.License = &huma.License{Name: "Proprietary", Identifier: "LicenseRef-Proprietary"}
	config.Info.Contact = &huma.Contact{Name: "Kumi", URL: "https://kumi.dev"}
	config.Servers = []*huma.Server{{URL: "https://auth.kumi.dev", Description: "Kagi"}}
	config.Components.SecuritySchemes = map[string]*huma.SecurityScheme{
		SecurityScheme: {Type: "http", Scheme: "bearer", BearerFormat: "JWT"},
		ClientScheme: {
			Type: "apiKey", In: "header", Name: ClientHeader,
			Description: "A JWT the console's BFF signs per call with the keys at KAGI_CONSOLE_JWKS_URI: iss and sub console, aud Kagi's issuer, " +
				"iat, exp at most 60s later, a unique jti, and the browser's client_ip and user_agent.",
		},
	}
	config.Tags = []*huma.Tag{
		{Name: tagUsers, Description: "Console users of the tenant."},
		{Name: tagApps, Description: "M2M apps of the tenant and their scopes."},
		{Name: tagConnections, Description: "Which services of Kumi may act in the tenant."},
		{Name: tagProfiles, Description: "Profiles of the tenant: named sets of scopes given to its users."},
		{Name: tagProviders, Description: "Identity providers (OpenID Connect, Google, Microsoft Entra ID) federated into the tenant's login."},
		{Name: tagTenants, Description: "Platform operations on other tenants."},
		{Name: tagOperators, Description: "The operators of the installation and the requests that wait for a second operator (platform tenant only)."},
		{Name: tagRecovery, Description: "How a customer tenant that lost its admins gets back in: the contact an admin registered, and the recovery the platform starts."},
		{Name: tagCatalog, Description: "The scope catalog and the audit log of the tenant."},
		{Name: tagMessaging, Description: "The tenant's email and SMS providers. The platform tenant's email provider sends the console's reset links and the invitations when KAGI_PASSWORD_RESET_EMAIL is platform, as in BYOC."},
		{Name: tagLogin, Description: "Password recovery, password policy and branding of the tenant."},
		{Name: tagKeys, Description: "The access token signing keys of the installation (platform tenant only)."},
		{Name: tagSignIn, Description: "The console's sign-in: only the console's BFF calls it, with its client assertion instead of a token."},
	}
	config.Extensions = map[string]any{scopesKey: buildScopeBlock(scopes)}
	config.DocsPath = ""
	config.OpenAPIPath = ""
	config.SchemasPath = ""
	config.CreateHooks = nil
	return config
}

type scopeBlock struct {
	Module string          `json:"module"`
	Scopes []declaredScope `json:"scopes"`
}

type declaredScope struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	Label       scopeLabelBody `json:"label"`
	Callers     []auth.Caller  `json:"callers"`
	Tenant      auth.Reach     `json:"tenant"`
	Grants      auth.Grant     `json:"grants,omitempty"`
	Marks       []string       `json:"marks,omitempty"`
}

// buildScopeBlock is the x-kumi-scopes block, which holds the scopes of every installation: the ones on customers stay
// in the contract of a byoc, whose router leaves their routes out.
func buildScopeBlock(scopes []domain.ScopeEntry) scopeBlock {
	return scopeBlock{Module: module, Scopes: mapList(scopes, func(s domain.ScopeEntry) declaredScope {
		return declaredScope{
			Name: s.Name, Description: s.Description, Label: scopeLabelBody{En: s.Label.En, Pt: s.Label.Pt},
			Callers: s.Callers, Tenant: s.Tenant, Grants: s.Grants, Marks: s.ListContractMarks(),
		}
	})}
}

// NewAPI registers every operation on mux. Each operation names its one scope in Security, or says in x-kumi-open why it
// has none, with its CQRS surface and the catalog errors it can return.
func NewAPI(mux humago.Mux, uc UseCases, logger *slog.Logger) huma.API {
	api := humago.New(mux, NewConfig(uc.Catalog.ListModuleScopes(module)))
	apierr.Install(api, errcodes.ListCatalog())
	r := registrar{api: api, uc: uc, logger: logger}
	r.registerUsers()
	r.registerApps()
	r.registerConnections()
	r.registerIdentityProviders()
	r.registerIdentityDomains()
	r.registerTenants()
	r.registerInvitations()
	r.registerOperators()
	r.registerRecovery()
	r.registerCatalog()
	r.registerProfiles()
	r.registerMessaging()
	r.registerLoginSettings()
	r.registerBrandingLogo()
	r.registerKeys()
	r.registerSignIn()
	r.registerSsoSignIn()
	r.registerFederatedIdentities()
	return api
}

// ExportSpec is the OpenAPI document Kagi serves, in YAML: the routes are registered on a mux that is thrown away.
func ExportSpec(scopes *domain.Catalog) ([]byte, error) {
	return NewAPI(http.NewServeMux(), UseCases{Catalog: scopes}, slog.New(slog.DiscardHandler)).OpenAPI().YAML()
}

type registrar struct {
	api    huma.API
	uc     UseCases
	logger *slog.Logger
}

type operation struct {
	id, method, path, summary, description, tag, scope, surface string
	// open is why any token of a usable tenant calls the operation, which has no scope.
	open string
	// client authenticates the operation with the console's assertion instead of a bearer token.
	client bool
	status int
	errors []errs.Definition
	// requestMedia and responseMedia are the binary media types of a raw body, in place of JSON.
	requestMedia  []string
	responseMedia string
}

func buildOperation(o operation) huma.Operation {
	scopes := []string{}
	if o.scope != "" {
		scopes = []string{o.scope}
	}
	security := []map[string][]string{{SecurityScheme: scopes}}
	extensions := map[string]any{surfaceKey: o.surface}
	if o.open != "" {
		extensions[openKey] = auth.OpenRoute{Class: auth.OpenToken, Reason: o.open}
	}
	if o.client {
		security = []map[string][]string{{ClientScheme: {}}}
		extensions[openKey] = auth.OpenRoute{Class: auth.OpenConsole, Reason: consoleReason}
	}
	op := huma.Operation{
		OperationID:   o.id,
		Method:        o.method,
		Path:          o.path,
		Summary:       o.summary,
		Description:   o.description,
		Tags:          []string{o.tag},
		DefaultStatus: o.status,
		Security:      security,
		Extensions:    extensions,
	}
	if len(o.requestMedia) > 0 {
		op.RequestBody = &huma.RequestBody{Required: true, Content: map[string]*huma.MediaType{}}
		for _, media := range o.requestMedia {
			op.RequestBody.Content[media] = &huma.MediaType{Schema: &huma.Schema{Type: huma.TypeString, Format: "binary"}}
		}
	}
	if o.responseMedia != "" {
		op.Responses = map[string]*huma.Response{strconv.Itoa(http.StatusOK): {
			Description: http.StatusText(http.StatusOK),
			Content:     map[string]*huma.MediaType{o.responseMedia: {Schema: &huma.Schema{Type: huma.TypeString, Format: "binary"}}},
		}}
	}
	return apierr.Declare(op, o.errors...)
}

// register traces each call and logs the errors that are not from the catalog, which the problem hides as 500.
func register[I, O any](r registrar, o operation, fn func(context.Context, *I) (*O, error)) {
	op := buildOperation(o)
	huma.Register(r.api, op, func(ctx context.Context, in *I) (*O, error) {
		ctx, span := identityTracer.Start(ctx, "handler."+o.id)
		defer span.End()
		out, err := fn(ctx, in)
		if err != nil {
			if _, known := errs.As(err); !known {
				r.logger.ErrorContext(ctx, "request failed", "operation", o.id, "error", err)
			}
		}
		return out, err
	})
}
